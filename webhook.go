package lemonsqueezy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"go.laravel.com/web"
)

const maxWebhookBodyBytes = 4 << 20

// WebhookMeta holds the `meta` envelope of a LemonSqueezy webhook delivery.
//
// Security note: CustomData (`meta.custom_data`) can be influenced by buyers via
// LemonSqueezy checkout URL query parameters (e.g. `?checkout[custom][user_id]=...`)
// unless your app creates server-signed checkouts or independently verifies
// entitlement fields against server-side records (order/customer/product IDs).
// Do not grant privileged access solely on unverified `meta.custom_data` values.
type WebhookMeta struct {
	TestMode   bool           `json:"test_mode"`
	EventName  string         `json:"event_name"`
	WebhookID  string         `json:"webhook_id,omitempty"`
	CustomData map[string]any `json:"custom_data,omitempty"`
}

// WebhookData holds the JSON:API `data` object of a LemonSqueezy webhook delivery.
type WebhookData struct {
	ID            FlexID          `json:"id"`
	Type          string          `json:"type"`
	Attributes    json.RawMessage `json:"attributes"`
	Relationships json.RawMessage `json:"relationships,omitempty"`
}

// WebhookEvent represents a verified, parsed LemonSqueezy webhook delivery.
type WebhookEvent struct {
	Meta WebhookMeta `json:"meta"`
	Data WebhookData `json:"data"`

	// RawBody retains the exact verified payload bytes.
	RawBody []byte `json:"-"`

	// Typed attribute structs populated based on meta.event_name / data.type.
	Order               *OrderAttributes               `json:"-"`
	Subscription        *SubscriptionAttributes        `json:"-"`
	SubscriptionInvoice *SubscriptionInvoiceAttributes `json:"-"`
	LicenseKey          *LicenseKeyAttributes          `json:"-"`
}

// EventName returns meta.event_name (e.g., "order_created", "subscription_updated").
func (e *WebhookEvent) EventName() string {
	if e == nil {
		return ""
	}
	return strings.TrimSpace(e.Meta.EventName)
}

// EventID returns meta.webhook_id if present, otherwise a deterministic key
// built from event_name, data.id, and updated_at. When updated_at is absent,
// a SHA-256 digest of the canonicalized payload (or data.attributes) is
// included so distinct updates sharing only created_at do not collide.
func (e *WebhookEvent) EventID() string {
	if e == nil {
		return ""
	}
	if id := strings.TrimSpace(e.Meta.WebhookID); id != "" {
		return id
	}
	ts := ""
	var tsFields struct {
		UpdatedAt string `json:"updated_at"`
	}
	if len(e.Data.Attributes) > 0 && json.Unmarshal(e.Data.Attributes, &tsFields) == nil {
		ts = strings.TrimSpace(tsFields.UpdatedAt)
	}
	if ts == "" {
		src := e.RawBody
		if len(src) == 0 {
			src = e.Data.Attributes
		}
		var canonical any
		if json.Unmarshal(src, &canonical) == nil {
			if norm, err := json.Marshal(canonical); err == nil {
				src = norm
			}
		}
		sum := sha256.Sum256(src)
		ts = "sha256:" + hex.EncodeToString(sum[:])
	}
	return fmt.Sprintf("%s:%s:%s", e.EventName(), e.Data.ID.String(), ts)
}

// CustomDataString returns a trimmed string value from meta.custom_data, or "".
//
// Security note: `meta.custom_data` values can be buyer-controlled through
// checkout URL query strings. Validate or HMAC-sign sensitive identifiers before
// trusting them for account linking or entitlement grants.
func (e *WebhookEvent) CustomDataString(key string) string {
	if e == nil || e.Meta.CustomData == nil {
		return ""
	}
	if s, ok := e.Meta.CustomData[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

// SignWebhook computes the lowercase hex-encoded HMAC-SHA256 signature for a
// LemonSqueezy webhook body (matching the `X-Signature` header).
func SignWebhook(secret string, body []byte) (string, error) {
	key := strings.TrimSpace(secret)
	if key == "" {
		return "", ErrWebhookUnconfigured
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyWebhookSignature verifies the LemonSqueezy `X-Signature` HMAC-SHA256 hex
// digest using constant-time byte comparison.
func VerifyWebhookSignature(secret, signatureHeader string, body []byte) error {
	key := strings.TrimSpace(secret)
	if key == "" {
		return ErrWebhookUnconfigured
	}
	sig := strings.TrimSpace(signatureHeader)
	if sig == "" {
		return ErrWebhookMissingSignature
	}
	given, err := hex.DecodeString(sig)
	if err != nil {
		return ErrWebhookInvalidSignature
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(body)
	expected := mac.Sum(nil)
	if len(given) != len(expected) || subtle.ConstantTimeCompare(given, expected) != 1 {
		return ErrWebhookInvalidSignature
	}
	return nil
}

// VerifySignature reports whether signatureHeader is a valid X-Signature for body.
func VerifySignature(secret, signatureHeader string, body []byte) bool {
	return VerifyWebhookSignature(secret, signatureHeader, body) == nil
}

// ParseWebhookEvent decodes a verified LemonSqueezy JSON:API webhook body and
// populates typed Order, Subscription, SubscriptionInvoice, or LicenseKey fields.
func ParseWebhookEvent(body []byte) (*WebhookEvent, error) {
	var ev WebhookEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		return nil, ErrWebhookInvalidPayload
	}
	ev.Meta.EventName = strings.TrimSpace(ev.Meta.EventName)
	ev.Meta.WebhookID = strings.TrimSpace(ev.Meta.WebhookID)
	ev.Data.Type = strings.TrimSpace(ev.Data.Type)
	attrs := bytes.TrimSpace(ev.Data.Attributes)
	if ev.Meta.EventName == "" || len(attrs) == 0 || attrs[0] != '{' || strings.TrimSpace(ev.Data.ID.String()) == "" {
		return nil, ErrWebhookInvalidPayload
	}
	ev.Data.Attributes = attrs
	ev.RawBody = append([]byte(nil), body...)

	switch ev.Meta.EventName {
	case "order_created", "order_refunded":
		if ev.Data.Type != "" && ev.Data.Type != "orders" {
			return nil, ErrWebhookInvalidPayload
		}
		var order OrderAttributes
		if err := json.Unmarshal(ev.Data.Attributes, &order); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Order = &order

	case "subscription_created",
		"subscription_updated",
		"subscription_cancelled",
		"subscription_resumed",
		"subscription_expired",
		"subscription_paused",
		"subscription_unpaused",
		"subscription_plan_changed":
		if ev.Data.Type != "" && ev.Data.Type != "subscriptions" {
			return nil, ErrWebhookInvalidPayload
		}
		var sub SubscriptionAttributes
		if err := json.Unmarshal(ev.Data.Attributes, &sub); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Subscription = &sub

	case "subscription_payment_success",
		"subscription_payment_failed",
		"subscription_payment_recovered",
		"subscription_payment_refunded":
		if ev.Data.Type != "" && ev.Data.Type != "subscription-invoices" {
			return nil, ErrWebhookInvalidPayload
		}
		var inv SubscriptionInvoiceAttributes
		if err := json.Unmarshal(ev.Data.Attributes, &inv); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		ev.SubscriptionInvoice = &inv

	case "license_key_created", "license_key_updated":
		if ev.Data.Type != "" && ev.Data.Type != "license-keys" {
			return nil, ErrWebhookInvalidPayload
		}
		var lk LicenseKeyAttributes
		if err := json.Unmarshal(ev.Data.Attributes, &lk); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		ev.LicenseKey = &lk

	default:
		// Best-effort typed decode based on JSON:API resource type for future events.
		switch ev.Data.Type {
		case "orders":
			var order OrderAttributes
			if json.Unmarshal(ev.Data.Attributes, &order) == nil {
				ev.Order = &order
			}
		case "subscriptions":
			var sub SubscriptionAttributes
			if json.Unmarshal(ev.Data.Attributes, &sub) == nil {
				ev.Subscription = &sub
			}
		case "subscription-invoices":
			var inv SubscriptionInvoiceAttributes
			if json.Unmarshal(ev.Data.Attributes, &inv) == nil {
				ev.SubscriptionInvoice = &inv
			}
		case "license-keys":
			var lk LicenseKeyAttributes
			if json.Unmarshal(ev.Data.Attributes, &lk) == nil {
				ev.LicenseKey = &lk
			}
		}
	}

	return &ev, nil
}

// WebhookCallback handles a verified, deduplicated LemonSqueezy webhook event.
type WebhookCallback func(ctx context.Context, event *WebhookEvent) error

func resolveDedupStore(cfg Config, store DedupStore) DedupStore {
	if store != nil {
		return store
	}
	if cfg.DedupStore != nil {
		return cfg.DedupStore
	}
	return NewMemoryDedupStore()
}

// NewWebhookHandler returns a Laravel web.Handler verifying X-Signature HMAC-SHA256
// signatures, suppressing duplicates atomically, and invoking onEvent.
func NewWebhookHandler(cfg Config, dedup DedupStore, onEvent WebhookCallback) web.Handler {
	dedup = resolveDedupStore(cfg, dedup)
	return func(r *web.Request) *web.Response {
		status, payload, err := ProcessWebhookRequest(r.Context(), cfg, dedup, r.Request, onEvent)
		if err != nil {
			if we, ok := err.(WebhookError); ok {
				return web.JSON(map[string]any{"error": we.Message}).WithStatus(we.Code)
			}
			return web.Fail(err)
		}
		return web.JSON(payload).WithStatus(status)
	}
}

// NewWebhookHTTPHandler returns a standard net/http Handler for LemonSqueezy webhooks.
func NewWebhookHTTPHandler(cfg Config, dedup DedupStore, onEvent WebhookCallback) http.Handler {
	dedup = resolveDedupStore(cfg, dedup)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, payload, err := ProcessWebhookRequest(r.Context(), cfg, dedup, r, onEvent)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			if we, ok := err.(WebhookError); ok {
				if we.Code == http.StatusMethodNotAllowed {
					w.Header().Set("Allow", http.MethodPost)
				}
				w.WriteHeader(we.Code)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": we.Message})
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "Internal server error"})
			return
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(payload)
	})
}

// ProcessWebhookRequest verifies X-Signature, parses the JSON:API payload,
// deduplicates deliveries atomically, and invokes onEvent.
func ProcessWebhookRequest(
	ctx context.Context,
	cfg Config,
	dedup DedupStore,
	r *http.Request,
	onEvent WebhookCallback,
) (int, map[string]any, error) {
	if !cfg.Enabled {
		return 0, nil, ErrWebhookDisabled
	}
	if r.Method != http.MethodPost {
		return 0, nil, ErrWebhookMethodNotAllowed
	}
	secret := strings.TrimSpace(cfg.WebhookSecret)
	if secret == "" {
		return 0, nil, ErrWebhookUnconfigured
	}

	sigHeader := r.Header.Get("X-Signature")
	if strings.TrimSpace(sigHeader) == "" {
		return 0, nil, ErrWebhookMissingSignature
	}

	if r.Body == nil {
		return 0, nil, ErrWebhookInvalidPayload
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxWebhookBodyBytes+1))
	if err != nil {
		return 0, nil, ErrWebhookInvalidPayload
	}
	if len(body) > maxWebhookBodyBytes {
		return 0, nil, ErrWebhookPayloadTooLarge
	}

	if err := VerifyWebhookSignature(secret, sigHeader, body); err != nil {
		return 0, nil, err
	}

	event, err := ParseWebhookEvent(body)
	if err != nil {
		return 0, nil, err
	}

	if dedup == nil {
		dedup = cfg.DedupStore
	}
	dedupID := event.EventID()
	if dedup == nil || dedupID == "" {
		if onEvent != nil {
			if err := onEvent(ctx, event); err != nil {
				return 0, nil, err
			}
		}
		return http.StatusOK, map[string]any{"received": true}, nil
	}

	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	dedupKey := "lemonsqueezy:webhook:" + dedupID
	dedupTTL := cfg.DedupTTL()
	inflightTTL := min(dedupTTL, 5*time.Minute)
	if inflightTTL < time.Second {
		inflightTTL = time.Second
	}

	// Prefer LeaseDedupStore so completion is only recorded AFTER onEvent succeeds
	// and ownership tokens prevent expired workers from releasing a newer worker's lease.
	if leaseStore, ok := dedup.(LeaseDedupStore); ok {
		claim, status, err := leaseStore.Begin(baseCtx, dedupKey, inflightTTL)
		if err != nil {
			return 0, nil, err
		}
		switch status {
		case DedupDuplicate:
			return http.StatusOK, map[string]any{"received": true, "duplicate": true}, nil
		case DedupInProgress:
			return 0, nil, ErrWebhookInProgress
		}

		completed := false
		aborted := false
		abortLease := func() error {
			if aborted || completed {
				return nil
			}
			aborted = true
			relCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 5*time.Second)
			defer cancel()
			return leaseStore.Abort(relCtx, claim)
		}
		// Ensure panics inside onEvent still abort the active lease.
		defer func() {
			if !completed && !aborted {
				_ = abortLease()
			}
		}()

		if onEvent != nil {
			if err := onEvent(ctx, event); err != nil {
				if abortErr := abortLease(); abortErr != nil {
					return 0, nil, errors.Join(err, fmt.Errorf("lemonsqueezy: webhook dedup abort failed: %w", abortErr))
				}
				return 0, nil, err
			}
		}

		compCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 5*time.Second)
		defer cancel()
		if err := leaseStore.Complete(compCtx, claim, dedupTTL); err != nil {
			if !errors.Is(err, ErrDedupClaimLost) {
				if abortErr := abortLease(); abortErr != nil {
					return 0, nil, errors.Join(fmt.Errorf("lemonsqueezy: webhook dedup complete failed: %w", err), fmt.Errorf("lemonsqueezy: webhook dedup abort failed: %w", abortErr))
				}
			} else {
				aborted = true
			}
			return 0, nil, fmt.Errorf("lemonsqueezy: webhook dedup complete failed: %w", err)
		}
		completed = true
		return http.StatusOK, map[string]any{"received": true}, nil
	}

	// Legacy DedupStore fallback (Claim/Release only).
	inflightKey := dedupKey + ":inflight"
	releaseKey := func(key string) error {
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 5*time.Second)
		defer cancel()
		return dedup.Release(relCtx, key)
	}

	inflightClaimed, err := dedup.Claim(baseCtx, inflightKey, inflightTTL)
	if err != nil {
		return 0, nil, err
	}
	if !inflightClaimed {
		return 0, nil, ErrWebhookInProgress
	}
	inflightReleased := false
	releaseInflight := func() error {
		if inflightReleased {
			return nil
		}
		inflightReleased = true
		return releaseKey(inflightKey)
	}
	defer func() {
		if !inflightReleased {
			_ = releaseInflight()
		}
	}()

	claimed, err := dedup.Claim(baseCtx, dedupKey, dedupTTL)
	if err != nil {
		if relErr := releaseInflight(); relErr != nil {
			return 0, nil, errors.Join(err, fmt.Errorf("lemonsqueezy: webhook inflight release failed: %w", relErr))
		}
		return 0, nil, err
	}
	if !claimed {
		if relErr := releaseInflight(); relErr != nil {
			return 0, nil, fmt.Errorf("lemonsqueezy: webhook inflight release failed: %w", relErr)
		}
		return http.StatusOK, map[string]any{"received": true, "duplicate": true}, nil
	}

	completed := false
	dedupReleased := false
	releaseDedup := func() error {
		if dedupReleased || completed {
			return nil
		}
		dedupReleased = true
		return releaseKey(dedupKey)
	}
	defer func() {
		if !completed && !dedupReleased {
			_ = releaseDedup()
		}
	}()

	if onEvent != nil {
		if err := onEvent(ctx, event); err != nil {
			var relErrs []error
			if relErr := releaseDedup(); relErr != nil {
				relErrs = append(relErrs, fmt.Errorf("lemonsqueezy: webhook dedup release failed: %w", relErr))
			}
			if relErr := releaseInflight(); relErr != nil {
				relErrs = append(relErrs, fmt.Errorf("lemonsqueezy: webhook inflight release failed: %w", relErr))
			}
			if len(relErrs) > 0 {
				return 0, nil, errors.Join(append([]error{err}, relErrs...)...)
			}
			return 0, nil, err
		}
	}
	completed = true
	if relErr := releaseInflight(); relErr != nil {
		return 0, nil, fmt.Errorf("lemonsqueezy: webhook inflight release failed: %w", relErr)
	}

	return http.StatusOK, map[string]any{"received": true}, nil
}
