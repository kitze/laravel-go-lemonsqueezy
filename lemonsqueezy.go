// Package lemonsqueezy provides a LemonSqueezy v1 JSON:API client, public
// License API adapter (activate/validate/deactivate), constant-time X-Signature
// HMAC-SHA256 webhook verification with typed event parsing and deduplication,
// and Laravel for Go package integration.
package lemonsqueezy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

const (
	DefaultAPIBaseURL             = "https://api.lemonsqueezy.com"
	DefaultWebhookPath            = "/webhooks/lemonsqueezy"
	DefaultWebhookDedupTTLSeconds = 86400
	JSONAPIMediaType              = "application/vnd.api+json"
)

// APIErrorDetail represents an entry in a JSON:API `errors` response array.
type APIErrorDetail struct {
	Detail string `json:"detail,omitempty"`
	Status string `json:"status,omitempty"`
	Title  string `json:"title,omitempty"`
}

// APIError represents an error returned by the LemonSqueezy API or local validation.
type APIError struct {
	Operation  string
	Status     int
	Message    string
	Details    []APIErrorDetail
	RetryAfter time.Duration
	Err        error
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if len(e.Details) > 0 && e.Details[0].Detail != "" {
		return e.Details[0].Detail
	}
	return fmt.Sprintf("lemonsqueezy: %s failed with status %d", e.Operation, e.Status)
}

// Unwrap returns the underlying transport or I/O error, if any.
func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// StatusCode maps LemonSqueezy API errors to safe HTTP status codes for Laravel.
func (e *APIError) StatusCode() int {
	switch e.Status {
	case http.StatusUnauthorized:
		// Upstream API key failures must not surface as 401 to end users.
		return http.StatusBadGateway
	case http.StatusTooManyRequests:
		return http.StatusTooManyRequests
	case http.StatusUnprocessableEntity:
		return http.StatusUnprocessableEntity
	case http.StatusNotFound:
		return http.StatusNotFound
	case http.StatusForbidden:
		return http.StatusForbidden
	case http.StatusServiceUnavailable:
		return http.StatusServiceUnavailable
	default:
		if e.Status >= 400 && e.Status < 500 {
			return e.Status
		}
		return http.StatusBadGateway
	}
}

var (
	ErrDisabled          = &APIError{Operation: "lemonsqueezy", Status: http.StatusServiceUnavailable, Message: "LemonSqueezy billing is disabled."}
	ErrMissingAPIKey     = &APIError{Operation: "lemonsqueezy", Status: http.StatusInternalServerError, Message: "LemonSqueezy API key is not configured."}
	ErrInvalidIdentifier = &APIError{Operation: "lemonsqueezy", Status: http.StatusUnprocessableEntity, Message: "lemonsqueezy: identifier must be a valid non-empty value"}
	ErrResponseTooLarge  = errors.New("lemonsqueezy: response body exceeds maximum allowed size")
	ErrDedupClaimLost    = errors.New("lemonsqueezy: webhook deduplication claim expired or superseded")
)

// IsNotFound reports whether err is a LemonSqueezy 404 response.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound
}

// IsUnauthorized reports whether err is a LemonSqueezy 401 response.
func IsUnauthorized(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized
}

// IsUnprocessable reports whether err is a LemonSqueezy 422 response.
func IsUnprocessable(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusUnprocessableEntity
}

// IsRateLimited reports whether err is a LemonSqueezy 429 response.
func IsRateLimited(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusTooManyRequests
}

// WebhookError represents a LemonSqueezy webhook verification or parsing failure.
type WebhookError struct {
	Code    int
	Message string
}

func (e WebhookError) Error() string   { return e.Message }
func (e WebhookError) StatusCode() int { return e.Code }

var (
	ErrWebhookDisabled         = WebhookError{Code: http.StatusNotFound, Message: "LemonSqueezy webhooks are disabled."}
	ErrWebhookUnconfigured     = WebhookError{Code: http.StatusServiceUnavailable, Message: "LemonSqueezy webhook secret is not configured."}
	ErrWebhookMissingSignature = WebhookError{Code: http.StatusUnauthorized, Message: "Missing X-Signature header."}
	ErrWebhookInvalidSignature = WebhookError{Code: http.StatusUnauthorized, Message: "LemonSqueezy webhook signature verification failed."}
	ErrWebhookInvalidPayload   = WebhookError{Code: http.StatusBadRequest, Message: "LemonSqueezy webhook body is not valid JSON."}
	ErrWebhookPayloadTooLarge  = WebhookError{Code: http.StatusRequestEntityTooLarge, Message: "LemonSqueezy webhook body exceeds maximum allowed size."}
	ErrWebhookMethodNotAllowed = WebhookError{Code: http.StatusMethodNotAllowed, Message: "Method not allowed; expected POST."}
	ErrWebhookInProgress       = WebhookError{Code: http.StatusServiceUnavailable, Message: "LemonSqueezy webhook delivery is currently in progress."}
)

// DedupStore atomically claims webhook event IDs to suppress duplicate deliveries.
//
// Multi-replica note: MemoryDedupStore is process-local only. Production
// deployments running multiple replicas or serverless instances MUST configure a
// shared DedupStore (backed by Redis, PostgreSQL, etc.) via Config.DedupStore so
// retries hitting a different replica are still deduplicated.
//
// Shared stores should also implement LeaseDedupStore so processing leases are
// separated from completion records and bound to ownership tokens.
type DedupStore interface {
	Claim(ctx context.Context, key string, ttl time.Duration) (bool, error)
	Release(ctx context.Context, key string) error
}

// DedupStatus reports the outcome of LeaseDedupStore.Begin.
type DedupStatus int

const (
	// DedupAcquired means this caller owns an active processing lease.
	DedupAcquired DedupStatus = iota
	// DedupDuplicate means the event already completed successfully.
	DedupDuplicate
	// DedupInProgress means another worker currently holds an active processing lease.
	DedupInProgress
)

// DedupClaim represents an ownership-bound webhook processing lease.
type DedupClaim struct {
	Key   string
	Token string
}

// LeaseDedupStore is an optional extension of DedupStore that separates
// short-lived in-flight processing leases from durable completion markers and
// binds completion and abort operations to an ownership token.
type LeaseDedupStore interface {
	// Begin atomically checks completion/in-flight state and, if free, acquires
	// a processing lease for lease duration.
	Begin(ctx context.Context, key string, lease time.Duration) (DedupClaim, DedupStatus, error)
	// Complete transitions an active lease owned by claim into a completed
	// marker retained for ttl. Returns ErrDedupClaimLost if claim no longer owns key.
	Complete(ctx context.Context, claim DedupClaim, ttl time.Duration) error
	// Abort releases an active in-flight lease only if still owned by claim.
	Abort(ctx context.Context, claim DedupClaim) error
}

type dedupEntry struct {
	expiresAt time.Time
	token     string
	completed bool
}

// MemoryDedupStore is a thread-safe, process-local in-memory DedupStore and
// LeaseDedupStore with TTL eviction. Suitable for single-instance servers and
// tests; multi-replica deployments should supply a shared store via Config.DedupStore.
type MemoryDedupStore struct {
	mu        sync.Mutex
	entries   map[string]dedupEntry
	nextToken uint64
	lastSweep time.Time
	now       func() time.Time
}

// NewMemoryDedupStore creates a thread-safe in-memory webhook deduplication store.
func NewMemoryDedupStore() *MemoryDedupStore {
	return &MemoryDedupStore{entries: make(map[string]dedupEntry)}
}

func (s *MemoryDedupStore) currentTime() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func (s *MemoryDedupStore) sweepLocked(now time.Time) {
	if s.entries == nil {
		s.entries = make(map[string]dedupEntry)
		return
	}
	if len(s.entries) > 0 && (s.lastSweep.IsZero() || now.Sub(s.lastSweep) >= time.Minute) {
		for k, entry := range s.entries {
			if !now.Before(entry.expiresAt) {
				delete(s.entries, k)
			}
		}
		s.lastSweep = now
	}
}

// Begin atomically acquires an ownership-bound processing lease unless key is
// already completed or currently leased by another worker.
func (s *MemoryDedupStore) Begin(_ context.Context, key string, lease time.Duration) (DedupClaim, DedupStatus, error) {
	now := s.currentTime()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)

	if entry, exists := s.entries[key]; exists && now.Before(entry.expiresAt) {
		if entry.completed {
			return DedupClaim{}, DedupDuplicate, nil
		}
		return DedupClaim{}, DedupInProgress, nil
	}
	s.nextToken++
	tok := strconv.FormatUint(s.nextToken, 36)
	s.entries[key] = dedupEntry{
		expiresAt: now.Add(lease),
		token:     tok,
		completed: false,
	}
	return DedupClaim{Key: key, Token: tok}, DedupAcquired, nil
}

// Complete marks key completed for ttl if claim still owns the active lease.
func (s *MemoryDedupStore) Complete(_ context.Context, claim DedupClaim, ttl time.Duration) error {
	now := s.currentTime()
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, exists := s.entries[claim.Key]
	if !exists || entry.completed || entry.token == "" || entry.token != claim.Token {
		return ErrDedupClaimLost
	}
	s.entries[claim.Key] = dedupEntry{
		expiresAt: now.Add(ttl),
		token:     claim.Token,
		completed: true,
	}
	return nil
}

// Abort releases an active processing lease only if it is still owned by claim.
func (s *MemoryDedupStore) Abort(_ context.Context, claim DedupClaim) error {
	if claim.Key == "" || claim.Token == "" {
		return nil
	}
	s.mu.Lock()
	if entry, exists := s.entries[claim.Key]; exists && !entry.completed && entry.token == claim.Token {
		delete(s.entries, claim.Key)
	}
	s.mu.Unlock()
	return nil
}

// Claim atomically claims key for ttl if not already active.
func (s *MemoryDedupStore) Claim(_ context.Context, key string, ttl time.Duration) (bool, error) {
	now := s.currentTime()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)

	if entry, exists := s.entries[key]; exists && now.Before(entry.expiresAt) {
		return false, nil
	}
	s.nextToken++
	s.entries[key] = dedupEntry{
		expiresAt: now.Add(ttl),
		token:     strconv.FormatUint(s.nextToken, 36),
		completed: true,
	}
	return true, nil
}

// Release removes key so a failed handler delivery can be retried.
func (s *MemoryDedupStore) Release(_ context.Context, key string) error {
	s.mu.Lock()
	delete(s.entries, key)
	s.mu.Unlock()
	return nil
}

// Config configures the LemonSqueezy client, webhook handler, and Laravel package.
type Config struct {
	Enabled                bool
	APIKey                 string
	StoreID                string
	WebhookSecret          string
	WebhookPath            string
	WebhookDedupTTLSeconds int
	APIBaseURLOverride     string
	UseFormForLicenses     bool
	HTTPClient             *http.Client

	// OnWebhook is an optional callback invoked by the auto-mounted webhook route.
	OnWebhook WebhookCallback
	// DedupStore optionally overrides the default process-local MemoryDedupStore.
	// Multi-replica deployments must supply a shared store (e.g. Redis or Postgres)
	// so webhook retries routed to different replicas are deduplicated atomically.
	DedupStore DedupStore
}

// APIBaseURL returns the configured LemonSqueezy API base URL without trailing slash.
func (c Config) APIBaseURL() string {
	if custom := strings.TrimSpace(c.APIBaseURLOverride); custom != "" {
		return strings.TrimRight(custom, "/")
	}
	return DefaultAPIBaseURL
}

// DedupTTL returns the webhook deduplication TTL, guarded against overflow.
func (c Config) DedupTTL() time.Duration {
	secs := int64(c.WebhookDedupTTLSeconds)
	if secs <= 0 {
		secs = DefaultWebhookDedupTTLSeconds
	}
	const maxSecs = int64(math.MaxInt64 / time.Second)
	if secs > maxSecs {
		secs = maxSecs
	}
	return time.Duration(secs) * time.Second
}

// NormalizedWebhookPath validates and normalizes WebhookPath.
func (c Config) NormalizedWebhookPath() (string, error) {
	p := strings.TrimSpace(c.WebhookPath)
	if p == "" {
		p = DefaultWebhookPath
	}
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || len(p) < 2 {
		return "", fmt.Errorf("lemonsqueezy: invalid LEMONSQUEEZY_WEBHOOK_PATH %q; must start with '/'", p)
	}
	return strings.TrimRight(p, "/"), nil
}

// Package is the Laravel for Go package wrapper for LemonSqueezy.
type Package struct {
	configure []func(*Config)
	cfg       Config
	client    *Client
	dedup     DedupStore
}

// New creates a new LemonSqueezy Laravel package.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register installs LemonSqueezy into a Laravel application.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config{
		Enabled:                env.Bool("LEMONSQUEEZY_ENABLED", false),
		APIKey:                 env.String("LEMONSQUEEZY_API_KEY", ""),
		StoreID:                env.String("LEMONSQUEEZY_STORE_ID", ""),
		WebhookSecret:          env.String("LEMONSQUEEZY_WEBHOOK_SECRET", ""),
		WebhookPath:            env.String("LEMONSQUEEZY_WEBHOOK_PATH", DefaultWebhookPath),
		WebhookDedupTTLSeconds: env.Int("LEMONSQUEEZY_WEBHOOK_DEDUP_TTL_SECONDS", DefaultWebhookDedupTTLSeconds),
		APIBaseURLOverride:     env.String("LEMONSQUEEZY_API_BASE_URL", ""),
	}

	for _, fn := range p.configure {
		fn(&cfg)
	}

	webhookPath, err := cfg.NormalizedWebhookPath()
	if err != nil {
		return err
	}

	p.cfg = cfg
	p.client = NewClient(cfg)
	if cfg.DedupStore != nil {
		p.dedup = cfg.DedupStore
	} else {
		p.dedup = NewMemoryDedupStore()
	}

	app.Services(p)
	app.Services(p.client)

	if cfg.OnWebhook != nil {
		handler := p.WebhookHandler(cfg.OnWebhook)
		app.Bare(func(route *routing.Router, _ *config.Config) {
			route.Post(webhookPath, handler).Name("lemonsqueezy.webhook")
		})
	}
	return nil
}

// From returns the registered LemonSqueezy *Package from ctx.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// ClientFrom returns the registered LemonSqueezy *Client from ctx.
func ClientFrom(ctx context.Context) *Client {
	return laravel.ServicesOf[*Client](ctx)
}

// Client returns the underlying LemonSqueezy API client.
func (p *Package) Client() *Client { return p.client }

// Config returns the active LemonSqueezy configuration.
func (p *Package) Config() Config { return p.cfg }

// WebhookHandler returns a Laravel web.Handler verifying X-Signature HMAC-SHA256
// signatures, suppressing duplicate deliveries atomically, and invoking onEvent.
func (p *Package) WebhookHandler(onEvent WebhookCallback) web.Handler {
	return NewWebhookHandler(p.cfg, p.dedup, onEvent)
}

// WebhookHTTPHandler returns a standard net/http Handler for LemonSqueezy webhooks.
func (p *Package) WebhookHTTPHandler(onEvent WebhookCallback) http.Handler {
	return NewWebhookHTTPHandler(p.cfg, p.dedup, onEvent)
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, ErrResponseTooLarge
	}
	return b, nil
}

func validPathSegment(s string) bool {
	trimmed := strings.TrimSpace(s)
	return trimmed != "" && trimmed != "." && trimmed != ".." && !strings.ContainsAny(trimmed, "/\\")
}

func parseRetryAfter(h string) time.Duration {
	raw := strings.TrimSpace(h)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}
