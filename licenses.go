package lemonsqueezy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// LicenseKeyInfo holds the `license_key` object returned by LemonSqueezy's License API.
type LicenseKeyInfo struct {
	ID              FlexID  `json:"id"`
	Status          string  `json:"status"`
	Key             string  `json:"key"`
	ActivationLimit int     `json:"activation_limit"`
	ActivationUsage int     `json:"activation_usage"`
	ProductID       FlexID  `json:"product_id,omitempty"`
	CreatedAt       string  `json:"created_at,omitempty"`
	ExpiresAt       *string `json:"expires_at,omitempty"`
	TestMode        bool    `json:"test_mode"`
}

// LicenseInstance holds the `instance` object returned by /v1/licenses/{activate,validate}.
type LicenseInstance struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at,omitempty"`
}

// LicenseMeta holds the `meta` object returned by LemonSqueezy's License API.
type LicenseMeta struct {
	StoreID       FlexID `json:"store_id,omitempty"`
	OrderID       FlexID `json:"order_id,omitempty"`
	OrderItemID   FlexID `json:"order_item_id,omitempty"`
	ProductID     FlexID `json:"product_id,omitempty"`
	ProductName   string `json:"product_name,omitempty"`
	VariantID     FlexID `json:"variant_id,omitempty"`
	VariantName   string `json:"variant_name,omitempty"`
	CustomerID    FlexID `json:"customer_id,omitempty"`
	CustomerName  string `json:"customer_name,omitempty"`
	CustomerEmail string `json:"customer_email,omitempty"`
}

// ActivateLicenseRequest is the request for POST /v1/licenses/activate.
type ActivateLicenseRequest struct {
	LicenseKey   string
	InstanceName string
	// UseForm sends application/x-www-form-urlencoded instead of JSON when true.
	UseForm bool
}

// ActivateLicenseResponse is the typed response from POST /v1/licenses/activate.
type ActivateLicenseResponse struct {
	Activated  bool             `json:"activated"`
	Error      string           `json:"error,omitempty"`
	LicenseKey *LicenseKeyInfo  `json:"license_key,omitempty"`
	Instance   *LicenseInstance `json:"instance,omitempty"`
	Meta       *LicenseMeta     `json:"meta,omitempty"`
	StatusCode int              `json:"-"`
}

// ProductID returns the product ID from Meta or LicenseKey.
func (r *ActivateLicenseResponse) ProductID() string {
	if r == nil {
		return ""
	}
	if r.Meta != nil && r.Meta.ProductID.String() != "" {
		return r.Meta.ProductID.String()
	}
	if r.LicenseKey != nil {
		return r.LicenseKey.ProductID.String()
	}
	return ""
}

// VariantID returns the variant ID from Meta.
func (r *ActivateLicenseResponse) VariantID() string {
	if r == nil || r.Meta == nil {
		return ""
	}
	return r.Meta.VariantID.String()
}

// IsActivationLimitReached reports whether LemonSqueezy rejected activation due to seat limits.
func (r *ActivateLicenseResponse) IsActivationLimitReached() bool {
	if r == nil || r.Activated {
		return false
	}
	return strings.Contains(strings.ToLower(r.Error), "limit")
}

// ValidateLicenseRequest is the request for POST /v1/licenses/validate.
type ValidateLicenseRequest struct {
	LicenseKey string
	InstanceID string
	// UseForm sends application/x-www-form-urlencoded instead of JSON when true.
	UseForm bool
}

// ValidateLicenseResponse is the typed response from POST /v1/licenses/validate.
type ValidateLicenseResponse struct {
	Valid      bool             `json:"valid"`
	Error      string           `json:"error,omitempty"`
	LicenseKey *LicenseKeyInfo  `json:"license_key,omitempty"`
	Instance   *LicenseInstance `json:"instance,omitempty"`
	Meta       *LicenseMeta     `json:"meta,omitempty"`
	VariantID  FlexID           `json:"variant_id,omitempty"`
	StatusCode int              `json:"-"`
}

// ProductID returns the product ID from Meta or LicenseKey.
func (r *ValidateLicenseResponse) ProductID() string {
	if r == nil {
		return ""
	}
	if r.Meta != nil && r.Meta.ProductID.String() != "" {
		return r.Meta.ProductID.String()
	}
	if r.LicenseKey != nil {
		return r.LicenseKey.ProductID.String()
	}
	return ""
}

// EffectiveVariantID returns the variant ID from Meta or top-level VariantID.
func (r *ValidateLicenseResponse) EffectiveVariantID() string {
	if r == nil {
		return ""
	}
	if r.Meta != nil && r.Meta.VariantID.String() != "" {
		return r.Meta.VariantID.String()
	}
	return r.VariantID.String()
}

// IsNotFound reports whether LemonSqueezy indicated the license key was not found.
func (r *ValidateLicenseResponse) IsNotFound() bool {
	if r == nil || r.Valid {
		return false
	}
	lower := strings.ToLower(r.Error)
	return r.StatusCode == http.StatusNotFound ||
		strings.Contains(lower, "license_key not found") ||
		strings.Contains(lower, "license key not found")
}

// DeactivateLicenseRequest is the request for POST /v1/licenses/deactivate.
type DeactivateLicenseRequest struct {
	LicenseKey string
	InstanceID string
	// UseForm sends application/x-www-form-urlencoded instead of JSON when true.
	UseForm bool
}

// DeactivateLicenseResponse is the typed response from POST /v1/licenses/deactivate.
type DeactivateLicenseResponse struct {
	Deactivated bool            `json:"deactivated"`
	Error       string          `json:"error,omitempty"`
	LicenseKey  *LicenseKeyInfo `json:"license_key,omitempty"`
	Meta        *LicenseMeta    `json:"meta,omitempty"`
	StatusCode  int             `json:"-"`
}

const maxLicenseResponseBytes = 2 << 20

type activateLicenseWire struct {
	Activated  *bool            `json:"activated"`
	Error      *string          `json:"error"`
	LicenseKey *LicenseKeyInfo  `json:"license_key"`
	Instance   *LicenseInstance `json:"instance"`
	Meta       *LicenseMeta     `json:"meta"`
}

type validateLicenseWire struct {
	Valid      *bool            `json:"valid"`
	Error      *string          `json:"error"`
	LicenseKey *LicenseKeyInfo  `json:"license_key"`
	Instance   *LicenseInstance `json:"instance"`
	Meta       *LicenseMeta     `json:"meta"`
	VariantID  FlexID           `json:"variant_id"`
}

type deactivateLicenseWire struct {
	Deactivated *bool           `json:"deactivated"`
	Error       *string         `json:"error"`
	LicenseKey  *LicenseKeyInfo `json:"license_key"`
	Meta        *LicenseMeta    `json:"meta"`
}

// ActivateLicense activates a LemonSqueezy license key instance via POST /v1/licenses/activate.
// Works publicly without requiring an API key; sends Authorization if configured.
func (c *Client) ActivateLicense(ctx context.Context, req ActivateLicenseRequest) (*ActivateLicenseResponse, error) {
	req.LicenseKey = strings.TrimSpace(req.LicenseKey)
	req.InstanceName = strings.TrimSpace(req.InstanceName)
	if req.LicenseKey == "" || req.InstanceName == "" {
		return nil, &APIError{Operation: "activate_license", Status: http.StatusUnprocessableEntity, Message: "lemonsqueezy: license_key and instance_name are required"}
	}
	fields := map[string]string{
		"license_key":   req.LicenseKey,
		"instance_name": req.InstanceName,
	}
	var wire activateLicenseWire
	status, err := c.doLicense(ctx, "activate_license", "/v1/licenses/activate", fields, req.UseForm || c.cfg.UseFormForLicenses, &wire, func(status int) bool {
		if status >= 200 && status < 300 {
			return wire.Activated != nil
		}
		return wire.Activated != nil || (wire.Error != nil && strings.TrimSpace(*wire.Error) != "")
	})
	if err != nil {
		return nil, err
	}
	out := ActivateLicenseResponse{
		LicenseKey: wire.LicenseKey,
		Instance:   wire.Instance,
		Meta:       wire.Meta,
		StatusCode: status,
	}
	if wire.Activated != nil {
		out.Activated = *wire.Activated
	}
	if wire.Error != nil {
		out.Error = *wire.Error
	}
	return &out, nil
}

// ValidateLicense validates a LemonSqueezy license key (and optional instance ID)
// via POST /v1/licenses/validate. Works publicly without requiring an API key.
func (c *Client) ValidateLicense(ctx context.Context, req ValidateLicenseRequest) (*ValidateLicenseResponse, error) {
	req.LicenseKey = strings.TrimSpace(req.LicenseKey)
	req.InstanceID = strings.TrimSpace(req.InstanceID)
	if req.LicenseKey == "" {
		return nil, &APIError{Operation: "validate_license", Status: http.StatusUnprocessableEntity, Message: "lemonsqueezy: license_key is required"}
	}
	fields := map[string]string{"license_key": req.LicenseKey}
	if req.InstanceID != "" {
		fields["instance_id"] = req.InstanceID
	}
	var wire validateLicenseWire
	status, err := c.doLicense(ctx, "validate_license", "/v1/licenses/validate", fields, req.UseForm || c.cfg.UseFormForLicenses, &wire, func(status int) bool {
		if status >= 200 && status < 300 {
			return wire.Valid != nil
		}
		return wire.Valid != nil || (wire.Error != nil && strings.TrimSpace(*wire.Error) != "")
	})
	if err != nil {
		return nil, err
	}
	out := ValidateLicenseResponse{
		LicenseKey: wire.LicenseKey,
		Instance:   wire.Instance,
		Meta:       wire.Meta,
		VariantID:  wire.VariantID,
		StatusCode: status,
	}
	if wire.Valid != nil {
		out.Valid = *wire.Valid
	}
	if wire.Error != nil {
		out.Error = *wire.Error
	}
	return &out, nil
}

// DeactivateLicense deactivates a LemonSqueezy license instance via POST /v1/licenses/deactivate.
// Works publicly without requiring an API key.
func (c *Client) DeactivateLicense(ctx context.Context, req DeactivateLicenseRequest) (*DeactivateLicenseResponse, error) {
	req.LicenseKey = strings.TrimSpace(req.LicenseKey)
	req.InstanceID = strings.TrimSpace(req.InstanceID)
	if req.LicenseKey == "" || req.InstanceID == "" {
		return nil, &APIError{Operation: "deactivate_license", Status: http.StatusUnprocessableEntity, Message: "lemonsqueezy: license_key and instance_id are required"}
	}
	fields := map[string]string{
		"license_key": req.LicenseKey,
		"instance_id": req.InstanceID,
	}
	var wire deactivateLicenseWire
	status, err := c.doLicense(ctx, "deactivate_license", "/v1/licenses/deactivate", fields, req.UseForm || c.cfg.UseFormForLicenses, &wire, func(status int) bool {
		if status >= 200 && status < 300 {
			return wire.Deactivated != nil
		}
		return wire.Deactivated != nil || (wire.Error != nil && strings.TrimSpace(*wire.Error) != "")
	})
	if err != nil {
		return nil, err
	}
	out := DeactivateLicenseResponse{
		LicenseKey: wire.LicenseKey,
		Meta:       wire.Meta,
		StatusCode: status,
	}
	if wire.Deactivated != nil {
		out.Deactivated = *wire.Deactivated
	}
	if wire.Error != nil {
		out.Error = *wire.Error
	}
	return &out, nil
}

func (c *Client) doLicense(
	ctx context.Context,
	op, path string,
	fields map[string]string,
	useForm bool,
	out any,
	validEnvelope func(status int) bool,
) (int, error) {
	var bodyReader io.Reader
	var contentType string
	if useForm {
		form := url.Values{}
		for k, v := range fields {
			form.Set(k, v)
		}
		bodyReader = strings.NewReader(form.Encode())
		contentType = "application/x-www-form-urlencoded"
	} else {
		raw, err := json.Marshal(fields)
		if err != nil {
			return 0, fmt.Errorf("lemonsqueezy: marshal %s request: %w", op, err)
		}
		bodyReader = bytes.NewReader(raw)
		contentType = "application/json"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.APIBaseURL()+path, bodyReader)
	if err != nil {
		return 0, fmt.Errorf("lemonsqueezy: build %s request: %w", op, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", contentType)
	if apiKey := strings.TrimSpace(c.cfg.APIKey); apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, &APIError{
			Operation: op,
			Status:    http.StatusBadGateway,
			Message:   fmt.Sprintf("lemonsqueezy: %s transport error", op),
			Err:       err,
		}
	}
	defer resp.Body.Close()

	respBytes, err := readBounded(resp.Body, maxLicenseResponseBytes)
	if err != nil {
		status := resp.StatusCode
		if status >= 200 && status < 300 {
			status = http.StatusBadGateway
		}
		apiErr := &APIError{
			Operation: op,
			Status:    status,
			Message:   fmt.Sprintf("lemonsqueezy: %s read body error", op),
			Err:       err,
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			apiErr.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
		}
		return resp.StatusCode, apiErr
	}

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		trimmed := bytes.TrimSpace(respBytes)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return resp.StatusCode, fmt.Errorf("lemonsqueezy: decode %s response: expected JSON object", op)
		}
		if err := json.Unmarshal(trimmed, out); err != nil {
			return resp.StatusCode, fmt.Errorf("lemonsqueezy: decode %s response: %w", op, err)
		}
		if validEnvelope != nil && !validEnvelope(resp.StatusCode) {
			return resp.StatusCode, fmt.Errorf("lemonsqueezy: decode %s response: missing expected license result field", op)
		}
		return resp.StatusCode, nil

	case resp.StatusCode == http.StatusBadRequest,
		resp.StatusCode == http.StatusNotFound,
		resp.StatusCode == http.StatusUnprocessableEntity:
		// LemonSqueezy's License API returns structured JSON bodies on 400/404/422
		// (e.g. {"valid":false,"error":"license_key not found."}). Reject unrelated envelopes.
		trimmed := bytes.TrimSpace(respBytes)
		if len(trimmed) > 0 && trimmed[0] == '{' && json.Unmarshal(trimmed, out) == nil &&
			(validEnvelope == nil || validEnvelope(resp.StatusCode)) {
			return resp.StatusCode, nil
		}
		return resp.StatusCode, &APIError{
			Operation: op,
			Status:    resp.StatusCode,
			Message:   fmt.Sprintf("lemonsqueezy: %s failed with HTTP %d", op, resp.StatusCode),
		}

	default:
		apiErr := &APIError{
			Operation: op,
			Status:    resp.StatusCode,
			Message:   fmt.Sprintf("lemonsqueezy: %s failed with HTTP %d", op, resp.StatusCode),
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			apiErr.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
		}
		return resp.StatusCode, apiErr
	}
}
