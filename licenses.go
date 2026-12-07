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
	var out ActivateLicenseResponse
	status, err := c.doLicense(ctx, "activate_license", "/v1/licenses/activate", fields, req.UseForm || c.cfg.UseFormForLicenses, &out)
	if err != nil {
		return nil, err
	}
	out.StatusCode = status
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
	var out ValidateLicenseResponse
	status, err := c.doLicense(ctx, "validate_license", "/v1/licenses/validate", fields, req.UseForm || c.cfg.UseFormForLicenses, &out)
	if err != nil {
		return nil, err
	}
	out.StatusCode = status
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
	var out DeactivateLicenseResponse
	status, err := c.doLicense(ctx, "deactivate_license", "/v1/licenses/deactivate", fields, req.UseForm || c.cfg.UseFormForLicenses, &out)
	if err != nil {
		return nil, err
	}
	out.StatusCode = status
	return &out, nil
}

func (c *Client) doLicense(ctx context.Context, op, path string, fields map[string]string, useForm bool, out any) (int, error) {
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

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return 0, &APIError{
			Operation: op,
			Status:    http.StatusBadGateway,
			Message:   fmt.Sprintf("lemonsqueezy: %s read body error", op),
			Err:       err,
		}
	}

	// Transient server / rate-limit / timeout statuses always surface as APIError.
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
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

	// LemonSqueezy's License API returns structured JSON bodies even on 400/404/422
	// (e.g. {"valid":false,"error":"license_key not found."}).
	if err := json.Unmarshal(respBytes, out); err != nil {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return resp.StatusCode, &APIError{
				Operation: op,
				Status:    resp.StatusCode,
				Message:   fmt.Sprintf("lemonsqueezy: %s failed with HTTP %d", op, resp.StatusCode),
			}
		}
		return resp.StatusCode, fmt.Errorf("lemonsqueezy: decode %s response: %w", op, err)
	}
	return resp.StatusCode, nil
}
