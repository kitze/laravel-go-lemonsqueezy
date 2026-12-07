package lemonsqueezy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Client talks to the LemonSqueezy v1 JSON:API and public License API.
type Client struct {
	cfg  Config
	http *http.Client
}

// NewClient creates a new LemonSqueezy API client.
func NewClient(cfg Config) *Client {
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &Client{cfg: cfg, http: hc}
}

// Config returns the client's configuration snapshot.
func (c *Client) Config() Config { return c.cfg }

// IsEnabled reports whether LemonSqueezy billing is enabled.
func (c *Client) IsEnabled() bool { return c.cfg.Enabled }

// WithAPIKey returns a lightweight clone of Client configured with apiKey
// (and Enabled=true), sharing the underlying *http.Client. Useful for
// multi-tenant platforms calling the API on behalf of individual sellers.
func (c *Client) WithAPIKey(apiKey string) *Client {
	cfg := c.cfg
	cfg.Enabled = true
	cfg.APIKey = strings.TrimSpace(apiKey)
	return &Client{cfg: cfg, http: c.http}
}

// CollectAllPages iterates through paginated LemonSqueezy list endpoints until
// HasNextPage() is false or maxPages is reached (default 500 when <= 0).
func CollectAllPages[T any](
	ctx context.Context,
	maxPages int,
	fetch func(ctx context.Context, page int) (*ListResponse[T], error),
) ([]Resource[T], error) {
	if maxPages <= 0 {
		maxPages = 500
	}
	var all []Resource[T]
	for page := 1; page <= maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		res, err := fetch(ctx, page)
		if err != nil {
			return nil, err
		}
		if res == nil || len(res.Data) == 0 {
			break
		}
		all = append(all, res.Data...)
		if !res.HasNextPage() {
			break
		}
	}
	return all, nil
}

// --- Stores ---

// ListStores lists stores (GET /v1/stores).
func (c *Client) ListStores(ctx context.Context, opts ListOptions) (*ListResponse[StoreAttributes], error) {
	var out ListResponse[StoreAttributes]
	if err := c.doJSONAPI(ctx, "list_stores", http.MethodGet, buildListPath("/v1/stores", opts), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetStore fetches a single store by ID (GET /v1/stores/{id}).
func (c *Client) GetStore(ctx context.Context, storeID string) (*Resource[StoreAttributes], error) {
	if !validPathSegment(storeID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data Resource[StoreAttributes] `json:"data"`
	}
	if err := c.doJSONAPI(ctx, "get_store", http.MethodGet, "/v1/stores/"+url.PathEscape(strings.TrimSpace(storeID)), nil, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

// ValidateCredentials verifies that the configured API key can access storeID.
func (c *Client) ValidateCredentials(ctx context.Context, storeID string) (bool, error) {
	if strings.TrimSpace(storeID) == "" {
		storeID = c.cfg.StoreID
	}
	_, err := c.GetStore(ctx, storeID)
	if err != nil {
		if IsUnauthorized(err) || IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// --- Products & Variants ---

// ListProducts lists products (GET /v1/products).
func (c *Client) ListProducts(ctx context.Context, opts ListOptions) (*ListResponse[ProductAttributes], error) {
	var out ListResponse[ProductAttributes]
	if err := c.doJSONAPI(ctx, "list_products", http.MethodGet, buildListPath("/v1/products", opts), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetProduct retrieves a single product by ID (GET /v1/products/{id}).
func (c *Client) GetProduct(ctx context.Context, productID string) (*Resource[ProductAttributes], error) {
	if !validPathSegment(productID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data Resource[ProductAttributes] `json:"data"`
	}
	if err := c.doJSONAPI(ctx, "get_product", http.MethodGet, "/v1/products/"+url.PathEscape(strings.TrimSpace(productID)), nil, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

// GetProductVariants fetches products with included variants (GET /v1/products?include=variants)
// and returns a sorted flat list of VariantOption items.
func (c *Client) GetProductVariants(ctx context.Context, storeID ...string) ([]VariantOption, error) {
	opts := ListOptions{Include: []string{"variants"}}
	if len(storeID) > 0 && strings.TrimSpace(storeID[0]) != "" {
		opts.Filter = map[string]string{"store_id": strings.TrimSpace(storeID[0])}
	}
	res, err := c.ListProducts(ctx, opts)
	if err != nil {
		return nil, err
	}

	type variantRel struct {
		Variants struct {
			Data []struct {
				ID FlexID `json:"id"`
			} `json:"data"`
		} `json:"variants"`
	}
	variantParent := make(map[string]struct{ id, name string })
	for _, prod := range res.Data {
		var rel variantRel
		if len(prod.Relationships) > 0 && json.Unmarshal(prod.Relationships, &rel) == nil {
			for _, v := range rel.Variants.Data {
				variantParent[v.ID.String()] = struct{ id, name string }{
					id:   prod.ID.String(),
					name: prod.Attributes.Name,
				}
			}
		}
	}

	out := make([]VariantOption, 0)
	for _, inc := range res.Included {
		if inc.Type != "variants" {
			continue
		}
		var va VariantAttributes
		if err := json.Unmarshal(inc.Attributes, &va); err != nil {
			continue
		}
		prodID := ""
		prodName := "Unknown Product"
		if parent, ok := variantParent[inc.ID.String()]; ok {
			prodID = parent.id
			prodName = parent.name
		} else if va.ProductID > 0 {
			prodID = strconv.FormatInt(va.ProductID, 10)
		}
		out = append(out, VariantOption{
			ID:             inc.ID.String(),
			Name:           va.Name,
			Price:          va.Price,
			IsSubscription: va.IsSubscription,
			ProductName:    prodName,
			ProductID:      prodID,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].ProductName == out[j].ProductName {
			return out[i].Name < out[j].Name
		}
		return out[i].ProductName < out[j].ProductName
	})
	return out, nil
}

// ListVariants lists variants (GET /v1/variants).
func (c *Client) ListVariants(ctx context.Context, opts ListOptions) (*ListResponse[VariantAttributes], error) {
	var out ListResponse[VariantAttributes]
	if err := c.doJSONAPI(ctx, "list_variants", http.MethodGet, buildListPath("/v1/variants", opts), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetVariant retrieves a single variant by ID (GET /v1/variants/{id}).
func (c *Client) GetVariant(ctx context.Context, variantID string) (*Resource[VariantAttributes], error) {
	if !validPathSegment(variantID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data Resource[VariantAttributes] `json:"data"`
	}
	if err := c.doJSONAPI(ctx, "get_variant", http.MethodGet, "/v1/variants/"+url.PathEscape(strings.TrimSpace(variantID)), nil, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

// --- Orders ---

// ListOrders lists orders (GET /v1/orders).
func (c *Client) ListOrders(ctx context.Context, opts ListOptions) (*ListResponse[OrderAttributes], error) {
	var out ListResponse[OrderAttributes]
	if err := c.doJSONAPI(ctx, "list_orders", http.MethodGet, buildListPath("/v1/orders", opts), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetOrder retrieves a single order by ID (GET /v1/orders/{id}).
func (c *Client) GetOrder(ctx context.Context, orderID string) (*Resource[OrderAttributes], error) {
	if !validPathSegment(orderID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data Resource[OrderAttributes] `json:"data"`
	}
	if err := c.doJSONAPI(ctx, "get_order", http.MethodGet, "/v1/orders/"+url.PathEscape(strings.TrimSpace(orderID)), nil, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

// --- Subscriptions ---

// ListSubscriptions lists subscriptions (GET /v1/subscriptions).
func (c *Client) ListSubscriptions(ctx context.Context, opts ListOptions) (*ListResponse[SubscriptionAttributes], error) {
	var out ListResponse[SubscriptionAttributes]
	if err := c.doJSONAPI(ctx, "list_subscriptions", http.MethodGet, buildListPath("/v1/subscriptions", opts), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetSubscription retrieves a single subscription by ID (GET /v1/subscriptions/{id}).
func (c *Client) GetSubscription(ctx context.Context, subscriptionID string) (*Resource[SubscriptionAttributes], error) {
	if !validPathSegment(subscriptionID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data Resource[SubscriptionAttributes] `json:"data"`
	}
	if err := c.doJSONAPI(ctx, "get_subscription", http.MethodGet, "/v1/subscriptions/"+url.PathEscape(strings.TrimSpace(subscriptionID)), nil, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

// UpdateSubscription updates a subscription via JSON:API PATCH /v1/subscriptions/{id}.
func (c *Client) UpdateSubscription(ctx context.Context, subscriptionID string, req UpdateSubscriptionRequest) (*Resource[SubscriptionAttributes], error) {
	if !validPathSegment(subscriptionID) {
		return nil, ErrInvalidIdentifier
	}
	id := strings.TrimSpace(subscriptionID)
	payload := map[string]any{
		"data": map[string]any{
			"type":       "subscriptions",
			"id":         id,
			"attributes": req,
		},
	}
	var env struct {
		Data Resource[SubscriptionAttributes] `json:"data"`
	}
	if err := c.doJSONAPI(ctx, "update_subscription", http.MethodPatch, "/v1/subscriptions/"+url.PathEscape(id), payload, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

// CancelSubscription cancels a subscription (DELETE /v1/subscriptions/{id}).
func (c *Client) CancelSubscription(ctx context.Context, subscriptionID string) (*Resource[SubscriptionAttributes], error) {
	if !validPathSegment(subscriptionID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data Resource[SubscriptionAttributes] `json:"data"`
	}
	if err := c.doJSONAPI(ctx, "cancel_subscription", http.MethodDelete, "/v1/subscriptions/"+url.PathEscape(strings.TrimSpace(subscriptionID)), nil, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

// --- Checkouts ---

// ListCheckouts lists checkouts (GET /v1/checkouts).
func (c *Client) ListCheckouts(ctx context.Context, opts ListOptions) (*ListResponse[CheckoutAttributes], error) {
	var out ListResponse[CheckoutAttributes]
	if err := c.doJSONAPI(ctx, "list_checkouts", http.MethodGet, buildListPath("/v1/checkouts", opts), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetCheckout retrieves a single checkout by ID (GET /v1/checkouts/{id}).
func (c *Client) GetCheckout(ctx context.Context, checkoutID string) (*Resource[CheckoutAttributes], error) {
	if !validPathSegment(checkoutID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data Resource[CheckoutAttributes] `json:"data"`
	}
	if err := c.doJSONAPI(ctx, "get_checkout", http.MethodGet, "/v1/checkouts/"+url.PathEscape(strings.TrimSpace(checkoutID)), nil, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

// CreateCheckout creates a hosted LemonSqueezy checkout (POST /v1/checkouts).
// Falls back to Config.StoreID when req.StoreID is empty.
func (c *Client) CreateCheckout(ctx context.Context, req CreateCheckoutRequest) (*Resource[CheckoutAttributes], error) {
	storeID := strings.TrimSpace(req.StoreID)
	if storeID == "" {
		storeID = strings.TrimSpace(c.cfg.StoreID)
	}
	variantID := strings.TrimSpace(req.VariantID)
	if storeID == "" || variantID == "" {
		return nil, &APIError{Operation: "create_checkout", Status: http.StatusUnprocessableEntity, Message: "lemonsqueezy: store_id and variant_id are required"}
	}
	payload := map[string]any{
		"data": map[string]any{
			"type":       "checkouts",
			"attributes": req,
			"relationships": map[string]any{
				"store": map[string]any{
					"data": map[string]string{"type": "stores", "id": storeID},
				},
				"variant": map[string]any{
					"data": map[string]string{"type": "variants", "id": variantID},
				},
			},
		},
	}
	var env struct {
		Data Resource[CheckoutAttributes] `json:"data"`
	}
	if err := c.doJSONAPI(ctx, "create_checkout", http.MethodPost, "/v1/checkouts", payload, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

// --- Customers ---

// ListCustomers lists customers (GET /v1/customers).
func (c *Client) ListCustomers(ctx context.Context, opts ListOptions) (*ListResponse[CustomerAttributes], error) {
	var out ListResponse[CustomerAttributes]
	if err := c.doJSONAPI(ctx, "list_customers", http.MethodGet, buildListPath("/v1/customers", opts), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetCustomer retrieves a single customer by ID (GET /v1/customers/{id}).
func (c *Client) GetCustomer(ctx context.Context, customerID string) (*Resource[CustomerAttributes], error) {
	if !validPathSegment(customerID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data Resource[CustomerAttributes] `json:"data"`
	}
	if err := c.doJSONAPI(ctx, "get_customer", http.MethodGet, "/v1/customers/"+url.PathEscape(strings.TrimSpace(customerID)), nil, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

// CreateCustomer creates a customer (POST /v1/customers).
// Falls back to Config.StoreID when req.StoreID is empty.
func (c *Client) CreateCustomer(ctx context.Context, req CreateCustomerRequest) (*Resource[CustomerAttributes], error) {
	storeID := strings.TrimSpace(req.StoreID)
	if storeID == "" {
		storeID = strings.TrimSpace(c.cfg.StoreID)
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Email = strings.TrimSpace(req.Email)
	if storeID == "" || req.Name == "" || req.Email == "" {
		return nil, &APIError{Operation: "create_customer", Status: http.StatusUnprocessableEntity, Message: "lemonsqueezy: store_id, name, and email are required"}
	}
	payload := map[string]any{
		"data": map[string]any{
			"type":       "customers",
			"attributes": req,
			"relationships": map[string]any{
				"store": map[string]any{
					"data": map[string]string{"type": "stores", "id": storeID},
				},
			},
		},
	}
	var env struct {
		Data Resource[CustomerAttributes] `json:"data"`
	}
	if err := c.doJSONAPI(ctx, "create_customer", http.MethodPost, "/v1/customers", payload, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

// --- License Keys (REST API v1) ---

// ListLicenseKeys lists license keys (GET /v1/license-keys).
func (c *Client) ListLicenseKeys(ctx context.Context, opts ListOptions) (*ListResponse[LicenseKeyAttributes], error) {
	var out ListResponse[LicenseKeyAttributes]
	if err := c.doJSONAPI(ctx, "list_license_keys", http.MethodGet, buildListPath("/v1/license-keys", opts), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetLicenseKey retrieves a single license key resource by ID (GET /v1/license-keys/{id}).
func (c *Client) GetLicenseKey(ctx context.Context, licenseKeyID string) (*Resource[LicenseKeyAttributes], error) {
	if !validPathSegment(licenseKeyID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data Resource[LicenseKeyAttributes] `json:"data"`
	}
	if err := c.doJSONAPI(ctx, "get_license_key", http.MethodGet, "/v1/license-keys/"+url.PathEscape(strings.TrimSpace(licenseKeyID)), nil, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

func (c *Client) doJSONAPI(ctx context.Context, op, method, path string, reqBody, out any) error {
	if !c.cfg.Enabled {
		return ErrDisabled
	}
	apiKey := strings.TrimSpace(c.cfg.APIKey)
	if apiKey == "" {
		return ErrMissingAPIKey
	}

	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("lemonsqueezy: marshal %s request: %w", op, err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.cfg.APIBaseURL()+path, bodyReader)
	if err != nil {
		return fmt.Errorf("lemonsqueezy: build %s request: %w", op, err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Accept", JSONAPIMediaType)
	if reqBody != nil {
		req.Header.Set("Content-Type", JSONAPIMediaType)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return &APIError{
			Operation: op,
			Status:    http.StatusBadGateway,
			Message:   fmt.Sprintf("lemonsqueezy: %s transport error", op),
			Err:       err,
		}
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return &APIError{
			Operation: op,
			Status:    http.StatusBadGateway,
			Message:   fmt.Sprintf("lemonsqueezy: %s read body error", op),
			Err:       err,
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{
			Operation: op,
			Status:    resp.StatusCode,
			Message:   fmt.Sprintf("lemonsqueezy: %s failed with HTTP %d", op, resp.StatusCode),
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			apiErr.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
		}
		var errEnv struct {
			Errors []APIErrorDetail `json:"errors"`
		}
		if json.Unmarshal(respBytes, &errEnv) == nil && len(errEnv.Errors) > 0 {
			apiErr.Details = errEnv.Errors
			if errEnv.Errors[0].Detail != "" {
				apiErr.Message = errEnv.Errors[0].Detail
			} else if errEnv.Errors[0].Title != "" {
				apiErr.Message = errEnv.Errors[0].Title
			}
		}
		return apiErr
	}

	if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("lemonsqueezy: decode %s response: %w", op, err)
		}
	}
	return nil
}

func buildListPath(basePath string, opts ListOptions) string {
	q := url.Values{}
	if opts.PageNumber > 0 {
		q.Set("page[number]", strconv.Itoa(opts.PageNumber))
	}
	if opts.PageSize > 0 {
		q.Set("page[size]", strconv.Itoa(opts.PageSize))
	}
	if len(opts.Include) > 0 {
		var clean []string
		for _, inc := range opts.Include {
			if t := strings.TrimSpace(inc); t != "" {
				clean = append(clean, t)
			}
		}
		if len(clean) > 0 {
			q.Set("include", strings.Join(clean, ","))
		}
	}
	if len(opts.Filter) > 0 {
		keys := make([]string, 0, len(opts.Filter))
		for k := range opts.Filter {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if v := strings.TrimSpace(opts.Filter[k]); v != "" {
				q.Set("filter["+k+"]", v)
			}
		}
	}
	if encoded := q.Encode(); encoded != "" {
		return basePath + "?" + encoded
	}
	return basePath
}
