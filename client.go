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

const (
	maxJSONAPIResponseBytes = 8 << 20
	defaultMaxPages         = 500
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
		maxPages = defaultMaxPages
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
		if res == nil {
			return nil, fmt.Errorf("lemonsqueezy: nil response for page %d", page)
		}
		all = append(all, res.Data...)
		if !res.HasNextPage() {
			break
		}
	}
	return all, nil
}

func decodeSingleResource[T any](
	c *Client,
	ctx context.Context,
	op, method, path, expectedType string,
	reqBody any,
) (*Resource[T], error) {
	var env struct {
		Data *Resource[T] `json:"data"`
	}
	if err := c.doJSONAPI(ctx, op, method, path, reqBody, &env); err != nil {
		return nil, err
	}
	if env.Data == nil {
		return nil, fmt.Errorf("lemonsqueezy: decode %s response: missing data resource", op)
	}
	if strings.TrimSpace(env.Data.ID.String()) == "" {
		return nil, fmt.Errorf("lemonsqueezy: decode %s response: missing resource id", op)
	}
	if expectedType != "" && env.Data.Type != expectedType {
		return nil, fmt.Errorf("lemonsqueezy: decode %s response: unexpected resource type %q (want %q)", op, env.Data.Type, expectedType)
	}
	return env.Data, nil
}

func decodeListResource[T any](
	c *Client,
	ctx context.Context,
	op, path string,
) (*ListResponse[T], error) {
	var env struct {
		Meta     ListMeta           `json:"meta"`
		Links    Links              `json:"links"`
		Data     *[]Resource[T]     `json:"data"`
		Included []IncludedResource `json:"included,omitempty"`
	}
	if err := c.doJSONAPI(ctx, op, http.MethodGet, path, nil, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || *env.Data == nil {
		return nil, fmt.Errorf("lemonsqueezy: decode %s response: missing data array", op)
	}
	return &ListResponse[T]{
		Meta:     env.Meta,
		Links:    env.Links,
		Data:     *env.Data,
		Included: env.Included,
	}, nil
}

// --- Stores ---

// ListStores lists stores (GET /v1/stores).
func (c *Client) ListStores(ctx context.Context, opts ListOptions) (*ListResponse[StoreAttributes], error) {
	return decodeListResource[StoreAttributes](c, ctx, "list_stores", buildListPath("/v1/stores", opts))
}

// GetStore fetches a single store by ID (GET /v1/stores/{id}).
func (c *Client) GetStore(ctx context.Context, storeID string) (*Resource[StoreAttributes], error) {
	if !validPathSegment(storeID) {
		return nil, ErrInvalidIdentifier
	}
	return decodeSingleResource[StoreAttributes](c, ctx, "get_store", http.MethodGet, "/v1/stores/"+url.PathEscape(strings.TrimSpace(storeID)), "stores", nil)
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
	return decodeListResource[ProductAttributes](c, ctx, "list_products", buildListPath("/v1/products", opts))
}

// GetProduct retrieves a single product by ID (GET /v1/products/{id}).
func (c *Client) GetProduct(ctx context.Context, productID string) (*Resource[ProductAttributes], error) {
	if !validPathSegment(productID) {
		return nil, ErrInvalidIdentifier
	}
	return decodeSingleResource[ProductAttributes](c, ctx, "get_product", http.MethodGet, "/v1/products/"+url.PathEscape(strings.TrimSpace(productID)), "products", nil)
}

// GetProductVariants fetches all pages of products with included variants
// (GET /v1/products?include=variants) and returns a globally sorted flat list
// of VariantOption items.
func (c *Client) GetProductVariants(ctx context.Context, storeID ...string) ([]VariantOption, error) {
	opts := ListOptions{Include: []string{"variants"}}
	if len(storeID) > 0 && strings.TrimSpace(storeID[0]) != "" {
		opts.Filter = map[string]string{"store_id": strings.TrimSpace(storeID[0])}
	}

	type variantRel struct {
		Variants struct {
			Data []struct {
				ID FlexID `json:"id"`
			} `json:"data"`
		} `json:"variants"`
	}
	type rawVariant struct {
		id    string
		attrs VariantAttributes
	}

	productNames := make(map[string]string)
	variantParent := make(map[string]struct{ id, name string })
	seenVariants := make(map[string]struct{})
	var rawVariants []rawVariant

	page := 1
	for pageCount := 0; ; pageCount++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if pageCount >= defaultMaxPages {
			return nil, fmt.Errorf("lemonsqueezy: get_product_variants exceeded maximum page limit (%d)", defaultMaxPages)
		}
		pageOpts := opts
		if page > 1 {
			pageOpts.PageNumber = page
		}
		res, err := c.ListProducts(ctx, pageOpts)
		if err != nil {
			return nil, err
		}

		for _, prod := range res.Data {
			pid := prod.ID.String()
			if pid != "" && prod.Attributes.Name != "" {
				productNames[pid] = prod.Attributes.Name
			}
			relBytes := bytes.TrimSpace(prod.Relationships)
			if len(relBytes) > 0 && !bytes.Equal(relBytes, []byte("null")) {
				var rel variantRel
				if err := json.Unmarshal(relBytes, &rel); err != nil {
					return nil, fmt.Errorf("lemonsqueezy: decode product %s relationships: %w", pid, err)
				}
				for _, v := range rel.Variants.Data {
					variantParent[v.ID.String()] = struct{ id, name string }{
						id:   pid,
						name: prod.Attributes.Name,
					}
				}
			}
		}

		for _, inc := range res.Included {
			if inc.Type != "variants" {
				continue
			}
			vid := inc.ID.String()
			attrsBytes := bytes.TrimSpace(inc.Attributes)
			if len(attrsBytes) == 0 || attrsBytes[0] != '{' {
				return nil, fmt.Errorf("lemonsqueezy: decode variant %s: attributes must be a JSON object", vid)
			}
			var va VariantAttributes
			if err := json.Unmarshal(attrsBytes, &va); err != nil {
				return nil, fmt.Errorf("lemonsqueezy: decode variant %s: %w", vid, err)
			}
			if vid != "" {
				if _, dup := seenVariants[vid]; dup {
					continue
				}
				seenVariants[vid] = struct{}{}
			}
			rawVariants = append(rawVariants, rawVariant{id: vid, attrs: va})
		}

		if !res.HasNextPage() {
			break
		}
		nextPage := res.NextPageNumber()
		if nextPage <= page {
			return nil, fmt.Errorf("lemonsqueezy: get_product_variants pagination did not advance past page %d", page)
		}
		page = nextPage
	}

	out := make([]VariantOption, 0, len(rawVariants))
	for _, rv := range rawVariants {
		prodID := ""
		prodName := "Unknown Product"
		if parent, ok := variantParent[rv.id]; ok {
			prodID = parent.id
			if parent.name != "" {
				prodName = parent.name
			} else if name, ok := productNames[prodID]; ok && name != "" {
				prodName = name
			}
		} else if rv.attrs.ProductID > 0 {
			prodID = strconv.FormatInt(rv.attrs.ProductID, 10)
			if name, ok := productNames[prodID]; ok && name != "" {
				prodName = name
			}
		}
		out = append(out, VariantOption{
			ID:             rv.id,
			Name:           rv.attrs.Name,
			Price:          rv.attrs.Price,
			IsSubscription: rv.attrs.IsSubscription,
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
	return decodeListResource[VariantAttributes](c, ctx, "list_variants", buildListPath("/v1/variants", opts))
}

// GetVariant retrieves a single variant by ID (GET /v1/variants/{id}).
func (c *Client) GetVariant(ctx context.Context, variantID string) (*Resource[VariantAttributes], error) {
	if !validPathSegment(variantID) {
		return nil, ErrInvalidIdentifier
	}
	return decodeSingleResource[VariantAttributes](c, ctx, "get_variant", http.MethodGet, "/v1/variants/"+url.PathEscape(strings.TrimSpace(variantID)), "variants", nil)
}

// --- Orders ---

// ListOrders lists orders (GET /v1/orders).
func (c *Client) ListOrders(ctx context.Context, opts ListOptions) (*ListResponse[OrderAttributes], error) {
	return decodeListResource[OrderAttributes](c, ctx, "list_orders", buildListPath("/v1/orders", opts))
}

// GetOrder retrieves a single order by ID (GET /v1/orders/{id}).
func (c *Client) GetOrder(ctx context.Context, orderID string) (*Resource[OrderAttributes], error) {
	if !validPathSegment(orderID) {
		return nil, ErrInvalidIdentifier
	}
	return decodeSingleResource[OrderAttributes](c, ctx, "get_order", http.MethodGet, "/v1/orders/"+url.PathEscape(strings.TrimSpace(orderID)), "orders", nil)
}

// --- Subscriptions ---

// ListSubscriptions lists subscriptions (GET /v1/subscriptions).
func (c *Client) ListSubscriptions(ctx context.Context, opts ListOptions) (*ListResponse[SubscriptionAttributes], error) {
	return decodeListResource[SubscriptionAttributes](c, ctx, "list_subscriptions", buildListPath("/v1/subscriptions", opts))
}

// GetSubscription retrieves a single subscription by ID (GET /v1/subscriptions/{id}).
func (c *Client) GetSubscription(ctx context.Context, subscriptionID string) (*Resource[SubscriptionAttributes], error) {
	if !validPathSegment(subscriptionID) {
		return nil, ErrInvalidIdentifier
	}
	return decodeSingleResource[SubscriptionAttributes](c, ctx, "get_subscription", http.MethodGet, "/v1/subscriptions/"+url.PathEscape(strings.TrimSpace(subscriptionID)), "subscriptions", nil)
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
	return decodeSingleResource[SubscriptionAttributes](c, ctx, "update_subscription", http.MethodPatch, "/v1/subscriptions/"+url.PathEscape(id), "subscriptions", payload)
}

// CancelSubscription cancels a subscription (DELETE /v1/subscriptions/{id}).
func (c *Client) CancelSubscription(ctx context.Context, subscriptionID string) (*Resource[SubscriptionAttributes], error) {
	if !validPathSegment(subscriptionID) {
		return nil, ErrInvalidIdentifier
	}
	return decodeSingleResource[SubscriptionAttributes](c, ctx, "cancel_subscription", http.MethodDelete, "/v1/subscriptions/"+url.PathEscape(strings.TrimSpace(subscriptionID)), "subscriptions", nil)
}

// --- Checkouts ---

// ListCheckouts lists checkouts (GET /v1/checkouts).
func (c *Client) ListCheckouts(ctx context.Context, opts ListOptions) (*ListResponse[CheckoutAttributes], error) {
	return decodeListResource[CheckoutAttributes](c, ctx, "list_checkouts", buildListPath("/v1/checkouts", opts))
}

// GetCheckout retrieves a single checkout by ID (GET /v1/checkouts/{id}).
func (c *Client) GetCheckout(ctx context.Context, checkoutID string) (*Resource[CheckoutAttributes], error) {
	if !validPathSegment(checkoutID) {
		return nil, ErrInvalidIdentifier
	}
	return decodeSingleResource[CheckoutAttributes](c, ctx, "get_checkout", http.MethodGet, "/v1/checkouts/"+url.PathEscape(strings.TrimSpace(checkoutID)), "checkouts", nil)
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
	return decodeSingleResource[CheckoutAttributes](c, ctx, "create_checkout", http.MethodPost, "/v1/checkouts", "checkouts", payload)
}

// --- Customers ---

// ListCustomers lists customers (GET /v1/customers).
func (c *Client) ListCustomers(ctx context.Context, opts ListOptions) (*ListResponse[CustomerAttributes], error) {
	return decodeListResource[CustomerAttributes](c, ctx, "list_customers", buildListPath("/v1/customers", opts))
}

// GetCustomer retrieves a single customer by ID (GET /v1/customers/{id}).
func (c *Client) GetCustomer(ctx context.Context, customerID string) (*Resource[CustomerAttributes], error) {
	if !validPathSegment(customerID) {
		return nil, ErrInvalidIdentifier
	}
	return decodeSingleResource[CustomerAttributes](c, ctx, "get_customer", http.MethodGet, "/v1/customers/"+url.PathEscape(strings.TrimSpace(customerID)), "customers", nil)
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
	return decodeSingleResource[CustomerAttributes](c, ctx, "create_customer", http.MethodPost, "/v1/customers", "customers", payload)
}

// --- License Keys (REST API v1) ---

// ListLicenseKeys lists license keys (GET /v1/license-keys).
func (c *Client) ListLicenseKeys(ctx context.Context, opts ListOptions) (*ListResponse[LicenseKeyAttributes], error) {
	return decodeListResource[LicenseKeyAttributes](c, ctx, "list_license_keys", buildListPath("/v1/license-keys", opts))
}

// GetLicenseKey retrieves a single license key resource by ID (GET /v1/license-keys/{id}).
func (c *Client) GetLicenseKey(ctx context.Context, licenseKeyID string) (*Resource[LicenseKeyAttributes], error) {
	if !validPathSegment(licenseKeyID) {
		return nil, ErrInvalidIdentifier
	}
	return decodeSingleResource[LicenseKeyAttributes](c, ctx, "get_license_key", http.MethodGet, "/v1/license-keys/"+url.PathEscape(strings.TrimSpace(licenseKeyID)), "license-keys", nil)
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

	respBytes, err := readBounded(resp.Body, maxJSONAPIResponseBytes)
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
		return apiErr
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

	if out != nil {
		trimmed := bytes.TrimSpace(respBytes)
		if len(trimmed) == 0 {
			return fmt.Errorf("lemonsqueezy: decode %s response: empty body", op)
		}
		if trimmed[0] != '{' {
			return fmt.Errorf("lemonsqueezy: decode %s response: expected JSON object", op)
		}
		if err := json.Unmarshal(trimmed, out); err != nil {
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
