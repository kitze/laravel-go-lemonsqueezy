package lemonsqueezy

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

// FlexID unmarshals JSON IDs encoded as either string ("123") or number (123)
// into a normalized string representation.
type FlexID string

// UnmarshalJSON accepts a JSON string, number, or null.
func (f *FlexID) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = ""
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*f = FlexID(s)
		return nil
	}
	var num json.Number
	if err := json.Unmarshal(trimmed, &num); err != nil {
		return err
	}
	*f = FlexID(num.String())
	return nil
}

// String returns the string form of FlexID.
func (f FlexID) String() string { return string(f) }

// Int64 parses FlexID as a base-10 int64.
func (f FlexID) Int64() (int64, error) {
	return strconv.ParseInt(strings.TrimSpace(string(f)), 10, 64)
}

// PageMeta holds JSON:API pagination metadata returned by LemonSqueezy list endpoints.
type PageMeta struct {
	CurrentPage int `json:"currentPage"`
	From        int `json:"from"`
	LastPage    int `json:"lastPage"`
	PerPage     int `json:"perPage"`
	To          int `json:"to"`
	Total       int `json:"total"`
}

// ListMeta wraps LemonSqueezy's `meta.page` object.
type ListMeta struct {
	Page PageMeta `json:"page"`
}

// Links holds JSON:API pagination links.
type Links struct {
	First string `json:"first,omitempty"`
	Last  string `json:"last,omitempty"`
	Prev  string `json:"prev,omitempty"`
	Next  string `json:"next,omitempty"`
}

// Resource is a generic JSON:API resource object (`type`, `id`, `attributes`, `relationships`).
type Resource[T any] struct {
	Type          string          `json:"type"`
	ID            FlexID          `json:"id"`
	Attributes    T               `json:"attributes"`
	Relationships json.RawMessage `json:"relationships,omitempty"`
	Links         map[string]any  `json:"links,omitempty"`
}

// IncludedResource represents an entry in a JSON:API `included` array.
type IncludedResource struct {
	Type          string          `json:"type"`
	ID            FlexID          `json:"id"`
	Attributes    json.RawMessage `json:"attributes"`
	Relationships json.RawMessage `json:"relationships,omitempty"`
}

// ListResponse is a paginated JSON:API collection returned by LemonSqueezy v1 endpoints.
type ListResponse[T any] struct {
	Meta     ListMeta           `json:"meta"`
	Links    Links              `json:"links"`
	Data     []Resource[T]      `json:"data"`
	Included []IncludedResource `json:"included,omitempty"`
}

// HasNextPage reports whether another page of results is available.
func (r ListResponse[T]) HasNextPage() bool {
	if r.Meta.Page.LastPage > 0 && r.Meta.Page.CurrentPage < r.Meta.Page.LastPage {
		return true
	}
	return strings.TrimSpace(r.Links.Next) != ""
}

// NextPageNumber returns the next 1-based page number, or 0 if there is no next page
// or the next link does not encode a valid positive page number.
func (r ListResponse[T]) NextPageNumber() int {
	if !r.HasNextPage() {
		return 0
	}
	if r.Meta.Page.CurrentPage > 0 {
		return r.Meta.Page.CurrentPage + 1
	}
	u, err := url.Parse(strings.TrimSpace(r.Links.Next))
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(u.Query().Get("page[number]")))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// ListOptions configures JSON:API pagination, filtering, and includes.
type ListOptions struct {
	PageNumber int
	PageSize   int
	Include    []string
	Filter     map[string]string
}

// StoreAttributes holds attributes for a LemonSqueezy store resource.
type StoreAttributes struct {
	Name             string `json:"name"`
	Slug             string `json:"slug"`
	Domain           string `json:"domain"`
	URL              string `json:"url"`
	AvatarURL        string `json:"avatar_url,omitempty"`
	Plan             string `json:"plan,omitempty"`
	Country          string `json:"country,omitempty"`
	CountryNicename  string `json:"country_nicename,omitempty"`
	Currency         string `json:"currency"`
	TotalSales       int    `json:"total_sales"`
	TotalRevenue     int64  `json:"total_revenue"`
	ThirtyDaySales   int    `json:"thirty_day_sales"`
	ThirtyDayRevenue int64  `json:"thirty_day_revenue"`
	CreatedAt        string `json:"created_at"`
	UpdatedAt        string `json:"updated_at"`
}

// ProductAttributes holds attributes for a LemonSqueezy product resource.
type ProductAttributes struct {
	StoreID         int64   `json:"store_id"`
	Name            string  `json:"name"`
	Slug            string  `json:"slug"`
	Description     *string `json:"description"`
	Status          string  `json:"status"`
	StatusFormatted string  `json:"status_formatted,omitempty"`
	ThumbURL        *string `json:"thumb_url,omitempty"`
	LargeThumbURL   *string `json:"large_thumb_url,omitempty"`
	Price           int     `json:"price"`
	PriceFormatted  string  `json:"price_formatted,omitempty"`
	FromPrice       *int    `json:"from_price,omitempty"`
	ToPrice         *int    `json:"to_price,omitempty"`
	PayWhatYouWant  bool    `json:"pay_what_you_want"`
	BuyNowURL       string  `json:"buy_now_url,omitempty"`
	TestMode        bool    `json:"test_mode"`
	CreatedAt       string  `json:"created_at"`
	UpdatedAt       string  `json:"updated_at"`
}

// VariantAttributes holds attributes for a LemonSqueezy variant resource.
type VariantAttributes struct {
	ProductID               int64   `json:"product_id"`
	Name                    string  `json:"name"`
	Slug                    string  `json:"slug"`
	Description             *string `json:"description"`
	Price                   int     `json:"price"`
	IsSubscription          bool    `json:"is_subscription"`
	Interval                *string `json:"interval,omitempty"`
	IntervalCount           *int    `json:"interval_count,omitempty"`
	HasFreeTrial            bool    `json:"has_free_trial"`
	TrialInterval           *string `json:"trial_interval,omitempty"`
	TrialIntervalCount      *int    `json:"trial_interval_count,omitempty"`
	PayWhatYouWant          bool    `json:"pay_what_you_want"`
	MinPrice                int     `json:"min_price"`
	SuggestedPrice          int     `json:"suggested_price"`
	HasLicenseKeys          bool    `json:"has_license_keys"`
	LicenseActivationLimit  int     `json:"license_activation_limit"`
	IsLicenseLimitUnlimited bool    `json:"is_license_limit_unlimited"`
	Status                  string  `json:"status"`
	StatusFormatted         string  `json:"status_formatted,omitempty"`
	Sort                    int     `json:"sort"`
	TestMode                bool    `json:"test_mode"`
	CreatedAt               string  `json:"created_at"`
	UpdatedAt               string  `json:"updated_at"`
}

// VariantOption is a flattened product+variant summary returned by GetProductVariants.
type VariantOption struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Price          int    `json:"price"`
	IsSubscription bool   `json:"isSubscription"`
	ProductName    string `json:"productName"`
	ProductID      string `json:"productId"`
}

// OrderItemAttributes holds the embedded `first_order_item` object on an order.
type OrderItemAttributes struct {
	ID          int64  `json:"id"`
	OrderID     int64  `json:"order_id"`
	ProductID   int64  `json:"product_id"`
	VariantID   int64  `json:"variant_id"`
	ProductName string `json:"product_name"`
	VariantName string `json:"variant_name"`
	Price       int    `json:"price"`
	Quantity    int    `json:"quantity"`
	TestMode    bool   `json:"test_mode"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

// OrderAttributes holds attributes for a LemonSqueezy order resource.
type OrderAttributes struct {
	StoreID          int64                `json:"store_id"`
	CustomerID       int64                `json:"customer_id"`
	Identifier       string               `json:"identifier"`
	OrderNumber      int64                `json:"order_number"`
	UserName         string               `json:"user_name"`
	UserEmail        string               `json:"user_email"`
	Currency         string               `json:"currency"`
	CurrencyRate     string               `json:"currency_rate,omitempty"`
	Subtotal         int                  `json:"subtotal"`
	DiscountTotal    int                  `json:"discount_total"`
	Tax              int                  `json:"tax"`
	Total            int                  `json:"total"`
	SubtotalUSD      int                  `json:"subtotal_usd,omitempty"`
	DiscountTotalUSD int                  `json:"discount_total_usd,omitempty"`
	TaxUSD           int                  `json:"tax_usd,omitempty"`
	TotalUSD         int                  `json:"total_usd,omitempty"`
	Status           string               `json:"status"`
	StatusFormatted  string               `json:"status_formatted,omitempty"`
	Refunded         bool                 `json:"refunded"`
	RefundedAt       *string              `json:"refunded_at,omitempty"`
	RefundedAmount   int                  `json:"refunded_amount"`
	FirstOrderItem   *OrderItemAttributes `json:"first_order_item,omitempty"`
	TestMode         bool                 `json:"test_mode"`
	CreatedAt        string               `json:"created_at"`
	UpdatedAt        string               `json:"updated_at"`
}

// SubscriptionAttributes holds attributes for a LemonSqueezy subscription resource.
type SubscriptionAttributes struct {
	StoreID         int64          `json:"store_id"`
	CustomerID      int64          `json:"customer_id"`
	OrderID         int64          `json:"order_id"`
	OrderItemID     int64          `json:"order_item_id"`
	ProductID       int64          `json:"product_id"`
	VariantID       int64          `json:"variant_id"`
	ProductName     string         `json:"product_name"`
	VariantName     string         `json:"variant_name"`
	UserName        string         `json:"user_name"`
	UserEmail       string         `json:"user_email"`
	Status          string         `json:"status"`
	StatusFormatted string         `json:"status_formatted,omitempty"`
	CardBrand       *string        `json:"card_brand,omitempty"`
	CardLastFour    *string        `json:"card_last_four,omitempty"`
	Pause           map[string]any `json:"pause,omitempty"`
	Cancelled       bool           `json:"cancelled"`
	TrialEndsAt     *string        `json:"trial_ends_at,omitempty"`
	BillingAnchor   int            `json:"billing_anchor"`
	RenewsAt        *string        `json:"renews_at,omitempty"`
	EndsAt          *string        `json:"ends_at,omitempty"`
	URLs            map[string]any `json:"urls,omitempty"`
	TestMode        bool           `json:"test_mode"`
	CreatedAt       string         `json:"created_at"`
	UpdatedAt       string         `json:"updated_at"`
}

// SubscriptionInvoiceAttributes holds attributes for subscription-invoice webhook/API events.
type SubscriptionInvoiceAttributes struct {
	StoreID         int64   `json:"store_id"`
	SubscriptionID  int64   `json:"subscription_id"`
	CustomerID      int64   `json:"customer_id"`
	UserName        string  `json:"user_name"`
	UserEmail       string  `json:"user_email"`
	BillingReason   string  `json:"billing_reason"`
	Status          string  `json:"status"`
	StatusFormatted string  `json:"status_formatted,omitempty"`
	Refunded        bool    `json:"refunded"`
	RefundedAt      *string `json:"refunded_at,omitempty"`
	RefundedAmount  int     `json:"refunded_amount"`
	Currency        string  `json:"currency"`
	Subtotal        int     `json:"subtotal"`
	DiscountTotal   int     `json:"discount_total"`
	Tax             int     `json:"tax"`
	Total           int     `json:"total"`
	TestMode        bool    `json:"test_mode"`
	CreatedAt       string  `json:"created_at"`
	UpdatedAt       string  `json:"updated_at"`
}

// CheckoutAttributes holds attributes for a LemonSqueezy checkout resource.
type CheckoutAttributes struct {
	StoreID         int64          `json:"store_id"`
	VariantID       int64          `json:"variant_id"`
	CustomPrice     *int           `json:"custom_price,omitempty"`
	ProductOptions  map[string]any `json:"product_options,omitempty"`
	CheckoutOptions map[string]any `json:"checkout_options,omitempty"`
	CheckoutData    map[string]any `json:"checkout_data,omitempty"`
	Preview         map[string]any `json:"preview,omitempty"`
	ExpiresAt       *string        `json:"expires_at,omitempty"`
	URL             string         `json:"url"`
	TestMode        bool           `json:"test_mode"`
	CreatedAt       string         `json:"created_at"`
	UpdatedAt       string         `json:"updated_at"`
}

// CustomerAttributes holds attributes for a LemonSqueezy customer resource.
type CustomerAttributes struct {
	StoreID              int64   `json:"store_id"`
	Name                 string  `json:"name"`
	Email                string  `json:"email"`
	Status               string  `json:"status"`
	City                 *string `json:"city,omitempty"`
	Region               *string `json:"region,omitempty"`
	Country              *string `json:"country,omitempty"`
	TotalRevenueCurrency int64   `json:"total_revenue_currency"`
	MRR                  int64   `json:"mrr"`
	StatusFormatted      string  `json:"status_formatted,omitempty"`
	CountryFormatted     string  `json:"country_formatted,omitempty"`
	TestMode             bool    `json:"test_mode"`
	CreatedAt            string  `json:"created_at"`
	UpdatedAt            string  `json:"updated_at"`
}

// LicenseKeyAttributes holds attributes for a LemonSqueezy license-key resource.
type LicenseKeyAttributes struct {
	StoreID         int64   `json:"store_id"`
	CustomerID      int64   `json:"customer_id"`
	OrderID         int64   `json:"order_id"`
	OrderItemID     int64   `json:"order_item_id"`
	ProductID       int64   `json:"product_id"`
	UserName        string  `json:"user_name"`
	UserEmail       string  `json:"user_email"`
	Key             string  `json:"key"`
	KeyShort        string  `json:"key_short"`
	ActivationLimit int     `json:"activation_limit"`
	InstancesCount  int     `json:"instances_count"`
	Disabled        bool    `json:"disabled"`
	Status          string  `json:"status"`
	StatusFormatted string  `json:"status_formatted,omitempty"`
	ExpiresAt       *string `json:"expires_at,omitempty"`
	TestMode        bool    `json:"test_mode"`
	CreatedAt       string  `json:"created_at"`
	UpdatedAt       string  `json:"updated_at"`
}

// CreateCheckoutRequest creates a LemonSqueezy checkout via POST /v1/checkouts.
type CreateCheckoutRequest struct {
	StoreID         string         `json:"-"`
	VariantID       string         `json:"-"`
	CustomPrice     *int           `json:"custom_price,omitempty"`
	ProductOptions  map[string]any `json:"product_options,omitempty"`
	CheckoutOptions map[string]any `json:"checkout_options,omitempty"`
	CheckoutData    map[string]any `json:"checkout_data,omitempty"`
	ExpiresAt       *string        `json:"expires_at,omitempty"`
	Preview         *bool          `json:"preview,omitempty"`
	TestMode        *bool          `json:"test_mode,omitempty"`
}

// CreateCustomerRequest creates a LemonSqueezy customer via POST /v1/customers.
type CreateCustomerRequest struct {
	StoreID string  `json:"-"`
	Name    string  `json:"name"`
	Email   string  `json:"email"`
	City    *string `json:"city,omitempty"`
	Region  *string `json:"region,omitempty"`
	Country *string `json:"country,omitempty"`
}

// UpdateSubscriptionRequest updates a LemonSqueezy subscription via PATCH /v1/subscriptions/{id}.
type UpdateSubscriptionRequest struct {
	VariantID *int  `json:"variant_id,omitempty"`
	Cancelled *bool `json:"cancelled,omitempty"`
	// Pause sets a pause configuration object when non-empty.
	Pause map[string]any `json:"pause,omitempty"`
	// ClearPause encodes an explicit `"pause": null` to unpause a subscription.
	ClearPause         bool  `json:"-"`
	BillingAnchor      *int  `json:"billing_anchor,omitempty"`
	InvoiceImmediately *bool `json:"invoice_immediately,omitempty"`
	DisableProrations  *bool `json:"disable_prorations,omitempty"`
}

// MarshalJSON encodes UpdateSubscriptionRequest, emitting `"pause": null` when
// ClearPause is true, `"pause": {...}` when Pause is populated, and omitting
// `"pause"` otherwise.
func (r UpdateSubscriptionRequest) MarshalJSON() ([]byte, error) {
	out := make(map[string]any)
	if r.VariantID != nil {
		out["variant_id"] = *r.VariantID
	}
	if r.Cancelled != nil {
		out["cancelled"] = *r.Cancelled
	}
	if r.ClearPause {
		out["pause"] = nil
	} else if len(r.Pause) > 0 {
		out["pause"] = r.Pause
	}
	if r.BillingAnchor != nil {
		out["billing_anchor"] = *r.BillingAnchor
	}
	if r.InvoiceImmediately != nil {
		out["invoice_immediately"] = *r.InvoiceImmediately
	}
	if r.DisableProrations != nil {
		out["disable_prorations"] = *r.DisableProrations
	}
	return json.Marshal(out)
}
