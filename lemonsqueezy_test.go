package lemonsqueezy_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-lemonsqueezy"
)

func TestWebhookSignatureVectorsAndFailures(t *testing.T) {
	t.Parallel()

	secret := "ls_whsec_super_secret_0123456789"
	body := []byte(`{"meta":{"event_name":"order_created","webhook_id":"wh_01","custom_data":{"user_id":"u_42"}},"data":{"type":"orders","id":"1001","attributes":{"total":2900,"currency":"USD","user_email":"buyer@example.com"}}}`)

	// Independent HMAC-SHA256 vector verification.
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	wantHex := hex.EncodeToString(mac.Sum(nil))

	gotHex, err := lemonsqueezy.SignWebhook(secret, body)
	if err != nil || gotHex != wantHex {
		t.Fatalf("SignWebhook = (%q, %v), want %q", gotHex, err, wantHex)
	}

	if !lemonsqueezy.VerifySignature(secret, gotHex, body) {
		t.Fatal("VerifySignature failed on valid digest")
	}
	if err := lemonsqueezy.VerifyWebhookSignature(secret, strings.ToUpper(gotHex), body); err != nil {
		t.Fatalf("expected uppercase hex valid, got %v", err)
	}

	// Tampered body, wrong secret, missing/non-hex/short signatures, empty secret.
	tampered := bytes.ReplaceAll(body, []byte("2900"), []byte("100"))
	if err := lemonsqueezy.VerifyWebhookSignature(secret, gotHex, tampered); !errors.Is(err, lemonsqueezy.ErrWebhookInvalidSignature) {
		t.Fatalf("tampered err = %v, want ErrWebhookInvalidSignature", err)
	}
	if err := lemonsqueezy.VerifyWebhookSignature("wrong_secret", gotHex, body); !errors.Is(err, lemonsqueezy.ErrWebhookInvalidSignature) {
		t.Fatalf("wrong secret err = %v, want ErrWebhookInvalidSignature", err)
	}
	if err := lemonsqueezy.VerifyWebhookSignature(secret, "", body); !errors.Is(err, lemonsqueezy.ErrWebhookMissingSignature) {
		t.Fatalf("missing sig err = %v, want ErrWebhookMissingSignature", err)
	}
	for _, bad := range []string{"not-hex!!!", "deadbeef", gotHex + "00"} {
		if err := lemonsqueezy.VerifyWebhookSignature(secret, bad, body); !errors.Is(err, lemonsqueezy.ErrWebhookInvalidSignature) {
			t.Fatalf("bad sig %q err = %v, want ErrWebhookInvalidSignature", bad, err)
		}
	}
	if err := lemonsqueezy.VerifyWebhookSignature("   ", gotHex, body); !errors.Is(err, lemonsqueezy.ErrWebhookUnconfigured) {
		t.Fatalf("empty secret err = %v, want ErrWebhookUnconfigured", err)
	}
}

func TestParseWebhookEvents(t *testing.T) {
	t.Parallel()

	// 1. order_created with first_order_item and meta.custom_data.
	orderBody := []byte(`{
		"meta":{"test_mode":true,"event_name":"order_created","webhook_id":"wh_ord_1","custom_data":{"user_id":"usr_9"}},
		"data":{
			"type":"orders",
			"id":"555",
			"attributes":{
				"store_id":12,
				"customer_id":34,
				"identifier":"ord-ident-555",
				"order_number":1001,
				"user_email":"alice@example.com",
				"currency":"USD",
				"total":4900,
				"status":"paid",
				"first_order_item":{"id":1,"order_id":555,"product_id":77,"variant_id":88,"product_name":"Pro Kit","variant_name":"Lifetime","price":4900,"quantity":1},
				"created_at":"2026-12-07T08:00:00Z",
				"updated_at":"2026-12-07T08:00:01Z"
			}
		}
	}`)
	evOrder, err := lemonsqueezy.ParseWebhookEvent(orderBody)
	if err != nil {
		t.Fatalf("ParseWebhookEvent order_created: %v", err)
	}
	if evOrder.EventName() != "order_created" || evOrder.EventID() != "wh_ord_1" || !evOrder.Meta.TestMode {
		t.Fatalf("unexpected order meta: %+v", evOrder.Meta)
	}
	if evOrder.CustomDataString("user_id") != "usr_9" {
		t.Fatalf("unexpected custom_data: %+v", evOrder.Meta.CustomData)
	}
	if evOrder.Order == nil || evOrder.Order.Total != 4900 || evOrder.Order.FirstOrderItem == nil || evOrder.Order.FirstOrderItem.VariantID != 88 {
		t.Fatalf("unexpected order attrs: %+v", evOrder.Order)
	}

	// 2. order_refunded without meta.webhook_id -> deterministic EventID fallback & numeric data.id.
	refundBody := []byte(`{
		"meta":{"event_name":"order_refunded"},
		"data":{"type":"orders","id":555,"attributes":{"status":"refunded","refunded":true,"refunded_amount":4900,"total":4900,"currency":"USD","updated_at":"2026-12-07T09:00:00Z"}}
	}`)
	evRefund, err := lemonsqueezy.ParseWebhookEvent(refundBody)
	if err != nil || evRefund.Order == nil || !evRefund.Order.Refunded || evRefund.Order.RefundedAmount != 4900 {
		t.Fatalf("ParseWebhookEvent order_refunded = (%+v, %v)", evRefund, err)
	}
	if gotID := evRefund.EventID(); gotID != "order_refunded:555:2026-12-07T09:00:00Z" {
		t.Fatalf("fallback EventID = %q", gotID)
	}

	// 3. subscription_cancelled.
	subBody := []byte(`{
		"meta":{"event_name":"subscription_cancelled","webhook_id":"wh_sub_1"},
		"data":{"type":"subscriptions","id":"900","attributes":{"store_id":12,"customer_id":34,"product_id":77,"variant_id":88,"status":"cancelled","cancelled":true,"user_email":"alice@example.com"}}
	}`)
	evSub, err := lemonsqueezy.ParseWebhookEvent(subBody)
	if err != nil || evSub.Subscription == nil || !evSub.Subscription.Cancelled || evSub.Subscription.Status != "cancelled" {
		t.Fatalf("ParseWebhookEvent subscription_cancelled = (%+v, %v)", evSub, err)
	}

	// 4. subscription_payment_success (subscription-invoices).
	invBody := []byte(`{
		"meta":{"event_name":"subscription_payment_success","webhook_id":"wh_inv_1"},
		"data":{"type":"subscription-invoices","id":"3001","attributes":{"subscription_id":900,"billing_reason":"renewal","status":"paid","total":1900,"currency":"USD"}}
	}`)
	evInv, err := lemonsqueezy.ParseWebhookEvent(invBody)
	if err != nil || evInv.SubscriptionInvoice == nil || evInv.SubscriptionInvoice.SubscriptionID != 900 || evInv.SubscriptionInvoice.Total != 1900 {
		t.Fatalf("ParseWebhookEvent subscription_payment_success = (%+v, %v)", evInv, err)
	}

	// 5. license_key_created.
	lkBody := []byte(`{
		"meta":{"event_name":"license_key_created","webhook_id":"wh_lk_1"},
		"data":{"type":"license-keys","id":"444","attributes":{"key":"AAAA-BBBB-CCCC-DDDD","status":"inactive","activation_limit":3,"product_id":77}}
	}`)
	evLK, err := lemonsqueezy.ParseWebhookEvent(lkBody)
	if err != nil || evLK.LicenseKey == nil || evLK.LicenseKey.Key != "AAAA-BBBB-CCCC-DDDD" || evLK.LicenseKey.ActivationLimit != 3 {
		t.Fatalf("ParseWebhookEvent license_key_created = (%+v, %v)", evLK, err)
	}

	// Invalid payloads fail cleanly.
	for _, bad := range [][]byte{[]byte("not json"), []byte(`{}`), []byte(`{"meta":{"event_name":"order_created"},"data":{"id":"1"}}`)} {
		if _, err := lemonsqueezy.ParseWebhookEvent(bad); !errors.Is(err, lemonsqueezy.ErrWebhookInvalidPayload) {
			t.Fatalf("expected ErrWebhookInvalidPayload for %s, got %v", string(bad), err)
		}
	}
}

func TestRESTClientEndpointsPaginationAndErrors(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != lemonsqueezy.JSONAPIMediaType {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		if r.Header.Get("Authorization") != "Bearer ls_api_key_live" && r.Header.Get("Authorization") != "Bearer seller_custom_key" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]any{{"status": "401", "title": "Unauthenticated", "detail": "Invalid API token"}}})
			return
		}
		w.Header().Set("Content-Type", lemonsqueezy.JSONAPIMediaType)

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/stores":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta": map[string]any{"page": map[string]any{"currentPage": 1, "lastPage": 1, "total": 1}},
				"data": []map[string]any{{"type": "stores", "id": "10", "attributes": map[string]any{"name": "Kitze Labs", "currency": "USD"}}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/stores/10":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"type": "stores", "id": "10", "attributes": map[string]any{"name": "Kitze Labs", "currency": "USD"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/products":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta": map[string]any{"page": map[string]any{"currentPage": 1, "lastPage": 1}},
				"data": []map[string]any{
					{
						"type":       "products",
						"id":         "20",
						"attributes": map[string]any{"store_id": 10, "name": "Supermac", "status": "published"},
						"relationships": map[string]any{
							"variants": map[string]any{"data": []map[string]any{{"type": "variants", "id": "201"}, {"type": "variants", "id": "202"}}},
						},
					},
				},
				"included": []map[string]any{
					{"type": "variants", "id": "202", "attributes": map[string]any{"product_id": 20, "name": "Pro Yearly", "price": 4900, "is_subscription": true}},
					{"type": "variants", "id": "201", "attributes": map[string]any{"product_id": 20, "name": "Lifetime", "price": 9900, "is_subscription": false}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/products/20":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "products", "id": "20", "attributes": map[string]any{"name": "Supermac"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/variants":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"type": "variants", "id": "201", "attributes": map[string]any{"name": "Lifetime", "price": 9900}}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/variants/201":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "variants", "id": "201", "attributes": map[string]any{"name": "Lifetime", "price": 9900}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/orders":
			page := r.URL.Query().Get("page[number]")
			if page == "2" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"meta": map[string]any{"page": map[string]any{"currentPage": 2, "lastPage": 2, "total": 2}},
					"data": []map[string]any{{"type": "orders", "id": "502", "attributes": map[string]any{"total": 1900, "currency": "USD", "status": "paid"}}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta":  map[string]any{"page": map[string]any{"currentPage": 1, "lastPage": 2, "total": 2}},
				"links": map[string]any{"next": "https://api.lemonsqueezy.com/v1/orders?page[number]=2"},
				"data":  []map[string]any{{"type": "orders", "id": "501", "attributes": map[string]any{"total": 4900, "currency": "USD", "status": "paid"}}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/orders/501":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "orders", "id": "501", "attributes": map[string]any{"total": 4900}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/subscriptions":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"type": "subscriptions", "id": "701", "attributes": map[string]any{"status": "active"}}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/subscriptions/701":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "subscriptions", "id": "701", "attributes": map[string]any{"status": "active"}}})
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/subscriptions/701":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "subscriptions", "id": "701", "attributes": map[string]any{"status": "cancelled", "cancelled": true}}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/subscriptions/701":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "subscriptions", "id": "701", "attributes": map[string]any{"status": "cancelled", "cancelled": true}}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/checkouts":
			if r.Header.Get("Content-Type") != lemonsqueezy.JSONAPIMediaType {
				w.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "checkouts", "id": "chk_1", "attributes": map[string]any{"url": "https://store.lemonsqueezy.com/checkout/custom/chk_1"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/checkouts/chk_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "checkouts", "id": "chk_1", "attributes": map[string]any{"url": "https://store.lemonsqueezy.com/checkout/custom/chk_1"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/checkouts":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"type": "checkouts", "id": "chk_1", "attributes": map[string]any{"url": "https://store.lemonsqueezy.com/checkout/custom/chk_1"}}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/customers":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"type": "customers", "id": "801", "attributes": map[string]any{"name": "Alice", "email": "alice@example.com"}}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/customers/801":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "customers", "id": "801", "attributes": map[string]any{"name": "Alice", "email": "alice@example.com"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/customers":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "customers", "id": "802", "attributes": map[string]any{"name": "Bob", "email": "bob@example.com"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/license-keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"type": "license-keys", "id": "901", "attributes": map[string]any{"key": "KEY-1", "status": "active"}}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/license-keys/901":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "license-keys", "id": "901", "attributes": map[string]any{"key": "KEY-1", "status": "active"}}})
		case r.URL.Path == "/v1/customers/rate_limited":
			w.Header().Set("Retry-After", "9")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]any{{"status": "429", "detail": "Too many requests"}}})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]any{{"status": "404", "detail": "Resource not found"}}})
		}
	}))
	defer srv.Close()

	client := lemonsqueezy.NewClient(lemonsqueezy.Config{
		Enabled:            true,
		APIKey:             "ls_api_key_live",
		StoreID:            "10",
		APIBaseURLOverride: srv.URL,
		HTTPClient:         srv.Client(),
	})
	ctx := context.Background()

	stores, err := client.ListStores(ctx, lemonsqueezy.ListOptions{})
	if err != nil || len(stores.Data) != 1 || stores.Data[0].Attributes.Name != "Kitze Labs" {
		t.Fatalf("ListStores = (%+v, %v)", stores, err)
	}
	if ok, err := client.ValidateCredentials(ctx, ""); err != nil || !ok {
		t.Fatalf("ValidateCredentials = (%v, %v)", ok, err)
	}
	if ok, err := client.ValidateCredentials(ctx, "99999"); err != nil || ok {
		t.Fatalf("ValidateCredentials(missing) = (%v, %v)", ok, err)
	}

	variants, err := client.GetProductVariants(ctx, "10")
	if err != nil || len(variants) != 2 || variants[0].Name != "Lifetime" || variants[0].ProductName != "Supermac" || variants[1].Name != "Pro Yearly" {
		t.Fatalf("GetProductVariants = (%+v, %v)", variants, err)
	}
	if p, err := client.GetProduct(ctx, "20"); err != nil || p.Attributes.Name != "Supermac" {
		t.Fatalf("GetProduct = (%+v, %v)", p, err)
	}
	if vs, err := client.ListVariants(ctx, lemonsqueezy.ListOptions{Filter: map[string]string{"product_id": "20"}}); err != nil || len(vs.Data) != 1 {
		t.Fatalf("ListVariants = (%+v, %v)", vs, err)
	}
	if v, err := client.GetVariant(ctx, "201"); err != nil || v.Attributes.Price != 9900 {
		t.Fatalf("GetVariant = (%+v, %v)", v, err)
	}

	// Pagination helper collects all pages cleanly.
	allOrders, err := lemonsqueezy.CollectAllPages(ctx, 10, func(ctx context.Context, page int) (*lemonsqueezy.ListResponse[lemonsqueezy.OrderAttributes], error) {
		return client.ListOrders(ctx, lemonsqueezy.ListOptions{PageNumber: page, PageSize: 100})
	})
	if err != nil || len(allOrders) != 2 || allOrders[0].ID.String() != "501" || allOrders[1].ID.String() != "502" {
		t.Fatalf("CollectAllPages(orders) = (%+v, %v)", allOrders, err)
	}
	if ord, err := client.GetOrder(ctx, "501"); err != nil || ord.Attributes.Total != 4900 {
		t.Fatalf("GetOrder = (%+v, %v)", ord, err)
	}

	if subs, err := client.ListSubscriptions(ctx, lemonsqueezy.ListOptions{}); err != nil || len(subs.Data) != 1 {
		t.Fatalf("ListSubscriptions = (%+v, %v)", subs, err)
	}
	if sub, err := client.GetSubscription(ctx, "701"); err != nil || sub.Attributes.Status != "active" {
		t.Fatalf("GetSubscription = (%+v, %v)", sub, err)
	}
	cancelledTrue := true
	if sub, err := client.UpdateSubscription(ctx, "701", lemonsqueezy.UpdateSubscriptionRequest{Cancelled: &cancelledTrue}); err != nil || !sub.Attributes.Cancelled {
		t.Fatalf("UpdateSubscription = (%+v, %v)", sub, err)
	}
	if sub, err := client.CancelSubscription(ctx, "701"); err != nil || !sub.Attributes.Cancelled {
		t.Fatalf("CancelSubscription = (%+v, %v)", sub, err)
	}

	if chk, err := client.CreateCheckout(ctx, lemonsqueezy.CreateCheckoutRequest{VariantID: "201"}); err != nil || chk.ID.String() != "chk_1" {
		t.Fatalf("CreateCheckout = (%+v, %v)", chk, err)
	}
	if chk, err := client.GetCheckout(ctx, "chk_1"); err != nil || chk.Attributes.URL == "" {
		t.Fatalf("GetCheckout = (%+v, %v)", chk, err)
	}
	if chks, err := client.ListCheckouts(ctx, lemonsqueezy.ListOptions{}); err != nil || len(chks.Data) != 1 {
		t.Fatalf("ListCheckouts = (%+v, %v)", chks, err)
	}
	if custs, err := client.ListCustomers(ctx, lemonsqueezy.ListOptions{}); err != nil || len(custs.Data) != 1 {
		t.Fatalf("ListCustomers = (%+v, %v)", custs, err)
	}
	if cust, err := client.GetCustomer(ctx, "801"); err != nil || cust.Attributes.Email != "alice@example.com" {
		t.Fatalf("GetCustomer = (%+v, %v)", cust, err)
	}
	if cust, err := client.CreateCustomer(ctx, lemonsqueezy.CreateCustomerRequest{Name: "Bob", Email: "bob@example.com"}); err != nil || cust.ID.String() != "802" {
		t.Fatalf("CreateCustomer = (%+v, %v)", cust, err)
	}
	if lks, err := client.ListLicenseKeys(ctx, lemonsqueezy.ListOptions{}); err != nil || len(lks.Data) != 1 {
		t.Fatalf("ListLicenseKeys = (%+v, %v)", lks, err)
	}
	if lk, err := client.GetLicenseKey(ctx, "901"); err != nil || lk.Attributes.Key != "KEY-1" {
		t.Fatalf("GetLicenseKey = (%+v, %v)", lk, err)
	}

	// Per-seller API key override via WithAPIKey.
	sellerClient := client.WithAPIKey("seller_custom_key")
	if st, err := sellerClient.GetStore(ctx, "10"); err != nil || st.ID.String() != "10" {
		t.Fatalf("WithAPIKey GetStore = (%+v, %v)", st, err)
	}

	// Error classification: 404, 429 Retry-After, 401->502 mapping, path traversal, context cancellation.
	if _, err := client.GetCustomer(ctx, "missing"); !lemonsqueezy.IsNotFound(err) {
		t.Fatalf("expected IsNotFound, got %v", err)
	}
	if _, err := client.GetCustomer(ctx, "rate_limited"); !lemonsqueezy.IsRateLimited(err) {
		t.Fatalf("expected IsRateLimited, got %v", err)
	} else {
		var apiErr *lemonsqueezy.APIError
		if !errors.As(err, &apiErr) || apiErr.RetryAfter != 9*time.Second {
			t.Fatalf("expected RetryAfter=9s, got %+v", apiErr)
		}
	}
	badKeyClient := client.WithAPIKey("invalid_token")
	if _, err := badKeyClient.GetStore(ctx, "10"); !lemonsqueezy.IsUnauthorized(err) {
		t.Fatalf("expected IsUnauthorized, got %v", err)
	} else {
		var apiErr *lemonsqueezy.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode() != http.StatusBadGateway {
			t.Fatalf("upstream 401 must map to 502, got %d", apiErr.StatusCode())
		}
	}
	for _, badID := range []string{"", ".", "..", "foo/bar"} {
		if _, err := client.GetOrder(ctx, badID); !errors.Is(err, lemonsqueezy.ErrInvalidIdentifier) {
			t.Fatalf("GetOrder(%q) err = %v, want ErrInvalidIdentifier", badID, err)
		}
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := client.ListStores(canceledCtx, lemonsqueezy.ListOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled unwrap, got %v", err)
	}
}

func TestLicenseAPIJSONAndFormAdapters(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		ct := r.Header.Get("Content-Type")

		fields := map[string]string{}
		if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
			vals, err := url.ParseQuery(string(raw))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			for k := range vals {
				fields[k] = vals.Get(k)
			}
		} else if strings.HasPrefix(ct, "application/json") {
			_ = json.Unmarshal(raw, &fields)
		} else {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/licenses/activate":
			if fields["license_key"] == "LIMIT-KEY" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"activated": false,
					"error":     "This license key has reached the activation limit.",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"activated":   true,
				"instance":    map[string]any{"id": "inst_abc", "name": fields["instance_name"]},
				"license_key": map[string]any{"id": 10, "status": "active", "key": fields["license_key"], "activation_limit": 3, "activation_usage": 1},
				"meta":        map[string]any{"store_id": 10, "product_id": 20, "variant_id": 201, "customer_email": "alice@example.com"},
			})
		case "/v1/licenses/validate":
			if fields["license_key"] == "MISSING-KEY" {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"valid": false,
					"error": "license_key not found.",
				})
				return
			}
			if fields["license_key"] == "SERVER-DOWN" {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("service unavailable"))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"valid":       true,
				"instance":    map[string]any{"id": fields["instance_id"], "name": "MacBook Pro"},
				"license_key": map[string]any{"id": 10, "status": "active", "key": fields["license_key"], "activation_limit": 3, "activation_usage": 1},
				"meta":        map[string]any{"product_id": 20, "variant_id": "201"},
			})
		case "/v1/licenses/deactivate":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"deactivated": true,
				"meta":        map[string]any{"product_id": 20},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Public client (no API key required for /v1/licenses/*).
	client := lemonsqueezy.NewClient(lemonsqueezy.Config{
		APIBaseURLOverride: srv.URL,
		HTTPClient:         srv.Client(),
	})
	ctx := context.Background()

	// 1. JSON activate / validate / deactivate.
	act, err := client.ActivateLicense(ctx, lemonsqueezy.ActivateLicenseRequest{
		LicenseKey:   "VALID-KEY-123",
		InstanceName: "MacBook Pro",
	})
	if err != nil || !act.Activated || act.Instance == nil || act.Instance.ID != "inst_abc" || act.ProductID() != "20" || act.VariantID() != "201" {
		t.Fatalf("ActivateLicense JSON = (%+v, %v)", act, err)
	}

	val, err := client.ValidateLicense(ctx, lemonsqueezy.ValidateLicenseRequest{
		LicenseKey: "VALID-KEY-123",
		InstanceID: "inst_abc",
	})
	if err != nil || !val.Valid || val.ProductID() != "20" || val.EffectiveVariantID() != "201" || val.LicenseKey.Status != "active" {
		t.Fatalf("ValidateLicense JSON = (%+v, %v)", val, err)
	}

	deact, err := client.DeactivateLicense(ctx, lemonsqueezy.DeactivateLicenseRequest{
		LicenseKey: "VALID-KEY-123",
		InstanceID: "inst_abc",
	})
	if err != nil || !deact.Deactivated {
		t.Fatalf("DeactivateLicense JSON = (%+v, %v)", deact, err)
	}

	// 2. Form-encoded activate / validate / deactivate.
	actForm, err := client.ActivateLicense(ctx, lemonsqueezy.ActivateLicenseRequest{
		LicenseKey:   "VALID-KEY-123",
		InstanceName: "Form Mac",
		UseForm:      true,
	})
	if err != nil || !actForm.Activated || actForm.Instance.Name != "Form Mac" {
		t.Fatalf("ActivateLicense Form = (%+v, %v)", actForm, err)
	}
	valForm, err := client.ValidateLicense(ctx, lemonsqueezy.ValidateLicenseRequest{
		LicenseKey: "VALID-KEY-123",
		UseForm:    true,
	})
	if err != nil || !valForm.Valid {
		t.Fatalf("ValidateLicense Form = (%+v, %v)", valForm, err)
	}
	deactForm, err := client.DeactivateLicense(ctx, lemonsqueezy.DeactivateLicenseRequest{
		LicenseKey: "VALID-KEY-123",
		InstanceID: "inst_abc",
		UseForm:    true,
	})
	if err != nil || !deactForm.Deactivated {
		t.Fatalf("DeactivateLicense Form = (%+v, %v)", deactForm, err)
	}

	// 3. Structured 4xx license errors vs 503 upstream errors.
	lim, err := client.ActivateLicense(ctx, lemonsqueezy.ActivateLicenseRequest{
		LicenseKey:   "LIMIT-KEY",
		InstanceName: "Mac #4",
	})
	if err != nil || lim.Activated || !lim.IsActivationLimitReached() || lim.StatusCode != http.StatusBadRequest {
		t.Fatalf("limit response = (%+v, %v)", lim, err)
	}
	nf, err := client.ValidateLicense(ctx, lemonsqueezy.ValidateLicenseRequest{LicenseKey: "MISSING-KEY"})
	if err != nil || nf.Valid || !nf.IsNotFound() || nf.StatusCode != http.StatusNotFound {
		t.Fatalf("not found response = (%+v, %v)", nf, err)
	}
	if _, err := client.ValidateLicense(ctx, lemonsqueezy.ValidateLicenseRequest{LicenseKey: "SERVER-DOWN"}); err == nil {
		t.Fatal("expected 503 to return APIError")
	}
}

func TestLaravelPackageRegistrationWebhooksAndConcurrency(t *testing.T) {
	t.Parallel()

	secret := "ls_whsec_laravel_test"
	var calls atomic.Int32
	var failFirst atomic.Bool
	failFirst.Store(true)

	env := config.NewEnv(map[string]string{
		"APP_ENV":                     "testing",
		"APP_KEY":                     "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":              "memory",
		"CACHE_STORE":                 "memory",
		"LEMONSQUEEZY_ENABLED":        "true",
		"LEMONSQUEEZY_API_KEY":        "ls_test_key",
		"LEMONSQUEEZY_STORE_ID":       "10",
		"LEMONSQUEEZY_WEBHOOK_SECRET": secret,
	})

	app, err := laravel.New(laravel.Options{
		Env:    env,
		Config: config.FromEnv(env),
		Packages: []laravel.Package{
			lemonsqueezy.New(func(cfg *lemonsqueezy.Config) {
				cfg.OnWebhook = func(_ context.Context, ev *lemonsqueezy.WebhookEvent) error {
					calls.Add(1)
					if failFirst.Swap(false) {
						return errors.New("transient error")
					}
					if ev.Order == nil || ev.Order.Total != 4900 {
						return errors.New("unexpected order payload")
					}
					return nil
				}
			}),
		},
		Routes: laravel.Routes{
			Bare: func(r *routing.Router, _ *config.Config) {
				r.Get("/check-ls", func(req *web.Request) *web.Response {
					ctx := req.Context()
					return web.JSON(map[string]bool{
						"pkg":    lemonsqueezy.From(ctx) != nil,
						"client": lemonsqueezy.ClientFrom(ctx) != nil,
					})
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	// Verify DI services resolve from context.
	recSvc := httptest.NewRecorder()
	app.ServeHTTP(recSvc, httptest.NewRequest(http.MethodGet, "http://localhost/check-ls", nil))
	if recSvc.Code != http.StatusOK {
		t.Fatalf("/check-ls status = %d", recSvc.Code)
	}
	var svcMap map[string]bool
	_ = json.Unmarshal(recSvc.Body.Bytes(), &svcMap)
	if !svcMap["pkg"] || !svcMap["client"] {
		t.Fatalf("missing registered services: %+v", svcMap)
	}

	body := []byte(`{"meta":{"event_name":"order_created","webhook_id":"wh_laravel_1"},"data":{"type":"orders","id":"55","attributes":{"total":4900,"currency":"USD","status":"paid"}}}`)
	sig, err := lemonsqueezy.SignWebhook(secret, body)
	if err != nil {
		t.Fatalf("SignWebhook: %v", err)
	}

	send := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/webhooks/lemonsqueezy", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Signature", sig)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		return rec
	}

	// 1st fails transiently -> 500 and releases dedup.
	if r1 := send(); r1.Code != http.StatusInternalServerError {
		t.Fatalf("1st status = %d, want 500", r1.Code)
	}
	// 2nd succeeds -> 200.
	if r2 := send(); r2.Code != http.StatusOK {
		t.Fatalf("2nd status = %d, body = %s", r2.Code, r2.Body.String())
	}
	// 3rd deduplicated -> 200 {"duplicate":true,"received":true} without calling callback again.
	if r3 := send(); r3.Code != http.StatusOK || calls.Load() != 2 || !strings.Contains(r3.Body.String(), `"duplicate":true`) {
		t.Fatalf("3rd status = %d calls=%d body=%s", r3.Code, calls.Load(), r3.Body.String())
	}

	// Standard http.Handler: GET -> 405 Allow: POST, disabled -> 404, panic releases dedup, concurrent in-flight -> 503.
	cfg := lemonsqueezy.Config{Enabled: true, WebhookSecret: secret}
	h := lemonsqueezy.NewWebhookHTTPHandler(cfg, nil, nil)
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "/webhooks/lemonsqueezy", nil))
	if recGet.Code != http.StatusMethodNotAllowed || recGet.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET = %d Allow=%q, want 405 POST", recGet.Code, recGet.Header().Get("Allow"))
	}

	recDis := httptest.NewRecorder()
	lemonsqueezy.NewWebhookHTTPHandler(lemonsqueezy.Config{Enabled: false, WebhookSecret: secret}, nil, nil).
		ServeHTTP(recDis, httptest.NewRequest(http.MethodPost, "/webhooks/lemonsqueezy", bytes.NewReader(body)))
	if recDis.Code != http.StatusNotFound {
		t.Fatalf("disabled status = %d, want 404", recDis.Code)
	}

	dedup := lemonsqueezy.NewMemoryDedupStore()
	makeReq := func(payload []byte) *http.Request {
		s, _ := lemonsqueezy.SignWebhook(secret, payload)
		req := httptest.NewRequest(http.MethodPost, "/webhooks/lemonsqueezy", bytes.NewReader(payload))
		req.Header.Set("X-Signature", s)
		return req
	}

	// Panic must release dedup claim so retry succeeds.
	panicBody := []byte(`{"meta":{"event_name":"order_created","webhook_id":"wh_panic"},"data":{"type":"orders","id":"99","attributes":{"total":1000}}}`)
	func() {
		defer func() { _ = recover() }()
		_, _, _ = lemonsqueezy.ProcessWebhookRequest(context.Background(), cfg, dedup, makeReq(panicBody), func(context.Context, *lemonsqueezy.WebhookEvent) error {
			panic("boom")
		})
	}()
	ranRetry := false
	status, _, err := lemonsqueezy.ProcessWebhookRequest(context.Background(), cfg, dedup, makeReq(panicBody), func(context.Context, *lemonsqueezy.WebhookEvent) error {
		ranRetry = true
		return nil
	})
	if err != nil || status != http.StatusOK || !ranRetry {
		t.Fatalf("retry after panic = (%d, %v, ran=%v)", status, err, ranRetry)
	}

	// Concurrent in-flight duplicates receive ErrWebhookInProgress (503).
	raceBody := []byte(`{"meta":{"event_name":"order_created","webhook_id":"wh_race"},"data":{"type":"orders","id":"101","attributes":{"total":1500}}}`)
	entered := make(chan struct{})
	release := make(chan struct{})
	errA := make(chan error, 1)
	go func() {
		_, _, err := lemonsqueezy.ProcessWebhookRequest(context.Background(), cfg, dedup, makeReq(raceBody), func(context.Context, *lemonsqueezy.WebhookEvent) error {
			close(entered)
			<-release
			return nil
		})
		errA <- err
	}()
	<-entered

	var wg sync.WaitGroup
	var inProgressCount atomic.Int32
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := lemonsqueezy.ProcessWebhookRequest(context.Background(), cfg, dedup, makeReq(raceBody), nil)
			if errors.Is(err, lemonsqueezy.ErrWebhookInProgress) {
				inProgressCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if inProgressCount.Load() != 6 {
		t.Fatalf("expected 6 ErrWebhookInProgress responses, got %d", inProgressCount.Load())
	}

	close(release)
	if err := <-errA; err != nil {
		t.Fatalf("first delivery failed: %v", err)
	}
}

func TestConfigValidationFlexIDAndClientGuards(t *testing.T) {
	t.Parallel()

	// FlexID string, number, null, and Int64 conversion.
	var obj struct {
		Str  lemonsqueezy.FlexID `json:"str"`
		Num  lemonsqueezy.FlexID `json:"num"`
		Null lemonsqueezy.FlexID `json:"null"`
	}
	if err := json.Unmarshal([]byte(`{"str":"42","num":99,"null":null}`), &obj); err != nil {
		t.Fatalf("FlexID unmarshal: %v", err)
	}
	if obj.Str.String() != "42" || obj.Num.String() != "99" || obj.Null.String() != "" {
		t.Fatalf("unexpected FlexID values: %+v", obj)
	}
	if n, err := obj.Num.Int64(); err != nil || n != 99 {
		t.Fatalf("FlexID.Int64 = (%d, %v)", n, err)
	}

	// Config helpers and path validation.
	if got := (lemonsqueezy.Config{}).APIBaseURL(); got != lemonsqueezy.DefaultAPIBaseURL {
		t.Fatalf("default APIBaseURL = %q", got)
	}
	if got := (lemonsqueezy.Config{}).DedupTTL(); got != 86400*time.Second {
		t.Fatalf("default DedupTTL = %v", got)
	}
	if p, err := (lemonsqueezy.Config{WebhookPath: "/hooks/ls/"}).NormalizedWebhookPath(); err != nil || p != "/hooks/ls" {
		t.Fatalf("NormalizedWebhookPath = (%q, %v)", p, err)
	}
	if _, err := (lemonsqueezy.Config{WebhookPath: "no-slash"}).NormalizedWebhookPath(); err == nil {
		t.Fatal("expected invalid webhook path error")
	}

	// Disabled & missing API key guards on REST endpoints.
	disabledClient := lemonsqueezy.NewClient(lemonsqueezy.Config{Enabled: false, APIKey: "k"})
	if _, err := disabledClient.ListStores(context.Background(), lemonsqueezy.ListOptions{}); !errors.Is(err, lemonsqueezy.ErrDisabled) {
		t.Fatalf("expected ErrDisabled, got %v", err)
	}
	noKeyClient := lemonsqueezy.NewClient(lemonsqueezy.Config{Enabled: true})
	if _, err := noKeyClient.ListStores(context.Background(), lemonsqueezy.ListOptions{}); !errors.Is(err, lemonsqueezy.ErrMissingAPIKey) {
		t.Fatalf("expected ErrMissingAPIKey, got %v", err)
	}

	// 422 Unprocessable error classification.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", lemonsqueezy.JSONAPIMediaType)
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"errors": []map[string]any{{"status": "422", "title": "Unprocessable Entity", "detail": "Invalid filter"}},
		})
	}))
	defer errSrv.Close()
	c := lemonsqueezy.NewClient(lemonsqueezy.Config{Enabled: true, APIKey: "k", APIBaseURLOverride: errSrv.URL, HTTPClient: errSrv.Client()})
	if _, err := c.ListOrders(context.Background(), lemonsqueezy.ListOptions{}); !lemonsqueezy.IsUnprocessable(err) {
		t.Fatalf("expected IsUnprocessable, got %v", err)
	}
}

func TestOversizedWebhookBodyReturns413AndFallbackEventIDUsesSHA256(t *testing.T) {
	t.Parallel()

	secret := "ls_whsec_oversized_test"
	cfg := lemonsqueezy.Config{
		Enabled:       true,
		WebhookSecret: secret,
	}

	// 1. Oversized body (> 4 MiB) must return 413 ErrWebhookPayloadTooLarge, NOT 401 InvalidSignature!
	hugeBody := bytes.Repeat([]byte("a"), (4<<20)+16)
	req := httptest.NewRequest(http.MethodPost, "/webhooks/lemonsqueezy", bytes.NewReader(hugeBody))
	req.Header.Set("X-Signature", strings.Repeat("ab", 32))
	rec := httptest.NewRecorder()
	lemonsqueezy.NewWebhookHTTPHandler(cfg, nil, nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized webhook body status = %d, want 413 (body=%s)", rec.Code, rec.Body.String())
	}

	req2 := httptest.NewRequest(http.MethodPost, "/webhooks/lemonsqueezy", bytes.NewReader(hugeBody))
	req2.Header.Set("X-Signature", strings.Repeat("ab", 32))
	if _, _, err := lemonsqueezy.ProcessWebhookRequest(context.Background(), cfg, nil, req2, nil); !errors.Is(err, lemonsqueezy.ErrWebhookPayloadTooLarge) {
		t.Fatalf("ProcessWebhookRequest oversized err = %v, want ErrWebhookPayloadTooLarge", err)
	}

	// 2. Fallback EventID includes payload SHA-256 when meta.webhook_id and timestamps are absent,
	//    preventing distinct events for the same resource from colliding.
	bodyA := []byte(`{"meta":{"event_name":"order_updated"},"data":{"type":"orders","id":"77","attributes":{"status":"pending"}}}`)
	bodyB := []byte(`{"meta":{"event_name":"order_updated"},"data":{"type":"orders","id":"77","attributes":{"status":"paid"}}}`)

	evA, err := lemonsqueezy.ParseWebhookEvent(bodyA)
	if err != nil {
		t.Fatalf("ParseWebhookEvent A: %v", err)
	}
	evB, err := lemonsqueezy.ParseWebhookEvent(bodyB)
	if err != nil {
		t.Fatalf("ParseWebhookEvent B: %v", err)
	}
	idA := evA.EventID()
	idB := evB.EventID()
	if !strings.Contains(idA, ":sha256:") || !strings.Contains(idB, ":sha256:") {
		t.Fatalf("expected sha256 fallback in EventID: idA=%q idB=%q", idA, idB)
	}
	if idA == idB {
		t.Fatalf("distinct timestamp-less payloads collided on EventID %q", idA)
	}
	// Same payload remains deterministic so true retries still deduplicate.
	evA2, _ := lemonsqueezy.ParseWebhookEvent(bodyA)
	if evA2.EventID() != idA {
		t.Fatalf("EventID not deterministic: %q != %q", evA2.EventID(), idA)
	}
}
