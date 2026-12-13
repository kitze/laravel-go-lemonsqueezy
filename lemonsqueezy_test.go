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
	var releaseOnce sync.Once
	unblock := func() {
		releaseOnce.Do(func() { close(release) })
	}
	t.Cleanup(unblock)

	errA := make(chan error, 1)
	go func() {
		_, _, err := lemonsqueezy.ProcessWebhookRequest(context.Background(), cfg, dedup, makeReq(raceBody), func(context.Context, *lemonsqueezy.WebhookEvent) error {
			close(entered)
			<-release
			return nil
		})
		errA <- err
	}()
	select {
	case <-entered:
	case err := <-errA:
		t.Fatalf("worker exited before callback: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for callback to enter")
	}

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

	unblock()
	select {
	case err := <-errA:
		if err != nil {
			t.Fatalf("first delivery failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first delivery to finish")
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

type failingAbortLeaseStore struct {
	mu       sync.Mutex
	now      time.Time
	expires  map[string]time.Time
	done     map[string]bool
	abortErr error
}

func (s *failingAbortLeaseStore) Claim(context.Context, string, time.Duration) (bool, error) {
	return true, nil
}
func (s *failingAbortLeaseStore) Release(context.Context, string) error { return s.abortErr }

func (s *failingAbortLeaseStore) Begin(_ context.Context, key string, lease time.Duration) (lemonsqueezy.DedupClaim, lemonsqueezy.DedupStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done[key] {
		return lemonsqueezy.DedupClaim{}, lemonsqueezy.DedupDuplicate, nil
	}
	if exp, ok := s.expires[key]; ok && s.now.Before(exp) {
		return lemonsqueezy.DedupClaim{}, lemonsqueezy.DedupInProgress, nil
	}
	s.expires[key] = s.now.Add(lease)
	return lemonsqueezy.DedupClaim{Key: key, Token: "tok"}, lemonsqueezy.DedupAcquired, nil
}

func (s *failingAbortLeaseStore) Complete(_ context.Context, claim lemonsqueezy.DedupClaim, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.done[claim.Key] = true
	return nil
}

func (s *failingAbortLeaseStore) Abort(_ context.Context, _ lemonsqueezy.DedupClaim) error {
	return s.abortErr
}

func TestWebhookCallbackFailureAndReleaseFailure(t *testing.T) {
	t.Parallel()

	errCallback := errors.New("db write failed")
	errAbort := errors.New("redis unavailable")
	store := &failingAbortLeaseStore{
		now:      time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC),
		expires:  make(map[string]time.Time),
		done:     make(map[string]bool),
		abortErr: errAbort,
	}

	secret := "ls_whsec_abort_fail"
	body := []byte(`{"meta":{"event_name":"order_created","webhook_id":"wh_abort_1"},"data":{"type":"orders","id":"11","attributes":{"total":500}}}`)
	sig, _ := lemonsqueezy.SignWebhook(secret, body)
	makeReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/lemonsqueezy", bytes.NewReader(body))
		req.Header.Set("X-Signature", sig)
		return req
	}
	cfg := lemonsqueezy.Config{Enabled: true, WebhookSecret: secret, DedupStore: store}

	_, _, err := lemonsqueezy.ProcessWebhookRequest(context.Background(), cfg, nil, makeReq(), func(context.Context, *lemonsqueezy.WebhookEvent) error {
		return errCallback
	})
	if !errors.Is(err, errCallback) || !errors.Is(err, errAbort) {
		t.Fatalf("expected joined callback and abort errors, got %v", err)
	}

	// Advance clock past lease expiry: retry must become processable and succeed.
	store.mu.Lock()
	store.now = store.now.Add(6 * time.Minute)
	store.mu.Unlock()
	ran := false
	code, _, err := lemonsqueezy.ProcessWebhookRequest(context.Background(), cfg, nil, makeReq(), func(context.Context, *lemonsqueezy.WebhookEvent) error {
		ran = true
		return nil
	})
	if err != nil || code != http.StatusOK || !ran {
		t.Fatalf("retry after lease expiry = (%d, %v, ran=%v), want 200 & ran=true", code, err, ran)
	}
}

func TestStandaloneHandlersHonorConfiguredDedupStore(t *testing.T) {
	t.Parallel()

	secret := "ls_whsec_shared_store"
	shared := lemonsqueezy.NewMemoryDedupStore()
	cfg := lemonsqueezy.Config{
		Enabled:       true,
		WebhookSecret: secret,
		DedupStore:    shared,
	}

	var calls atomic.Int32
	cb := func(context.Context, *lemonsqueezy.WebhookEvent) error {
		calls.Add(1)
		return nil
	}

	// Two independent net/http handlers with explicit dedup == nil share cfg.DedupStore.
	h1 := lemonsqueezy.NewWebhookHTTPHandler(cfg, nil, cb)
	h2 := lemonsqueezy.NewWebhookHTTPHandler(cfg, nil, cb)
	body := []byte(`{"meta":{"event_name":"order_created","webhook_id":"wh_shared_1"},"data":{"type":"orders","id":"201","attributes":{"total":1000}}}`)
	sig, _ := lemonsqueezy.SignWebhook(secret, body)
	newReq := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/webhooks/lemonsqueezy", bytes.NewReader(body))
		r.Header.Set("X-Signature", sig)
		return r
	}

	rec1 := httptest.NewRecorder()
	h1.ServeHTTP(rec1, newReq())
	rec2 := httptest.NewRecorder()
	h2.ServeHTTP(rec2, newReq())
	if rec1.Code != http.StatusOK || rec2.Code != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("HTTP handlers: codes=(%d,%d) calls=%d, want (200,200) calls=1", rec1.Code, rec2.Code, calls.Load())
	}

	// Direct ProcessWebhookRequest with nil store also honors cfg.DedupStore.
	code3, payload3, err3 := lemonsqueezy.ProcessWebhookRequest(context.Background(), cfg, nil, newReq(), cb)
	if err3 != nil || code3 != http.StatusOK || payload3["duplicate"] != true || calls.Load() != 1 {
		t.Fatalf("ProcessWebhookRequest: code=%d payload=%+v err=%v calls=%d", code3, payload3, err3, calls.Load())
	}

	// Two Laravel web.Handlers with explicit dedup == nil also share cfg.DedupStore.
	body2 := []byte(`{"meta":{"event_name":"order_created","webhook_id":"wh_shared_2"},"data":{"type":"orders","id":"202","attributes":{"total":2000}}}`)
	sig2, _ := lemonsqueezy.SignWebhook(secret, body2)
	env := config.NewEnv(map[string]string{
		"APP_ENV":        "testing",
		"APP_KEY":        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER": "memory",
		"CACHE_STORE":    "memory",
	})
	app, err := laravel.New(laravel.Options{
		Env:    env,
		Config: config.FromEnv(env),
		Routes: laravel.Routes{
			Bare: func(r *routing.Router, _ *config.Config) {
				r.Post("/hook-a", lemonsqueezy.NewWebhookHandler(cfg, nil, cb))
				r.Post("/hook-b", lemonsqueezy.NewWebhookHandler(cfg, nil, cb))
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	for _, path := range []string{"http://localhost/hook-a", "http://localhost/hook-b"} {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body2))
		req.Header.Set("X-Signature", sig2)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d", path, rec.Code)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("expected total 2 executions across both event IDs, got %d", calls.Load())
	}
}

func TestGetProductVariantsCollectsAllPagesAndResolvesParentAndReportsErrors(t *testing.T) {
	t.Parallel()

	var seenPages []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", lemonsqueezy.JSONAPIMediaType)
		if r.URL.Query().Get("include") != "variants" || r.URL.Query().Get("filter[store_id]") != "10" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		page := r.URL.Query().Get("page[number]")
		seenPages = append(seenPages, page)
		if page == "2" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta": map[string]any{"page": map[string]any{"currentPage": 2, "lastPage": 2}},
				"data": []map[string]any{
					// Product without explicit relationships linkage; variant references product_id=30.
					{"type": "products", "id": "30", "attributes": map[string]any{"name": "Alpha App"}},
				},
				"included": []map[string]any{
					{"type": "variants", "id": "301", "attributes": map[string]any{"product_id": 30, "name": "Starter", "price": 900}},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"meta": map[string]any{"page": map[string]any{"currentPage": 1, "lastPage": 2}},
			"data": []map[string]any{
				{
					"type":       "products",
					"id":         "20",
					"attributes": map[string]any{"name": "Zeta App"},
					"relationships": map[string]any{
						"variants": map[string]any{"data": []map[string]any{{"type": "variants", "id": "201"}}},
					},
				},
			},
			"included": []map[string]any{
				{"type": "variants", "id": "201", "attributes": map[string]any{"product_id": 20, "name": "Pro", "price": 4900}},
			},
		})
	}))
	defer srv.Close()

	client := lemonsqueezy.NewClient(lemonsqueezy.Config{
		Enabled:            true,
		APIKey:             "key",
		APIBaseURLOverride: srv.URL,
		HTTPClient:         srv.Client(),
	})

	variants, err := client.GetProductVariants(context.Background(), "10")
	if err != nil {
		t.Fatalf("GetProductVariants: %v", err)
	}
	if len(variants) != 2 {
		t.Fatalf("len(variants) = %d, want 2 (%+v)", len(variants), variants)
	}
	// Globally sorted: Alpha App (from page 2, resolved via product_id) before Zeta App (from page 1).
	if variants[0].ProductName != "Alpha App" || variants[0].ID != "301" || variants[1].ProductName != "Zeta App" || variants[1].ID != "201" {
		t.Fatalf("unexpected variants: %+v", variants)
	}
	if len(seenPages) != 2 {
		t.Fatalf("expected 2 pages fetched, got %v", seenPages)
	}

	// Malformed included variant must return contextual error identifying the variant ID.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", lemonsqueezy.JSONAPIMediaType)
		_, _ = w.Write([]byte(`{
			"meta":{"page":{"currentPage":1,"lastPage":1}},
			"data":[{"type":"products","id":"20","attributes":{"name":"Supermac"}}],
			"included":[
				{"type":"variants","id":"201","attributes":{"product_id":20,"name":"Good","price":1000}},
				{"type":"variants","id":"bad_999","attributes":{"product_id":20,"name":"Broken","price":"not-an-int"}}
			]
		}`))
	}))
	defer badSrv.Close()

	badClient := lemonsqueezy.NewClient(lemonsqueezy.Config{
		Enabled:            true,
		APIKey:             "key",
		APIBaseURLOverride: badSrv.URL,
		HTTPClient:         badSrv.Client(),
	})
	if _, err := badClient.GetProductVariants(context.Background()); err == nil || !strings.Contains(err.Error(), "bad_999") {
		t.Fatalf("expected contextual error mentioning bad_999, got %v", err)
	}
}

func TestJSONAPIRejectsMissingResponseData(t *testing.T) {
	t.Parallel()

	var respBody string
	var respCode int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", lemonsqueezy.JSONAPIMediaType)
		w.WriteHeader(respCode)
		_, _ = w.Write([]byte(respBody))
	}))
	defer srv.Close()

	client := lemonsqueezy.NewClient(lemonsqueezy.Config{
		Enabled:            true,
		APIKey:             "key",
		StoreID:            "10",
		APIBaseURLOverride: srv.URL,
		HTTPClient:         srv.Client(),
	})

	for _, body := range []string{"", "   \n\t ", "null", "{}", `{"data":null}`} {
		respCode = http.StatusOK
		respBody = body
		if _, err := client.GetStore(context.Background(), "10"); err == nil {
			t.Errorf("GetStore(%q) expected error, got nil", body)
		}
		if _, err := client.ListStores(context.Background(), lemonsqueezy.ListOptions{}); err == nil {
			t.Errorf("ListStores(%q) expected error, got nil", body)
		}
		respCode = http.StatusCreated
		if _, err := client.CreateCheckout(context.Background(), lemonsqueezy.CreateCheckoutRequest{VariantID: "1"}); err == nil {
			t.Errorf("CreateCheckout(%q) expected error, got nil", body)
		}
	}

	// Empty array collection remains valid.
	respCode = http.StatusOK
	respBody = `{"data":[]}`
	res, err := client.ListStores(context.Background(), lemonsqueezy.ListOptions{})
	if err != nil || len(res.Data) != 0 {
		t.Fatalf("ListStores({data:[]}) = (%+v, %v), want empty success", res, err)
	}
}

func TestLicenseAPIRejectsUnexpectedErrorEnvelopes(t *testing.T) {
	t.Parallel()

	var status int
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	client := lemonsqueezy.NewClient(lemonsqueezy.Config{
		APIBaseURLOverride: srv.URL,
		HTTPClient:         srv.Client(),
	})

	// 1. 401 with unrelated JSON returns APIError (not a negative ValidateLicenseResponse).
	status = http.StatusUnauthorized
	body = `{"message":"Unauthenticated."}`
	if _, err := client.ValidateLicense(context.Background(), lemonsqueezy.ValidateLicenseRequest{LicenseKey: "K"}); !lemonsqueezy.IsUnauthorized(err) {
		t.Fatalf("401 err = %v, want IsUnauthorized", err)
	}

	// 2. 400 with unrelated JSON returns APIError.
	status = http.StatusBadRequest
	body = `{"message":"Malformed proxy request"}`
	var apiErr *lemonsqueezy.APIError
	if _, err := client.ActivateLicense(context.Background(), lemonsqueezy.ActivateLicenseRequest{LicenseKey: "K", InstanceName: "Mac"}); !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest {
		t.Fatalf("400 unrelated err = %v, want APIError 400", err)
	}

	// 3. 200 with empty object {} returns decode error.
	status = http.StatusOK
	body = `{}`
	if _, err := client.DeactivateLicense(context.Background(), lemonsqueezy.DeactivateLicenseRequest{LicenseKey: "K", InstanceID: "I"}); err == nil {
		t.Fatal("expected decode error for 200 {}")
	}

	// 4. Documented 404 structured license error still returns typed negative result.
	status = http.StatusNotFound
	body = `{"valid":false,"error":"license_key not found."}`
	val, err := client.ValidateLicense(context.Background(), lemonsqueezy.ValidateLicenseRequest{LicenseKey: "K"})
	if err != nil || val.Valid || !val.IsNotFound() {
		t.Fatalf("404 structured = (%+v, %v), want IsNotFound result", val, err)
	}
}

func TestUpdateSubscriptionPauseSerialization(t *testing.T) {
	t.Parallel()

	var captured []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		captured = append(captured, string(raw))
		w.Header().Set("Content-Type", lemonsqueezy.JSONAPIMediaType)
		_, _ = w.Write([]byte(`{"data":{"type":"subscriptions","id":"701","attributes":{"status":"active"}}}`))
	}))
	defer srv.Close()

	client := lemonsqueezy.NewClient(lemonsqueezy.Config{
		Enabled:            true,
		APIKey:             "k",
		APIBaseURLOverride: srv.URL,
		HTTPClient:         srv.Client(),
	})

	// 1. Unchanged pause omits "pause".
	cFalse := false
	if _, err := client.UpdateSubscription(context.Background(), "701", lemonsqueezy.UpdateSubscriptionRequest{Cancelled: &cFalse}); err != nil {
		t.Fatalf("unchanged pause: %v", err)
	}
	// 2. Pause object sends "pause":{...}.
	if _, err := client.UpdateSubscription(context.Background(), "701", lemonsqueezy.UpdateSubscriptionRequest{Pause: map[string]any{"mode": "void"}}); err != nil {
		t.Fatalf("pause object: %v", err)
	}
	// 3. ClearPause sends explicit "pause":null.
	if _, err := client.UpdateSubscription(context.Background(), "701", lemonsqueezy.UpdateSubscriptionRequest{ClearPause: true}); err != nil {
		t.Fatalf("clear pause: %v", err)
	}

	if strings.Contains(captured[0], `"pause"`) {
		t.Fatalf("unchanged request unexpectedly included pause: %s", captured[0])
	}
	if !strings.Contains(captured[1], `"pause":{"mode":"void"}`) {
		t.Fatalf("pause object request missing pause object: %s", captured[1])
	}
	if !strings.Contains(captured[2], `"pause":null`) {
		t.Fatalf("clear pause request missing explicit pause:null: %s", captured[2])
	}
}

func TestNextPageNumberWithoutMetadata(t *testing.T) {
	t.Parallel()

	cases := []struct {
		next string
		want int
	}{
		{"https://api.lemonsqueezy.com/v1/orders?page[number]=2", 2},
		{"https://api.lemonsqueezy.com/v1/orders?page[number]=3", 3},
		{"https://api.lemonsqueezy.com/v1/orders?page%5Bnumber%5D=17&page%5Bsize%5D=50", 17},
		{"https://api.lemonsqueezy.com/v1/orders?cursor=abc", 0},
		{"https://api.lemonsqueezy.com/v1/orders?page[number]=notanumber", 0},
		{"", 0},
	}
	for _, tc := range cases {
		res := lemonsqueezy.ListResponse[lemonsqueezy.OrderAttributes]{
			Links: lemonsqueezy.Links{Next: tc.next},
		}
		if got := res.NextPageNumber(); got != tc.want {
			t.Errorf("NextPageNumber(%q) = %d, want %d", tc.next, got, tc.want)
		}
	}
}

func TestEventIDDistinguishesUpdatesWithOnlyCreatedAtAndRejectsNullAttributes(t *testing.T) {
	t.Parallel()

	// 1. Two updates sharing identical created_at (and no updated_at) must produce distinct EventIDs.
	updA := []byte(`{"meta":{"event_name":"subscription_updated"},"data":{"type":"subscriptions","id":"77","attributes":{"created_at":"2026-12-01T00:00:00Z","status":"active"}}}`)
	updB := []byte(`{"meta":{"event_name":"subscription_updated"},"data":{"type":"subscriptions","id":"77","attributes":{"created_at":"2026-12-01T00:00:00Z","status":"past_due"}}}`)
	evA, err := lemonsqueezy.ParseWebhookEvent(updA)
	if err != nil {
		t.Fatalf("ParseWebhookEvent A: %v", err)
	}
	evB, err := lemonsqueezy.ParseWebhookEvent(updB)
	if err != nil {
		t.Fatalf("ParseWebhookEvent B: %v", err)
	}
	if evA.EventID() == evB.EventID() {
		t.Fatalf("distinct created_at-only updates collided on EventID %q", evA.EventID())
	}
	evA2, _ := lemonsqueezy.ParseWebhookEvent(updA)
	if evA.EventID() != evA2.EventID() {
		t.Fatalf("EventID not deterministic: %q != %q", evA.EventID(), evA2.EventID())
	}

	// 2. Null, omitted, array, string, and numeric attributes must be rejected for every typed event.
	eventNames := []string{
		"order_created",
		"subscription_updated",
		"subscription_payment_success",
		"license_key_created",
	}
	badAttrs := []string{`null`, `[]`, `"text"`, `123`}
	for _, evName := range eventNames {
		for _, attr := range badAttrs {
			raw := []byte(`{"meta":{"event_name":"` + evName + `"},"data":{"id":"1","attributes":` + attr + `}}`)
			if _, err := lemonsqueezy.ParseWebhookEvent(raw); !errors.Is(err, lemonsqueezy.ErrWebhookInvalidPayload) {
				t.Errorf("ParseWebhookEvent(%s, attrs=%s) err = %v, want ErrWebhookInvalidPayload", evName, attr, err)
			}
		}
		omitted := []byte(`{"meta":{"event_name":"` + evName + `"},"data":{"id":"1"}}`)
		if _, err := lemonsqueezy.ParseWebhookEvent(omitted); !errors.Is(err, lemonsqueezy.ErrWebhookInvalidPayload) {
			t.Errorf("ParseWebhookEvent(%s, omitted attrs) err = %v, want ErrWebhookInvalidPayload", evName, err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }
func (f failingReader) Close() error             { return nil }

func TestHTTPResponseSizeBoundariesAndRateLimitPreservedOnBodyReadFailure(t *testing.T) {
	t.Parallel()

	// 1. Exact size limit succeeds; limit + 1 returns ErrResponseTooLarge for both JSON:API and License API.
	makeExactJSON := func(prefix, suffix string, total int) []byte {
		padLen := total - len(prefix) - len(suffix)
		return append(append([]byte(prefix), bytes.Repeat([]byte(" "), padLen)...), []byte(suffix)...)
	}

	jsonAPIOK := makeExactJSON(`{"data":{"type":"stores","id":"1","attributes":{"name":"S"}}}`, "", 8<<20)
	jsonAPIOver := makeExactJSON(`{"data":{"type":"stores","id":"1","attributes":{"name":"S"}}}`, "", (8<<20)+1)
	licOK := makeExactJSON(`{"valid":true}`, "", 2<<20)
	licOver := makeExactJSON(`{"valid":true}`, "", (2<<20)+1)

	makeRTClient := func(rt http.RoundTripper) *lemonsqueezy.Client {
		return lemonsqueezy.NewClient(lemonsqueezy.Config{
			Enabled:            true,
			APIKey:             "key",
			APIBaseURLOverride: "https://example.test",
			HTTPClient:         &http.Client{Transport: rt},
		})
	}

	cJSONOK := makeRTClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(jsonAPIOK)), Header: http.Header{}}, nil
	}))
	if st, err := cJSONOK.GetStore(context.Background(), "1"); err != nil || st.ID.String() != "1" {
		t.Fatalf("exact 8MiB JSON:API failed: (%+v, %v)", st, err)
	}

	cJSONOver := makeRTClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(jsonAPIOver)), Header: http.Header{}}, nil
	}))
	if _, err := cJSONOver.GetStore(context.Background(), "1"); !errors.Is(err, lemonsqueezy.ErrResponseTooLarge) {
		t.Fatalf("8MiB+1 JSON:API err = %v, want ErrResponseTooLarge", err)
	}

	cLicOK := makeRTClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(licOK)), Header: http.Header{}}, nil
	}))
	if val, err := cLicOK.ValidateLicense(context.Background(), lemonsqueezy.ValidateLicenseRequest{LicenseKey: "K"}); err != nil || !val.Valid {
		t.Fatalf("exact 2MiB License API failed: (%+v, %v)", val, err)
	}

	cLicOver := makeRTClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(licOver)), Header: http.Header{}}, nil
	}))
	if _, err := cLicOver.ValidateLicense(context.Background(), lemonsqueezy.ValidateLicenseRequest{LicenseKey: "K"}); !errors.Is(err, lemonsqueezy.ErrResponseTooLarge) {
		t.Fatalf("2MiB+1 License API err = %v, want ErrResponseTooLarge", err)
	}

	// 2. Rate-limit (429 + Retry-After) preserved when body read fails with io.ErrUnexpectedEOF.
	c429Fail := makeRTClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		h := http.Header{}
		h.Set("Retry-After", "7")
		return &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Header:     h,
			Body:       failingReader{err: io.ErrUnexpectedEOF},
		}, nil
	}))
	_, errJSON := c429Fail.GetStore(context.Background(), "1")
	var apiErr1 *lemonsqueezy.APIError
	if !lemonsqueezy.IsRateLimited(errJSON) || !errors.As(errJSON, &apiErr1) || apiErr1.RetryAfter != 7*time.Second || !errors.Is(errJSON, io.ErrUnexpectedEOF) {
		t.Fatalf("JSON:API 429 body read failure = %v (%+v)", errJSON, apiErr1)
	}

	_, errLic := c429Fail.ValidateLicense(context.Background(), lemonsqueezy.ValidateLicenseRequest{LicenseKey: "K"})
	var apiErr2 *lemonsqueezy.APIError
	if !lemonsqueezy.IsRateLimited(errLic) || !errors.As(errLic, &apiErr2) || apiErr2.RetryAfter != 7*time.Second || !errors.Is(errLic, io.ErrUnexpectedEOF) {
		t.Fatalf("License API 429 body read failure = %v (%+v)", errLic, apiErr2)
	}
}

func TestCollectAllPagesRejectsNilPageAndContinuesPastEmptyIntermediatePage(t *testing.T) {
	t.Parallel()

	// 1. Nil page without error returns error instead of silent truncation.
	if _, err := lemonsqueezy.CollectAllPages(context.Background(), 5, func(_ context.Context, page int) (*lemonsqueezy.ListResponse[lemonsqueezy.OrderAttributes], error) {
		if page == 1 {
			return &lemonsqueezy.ListResponse[lemonsqueezy.OrderAttributes]{
				Meta: lemonsqueezy.ListMeta{Page: lemonsqueezy.PageMeta{CurrentPage: 1, LastPage: 2}},
				Data: []lemonsqueezy.Resource[lemonsqueezy.OrderAttributes]{{ID: "1"}},
			}, nil
		}
		return nil, nil
	}); err == nil {
		t.Fatal("expected error for nil page response")
	}

	// 2. Empty intermediate page that advertises a next page continues to subsequent pages.
	items, err := lemonsqueezy.CollectAllPages(context.Background(), 5, func(_ context.Context, page int) (*lemonsqueezy.ListResponse[lemonsqueezy.OrderAttributes], error) {
		switch page {
		case 1:
			return &lemonsqueezy.ListResponse[lemonsqueezy.OrderAttributes]{
				Meta: lemonsqueezy.ListMeta{Page: lemonsqueezy.PageMeta{CurrentPage: 1, LastPage: 3}},
				Data: []lemonsqueezy.Resource[lemonsqueezy.OrderAttributes]{{ID: "1"}},
			}, nil
		case 2:
			return &lemonsqueezy.ListResponse[lemonsqueezy.OrderAttributes]{
				Meta: lemonsqueezy.ListMeta{Page: lemonsqueezy.PageMeta{CurrentPage: 2, LastPage: 3}},
				Data: []lemonsqueezy.Resource[lemonsqueezy.OrderAttributes]{},
			}, nil
		default:
			return &lemonsqueezy.ListResponse[lemonsqueezy.OrderAttributes]{
				Meta: lemonsqueezy.ListMeta{Page: lemonsqueezy.PageMeta{CurrentPage: 3, LastPage: 3}},
				Data: []lemonsqueezy.Resource[lemonsqueezy.OrderAttributes]{{ID: "3"}},
			}, nil
		}
	})
	if err != nil || len(items) != 2 || items[0].ID != "1" || items[1].ID != "3" {
		t.Fatalf("CollectAllPages empty intermediate = (%+v, %v), want IDs [1, 3]", items, err)
	}
}
