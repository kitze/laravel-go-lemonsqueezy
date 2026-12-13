package lemonsqueezy

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWebhookRetryAfterWorkerTermination(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	store := NewMemoryDedupStore()
	store.now = func() time.Time { return now }

	secret := "ls_whsec_crash_test"
	body := []byte(`{"meta":{"event_name":"order_created","webhook_id":"wh_crash_1"},"data":{"type":"orders","id":"101","attributes":{"total":4900}}}`)
	sig, err := SignWebhook(secret, body)
	if err != nil {
		t.Fatalf("SignWebhook: %v", err)
	}

	// Simulate worker A acquiring its processing lease and terminating abruptly
	// (never calling Complete or Abort).
	dedupKey := "lemonsqueezy:webhook:wh_crash_1"
	_, status, err := store.Begin(context.Background(), dedupKey, 5*time.Minute)
	if err != nil || status != DedupAcquired {
		t.Fatalf("worker A Begin = (%v, %v), want (DedupAcquired, nil)", status, err)
	}

	// While lease is active, another worker receives ErrWebhookInProgress.
	makeReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/lemonsqueezy", bytes.NewReader(body))
		req.Header.Set("X-Signature", sig)
		return req
	}
	cfg := Config{Enabled: true, WebhookSecret: secret, DedupStore: store}
	if _, _, err := ProcessWebhookRequest(context.Background(), cfg, nil, makeReq(), func(context.Context, *WebhookEvent) error {
		t.Fatal("callback must not run while lease is active")
		return nil
	}); !errors.Is(err, ErrWebhookInProgress) {
		t.Fatalf("during active lease err = %v, want ErrWebhookInProgress", err)
	}

	// Advance clock past lease expiry (5m + 1s). Because completion was NOT written
	// preemptively, worker B must execute the callback instead of seeing duplicate:true.
	now = now.Add(5*time.Minute + time.Second)
	ran := false
	code, payload, err := ProcessWebhookRequest(context.Background(), cfg, nil, makeReq(), func(context.Context, *WebhookEvent) error {
		ran = true
		return nil
	})
	if err != nil || code != http.StatusOK || !ran {
		t.Fatalf("worker B after crash = (%d, %+v, %v, ran=%v), want 200 & ran=true", code, payload, err, ran)
	}
	if dup, _ := payload["duplicate"].(bool); dup {
		t.Fatalf("worker B erroneously saw duplicate=true: %+v", payload)
	}

	// Now that worker B completed, a subsequent delivery IS deduplicated.
	ran2 := false
	code2, payload2, err2 := ProcessWebhookRequest(context.Background(), cfg, nil, makeReq(), func(context.Context, *WebhookEvent) error {
		ran2 = true
		return nil
	})
	if err2 != nil || code2 != http.StatusOK || ran2 || payload2["duplicate"] != true {
		t.Fatalf("post-completion delivery = (%d, %+v, %v, ran=%v), want duplicate=true", code2, payload2, err2, ran2)
	}
}

func TestExpiredWebhookClaimCannotReleaseNewOwner(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	store := NewMemoryDedupStore()
	store.now = func() time.Time { return now }

	key := "lemonsqueezy:webhook:wh_lease_race"
	claimA, statusA, err := store.Begin(context.Background(), key, 5*time.Minute)
	if err != nil || statusA != DedupAcquired {
		t.Fatalf("worker A Begin = (%v, %v)", statusA, err)
	}

	// Expire worker A's lease.
	now = now.Add(6 * time.Minute)
	claimB, statusB, err := store.Begin(context.Background(), key, 5*time.Minute)
	if err != nil || statusB != DedupAcquired || claimB.Token == claimA.Token {
		t.Fatalf("worker B Begin = (%+v, %v, %v)", claimB, statusB, err)
	}

	// Worker A finishes late and tries to Abort or Complete -> must NOT affect worker B!
	if err := store.Abort(context.Background(), claimA); err != nil {
		t.Fatalf("worker A Abort unexpected err: %v", err)
	}
	if err := store.Complete(context.Background(), claimA, 24*time.Hour); !errors.Is(err, ErrDedupClaimLost) {
		t.Fatalf("worker A Complete err = %v, want ErrDedupClaimLost", err)
	}

	// Worker C still sees DedupInProgress because worker B retains its lease.
	if _, statusC, err := store.Begin(context.Background(), key, 5*time.Minute); err != nil || statusC != DedupInProgress {
		t.Fatalf("worker C Begin = (%v, %v), want DedupInProgress", statusC, err)
	}

	// Worker B can complete normally.
	if err := store.Complete(context.Background(), claimB, 24*time.Hour); err != nil {
		t.Fatalf("worker B Complete err = %v", err)
	}
	if _, statusD, err := store.Begin(context.Background(), key, 5*time.Minute); err != nil || statusD != DedupDuplicate {
		t.Fatalf("post-B-complete Begin = (%v, %v), want DedupDuplicate", statusD, err)
	}
}
