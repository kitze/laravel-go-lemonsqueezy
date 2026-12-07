# laravel-go-lemonsqueezy

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-lemonsqueezy.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-lemonsqueezy)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

LemonSqueezy v1 JSON:API client, public License API adapter (`activate`, `validate`, `deactivate`), constant-time `X-Signature` HMAC-SHA256 webhook verifier with typed event parsing, and Laravel for Go integration.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-lemonsqueezy
```

## Key Features

- **LemonSqueezy REST API v1 client (`Client`):** Stores, products, variants (`GetProductVariants` with `?include=variants`), orders, subscriptions, checkouts, customers, and license keys with `Accept: application/vnd.api+json`, Bearer auth, `WithAPIKey(...)` multi-tenant key overrides, and generic `CollectAllPages` JSON:API pagination.
- **Public License API adapter:** Typed `ActivateLicense`, `ValidateLicense`, and `DeactivateLicense` calls supporting both JSON (`application/json`) and form-encoded (`application/x-www-form-urlencoded`) bodies, structured 4xx license error fields (`IsNotFound`, `IsActivationLimitReached`), and flexible string/number ID decoding (`FlexID`).
- **HMAC-SHA256 webhook verification & typed event parsing:** Constant-time `X-Signature` digest checks (`VerifyWebhookSignature`, `SignWebhook`), typed decoding for `order_created`, `order_refunded`, `subscription_*`, `subscription_payment_*`, `license_key_*`, `meta.custom_data`, and atomic delivery deduplication (`DedupStore`).
- **Laravel for Go & `net/http` integration:** `lemonsqueezy.New(...)`, `Register(app *laravel.Registrar)`, `From(ctx)`, `ClientFrom(ctx)`, plus `web.Handler` and `http.Handler` webhook builders.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"context"

	"github.com/kitze/laravel-go-lemonsqueezy"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			lemonsqueezy.New(func(cfg *lemonsqueezy.Config) {
				cfg.OnWebhook = func(ctx context.Context, ev *lemonsqueezy.WebhookEvent) error {
					switch ev.EventName() {
					case "order_created":
						_ = ev.Order.Total
						_ = ev.CustomDataString("user_id")
					case "subscription_cancelled":
						_ = ev.Subscription.EndsAt
					}
					return nil
				}
			}),
		},
	}
}

// Retrieve inside any handler:
// client := lemonsqueezy.ClientFrom(r.Context())
```

### License Activation & Validation

```go
client := lemonsqueezy.NewClient(lemonsqueezy.Config{})

act, err := client.ActivateLicense(ctx, lemonsqueezy.ActivateLicenseRequest{
	LicenseKey:   "38B1460A-510D-4002-A1A1-5E1F52D5D9B4",
	InstanceName: "MacBook Pro",
})
if err == nil && act.Activated {
	val, _ := client.ValidateLicense(ctx, lemonsqueezy.ValidateLicenseRequest{
		LicenseKey: "38B1460A-510D-4002-A1A1-5E1F52D5D9B4",
		InstanceID: act.Instance.ID,
	})
	_ = val.Valid
}
```

### Standalone Webhook Verification

```go
if err := lemonsqueezy.VerifyWebhookSignature(secret, r.Header.Get("X-Signature"), rawBody); err == nil {
	event, err := lemonsqueezy.ParseWebhookEvent(rawBody)
	_, _ = event, err
}
```

## API Overview

| Area | Key Types & Functions |
| --- | --- |
| Package & DI | `New`, `Package.Register`, `From`, `ClientFrom`, `Package.WebhookHandler`, `Package.WebhookHTTPHandler` |
| REST API v1 | `NewClient`, `WithAPIKey`, `ListStores`, `GetStore`, `ValidateCredentials`, `ListProducts`, `GetProduct`, `GetProductVariants`, `ListVariants`, `GetVariant`, `ListOrders`, `GetOrder`, `ListSubscriptions`, `GetSubscription`, `UpdateSubscription`, `CancelSubscription`, `ListCheckouts`, `GetCheckout`, `CreateCheckout`, `ListCustomers`, `GetCustomer`, `CreateCustomer`, `ListLicenseKeys`, `GetLicenseKey`, `CollectAllPages` |
| License API | `ActivateLicense`, `ValidateLicense`, `DeactivateLicense`, `ActivateLicenseResponse`, `ValidateLicenseResponse`, `DeactivateLicenseResponse` |
| Webhooks | `SignWebhook`, `VerifyWebhookSignature`, `VerifySignature`, `ParseWebhookEvent`, `WebhookEvent`, `NewWebhookHandler`, `NewWebhookHTTPHandler`, `ProcessWebhookRequest`, `MemoryDedupStore` |

## Verification

```bash
go vet ./...
go test -count=1 -race ./...
```

## License

MIT — see [LICENSE](LICENSE).
