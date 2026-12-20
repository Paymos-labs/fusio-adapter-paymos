# Paymos Adapter for Fusio

Official [Paymos](https://paymos.io) crypto payment gateway adapter for [Fusio API Management](https://www.fusio-project.org) (`paymos/fusio-adapter-paymos`, MIT License).

Expose Paymos Merchant API v1 invoice creation, invoice status lookup, and fail-closed webhook ingestion directly inside your Fusio API gateway with canonical HMAC-SHA256 request signing, DNS-pinned SSRF protection, RFC 9457 Problem Details error handling, and monotonic 9-state invoice reconciliation.

## Requirements

- PHP `>= 8.2` (`ext-curl`, `ext-json`, `ext-mbstring`)
- `fusio/engine` `^6.0`

## Installation

```bash
composer require paymos/fusio-adapter-paymos
```

Register `Paymos\Fusio\Adapter` in your Fusio `resources/container.php` (or adapter registry) so Fusio loads `Paymos\Fusio\Connection\PaymosConnection` and all Paymos actions automatically.

## Included Fusio Components

### Connection: `Paymos\Fusio\Connection\PaymosConnection`

Configures an authenticated `Paymos\Fusio\PaymosClient` instance backed by Paymos Merchant API v1 (`https://api.paymos.io`):

- `api_key` — Payment API key (`pk_live_*` or `pk_test_*`)
- `payout_api_key` — Optional Payout API key (`rk_live_*` or `rk_test_*`) for `/v1/balances` and `/v1/withdrawals`
- `api_secret` — Signing secret (`sk_live_*` or `sk_test_*`) matching the key environment
- `payout_api_secret` — Optional separate payout signing secret (defaults to `api_secret`)
- `project_id` — Optional default Paymos project identifier (`prj_*`)
- `webhook_secret` / `previous_webhook_secret` — Primary and rotation webhook signing secrets for dual-secret verification
- `base_url` — Defaults to `https://api.paymos.io`
- `timeout_seconds` — Request wall-clock timeout in seconds (default `15`)

Implements `Fusio\Engine\Connection\PingableInterface` via unsigned `GET /v1/time`.

### Actions

1. **`Paymos\Fusio\Action\CreateInvoiceAction`** — Validates closed-schema invoice inputs (`project_id`, `amount`, `currency`, `external_order_id`, optional `network`, `customer_fee_percent`, `client_id`, `products`) and calls `POST /v1/invoices`, returning scrubbed JSON or RFC 9457 `application/problem+json; charset=utf-8` on errors.
2. **`Paymos\Fusio\Action\GetInvoiceAction`** — Retrieves and normalizes an invoice via `GET /v1/invoices/{id}` with fail-closed Hosted Checkout URL verification (`checkout.paymos.io` / `pay.paymos.io` bound to `invoice_id`) and coupled `(network, chain_id)` validation.
3. **`Paymos\Fusio\Action\VerifyWebhookAction`** — Verifies incoming `POST` Paymos webhooks with strict HTTP framing (`405 -> 413 -> 415 -> 400`, `Connection: close`, `<= 1 MiB` bounded body), dual-secret constant-time `X-Webhook-Signature` HMAC-SHA256 verification, `403` live/sandbox environment mismatch check before replay persistence, two-stage replay protection (`InMemoryReplayStore` or symlink/inode-hardened `FileReplayStore`), monotonic 9-state invoice reconciliation, and scrubbed `503` + `Retry-After: 5` on downstream handler errors.

## Direct Client Usage

```php
<?php

declare(strict_types=1);

use Paymos\Fusio\PaymosClient;
use Paymos\Fusio\PaymosConfig;

$config = new PaymosConfig(
    apiKey: getenv('PAYMOS_API_KEY') ?: '<your-payment-api-key>',
    apiSecret: getenv('PAYMOS_API_SECRET') ?: '<your-api-secret>',
    payoutApiKey: getenv('PAYMOS_PAYOUT_API_KEY') ?: null,
    webhookSecret: getenv('PAYMOS_WEBHOOK_SECRET') ?: null,
    projectId: getenv('PAYMOS_PROJECT_ID') ?: null,
);

$client = new PaymosClient($config);

// Unsigned health check
$serverTime = $client->getTime();

// Create a Hosted Checkout invoice (fiat order currency — omit network)
$invoice = $client->createInvoice([
    'project_id'        => 'prj_demo',
    'amount'            => '49.99',
    'currency'          => 'USD',
    'external_order_id' => 'order-10042',
]);
```

## Supported Currencies & Networks

- **Stablecoins (2 decimal places):** `USDT`, `USDC`, `USD1`, `DAI`
- **Gold-backed asset (6 decimal places, `ERC20` only):** `XAUT`
- **Fiat order currencies:** 45 ISO 4217 currencies (`0`, `2`, or `3` decimal places; `network` must be omitted for fiat-denominated invoices)
- **Deposit networks (13):** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX`, `PLASMA`, `TON`, `SOL`, `NEAR`, `SUI`
- **Withdrawal & Payment Channel networks (11):** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX`, `PLASMA`, `TON`, `SOL` (`NEAR` and `SUI` are deposit-only)

See the [Paymos Documentation](https://paymos.io/docs/overview), [Supported Currencies](https://paymos.io/docs/supported-currencies), [Webhooks Guide](https://paymos.io/docs/webhooks), [Error Codes](https://paymos.io/docs/errors/codes), and [Pricing](https://paymos.io/pricing).

## Security Guarantees

- **Canonical HMAC-SHA256 Signing:** `METHOD\nPATH\nQUERY\nTIMESTAMP\nSHA256_HEX` using RFC 3986 percent-encoding before lexicographical query sorting and empty string `""` for empty request bodies.
- **SSRF & DNS Pinning:** Allowlist-first IPv6 (`2000::/3` minus all 9 special-purpose subranges), full non-public IPv4 CIDR denylist, zone-ID and bracketed-IPv4 rejection, `CURLOPT_RESOLVE` DNS pinning, ignored ambient proxies (`CURLOPT_PROXY => ''`), zero redirects, and `<= 1 MiB` response cap.
- **Linear-Time O(N) Secret Redaction:** Strips ANSI/VT500/C1 control sequences (including arbitrarily nested SGR and re-fused ESC sequences), scrubs Paymos credentials, RFC 9110 `Authorization`/`Proxy-Authorization` headers, and webhook signatures without quadratic backtracking.
- **RFC 9457 Error Responses:** Every error returns `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, never exposing raw exception messages or secrets.

## License

MIT — see [LICENSE](LICENSE).
