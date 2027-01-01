# Changelog

All notable changes to `paymos/fusio-adapter-paymos` are documented in this file.

## [Unreleased]

## [1.0.4] - 2027-01-01

- fix(plugins): enforce fail-closed auth, refund/lock guards, and invoice ownership across 23 plugins

## [1.0.3] - 2027-01-01

- fix(fusio-adapter-paymos): require payment auth on GET /v1/rates and parameterize unsigned route error

## [1.0.2] - 2027-01-01

- fix(plugins): sync fusio contract routes, exclude lume CHANGELOG from deno fmt, gate reqnroll NuGet publish

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added

- Official Fusio v6 adapter (`Paymos\Fusio\Adapter` + `resources/container.php`) auto-registering `PaymosConnection`, `CreateInvoiceAction`, `GetInvoiceAction`, and `VerifyWebhookAction`.
- `PaymosConnection` (`Fusio\Engine\ConnectionAbstract` + `PingableInterface`) with dual Payment (`pk_*`) / Payout (`rk_*`) key support, dual webhook secret rotation, and unsigned `GET /v1/time` health checks.
- Complete Paymos Merchant API v1 client covering invoices, payment confirmation, cancellation, payment channels, payment channel deposits with cursor-bound `confirmed_from`, balances, withdrawals (with EVM/TRON Base58Check/TON CRC16/Solana address validation), refunds, and sandbox simulators.
- Fail-closed `PaymosWebhookVerifier` & `VerifyWebhookAction` with `405 -> 413 -> 415 -> 400` framing, `Connection: close`, `<= 1 MiB` bounded reads, constant-time dual-secret HMAC-SHA256, pre-replay `403` environment isolation, `InMemoryReplayStore` (min-heap TTL eviction) and `FileReplayStore` (symlink/inode-hardened), monotonic 9-state invoice reconciliation, and scrubbed `503` + `Retry-After: 5` on callback failures.
- Strictly O(N) `PaymosRedactor` with nested SGR collapsing, re-fused ESC handling, RFC 9110 `AuthHeaderForwardTracker`, and cycle/DAG-safe `redactObject()`.
- Full IPv4/IPv6 SSRF guard with `CURLOPT_RESOLVE` DNS pinning, disabled ambient proxies, and zero redirects.
- 20/20 canonical Paymos contract conformance vectors and full Fusio engine E2E PHPUnit test suite across PHP 8.2, 8.3, and 8.4.
