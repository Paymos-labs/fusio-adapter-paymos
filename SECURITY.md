# Security Policy

## Supported Versions

| Version | PHP Versions | Supported |
| ------- | ------------ | --------- |
| `1.x`   | `8.2`, `8.3`, `8.4` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in `paymos/fusio-adapter-paymos`, please report it privately to `support@paymos.io` instead of opening a public issue. Include reproduction details, affected versions, and impact assessment. We acknowledge reports within 2 business days and coordinate responsible disclosure.

## Hardening Controls

- Never commit API keys, signing secrets, or webhook secrets into source control or Fusio configuration exports.
- Keep `base_url` pointed at `https://api.paymos.io` in production; loopback HTTP mode is disabled by default.
- Always configure a persistent `ReplayStoreInterface` (`FileReplayStore` or a shared transactional store) when handling webhooks across multiple workers.
- Never trust client-supplied redirects; validate Hosted Checkout URLs through `PaymosCatalog::assertCheckoutUrl()`.
