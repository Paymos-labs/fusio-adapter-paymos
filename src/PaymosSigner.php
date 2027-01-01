<?php

declare(strict_types=1);

namespace Paymos\Fusio;

use InvalidArgumentException;

/**
 * Canonical Paymos Merchant API v1 HMAC-SHA256 request signer, RFC 3986 query canonicalizer,
 * and 6-pass percent-decoded path / route / role / environment guard.
 *
 * Wire specification (pinned by 20/20 contract.json vectors):
 * - Canonical string: "{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{canonical_query}\n{body_sha256}"
 * - Empty body => body_sha256 is "" (empty string, NEVER sha256("") = e3b0c442...)
 * - Authorization: "HMAC-SHA256 {api_key}:{base64(hmac_sha256(canonical, api_secret))}"
 * - X-Request-Timestamp: Unix seconds integer string
 * - Query parameters: RFC 3986 rawurlencode BEFORE lexicographical sort of (encodedKey, encodedValue)
 * - Clean widget IDs (WGT_.abc123, WGT_!abc123, order-wgt_123, wgt_123) allowed on external_order_id / external_id;
 *   embedded server credentials (wgt_foo%20sk_live_..., Bearer SECRET99 in cursor) strictly blocked.
 */
final class PaymosSigner
{
    /** @var list<string> */
    private const ALLOWED_METHODS = ['GET', 'POST', 'HEAD', 'OPTIONS'];

    /**
     * Exact route table: regex => [allowed_methods, required_role ('unsigned'|'payment'|'payout'), sandbox_only].
     *
     * @var list<array{pattern: string, methods: list<string>, role: 'unsigned'|'payment'|'payout', sandbox_only: bool}>
     */
    private const ROUTE_TABLE = [
        ['pattern' => '/\A\/v1\/time\z/', 'methods' => ['GET'], 'role' => 'unsigned', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/catalog\z/', 'methods' => ['GET'], 'role' => 'unsigned', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/rates\z/', 'methods' => ['GET'], 'role' => 'payment', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/projects\/[A-Za-z0-9_-]{1,128}\/payment-methods\z/', 'methods' => ['GET'], 'role' => 'payment', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/balances\z/', 'methods' => ['GET'], 'role' => 'payout', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/invoices\z/', 'methods' => ['GET', 'POST'], 'role' => 'payment', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/invoices\/[A-Za-z0-9_-]{1,128}\z/', 'methods' => ['GET'], 'role' => 'payment', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/invoices\/[A-Za-z0-9_-]{1,128}\/cancel\z/', 'methods' => ['POST'], 'role' => 'payment', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/invoices\/[A-Za-z0-9_-]{1,128}\/confirm-payment\z/', 'methods' => ['POST'], 'role' => 'payment', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/withdrawals\z/', 'methods' => ['GET', 'POST'], 'role' => 'payout', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/withdrawals\/options\z/', 'methods' => ['GET'], 'role' => 'payout', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/withdrawals\/estimate\z/', 'methods' => ['POST'], 'role' => 'payout', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/withdrawals\/[A-Za-z0-9_-]{1,128}\z/', 'methods' => ['GET'], 'role' => 'payout', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/withdrawals\/[A-Za-z0-9_-]{1,128}\/cancel\z/', 'methods' => ['POST'], 'role' => 'payout', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/refunds\z/', 'methods' => ['GET', 'POST'], 'role' => 'payment', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/refunds\/[A-Za-z0-9_-]{1,128}\z/', 'methods' => ['GET'], 'role' => 'payment', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/payment-channels\z/', 'methods' => ['GET', 'POST'], 'role' => 'payment', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/payment-channels\/[A-Za-z0-9_-]{1,128}\z/', 'methods' => ['GET'], 'role' => 'payment', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/payment-channels\/[A-Za-z0-9_-]{1,128}\/(?:block|unblock)\z/', 'methods' => ['POST'], 'role' => 'payment', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/payment-channel-deposits\z/', 'methods' => ['GET'], 'role' => 'payment', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/payment-channel-deposits\/[A-Za-z0-9_-]{1,128}\z/', 'methods' => ['GET'], 'role' => 'payment', 'sandbox_only' => false],
        ['pattern' => '/\A\/v1\/sandbox\/invoices\/[A-Za-z0-9_-]{1,128}\/simulate-payment\z/', 'methods' => ['POST'], 'role' => 'payment', 'sandbox_only' => true],
        ['pattern' => '/\A\/v1\/sandbox\/withdrawals\/[A-Za-z0-9_-]{1,128}\/simulate-completion\z/', 'methods' => ['POST'], 'role' => 'payout', 'sandbox_only' => true],
        ['pattern' => '/\A\/v1\/sandbox\/refunds\/[A-Za-z0-9_-]{1,128}\/simulate\z/', 'methods' => ['POST'], 'role' => 'payment', 'sandbox_only' => true],
        ['pattern' => '/\A\/v1\/sandbox\/payment-channels\/[A-Za-z0-9_-]{1,128}\/simulate-deposit\z/', 'methods' => ['POST'], 'role' => 'payment', 'sandbox_only' => true],
    ];

    /**
     * Validate request path against 6-pass percent-decoded traversal, control chars,
     * query/fragment smuggling, and closed Paymos Merchant API v1 route allowlist.
     *
     * @return array{role: 'unsigned'|'payment'|'payout', sandbox_only: bool}
     * @throws InvalidArgumentException
     */
    public static function validateRoute(string $method, string $path): array
    {
        $upperMethod = strtoupper(trim($method));
        if (!in_array($upperMethod, self::ALLOWED_METHODS, true)) {
            throw new InvalidArgumentException("Unsupported Paymos HTTP method: {$upperMethod}.");
        }
        if (
            $path === ''
            || strlen($path) > 512
            || !str_starts_with($path, '/v1/')
            || str_contains($path, '?')
            || str_contains($path, '#')
            || str_contains($path, '\\')
            || str_contains($path, '//')
            || PaymosRedactor::containsWhitespaceOrControl($path)
            || preg_match('/\A[\x21-\x7E]+\z/', $path) !== 1
        ) {
            throw new InvalidArgumentException('Request path must be a canonical /v1/... Merchant API path.');
        }

        // 6-pass percent-decoded path traversal / smuggling check
        $probe = $path;
        for ($pass = 0; $pass < 6; $pass++) {
            if (
                str_contains($probe, '..')
                || str_contains($probe, '\\')
                || str_contains($probe, '?')
                || str_contains($probe, '#')
                || str_contains($probe, "\0")
                || PaymosRedactor::containsControlChar($probe)
            ) {
                throw new InvalidArgumentException('Request path failed traversal/control-character guard.');
            }
            $next = rawurldecode($probe);
            if ($next === $probe) {
                break;
            }
            $probe = $next;
        }
        if (str_contains($probe, '..') || str_contains($probe, '\\') || PaymosRedactor::containsControlChar($probe)) {
            throw new InvalidArgumentException('Request path failed multi-pass decode guard.');
        }
        if (PaymosRedactor::containsAnchoredSecretPrefix($path) || PaymosRedactor::redactSecrets($path) !== $path) {
            throw new InvalidArgumentException('Request path must not contain credentials or secrets.');
        }

        foreach (self::ROUTE_TABLE as $route) {
            if (preg_match($route['pattern'], $path) === 1) {
                if (!in_array($upperMethod, $route['methods'], true)) {
                    throw new InvalidArgumentException("HTTP method {$upperMethod} is not allowed for path {$path}.");
                }

                return [
                    'role'         => $route['role'],
                    'sandbox_only' => $route['sandbox_only'],
                ];
            }
        }

        throw new InvalidArgumentException("Unrecognized Paymos Merchant API v1 path: {$path}.");
    }

    /**
     * Canonicalize query parameters using RFC 3986 percent-encoding BEFORE lexicographical sort
     * of encoded keys and encoded repeated values. Returns "" when empty or "?k=v&..." when non-empty.
     *
     * Accepts associative map `array<string, string|int|bool|list<string|int|bool>|null>` or
     * list of `[key, value]` pairs.
     *
     * @param array<int|string, mixed> $params
     * @throws InvalidArgumentException
     */
    public static function buildCanonicalQuery(array $params): string
    {
        if ($params === []) {
            return '';
        }

        /** @var list<array{0: string, 1: string}> $encodedPairs */
        $encodedPairs = [];

        if (array_is_list($params)) {
            foreach ($params as $pair) {
                if (!is_array($pair) || count($pair) !== 2 || !is_string($pair[0])) {
                    throw new InvalidArgumentException('Query pair entries must be [string $key, scalar $value].');
                }
                self::appendEncodedQueryValue($encodedPairs, $pair[0], $pair[1]);
            }
        } else {
            foreach ($params as $key => $val) {
                if (!is_string($key)) {
                    throw new InvalidArgumentException('Query parameter keys must be strings.');
                }
                if ($val === null) {
                    continue;
                }
                if (is_array($val)) {
                    foreach ($val as $item) {
                        if ($item !== null) {
                            self::appendEncodedQueryValue($encodedPairs, $key, $item);
                        }
                    }
                } else {
                    self::appendEncodedQueryValue($encodedPairs, $key, $val);
                }
            }
        }

        if ($encodedPairs === []) {
            return '';
        }

        // Lexicographical binary sort on RFC 3986 encoded key, then encoded value
        usort(
            $encodedPairs,
            static function (array $a, array $b): int {
                $cmp = strcmp($a[0], $b[0]);

                return $cmp !== 0 ? $cmp : strcmp($a[1], $b[1]);
            },
        );

        $parts = [];
        foreach ($encodedPairs as [$ek, $ev]) {
            $parts[] = $ek . '=' . $ev;
        }

        return '?' . implode('&', $parts);
    }

    /**
     * @param list<array{0: string, 1: string}> $encodedPairs
     * @throws InvalidArgumentException
     */
    private static function appendEncodedQueryValue(array &$encodedPairs, string $key, mixed $value): void
    {
        if ($key === '' || strlen($key) > 64 || preg_match('/\A[A-Za-z0-9_.-]+\z/', $key) !== 1) {
            throw new InvalidArgumentException("Invalid query parameter key: {$key}.");
        }
        if (is_bool($value)) {
            $strVal = $value ? 'true' : 'false';
        } elseif (is_int($value)) {
            $strVal = (string) $value;
        } elseif (is_string($value)) {
            $strVal = $value;
        } else {
            throw new InvalidArgumentException("Query parameter '{$key}' value must be string, int, or bool.");
        }

        if (
            strlen($strVal) > 1024
            || PaymosRedactor::containsControlChar($strVal)
            || PaymosRedactor::containsAnchoredSecretPrefix($strVal)
            || PaymosRedactor::redactSecrets($strVal) !== $strVal
        ) {
            throw new InvalidArgumentException("Query parameter '{$key}' contains disallowed controls or secrets.");
        }

        // Also check percent-decoded value for smuggled credentials (e.g. wgt_foo%20sk_live_SECRET99)
        $decodedProbe = $strVal;
        for ($pass = 0; $pass < 6; $pass++) {
            $next = rawurldecode($decodedProbe);
            if ($next === $decodedProbe) {
                break;
            }
            $decodedProbe = $next;
            if (
                PaymosRedactor::containsControlChar($decodedProbe)
                || PaymosRedactor::containsAnchoredSecretPrefix($decodedProbe)
                || PaymosRedactor::redactSecrets($decodedProbe) !== $decodedProbe
            ) {
                throw new InvalidArgumentException("Query parameter '{$key}' contains encoded credentials or controls.");
            }
        }

        $encodedPairs[] = [rawurlencode($key), rawurlencode($strVal)];
    }

    /**
     * Compute Paymos Merchant API v1 canonical body hash:
     * lowercase hex SHA-256 of exact body bytes, or "" when $body is empty.
     */
    public static function hashBody(string $body): string
    {
        if ($body === '') {
            return '';
        }

        return hash('sha256', $body);
    }

    /**
     * Build the exact 5-line Paymos canonical string to sign.
     */
    public static function canonicalString(
        string $timestamp,
        string $method,
        string $path,
        string $canonicalQuery,
        string $body
    ): string {
        $bodyHash = self::hashBody($body);

        return implode("\n", [
            $timestamp,
            strtoupper($method),
            $path,
            $canonicalQuery,
            $bodyHash,
        ]);
    }

    /**
     * Sign a Paymos Merchant API v1 request and return canonical auth headers & signature metadata.
     *
     * @return array{
     *     timestamp: string,
     *     canonical: string,
     *     body_sha256: string,
     *     signature: string,
     *     authorization: string,
     *     headers: array<string, string>
     * }
     * @throws InvalidArgumentException
     */
    public static function signRequest(
        string $apiKey,
        string $apiSecret,
        string $method,
        string $path,
        string $canonicalQuery = '',
        string $body = '',
        ?int $timestamp = null,
        bool $enforceRoutePolicy = true
    ): array {
        $credMeta = PaymosRedactor::validateCredentialPair($apiKey, $apiSecret);

        $upperMethod = strtoupper(trim($method));
        if ($enforceRoutePolicy) {
            $routeMeta = self::validateRoute($upperMethod, $path);
            if ($routeMeta['role'] === 'unsigned') {
                throw new InvalidArgumentException("Route {$path} is an unsigned endpoint and must not carry HMAC credentials.");
            }
            if ($routeMeta['role'] !== $credMeta['role']) {
                throw new InvalidArgumentException(
                    "Route {$path} requires a {$routeMeta['role']} API key, but a {$credMeta['role']} key was supplied."
                );
            }
            if ($routeMeta['sandbox_only'] && $credMeta['environment'] !== 'sandbox') {
                throw new InvalidArgumentException('Sandbox simulator routes require sandbox (pk_test_*/rk_test_*) credentials.');
            }
        }

        if ($canonicalQuery !== '' && !str_starts_with($canonicalQuery, '?')) {
            throw new InvalidArgumentException('canonicalQuery must either be empty "" or start with "?".');
        }

        // Reject active apiSecret embedded anywhere in path or query (raw or multi-pass decoded)
        foreach ([$path, $canonicalQuery] as $urlPart) {
            if ($urlPart === '') {
                continue;
            }
            $probe = $urlPart;
            for ($pass = 0; $pass < 6; $pass++) {
                if (
                    str_contains($probe, $apiSecret)
                    || PaymosRedactor::redactSecrets($probe, [$apiSecret]) !== $probe
                ) {
                    throw new InvalidArgumentException('Request path or query must never embed the active API signing secret.');
                }
                $next = rawurldecode($probe);
                if ($next === $probe) {
                    break;
                }
                $probe = $next;
            }
        }

        $ts = $timestamp ?? time();
        if ($ts < 0 || $ts > PaymosCatalog::MAX_UNIX_TIMESTAMP) {
            throw new InvalidArgumentException('Request timestamp must be a valid non-negative Unix timestamp.');
        }
        $tsStr = (string) $ts;

        $bodyHash = self::hashBody($body);
        $canonical = self::canonicalString($tsStr, $upperMethod, $path, $canonicalQuery, $body);
        $rawHmac = hash_hmac('sha256', $canonical, $apiSecret, true);
        $signature = base64_encode($rawHmac);
        $authorization = PaymosCatalog::AUTHORIZATION_SCHEME_PREFIX . $apiKey . ':' . $signature;

        return [
            'timestamp'     => $tsStr,
            'canonical'     => $canonical,
            'body_sha256'   => $bodyHash,
            'signature'     => $signature,
            'authorization' => $authorization,
            'headers'       => [
                PaymosCatalog::AUTHORIZATION_HEADER     => $authorization,
                PaymosCatalog::REQUEST_TIMESTAMP_HEADER => $tsStr,
            ],
        ];
    }
}
