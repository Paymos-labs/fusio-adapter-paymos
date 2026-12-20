<?php

declare(strict_types=1);

namespace Paymos\Fusio;

use InvalidArgumentException;

/**
 * Immutable, fail-closed Paymos adapter configuration supporting Payment (pk_*) keys,
 * optional Payout (rk_*) keys, dual-secret webhook rotation, strict environment parity,
 * and origin-locked base URL validation.
 */
final class PaymosConfig
{
    public readonly string $apiKey;
    public readonly string $apiSecret;

    /** @var 'payment'|'payout' */
    public readonly string $keyRole;

    /** @var 'live'|'sandbox' */
    public readonly string $environment;

    public readonly ?string $payoutApiKey;
    public readonly ?string $payoutApiSecret;
    public readonly ?string $projectId;
    public readonly ?string $webhookSecret;
    public readonly ?string $previousWebhookSecret;
    public readonly string $baseUrl;
    public readonly bool $allowLoopbackHttp;
    public readonly int $timeoutSeconds;
    public readonly int $maxRetries;
    public readonly int $baseRetryDelayMs;
    public readonly int $webhookToleranceSeconds;
    public readonly string $userAgent;

    /**
     * @throws InvalidArgumentException
     */
    public function __construct(
        string $apiKey,
        string $apiSecret,
        ?string $payoutApiKey = null,
        ?string $payoutApiSecret = null,
        ?string $projectId = null,
        ?string $webhookSecret = null,
        ?string $previousWebhookSecret = null,
        string $baseUrl = PaymosCatalog::API_BASE_URL,
        bool $allowLoopbackHttp = false,
        int $timeoutSeconds = PaymosCatalog::DEFAULT_TIMEOUT_SECONDS,
        int $maxRetries = PaymosCatalog::DEFAULT_MAX_RETRIES,
        int $baseRetryDelayMs = PaymosCatalog::DEFAULT_BASE_RETRY_DELAY_MS,
        int $webhookToleranceSeconds = PaymosCatalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        ?string $userAgent = null
    ) {
        $primaryMeta = PaymosRedactor::validateCredentialPair($apiKey, $apiSecret);
        $this->apiKey = $apiKey;
        $this->apiSecret = $apiSecret;
        $this->keyRole = $primaryMeta['role'];
        $this->environment = $primaryMeta['environment'];

        $cleanPayoutKey = ($payoutApiKey !== null && $payoutApiKey !== '') ? $payoutApiKey : null;
        $cleanPayoutSecret = ($payoutApiSecret !== null && $payoutApiSecret !== '') ? $payoutApiSecret : null;
        if ($cleanPayoutKey !== null) {
            $effectivePayoutSecret = $cleanPayoutSecret ?? $apiSecret;
            $payoutMeta = PaymosRedactor::validateCredentialPair($cleanPayoutKey, $effectivePayoutSecret);
            if ($payoutMeta['role'] !== 'payout') {
                throw new InvalidArgumentException('payoutApiKey must be a Paymos Payout key (rk_live_* or rk_test_*).');
            }
            if ($payoutMeta['environment'] !== $this->environment) {
                throw new InvalidArgumentException(
                    'payoutApiKey environment must match primary apiKey environment (cannot mix live and sandbox).'
                );
            }
            $this->payoutApiKey = $cleanPayoutKey;
            $this->payoutApiSecret = $effectivePayoutSecret;
        } else {
            if ($cleanPayoutSecret !== null) {
                throw new InvalidArgumentException('payoutApiSecret requires payoutApiKey to be configured.');
            }
            $this->payoutApiKey = null;
            $this->payoutApiSecret = null;
        }

        if ($projectId !== null && $projectId !== '') {
            $this->projectId = PaymosCatalog::validateProjectId($projectId);
        } else {
            $this->projectId = null;
        }

        if ($webhookSecret !== null && $webhookSecret !== '') {
            $this->webhookSecret = PaymosRedactor::validateWebhookSecret($webhookSecret);
        } else {
            $this->webhookSecret = null;
        }

        if ($previousWebhookSecret !== null && $previousWebhookSecret !== '') {
            if ($this->webhookSecret === null) {
                throw new InvalidArgumentException('previousWebhookSecret requires primary webhookSecret to be configured.');
            }
            $this->previousWebhookSecret = PaymosRedactor::validateWebhookSecret($previousWebhookSecret);
        } else {
            $this->previousWebhookSecret = null;
        }

        $this->allowLoopbackHttp = $allowLoopbackHttp;
        $this->baseUrl = self::validateBaseUrl($baseUrl, $allowLoopbackHttp);

        if ($timeoutSeconds < PaymosCatalog::MIN_TIMEOUT_SECONDS || $timeoutSeconds > PaymosCatalog::MAX_TIMEOUT_SECONDS) {
            throw new InvalidArgumentException(
                sprintf(
                    'timeoutSeconds must be between %d and %d.',
                    PaymosCatalog::MIN_TIMEOUT_SECONDS,
                    PaymosCatalog::MAX_TIMEOUT_SECONDS,
                )
            );
        }
        $this->timeoutSeconds = $timeoutSeconds;

        if ($maxRetries < 0 || $maxRetries > PaymosCatalog::MAX_RETRIES_LIMIT) {
            throw new InvalidArgumentException(
                sprintf('maxRetries must be between 0 and %d.', PaymosCatalog::MAX_RETRIES_LIMIT)
            );
        }
        $this->maxRetries = $maxRetries;

        if ($baseRetryDelayMs < 0 || $baseRetryDelayMs > 30000) {
            throw new InvalidArgumentException('baseRetryDelayMs must be between 0 and 30000.');
        }
        $this->baseRetryDelayMs = $baseRetryDelayMs;

        if (
            $webhookToleranceSeconds < PaymosCatalog::MIN_WEBHOOK_TOLERANCE_SECONDS
            || $webhookToleranceSeconds > PaymosCatalog::MAX_WEBHOOK_TOLERANCE_SECONDS
        ) {
            throw new InvalidArgumentException(
                sprintf(
                    'webhookToleranceSeconds must be between %d and %d.',
                    PaymosCatalog::MIN_WEBHOOK_TOLERANCE_SECONDS,
                    PaymosCatalog::MAX_WEBHOOK_TOLERANCE_SECONDS,
                )
            );
        }
        $this->webhookToleranceSeconds = $webhookToleranceSeconds;

        if ($userAgent !== null && $userAgent !== '') {
            if (
                strlen($userAgent) > 256
                || PaymosRedactor::containsControlChar($userAgent)
                || PaymosRedactor::containsAnchoredSecretPrefix($userAgent)
                || PaymosRedactor::redactSecrets($userAgent) !== $userAgent
            ) {
                throw new InvalidArgumentException('Invalid userAgent string.');
            }
            $this->userAgent = $userAgent;
        } else {
            $this->userAgent = PaymosCatalog::userAgent();
        }
    }

    public function isSandbox(): bool
    {
        return $this->environment === 'sandbox';
    }

    public function isLive(): bool
    {
        return $this->environment === 'live';
    }

    /**
     * Resolve the credential pair for a required Paymos API key role ('payment' | 'payout').
     *
     * @param 'payment'|'payout' $requiredRole
     * @return array{api_key: string, api_secret: string}
     * @throws InvalidArgumentException
     */
    public function credentialsForRole(string $requiredRole): array
    {
        if ($requiredRole === 'payment') {
            if ($this->keyRole === 'payment') {
                return ['api_key' => $this->apiKey, 'api_secret' => $this->apiSecret];
            }
            throw new InvalidArgumentException(
                'This endpoint requires a Payment API key (pk_live_* or pk_test_*), not a Payout key.'
            );
        }

        if ($requiredRole === 'payout') {
            if ($this->payoutApiKey !== null && $this->payoutApiSecret !== null) {
                return ['api_key' => $this->payoutApiKey, 'api_secret' => $this->payoutApiSecret];
            }
            if ($this->keyRole === 'payout') {
                return ['api_key' => $this->apiKey, 'api_secret' => $this->apiSecret];
            }
            throw new InvalidArgumentException(
                'This endpoint requires a Payout API key (rk_live_* or rk_test_*). Configure payout_api_key.'
            );
        }

        throw new InvalidArgumentException('Unsupported API key role.');
    }

    /**
     * Return all configured raw secrets for redaction scrubbing.
     *
     * @return list<string>
     */
    public function secretValues(): array
    {
        $secrets = [$this->apiSecret];
        if ($this->payoutApiSecret !== null && $this->payoutApiSecret !== $this->apiSecret) {
            $secrets[] = $this->payoutApiSecret;
        }
        if ($this->webhookSecret !== null) {
            $secrets[] = $this->webhookSecret;
        }
        if ($this->previousWebhookSecret !== null) {
            $secrets[] = $this->previousWebhookSecret;
        }

        return $secrets;
    }

    /**
     * Validate Paymos base URL strictly:
     * - Production default: strictly `https://api.paymos.io` (no userinfo, query, fragment, non-empty path, or custom port).
     * - Explicit loopback test mode (`$allowLoopbackHttp = true`): permits `http://127.0.0.1:<port>` or `http://[::1]:<port>`
     *   (or `https://api.paymos.io`) and rejects `%` zone IDs, `[127.0.0.1]`, userinfo, paths, queries, and fragments.
     *
     * @throws InvalidArgumentException
     */
    public static function validateBaseUrl(string $rawUrl, bool $allowLoopbackHttp = false): string
    {
        if (PaymosRedactor::containsControlChar($rawUrl)) {
            throw new InvalidArgumentException('baseUrl must not contain control characters.');
        }
        $trimmed = rtrim(trim($rawUrl), '/');
        if ($trimmed === '' || strlen($trimmed) > PaymosCatalog::MAX_URL_LENGTH) {
            throw new InvalidArgumentException('baseUrl must be a non-empty valid URL.');
        }
        if (
            PaymosRedactor::containsWhitespaceOrControl($trimmed)
            || preg_match('/\A[\x21-\x7E]+\z/', $trimmed) !== 1
            || str_contains($trimmed, '\\')
            || str_contains($trimmed, '%')
        ) {
            throw new InvalidArgumentException('baseUrl contains disallowed characters, whitespace, or zone identifiers.');
        }

        $parsed = parse_url($trimmed);
        if (!is_array($parsed)) {
            throw new InvalidArgumentException('baseUrl could not be parsed.');
        }

        if (
            isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['query'])
            || isset($parsed['fragment'])
        ) {
            throw new InvalidArgumentException('baseUrl must not contain userinfo, query string, or fragment.');
        }

        $path = $parsed['path'] ?? '';
        if ($path !== '' && $path !== '/') {
            throw new InvalidArgumentException('baseUrl must not include a path prefix (use origin only, e.g. https://api.paymos.io).');
        }

        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        $host = strtolower((string) ($parsed['host'] ?? ''));
        $port = $parsed['port'] ?? null;

        if ($scheme === 'https' && $host === 'api.paymos.io') {
            if ($port !== null && $port !== 443) {
                throw new InvalidArgumentException('Production Paymos API baseUrl must use standard HTTPS port 443.');
            }

            return PaymosCatalog::API_BASE_URL;
        }

        if ($allowLoopbackHttp && ($scheme === 'http' || $scheme === 'https')) {
            if (!Http\PaymosSsrfGuard::isCanonicalLoopbackIp($host)) {
                throw new InvalidArgumentException(
                    'Loopback test mode only allows canonical loopback hosts 127.0.0.1 or [::1].'
                );
            }
            if ($port !== null && ($port < 1 || $port > 65535)) {
                throw new InvalidArgumentException('baseUrl port must be between 1 and 65535.');
            }

            return $port !== null ? "{$scheme}://{$host}:{$port}" : "{$scheme}://{$host}";
        }

        throw new InvalidArgumentException(
            'baseUrl must strictly be https://api.paymos.io (single shared Production & Sandbox API host).'
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'apiKey'                  => PaymosRedactor::maskKey($this->apiKey),
            'apiSecret'               => '****',
            'keyRole'                 => $this->keyRole,
            'environment'             => $this->environment,
            'payoutApiKey'            => $this->payoutApiKey !== null ? '****' : null,
            'payoutApiSecret'         => $this->payoutApiSecret !== null ? '****' : null,
            'projectId'               => $this->projectId,
            'webhookSecret'           => $this->webhookSecret !== null ? '****' : null,
            'previousWebhookSecret'   => $this->previousWebhookSecret !== null ? '****' : null,
            'baseUrl'                 => $this->baseUrl,
            'allowLoopbackHttp'       => $this->allowLoopbackHttp,
            'timeoutSeconds'          => $this->timeoutSeconds,
            'maxRetries'              => $this->maxRetries,
            'baseRetryDelayMs'        => $this->baseRetryDelayMs,
            'webhookToleranceSeconds' => $this->webhookToleranceSeconds,
            'userAgent'               => $this->userAgent,
        ];
    }
}
