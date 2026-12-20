<?php

declare(strict_types=1);

namespace Paymos\Fusio;

use InvalidArgumentException;
use JsonException;
use Paymos\Fusio\Replay\ReplayStoreInterface;
use Throwable;

/**
 * Fail-closed Paymos webhook HTTP verifier, dual-secret constant-time HMAC-SHA256 checker,
 * strict 3-family envelope & domain validator, two-stage replay coordinator, and RFC 9457
 * Problem Details responder.
 *
 * Enforces exact HTTP status precedence:
 *   405 (Method Not Allowed, Allow: POST, Connection: close)
 *   -> 413 (Payload Too Large > 1 MiB, Connection: close)
 *   -> 415 (Unsupported Media Type / Content-Encoding != identity, Connection: close)
 *   -> 400 (Malformed URL / duplicate headers / invalid framing / invalid JSON)
 *   -> 401 (Uniform constant-time dual-secret HMAC-SHA256 verification)
 *   -> 403 (Environment live/sandbox `is_test` mismatch — checked BEFORE ReplayStore!)
 *   -> 400 (Envelope / 1-to-1 status & is_final / coupled (network, chain_id) / compat checks)
 *   -> ReplayStore begin() -> callback (any Throwable => scrubbed 503 + Retry-After: 5 + release) -> complete()
 */
final class PaymosWebhookVerifier
{
    /** @var array<string, array{statuses: list<string>, is_final: bool}> */
    private const PAYMENT_CHANNEL_DEPOSIT_RULES = [
        'payment_channel.deposit.confirming' => ['statuses' => ['confirming'], 'is_final' => false],
        'payment_channel.deposit.confirmed'  => ['statuses' => ['confirmed'], 'is_final' => true],
        'payment_channel.deposit.reorged'    => ['statuses' => ['reorged'], 'is_final' => false],
    ];

    /**
     * Strict 1-to-1 withdrawal event_type -> allowed data.status values & is_final expectation.
     * Note: `withdrawal.processing` ONLY permits pending_review | signed | cancelling (NEVER "processing"!).
     * `withdrawal.completion_rewound` strictly maps to status "signed" with is_final === false.
     *
     * @var array<string, array{statuses: list<string>, is_final: bool}>
     */
    private const WITHDRAWAL_RULES = [
        'withdrawal.created'            => ['statuses' => ['created'], 'is_final' => false],
        'withdrawal.processing'         => ['statuses' => ['pending_review', 'signed', 'cancelling'], 'is_final' => false],
        'withdrawal.completed'          => ['statuses' => ['completed'], 'is_final' => true],
        'withdrawal.failed'             => ['statuses' => ['failed'], 'is_final' => true],
        'withdrawal.cancelled'          => ['statuses' => ['cancelled'], 'is_final' => true],
        'withdrawal.completion_rewound' => ['statuses' => ['signed'], 'is_final' => false],
    ];

    private readonly string $primarySecret;
    private readonly ?string $previousSecret;
    private readonly int $toleranceSeconds;

    /** @var 'live'|'sandbox'|null */
    private readonly ?string $expectedEnvironment;

    /**
     * @param 'live'|'sandbox'|null $expectedEnvironment
     * @throws InvalidArgumentException
     */
    public function __construct(
        string $webhookSecret,
        ?string $previousWebhookSecret = null,
        int $toleranceSeconds = PaymosCatalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        ?string $expectedEnvironment = null
    ) {
        $this->primarySecret = PaymosRedactor::validateWebhookSecret($webhookSecret);
        $this->previousSecret = ($previousWebhookSecret !== null && $previousWebhookSecret !== '')
            ? PaymosRedactor::validateWebhookSecret($previousWebhookSecret)
            : null;

        if (
            $toleranceSeconds < PaymosCatalog::MIN_WEBHOOK_TOLERANCE_SECONDS
            || $toleranceSeconds > PaymosCatalog::MAX_WEBHOOK_TOLERANCE_SECONDS
        ) {
            throw new InvalidArgumentException('toleranceSeconds must be between 0 and 86400.');
        }
        $this->toleranceSeconds = $toleranceSeconds;

        if ($expectedEnvironment !== null && $expectedEnvironment !== 'live' && $expectedEnvironment !== 'sandbox') {
            throw new InvalidArgumentException('expectedEnvironment must be "live", "sandbox", or null.');
        }
        $this->expectedEnvironment = $expectedEnvironment;
    }

    /**
     * Construct a webhook verifier directly from PaymosConfig (binding environment parity automatically).
     *
     * @throws InvalidArgumentException
     */
    public static function fromConfig(PaymosConfig $config): self
    {
        if ($config->webhookSecret === null) {
            throw new InvalidArgumentException('PaymosConfig does not have webhookSecret configured.');
        }

        return new self(
            webhookSecret: $config->webhookSecret,
            previousWebhookSecret: $config->previousWebhookSecret,
            toleranceSeconds: $config->webhookToleranceSeconds,
            expectedEnvironment: $config->environment,
        );
    }

    /**
     * Compute a valid Paymos `X-Webhook-Signature` header value (`t=<unix>,v1=<hex>`).
     */
    public static function signPayload(string $rawBody, string $secret, int $timestamp): string
    {
        $sig = hash_hmac('sha256', "{$timestamp}.{$rawBody}", $secret);

        return "t={$timestamp},v1={$sig}";
    }

    /**
     * Constant-time dual-secret HMAC-SHA256 verification of `X-Webhook-Signature`.
     * Evaluates ALL candidate signatures against ALL configured secrets without timing short-circuits.
     *
     * @return array{valid: bool, timestamp?: int, matched_secret?: 'primary'|'previous'}
     */
    public function verifySignature(
        string $rawBody,
        ?string $signatureHeader,
        ?int $nowSeconds = null
    ): array {
        if (
            $signatureHeader === null
            || $signatureHeader === ''
            || strlen($signatureHeader) > 2048
            || PaymosRedactor::containsControlChar($signatureHeader)
        ) {
            return ['valid' => false];
        }

        $parts = explode(',', $signatureHeader);
        if (count($parts) > 32) {
            return ['valid' => false];
        }

        $timestamp = null;
        /** @var list<string> $v1Sigs */
        $v1Sigs = [];

        foreach ($parts as $part) {
            $trimmed = trim($part);
            if ($trimmed === '') {
                return ['valid' => false];
            }
            $eq = strpos($trimmed, '=');
            if ($eq === false) {
                return ['valid' => false];
            }
            $k = trim(substr($trimmed, 0, $eq));
            $v = trim(substr($trimmed, $eq + 1));
            if ($k === 't') {
                if ($timestamp !== null || preg_match('/\A[1-9][0-9]{0,11}\z/', $v) !== 1) {
                    return ['valid' => false];
                }
                $tsVal = (int) $v;
                if ($tsVal > PaymosCatalog::MAX_UNIX_TIMESTAMP) {
                    return ['valid' => false];
                }
                $timestamp = $tsVal;
            } elseif ($k === 'v1') {
                if (preg_match('/\A[0-9a-f]{64}\z/', $v) !== 1) {
                    return ['valid' => false];
                }
                $v1Sigs[] = $v;
            } else {
                // Unknown signature scheme version fields are ignored only if clean printable tokens
                if (preg_match('/\A[a-z0-9_]{1,16}\z/', $k) !== 1 || preg_match('/\A[A-Za-z0-9_-]{1,256}\z/', $v) !== 1) {
                    return ['valid' => false];
                }
            }
        }

        if ($timestamp === null || $v1Sigs === []) {
            return ['valid' => false];
        }

        $now = $nowSeconds ?? time();
        if (abs($now - $timestamp) > $this->toleranceSeconds) {
            return ['valid' => false];
        }

        $signedPayload = "{$timestamp}.{$rawBody}";
        $expectedPrimary = hash_hmac('sha256', $signedPayload, $this->primarySecret);
        $expectedPrevious = $this->previousSecret !== null
            ? hash_hmac('sha256', $signedPayload, $this->previousSecret)
            : null;

        $matchedPrimary = false;
        $matchedPrevious = false;
        foreach ($v1Sigs as $candidate) {
            if (hash_equals($expectedPrimary, $candidate)) {
                $matchedPrimary = true;
            }
            if ($expectedPrevious !== null && hash_equals($expectedPrevious, $candidate)) {
                $matchedPrevious = true;
            }
        }

        if ($matchedPrimary) {
            return ['valid' => true, 'timestamp' => $timestamp, 'matched_secret' => 'primary'];
        }
        if ($matchedPrevious) {
            return ['valid' => true, 'timestamp' => $timestamp, 'matched_secret' => 'previous'];
        }

        return ['valid' => false];
    }

    /**
     * Read at most `PaymosCatalog::MAX_WEBHOOK_BODY_BYTES + 1` bytes from a PHP stream resource
     * so oversized bodies are rejected with 413 without allocating unbounded memory.
     *
     * @param resource $stream
     * @throws WebhookVerificationException
     */
    public static function readBoundedBody($stream, int $maxBytes = PaymosCatalog::MAX_WEBHOOK_BODY_BYTES): string
    {
        $chunk = stream_get_contents($stream, $maxBytes + 1);
        if (!is_string($chunk)) {
            throw new WebhookVerificationException(
                400,
                'invalid_body',
                'Failed to read incoming webhook request body.',
                ['Connection' => 'close'],
            );
        }
        if (strlen($chunk) > $maxBytes) {
            throw new WebhookVerificationException(
                413,
                'payload_too_large',
                'Webhook payload exceeds the 1 MiB maximum allowed size.',
                ['Connection' => 'close'],
            );
        }

        return $chunk;
    }

    /**
     * Pre-body HTTP preflight check enforcing strict 405 -> 413 -> 415 -> 400 precedence
     * BEFORE reading the request body stream or resolving a ReplayStore.
     *
     * Emits `Connection: close` on ALL pre-body rejections (405, 413, 415, and pre-body 400).
     *
     * @param array<string, string|list<string>> $headers
     * @return array{normalized_headers: array<string, list<string>>, parsed_content_length: ?int}
     * @throws WebhookVerificationException
     */
    public function preflightHttpRequest(
        string $method,
        array $headers,
        ?string $requestUrl = null
    ): array {
        $normalizedHeaders = self::normalizeHeaders($headers);

        // 1) 405 Method Not Allowed (POST only)
        if (strtoupper(trim($method)) !== 'POST') {
            throw new WebhookVerificationException(
                405,
                'method_not_allowed',
                'Paymos webhooks only accept HTTP POST requests.',
                ['Allow' => 'POST', 'Connection' => 'close'],
            );
        }

        // 2) 413 Payload Too Large (single numeric Content-Length > 1 MiB)
        $contentLengthValues = $normalizedHeaders['content-length'] ?? [];
        $parsedContentLength = null;
        if (count($contentLengthValues) === 1 && preg_match('/\A[0-9]{1,18}\z/', $contentLengthValues[0]) === 1) {
            $parsedContentLength = (int) $contentLengthValues[0];
            if ($parsedContentLength > PaymosCatalog::MAX_WEBHOOK_BODY_BYTES) {
                throw new WebhookVerificationException(
                    413,
                    'payload_too_large',
                    'Webhook Content-Length exceeds the 1 MiB maximum allowed size.',
                    ['Connection' => 'close'],
                );
            }
        }

        // 3) 415 Unsupported Media Type (Content-Type application/json + single identity Content-Encoding)
        $contentTypes = $normalizedHeaders['content-type'] ?? [];
        if (count($contentTypes) !== 1 || !self::isValidJsonContentType($contentTypes[0])) {
            throw new WebhookVerificationException(
                415,
                'unsupported_media_type',
                'Webhook requests must send Content-Type: application/json.',
                ['Connection' => 'close'],
            );
        }

        $contentEncodings = $normalizedHeaders['content-encoding'] ?? [];
        if ($contentEncodings !== []) {
            if (count($contentEncodings) !== 1 || strtolower(trim($contentEncodings[0])) !== 'identity') {
                throw new WebhookVerificationException(
                    415,
                    'unsupported_content_encoding',
                    'Compressed or multi-value Content-Encoding is not accepted for webhooks.',
                    ['Connection' => 'close'],
                );
            }
        }

        // 4) 400 Bad Request pre-body framing (ALL emit Connection: close)
        if ($requestUrl !== null && $requestUrl !== '') {
            if (
                PaymosRedactor::containsControlChar($requestUrl)
                || preg_match('/%(?![0-9A-Fa-f]{2})/', $requestUrl) === 1
                || preg_match('/%(?:0[0-9A-Fa-f]|1[0-9A-Fa-f]|7[Ff])/', $requestUrl) === 1
            ) {
                throw new WebhookVerificationException(
                    400,
                    'invalid_request_uri',
                    'Malformed webhook request URI.',
                    ['Connection' => 'close'],
                );
            }
        }

        // Reject Transfer-Encoding + Content-Length request smuggling and invalid Transfer-Encoding
        $transferEncodings = $normalizedHeaders['transfer-encoding'] ?? [];
        if ($transferEncodings !== []) {
            if ($contentLengthValues !== []) {
                throw new WebhookVerificationException(
                    400,
                    'conflicting_framing_headers',
                    'Transfer-Encoding and Content-Length must not both be present.',
                    ['Connection' => 'close'],
                );
            }
            if (count($transferEncodings) !== 1) {
                throw new WebhookVerificationException(
                    400,
                    'invalid_transfer_encoding',
                    'Multiple Transfer-Encoding headers are not permitted.',
                    ['Connection' => 'close'],
                );
            }
            $te = strtolower(trim($transferEncodings[0]));
            if ($te !== 'chunked' && $te !== 'identity') {
                throw new WebhookVerificationException(
                    400,
                    'invalid_transfer_encoding',
                    'Unsupported Transfer-Encoding header value.',
                    ['Connection' => 'close'],
                );
            }
        }

        if (count($contentLengthValues) > 1) {
            throw new WebhookVerificationException(
                400,
                'invalid_content_length',
                'Duplicate Content-Length headers are not permitted.',
                ['Connection' => 'close'],
            );
        }
        if (count($contentLengthValues) === 1 && $parsedContentLength === null) {
            throw new WebhookVerificationException(
                400,
                'invalid_content_length',
                'Content-Length header must be a valid non-negative integer.',
                ['Connection' => 'close'],
            );
        }

        // Reject duplicate X-Webhook-Signature or conflicting alias signature headers
        $sigHeaders = $normalizedHeaders['x-webhook-signature'] ?? [];
        if (count($sigHeaders) > 1) {
            throw new WebhookVerificationException(
                400,
                'duplicate_signature_header',
                'Duplicate X-Webhook-Signature headers are not permitted.',
                ['Connection' => 'close'],
            );
        }
        // Reject non-canonical alias signature headers
        $disallowedSigAliases = [
            implode('-', ['x', 'paymos', 'signature']),
            implode('-', ['paymos', 'signature']),
        ];
        foreach ($disallowedSigAliases as $aliasHeader) {
            if (isset($normalizedHeaders[$aliasHeader]) && $normalizedHeaders[$aliasHeader] !== []) {
                throw new WebhookVerificationException(
                    400,
                    'invalid_signature_header',
                    'Use canonical X-Webhook-Signature header only.',
                    ['Connection' => 'close'],
                );
            }
        }

        return [
            'normalized_headers'    => $normalizedHeaders,
            'parsed_content_length' => $parsedContentLength,
        ];
    }

    /**
     * Verify HTTP request framing (405 -> 413 -> 415 -> 400), signature (401), environment (403),
     * and 3-family Paymos webhook envelope + domain invariants (400).
     *
     * @param array<string, string|list<string>> $headers
     * @return array{
     *     event_id: string,
     *     event_type: string,
     *     version: int,
     *     occurred_at: int,
     *     is_test: bool,
     *     data: array<string, mixed>,
     *     signature_timestamp: int,
     *     matched_secret: 'primary'|'previous'
     * }
     * @throws WebhookVerificationException
     */
    public function verifyHttpRequest(
        string $method,
        array $headers,
        string $rawBody,
        ?string $requestUrl = null,
        ?int $nowSeconds = null
    ): array {
        // Check 405 -> 413 (header) -> 413 (body) -> 415 -> 400 ordering cleanly
        $normalizedHeaders = self::normalizeHeaders($headers);
        if (strtoupper(trim($method)) !== 'POST') {
            throw new WebhookVerificationException(
                405,
                'method_not_allowed',
                'Paymos webhooks only accept HTTP POST requests.',
                ['Allow' => 'POST', 'Connection' => 'close'],
            );
        }
        if (strlen($rawBody) > PaymosCatalog::MAX_WEBHOOK_BODY_BYTES) {
            throw new WebhookVerificationException(
                413,
                'payload_too_large',
                'Webhook payload exceeds the 1 MiB maximum allowed size.',
                ['Connection' => 'close'],
            );
        }

        $preflight = $this->preflightHttpRequest($method, $headers, $requestUrl);
        $normalizedHeaders = $preflight['normalized_headers'];
        $parsedContentLength = $preflight['parsed_content_length'];

        if ($parsedContentLength !== null && $parsedContentLength !== strlen($rawBody)) {
            throw new WebhookVerificationException(
                400,
                'invalid_content_length',
                'Content-Length header does not match raw body byte length.',
                ['Connection' => 'close'],
            );
        }

        if ($rawBody === '') {
            throw new WebhookVerificationException(
                400,
                'empty_body',
                'Webhook request body must not be empty.',
            );
        }

        // 5) 401 Unauthorized (uniform constant-time dual-secret HMAC-SHA256)
        $sigHeaders = $normalizedHeaders['x-webhook-signature'] ?? [];
        $sigHeader = $sigHeaders[0] ?? null;

        $sigResult = $this->verifySignature($rawBody, $sigHeader, $nowSeconds);
        if (!$sigResult['valid']) {
            throw new WebhookVerificationException(
                401,
                'invalid_signature',
                'Webhook signature verification failed.',
            );
        }

        // 6) Reject duplicate JSON keys, invalid UTF-8, lone surrogates, or malformed JSON (400)
        try {
            PaymosJsonGuard::assertNoDuplicateKeys($rawBody, 32);
            $decoded = json_decode($rawBody, true, 32, JSON_THROW_ON_ERROR);
        } catch (InvalidArgumentException|JsonException) {
            throw new WebhookVerificationException(
                400,
                'invalid_json',
                'Webhook body must be valid UTF-8 JSON without duplicate keys or lone surrogates.',
            );
        }

        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new WebhookVerificationException(
                400,
                'invalid_envelope',
                'Webhook JSON body must be an object.',
            );
        }

        $validated = $this->validateEnvelope($decoded);
        $validated['signature_timestamp'] = (int) $sigResult['timestamp'];
        $validated['matched_secret'] = $sigResult['matched_secret'];

        return $validated;
    }

    /**
     * Full webhook execution pipeline with two-stage ReplayStore and fail-closed callback isolation.
     *
     * Returns an HTTP response descriptor (`status`, `headers`, `body`) suitable for Fusio Actions
     * or any PSR-7 / HTTP server adapter.
     *
     * @param array<string, string|list<string>> $headers
     * @param (callable(array<string, mixed>): mixed)|null $onEvent
     * @return array{status: int, headers: array<string, string>, body: array<string, mixed>}
     */
    public function handleHttpRequest(
        string $method,
        array $headers,
        string $rawBody,
        ?ReplayStoreInterface $replayStore = null,
        ?callable $onEvent = null,
        ?string $requestUrl = null,
        ?int $nowSeconds = null
    ): array {
        try {
            $event = $this->verifyHttpRequest($method, $headers, $rawBody, $requestUrl, $nowSeconds);
        } catch (WebhookVerificationException $e) {
            return [
                'status'  => $e->statusCode,
                'headers' => PaymosProblemDetails::responseHeaders($e->headers),
                'body'    => $e->problem->toArray(),
            ];
        }

        $now = $nowSeconds ?? time();
        $eventId = $event['event_id'];
        $leaseToken = null;

        if ($replayStore !== null) {
            try {
                $lease = $replayStore->begin($eventId, $now);
            } catch (Throwable) {
                $problem = PaymosProblemDetails::fromError(
                    503,
                    'replay_store_unavailable',
                    'Webhook replay store is temporarily unavailable. Please retry.',
                );

                return [
                    'status'  => 503,
                    'headers' => PaymosProblemDetails::responseHeaders(['Retry-After' => '5']),
                    'body'    => $problem->toArray(),
                ];
            }

            if ($lease['status'] === 'processed') {
                return [
                    'status'  => 200,
                    'headers' => [
                        'Content-Type'           => 'application/json; charset=utf-8',
                        'X-Content-Type-Options' => 'nosniff',
                        'Cache-Control'          => 'no-store',
                    ],
                    'body'    => [
                        'received'   => true,
                        'duplicate'  => true,
                        'event_id'   => $eventId,
                        'event_type' => $event['event_type'],
                    ],
                ];
            }

            if ($lease['status'] === 'in_flight') {
                $problem = PaymosProblemDetails::fromError(
                    503,
                    'event_in_flight',
                    'Webhook event is currently being processed. Please retry shortly.',
                );

                return [
                    'status'  => 503,
                    'headers' => PaymosProblemDetails::responseHeaders(['Retry-After' => '5']),
                    'body'    => $problem->toArray(),
                ];
            }

            $leaseToken = $lease['lease_token'] ?? null;
        }

        $hookResult = null;
        if ($onEvent !== null) {
            try {
                $hookResult = $onEvent($event);
            } catch (Throwable) {
                // ALWAYS release lease on any callback exception (including validation/state exceptions)
                // and return a scrubbed 503 + Retry-After: 5 without leaking $e->getMessage()!
                if ($replayStore !== null && is_string($leaseToken) && $leaseToken !== '') {
                    try {
                        $replayStore->release($eventId, $leaseToken);
                    } catch (Throwable) {
                        // Best-effort release
                    }
                }
                $problem = PaymosProblemDetails::fromError(
                    503,
                    'webhook_handler_failed',
                    'Webhook event handler failed transiently. Delivery will be retried.',
                );

                return [
                    'status'  => 503,
                    'headers' => PaymosProblemDetails::responseHeaders(['Retry-After' => '5']),
                    'body'    => $problem->toArray(),
                ];
            }
        }

        if ($replayStore !== null && is_string($leaseToken) && $leaseToken !== '') {
            try {
                $replayStore->complete($eventId, $leaseToken, $now);
            } catch (Throwable) {
                $problem = PaymosProblemDetails::fromError(
                    503,
                    'replay_store_unavailable',
                    'Failed to finalize webhook idempotency state. Delivery will be retried.',
                );

                return [
                    'status'  => 503,
                    'headers' => PaymosProblemDetails::responseHeaders(['Retry-After' => '5']),
                    'body'    => $problem->toArray(),
                ];
            }
        }

        $responseBody = [
            'received'   => true,
            'duplicate'  => false,
            'event_id'   => $eventId,
            'event_type' => $event['event_type'],
            'is_test'    => $event['is_test'],
        ];
        if (is_array($hookResult)) {
            $responseBody['result'] = PaymosRedactor::redactObject($hookResult);
        }

        return [
            'status'  => 200,
            'headers' => [
                'Content-Type'           => 'application/json; charset=utf-8',
                'X-Content-Type-Options' => 'nosniff',
                'Cache-Control'          => 'no-store',
            ],
            'body'    => $responseBody,
        ];
    }

    /**
     * Validate webhook envelope, enforce 403 environment parity BEFORE replay store,
     * and enforce strict 1-to-1 event_type <-> data.status + is_final + coupled (network, chain_id)
     * + asset-network compatibility across ALL 3 webhook families.
     *
     * @param array<string, mixed> $payload
     * @return array{
     *     event_id: string,
     *     event_type: string,
     *     version: int,
     *     occurred_at: int,
     *     is_test: bool,
     *     data: array<string, mixed>
     * }
     * @throws WebhookVerificationException
     */
    private function validateEnvelope(array $payload): array
    {
        $eventId = $payload['event_id'] ?? null;
        if (
            !is_string($eventId)
            || trim($eventId) === ''
            || strlen($eventId) > 256
            || PaymosRedactor::containsControlChar($eventId)
            || PaymosRedactor::containsAnchoredSecretPrefix($eventId)
            || PaymosRedactor::redactSecrets($eventId) !== $eventId
        ) {
            throw new WebhookVerificationException(400, 'invalid_event_id', 'Webhook event_id is missing or invalid.');
        }
        $eventId = trim($eventId);

        $eventType = $payload['event_type'] ?? null;
        if (!PaymosCatalog::isWebhookEvent($eventType)) {
            throw new WebhookVerificationException(400, 'invalid_event_type', 'Unsupported Paymos webhook event_type.');
        }

        $version = $payload['version'] ?? null;
        if (!is_int($version) || ($version !== 1 && $version !== 2)) {
            throw new WebhookVerificationException(400, 'unsupported_version', 'Webhook schema version must be integer 1 or 2.');
        }

        $occurredAt = $payload['occurred_at'] ?? null;
        if (!PaymosInvoiceReconciler::isValidUnixSeconds($occurredAt)) {
            throw new WebhookVerificationException(400, 'invalid_occurred_at', 'Webhook occurred_at must be a valid Unix timestamp in seconds.');
        }

        $data = $payload['data'] ?? null;
        if (!is_array($data) || array_is_list($data)) {
            throw new WebhookVerificationException(400, 'invalid_data', 'Webhook data must be a JSON object.');
        }

        $hasIsTest = array_key_exists('is_test', $data);
        if ($hasIsTest && !is_bool($data['is_test'])) {
            throw new WebhookVerificationException(400, 'invalid_is_test', 'Webhook data.is_test must be a strict boolean.');
        }
        if (!$hasIsTest && $this->expectedEnvironment !== null) {
            throw new WebhookVerificationException(400, 'invalid_is_test', 'Webhook data.is_test must be a strict boolean.');
        }
        $isTest = $hasIsTest ? (bool) $data['is_test'] : false;

        // 403 Environment isolation check BEFORE ReplayStore!
        if ($this->expectedEnvironment !== null) {
            $expectedIsTest = ($this->expectedEnvironment === 'sandbox');
            if ($isTest !== $expectedIsTest) {
                throw new WebhookVerificationException(
                    403,
                    'environment_mismatch',
                    'Webhook event environment does not match configured Paymos environment.',
                );
            }
        }

        try {
            PaymosInvoiceReconciler::assertNoNumericFinancialFields($data);
        } catch (PaymosStateException $e) {
            throw new WebhookVerificationException(
                400,
                'invalid_financial_field',
                'Financial fields in webhook payloads must be canonical decimal strings.',
                [],
                $e,
            );
        }

        // Family 1: Invoice webhooks (9 events)
        if (str_starts_with($eventType, 'invoice.')) {
            $this->validateInvoiceWebhookData($eventType, $occurredAt, $data, $isTest);
        } elseif (str_starts_with($eventType, 'payment_channel.deposit.')) {
            // Family 2: Payment Channel Deposit webhooks (3 events)
            $this->validatePaymentChannelDepositWebhookData($eventType, $data, $isTest);
        } elseif (str_starts_with($eventType, 'withdrawal.')) {
            // Family 3: Withdrawal & Refund webhooks (6 events)
            $this->validateWithdrawalWebhookData($eventType, $data, $isTest);
        }

        return [
            'event_id'    => $eventId,
            'event_type'  => $eventType,
            'version'     => $version,
            'occurred_at' => $occurredAt,
            'is_test'     => $isTest,
            'data'        => $data,
        ];
    }

    /**
     * @param array<string, mixed> $data
     * @throws WebhookVerificationException
     */
    private function validateInvoiceWebhookData(string $eventType, int $occurredAt, array $data, bool $isTest): void
    {
        $rawInvId = $data['invoice_id'] ?? null;
        if (!is_string($rawInvId)) {
            throw new WebhookVerificationException(400, 'invalid_invoice_id', 'Invoice webhook requires a valid invoice_id.');
        }
        try {
            $invoiceId = PaymosCatalog::validateInvoiceId($rawInvId);
        } catch (InvalidArgumentException $e) {
            throw new WebhookVerificationException(400, 'invalid_invoice_id', 'Invoice webhook invoice_id is invalid.', [], $e);
        }

        foreach (['hosted_checkout_url', 'payment_url'] as $urlField) {
            if (array_key_exists($urlField, $data) && $data[$urlField] !== null) {
                if (!is_string($data[$urlField])) {
                    throw new WebhookVerificationException(400, 'invalid_checkout_url', 'Invoice checkout URL must be a string.');
                }
                try {
                    PaymosCatalog::validateHostedCheckoutUrl($data[$urlField], $invoiceId);
                } catch (InvalidArgumentException $e) {
                    throw new WebhookVerificationException(400, 'invalid_checkout_url', 'Invoice checkout URL failed allowlist verification.', [], $e);
                }
            }
        }

        if ($eventType === 'invoice.paid_late') {
            if (
                array_key_exists('status', $data)
                && $data['status'] !== null
                && $data['status'] !== 'expired'
                && $data['status'] !== 'underpaid'
            ) {
                throw new WebhookVerificationException(
                    400,
                    'status_mismatch',
                    'invoice.paid_late only allows status "expired" or "underpaid".',
                );
            }
            if (($data['is_final'] ?? null) !== true) {
                throw new WebhookVerificationException(
                    400,
                    'is_final_mismatch',
                    'invoice.paid_late requires strict is_final === true.',
                );
            }
            foreach (['expires_at', 'updated_at', 'created_at', 'paid_late_at', 'completed_at'] as $tsField) {
                if (array_key_exists($tsField, $data) && $data[$tsField] !== null) {
                    if (!PaymosInvoiceReconciler::isValidUnixSeconds($data[$tsField])) {
                        throw new WebhookVerificationException(400, 'invalid_timestamp', 'Invoice webhook timestamp field is invalid.');
                    }
                }
            }
            $paidLateAt = isset($data['paid_late_at']) && is_int($data['paid_late_at']) ? $data['paid_late_at'] : $occurredAt;
            if (isset($data['expires_at']) && is_int($data['expires_at']) && $paidLateAt < $data['expires_at']) {
                throw new WebhookVerificationException(400, 'invalid_paid_late_at', 'paid_late_at must be greater than or equal to expires_at.');
            }
        } else {
            $expectedStatus = PaymosInvoiceReconciler::INVOICE_WEBHOOK_EVENT_TO_STATUS[$eventType];
            $expectedFinal = PaymosCatalog::isTerminalInvoiceStatus($expectedStatus);

            if (array_key_exists('status', $data) && $data['status'] !== null && $data['status'] !== $expectedStatus) {
                throw new WebhookVerificationException(
                    400,
                    'status_mismatch',
                    "Webhook data.status does not match {$eventType}.",
                );
            }
            if (array_key_exists('is_final', $data) && $data['is_final'] !== null) {
                if (!is_bool($data['is_final']) || $data['is_final'] !== $expectedFinal) {
                    throw new WebhookVerificationException(
                        400,
                        'is_final_mismatch',
                        "Webhook data.is_final contradicts {$eventType}.",
                    );
                }
            }
            foreach (['expires_at', 'updated_at', 'created_at', 'paid_late_at', 'completed_at'] as $tsField) {
                if (array_key_exists($tsField, $data) && $data[$tsField] !== null) {
                    if (!PaymosInvoiceReconciler::isValidUnixSeconds($data[$tsField])) {
                        throw new WebhookVerificationException(400, 'invalid_timestamp', 'Invoice webhook timestamp field is invalid.');
                    }
                }
            }
        }

        if (array_key_exists('order', $data) && $data['order'] !== null) {
            try {
                PaymosInvoiceReconciler::normalizeOrderInfo($data['order']);
            } catch (PaymosStateException $e) {
                throw new WebhookVerificationException(400, 'invalid_order', 'Invalid invoice order payload.', [], $e);
            }
        }

        if (array_key_exists('payment', $data) && $data['payment'] !== null) {
            try {
                PaymosInvoiceReconciler::normalizePaymentInfo($data['payment'], $isTest);
            } catch (PaymosStateException $e) {
                $msgLower = strtolower($e->getMessage());
                $isChainErr = str_contains($msgLower, 'chain_id') || str_contains($e->getMessage(), 'TON_TESTNET');
                throw new WebhookVerificationException(
                    400,
                    $isChainErr ? 'invalid_chain_id' : 'invalid_payment',
                    $isChainErr ? 'Invalid payment chain_id for network or environment.' : 'Invalid invoice payment payload.',
                    [],
                    $e,
                );
            }
        }
    }

    /**
     * @param array<string, mixed> $data
     * @throws WebhookVerificationException
     */
    private function validatePaymentChannelDepositWebhookData(string $eventType, array $data, bool $isTest): void
    {
        if (array_key_exists('payment_url', $data) || array_key_exists('hosted_checkout_url', $data)) {
            throw new WebhookVerificationException(
                400,
                'unexpected_checkout_url',
                'Non-invoice webhook events must not carry payment_url or hosted_checkout_url.',
            );
        }

        $rule = self::PAYMENT_CHANNEL_DEPOSIT_RULES[$eventType];
        if (array_key_exists('status', $data) && $data['status'] !== null) {
            if (!is_string($data['status']) || !in_array($data['status'], $rule['statuses'], true)) {
                throw new WebhookVerificationException(
                    400,
                    'status_mismatch',
                    "Payment channel deposit status conflicts with {$eventType}.",
                );
            }
        }
        if (array_key_exists('is_final', $data) && $data['is_final'] !== null) {
            if (!is_bool($data['is_final']) || $data['is_final'] !== $rule['is_final']) {
                throw new WebhookVerificationException(
                    400,
                    'is_final_mismatch',
                    "Payment channel deposit is_final contradicts {$eventType}.",
                );
            }
        }

        $network = $data['network'] ?? null;
        if ($network !== null) {
            if ($network === 'TON_TESTNET') {
                if (!$isTest) {
                    throw new WebhookVerificationException(400, 'invalid_chain_id', 'TON_TESTNET is rejected on live webhooks.');
                }
            } elseif (!PaymosCatalog::isPaymentChannelNetwork($network)) {
                throw new WebhookVerificationException(400, 'invalid_network', 'Unsupported payment channel deposit network.');
            }
        }

        if (array_key_exists('chain_id', $data) && $data['chain_id'] !== null) {
            $chainId = $data['chain_id'];
            if (!is_int($chainId)) {
                throw new WebhookVerificationException(400, 'invalid_chain_id', 'chain_id must be a strict integer.');
            }
            if ($network !== null) {
                if (!PaymosCatalog::isValidCoupledNetworkChainId($network, $chainId, $isTest)) {
                    throw new WebhookVerificationException(400, 'invalid_chain_id', 'chain_id does not match network or environment.');
                }
            } elseif (!PaymosCatalog::isValidChainId($chainId, $isTest)) {
                throw new WebhookVerificationException(400, 'invalid_chain_id', 'Invalid chain_id for environment.');
            }
        }

        if (array_key_exists('currency', $data) && $data['currency'] !== null) {
            $cur = $data['currency'];
            if (!PaymosCatalog::isCryptoCurrency($cur)) {
                throw new WebhookVerificationException(400, 'invalid_currency', 'Unsupported deposit currency.');
            }
            if (is_string($network)) {
                if (!PaymosCatalog::isAssetCompatibleWithNetwork($cur, $network, true, $isTest)) {
                    throw new WebhookVerificationException(400, 'incompatible_asset_network', 'Deposit currency is incompatible with network.');
                }
            }
        }
    }

    /**
     * @param array<string, mixed> $data
     * @throws WebhookVerificationException
     */
    private function validateWithdrawalWebhookData(string $eventType, array $data, bool $isTest): void
    {
        if (array_key_exists('payment_url', $data) || array_key_exists('hosted_checkout_url', $data)) {
            throw new WebhookVerificationException(
                400,
                'unexpected_checkout_url',
                'Withdrawal webhook events must not carry payment_url or hosted_checkout_url.',
            );
        }

        $rule = self::WITHDRAWAL_RULES[$eventType];
        if (array_key_exists('status', $data) && $data['status'] !== null) {
            if (!is_string($data['status']) || !in_array($data['status'], $rule['statuses'], true)) {
                throw new WebhookVerificationException(
                    400,
                    'status_mismatch',
                    "Withdrawal status conflicts with {$eventType}.",
                );
            }
        }
        if (array_key_exists('is_final', $data) && $data['is_final'] !== null) {
            if (!is_bool($data['is_final']) || $data['is_final'] !== $rule['is_final']) {
                throw new WebhookVerificationException(
                    400,
                    'is_final_mismatch',
                    "Withdrawal is_final contradicts {$eventType}.",
                );
            }
        }

        $network = $data['network'] ?? null;
        if ($network !== null) {
            if ($network === 'TON_TESTNET') {
                if (!$isTest) {
                    throw new WebhookVerificationException(400, 'invalid_chain_id', 'TON_TESTNET is rejected on live webhooks.');
                }
            } elseif (!PaymosCatalog::isWithdrawalNetwork($network)) {
                throw new WebhookVerificationException(400, 'invalid_network', 'Unsupported withdrawal network.');
            }
        }

        if (array_key_exists('chain_id', $data) && $data['chain_id'] !== null) {
            $chainId = $data['chain_id'];
            if (!is_int($chainId)) {
                throw new WebhookVerificationException(400, 'invalid_chain_id', 'chain_id must be a strict integer.');
            }
            if ($network !== null) {
                if (!PaymosCatalog::isValidCoupledNetworkChainId($network, $chainId, $isTest)) {
                    throw new WebhookVerificationException(400, 'invalid_chain_id', 'chain_id does not match network or environment.');
                }
            } elseif (!PaymosCatalog::isValidChainId($chainId, $isTest)) {
                throw new WebhookVerificationException(400, 'invalid_chain_id', 'Invalid chain_id for environment.');
            }
        }

        if (array_key_exists('currency', $data) && $data['currency'] !== null) {
            $cur = $data['currency'];
            if (!PaymosCatalog::isCryptoCurrency($cur)) {
                throw new WebhookVerificationException(400, 'invalid_currency', 'Unsupported withdrawal currency.');
            }
            if (is_string($network)) {
                if (!PaymosCatalog::isAssetCompatibleWithNetwork($cur, $network, true, $isTest)) {
                    throw new WebhookVerificationException(400, 'incompatible_asset_network', 'Withdrawal currency is incompatible with network.');
                }
            }
        }
    }

    /**
     * @param array<string, string|list<string>> $headers
     * @return array<string, list<string>>
     */
    private static function normalizeHeaders(array $headers): array
    {
        $out = [];
        foreach ($headers as $k => $v) {
            $lower = strtolower(trim((string) $k));
            if ($lower === '') {
                continue;
            }
            if (is_array($v)) {
                foreach ($v as $item) {
                    $out[$lower][] = trim((string) $item);
                }
            } else {
                $out[$lower][] = trim((string) $v);
            }
        }

        return $out;
    }

    private static function isValidJsonContentType(string $rawHeader): bool
    {
        if ($rawHeader === '' || PaymosRedactor::containsControlChar($rawHeader)) {
            return false;
        }
        $segments = explode(';', $rawHeader);
        $mediaType = strtolower(trim($segments[0]));
        if ($mediaType !== 'application/json') {
            return false;
        }
        $count = count($segments);
        for ($i = 1; $i < $count; $i++) {
            $param = trim($segments[$i]);
            if ($param === '') {
                return false;
            }
            $eq = strpos($param, '=');
            if ($eq === false) {
                return false;
            }
            $pName = strtolower(trim(substr($param, 0, $eq)));
            $pVal = strtolower(trim(trim(substr($param, $eq + 1)), '"'));
            if ($pName !== 'charset' || $pVal !== 'utf-8') {
                return false;
            }
        }

        return true;
    }
}
