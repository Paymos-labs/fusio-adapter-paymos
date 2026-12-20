<?php

declare(strict_types=1);

namespace Paymos\Fusio;

use JsonException;

/**
 * RFC 9457 Problem Details value object, strict upstream parser, and safe HTTP response formatter.
 *
 * Security invariants:
 * - Always emits `application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`,
 *   and `Cache-Control: no-store`.
 * - Rejects forged `type` URIs (falling back to `about:blank` unless matching official Paymos error docs).
 * - Never exposes raw exception messages, stack traces, or unredacted secrets.
 */
final class PaymosProblemDetails
{
    private const PAYMOS_PROBLEM_TYPE_RE = '/\Ahttps:\/\/(?:paymos\.io\/docs\/errors\/codes#[a-z0-9_.-]{1,128}|docs\.paymos\.io\/errors\/[a-z0-9_.-]{1,128})\z/';
    private const ERROR_CODE_RE = '/\A[a-z0-9_.-]{1,64}\z/';

    public readonly string $type;
    public readonly string $title;
    public readonly int $status;
    public readonly ?string $detail;
    public readonly ?string $code;
    public readonly ?string $field;

    /** @var array<int|string, mixed>|null */
    public readonly ?array $fieldErrors;

    /**
     * @param array<int|string, mixed>|null $fieldErrors
     */
    public function __construct(
        string $type,
        string $title,
        int $status,
        ?string $detail = null,
        ?string $code = null,
        ?array $fieldErrors = null,
        ?string $field = null
    ) {
        $this->type = self::sanitizeProblemType($type);
        $cleanTitle = PaymosRedactor::redactAndTruncate($title, 200);
        $this->title = $cleanTitle !== '' ? $cleanTitle : PaymosCatalog::defaultStatusTitle($status);
        $this->status = ($status >= 400 && $status <= 599) ? $status : 500;
        $cleanDetail = $detail !== null ? PaymosRedactor::redactAndTruncate($detail, 512) : null;
        $this->detail = ($cleanDetail !== null && $cleanDetail !== '') ? $cleanDetail : null;
        $cleanCode = ($code !== null && preg_match(self::ERROR_CODE_RE, $code) === 1) ? $code : null;
        $this->code = $cleanCode;
        $cleanField = ($field !== null && preg_match('/\A[A-Za-z0-9_.\[\]-]{1,128}\z/', $field) === 1) ? $field : null;
        $this->field = $cleanField;
        $this->fieldErrors = $fieldErrors;
    }

    /**
     * Build a canonical RFC 9457 Problem Details object from a status code, machine code, and safe detail.
     *
     * @param array<string, list<string>>|null $fieldErrors
     */
    public static function fromError(
        int $status,
        string $code,
        string $detail,
        ?string $title = null,
        ?array $fieldErrors = null
    ): self {
        $safeCode = preg_match(self::ERROR_CODE_RE, $code) === 1 ? $code : 'internal_error';
        $type = PaymosCatalog::PROBLEM_TYPE_PREFIX . $safeCode;

        return new self(
            type: $type,
            title: $title ?? PaymosCatalog::defaultStatusTitle($status),
            status: $status,
            detail: $detail,
            code: $safeCode,
            fieldErrors: $fieldErrors,
        );
    }

    /**
     * Validate and sanitize a Problem Details `type` URI; any non-Paymos or forged URI collapses to `about:blank`.
     */
    public static function sanitizeProblemType(mixed $rawType): string
    {
        if (!is_string($rawType)) {
            return 'about:blank';
        }
        $trimmed = trim($rawType);
        if ($trimmed === 'about:blank') {
            return 'about:blank';
        }
        if (
            strlen($trimmed) <= 256
            && !PaymosRedactor::containsControlChar($trimmed)
            && PaymosRedactor::redactSecrets($trimmed) === $trimmed
            && preg_match(self::PAYMOS_PROBLEM_TYPE_RE, $trimmed) === 1
        ) {
            return $trimmed;
        }

        return 'about:blank';
    }

    /**
     * Parse an upstream HTTP error body into a scrubbed RFC 9457 Problem Details object.
     *
     * @param list<string> $secretValues
     */
    public static function fromUpstreamResponse(
        int $statusCode,
        string $rawBody,
        array $secretValues = []
    ): self {
        $defaultTitle = PaymosCatalog::defaultStatusTitle($statusCode);
        $trimmed = trim($rawBody);
        if ($trimmed === '') {
            return new self(
                type: 'about:blank',
                title: $defaultTitle,
                status: $statusCode,
                detail: "Upstream Paymos API returned HTTP {$statusCode}.",
                code: PaymosCatalog::httpErrorCategory($statusCode) ?? 'upstream_error',
            );
        }

        try {
            $decoded = json_decode($trimmed, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return new self(
                type: 'about:blank',
                title: $defaultTitle,
                status: $statusCode,
                detail: PaymosRedactor::redactAndTruncate($trimmed, 300, $secretValues),
                code: PaymosCatalog::httpErrorCategory($statusCode) ?? 'upstream_error',
            );
        }

        if (!is_array($decoded) || array_is_list($decoded)) {
            return new self(
                type: 'about:blank',
                title: $defaultTitle,
                status: $statusCode,
                detail: "Upstream Paymos API returned HTTP {$statusCode}.",
                code: PaymosCatalog::httpErrorCategory($statusCode) ?? 'upstream_error',
            );
        }

        $type = self::sanitizeProblemType($decoded['type'] ?? 'about:blank');
        $rawTitle = is_string($decoded['title'] ?? null) ? $decoded['title'] : $defaultTitle;
        $title = PaymosRedactor::redactAndTruncate($rawTitle, 200, $secretValues);
        $rawDetail = is_string($decoded['detail'] ?? null)
            ? $decoded['detail']
            : (is_string($decoded['message'] ?? null) ? $decoded['message'] : null);
        $detail = $rawDetail !== null
            ? PaymosRedactor::redactAndTruncate($rawDetail, 512, $secretValues)
            : "Upstream Paymos API returned HTTP {$statusCode}.";

        $code = null;
        if (is_string($decoded['code'] ?? null) && preg_match(self::ERROR_CODE_RE, $decoded['code']) === 1) {
            $code = $decoded['code'];
        } else {
            $code = PaymosCatalog::httpErrorCategory($statusCode) ?? 'upstream_error';
        }

        $field = is_string($decoded['field'] ?? null) ? $decoded['field'] : null;

        $fieldErrors = null;
        $rawFieldMap = $decoded['errors'] ?? null;
        if (is_array($rawFieldMap) && array_is_list($rawFieldMap)) {
            $sanitizedList = [];
            foreach ($rawFieldMap as $item) {
                if (!is_array($item) || array_is_list($item) || count($sanitizedList) >= 32) {
                    continue;
                }
                $entry = [];
                if (is_string($item['code'] ?? null) && preg_match(self::ERROR_CODE_RE, $item['code']) === 1) {
                    $entry['code'] = $item['code'];
                }
                if (is_string($item['field'] ?? null)) {
                    $entry['field'] = PaymosRedactor::redactAndTruncate($item['field'], 128, $secretValues);
                }
                if (is_string($item['message'] ?? null)) {
                    $entry['message'] = PaymosRedactor::redactAndTruncate($item['message'], 200, $secretValues);
                }
                if ($entry !== []) {
                    $sanitizedList[] = $entry;
                }
            }
            if ($sanitizedList !== []) {
                $fieldErrors = $sanitizedList;
            }
        } elseif (is_array($rawFieldMap) && !array_is_list($rawFieldMap)) {
            $sanitizedMap = [];
            $count = 0;
            foreach ($rawFieldMap as $fKey => $messages) {
                if (!is_string($fKey) || $count >= 32) {
                    continue;
                }
                $cleanField = PaymosRedactor::redactAndTruncate($fKey, 64, $secretValues);
                if ($cleanField === '') {
                    continue;
                }
                $cleanMessages = [];
                if (is_array($messages)) {
                    foreach ($messages as $msg) {
                        if (is_string($msg) && count($cleanMessages) < 8) {
                            $cleanMsg = PaymosRedactor::redactAndTruncate($msg, 200, $secretValues);
                            if ($cleanMsg !== '') {
                                $cleanMessages[] = $cleanMsg;
                            }
                        }
                    }
                } elseif (is_string($messages)) {
                    $cleanMsg = PaymosRedactor::redactAndTruncate($messages, 200, $secretValues);
                    if ($cleanMsg !== '') {
                        $cleanMessages[] = $cleanMsg;
                    }
                }
                if ($cleanMessages !== []) {
                    $sanitizedMap[$cleanField] = $cleanMessages;
                    $count++;
                }
            }
            if ($sanitizedMap !== []) {
                $fieldErrors = $sanitizedMap;
            }
        }

        return new self(
            type: $type,
            title: $title !== '' ? $title : $defaultTitle,
            status: $statusCode,
            detail: $detail,
            code: $code,
            fieldErrors: $fieldErrors,
            field: $field,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $payload = [
            'type'   => $this->type,
            'title'  => $this->title,
            'status' => $this->status,
        ];
        if ($this->detail !== null) {
            $payload['detail'] = $this->detail;
        }
        if ($this->code !== null) {
            $payload['code'] = $this->code;
        }
        if ($this->field !== null) {
            $payload['field'] = $this->field;
        }
        if ($this->fieldErrors !== null) {
            $payload['errors'] = $this->fieldErrors;
        }

        return $payload;
    }

    public function toJson(): string
    {
        return json_encode($this->toArray(), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }

    /**
     * Canonical RFC 9457 security headers for all Problem Details HTTP responses.
     *
     * @param array<string, string> $extra
     * @return array<string, string>
     */
    public static function responseHeaders(array $extra = []): array
    {
        $headers = [
            'Content-Type'           => PaymosCatalog::PROBLEM_CONTENT_TYPE,
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control'          => 'no-store',
        ];
        foreach ($extra as $k => $v) {
            if (!PaymosRedactor::containsControlChar($k) && !PaymosRedactor::containsControlChar($v)) {
                $headers[$k] = $v;
            }
        }

        return $headers;
    }
}
