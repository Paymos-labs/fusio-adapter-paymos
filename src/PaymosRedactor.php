<?php

declare(strict_types=1);

namespace Paymos\Fusio;

use InvalidArgumentException;
use Throwable;

/**
 * Strictly O(N) Shift-Or Optional-CSI Bitmask NFA secret redactor, stack-based nested ANSI/VT500
 * collapser, RFC 9110 AuthHeaderForwardTracker, cycle/DAG-safe object scrubber, and Paymos
 * credential validator.
 *
 * Security invariants:
 * - Zero quadratic regex backtracking; O(N) on 1 MiB CSI/OSC floods, 64K backslashes,
 *   100K spaces, repeated auth schemes, and 20,000+ nested SGR frames (fail-closed > 65,536).
 * - Collapses nested SGR, embedded 2-byte ESC (\x1bM, \x1b7), embedded nF (\x1b(B),
 *   embedded control strings, and re-fused 2-byte ESC finals with non-SGR CSI / OSC / DCS / APC / PM / SOS / nF.
 * - VT500 aborted control strings (CAN 0x18, SUB 0x1A, non-ST ESC, C1) never swallow trailing secrets.
 * - RFC 9110 AuthHeaderForwardTracker redacts all log-prefixed, obs-folded, and JSON-wrapped
 *   Authorization / Proxy-Authorization headers (including CustomScheme a}b / a]b) while keeping
 *   100% Zero-FP on mid-sentence prose, WWW-Authenticate challenges, and JSON sibling keys.
 * - Exempts widget IDs (WGT_.abc123, order-wgt_123, wgt_123) and standalone plural key "tokens"
 *   (e.g. PaymentChannelNetwork.tokens) while redacting all real credentials and smuggled secrets.
 */
final class PaymosRedactor
{
    public const REDACTED = '[REDACTED]';
    public const MAX_CREDENTIAL_LENGTH = 256;
    public const MAX_DECODE_PASSES = 6;
    public const MAX_NESTED_SGR_DEPTH = 65536;
    public const MAX_REDACT_OBJECT_DEPTH = 16;
    public const MAX_REDACT_OBJECT_NODES = 10000;

    /** @var list<string> */
    public const CREDENTIAL_PREFIXES = [
        'pk_live_',
        'pk_test_',
        'rk_live_',
        'rk_test_',
        'sk_live_',
        'sk_test_',
        'rs_live_',
        'rs_test_',
        'whsec_',
    ];

    /** @var list<string> */
    public const SHORT_ANCHORED_PREFIXES = [
        'pk_',
        'rk_',
        'sk_',
        'rs_',
        'whsec_',
    ];

    /** @var array<string, true> */
    private const CHALLENGE_PARAM_NAMES = [
        'realm'             => true,
        'charset'           => true,
        'error'             => true,
        'error_description' => true,
        'error_uri'         => true,
        'scope'             => true,
    ];

    /** @var array<string, true> */
    private const AUTH_PROSE_STOPWORDS = [
        'authentication' => true,
        'authorization'  => true,
        'basic'          => true,
        'bearer'         => true,
        'credentials'    => true,
        'credential'     => true,
        'token'          => true,
        'tokens'         => true,
        'header'         => true,
        'headers'        => true,
        'scheme'         => true,
        'signature'      => true,
        'signing'        => true,
        'secret'         => true,
        'verification'   => true,
        'digest'         => true,
        'validation'     => true,
        'setup'          => true,
        'mode'           => true,
        'access'         => true,
        'auth'           => true,
        'request'        => true,
        'payload'        => true,
        'mismatch'       => true,
        'missing'        => true,
        'invalid'        => true,
        'required'       => true,
        'failed'         => true,
        'error'          => true,
        'paymos'         => true,
        'expired'        => true,
        'expiration'     => true,
        'revoked'        => true,
        'refreshed'      => true,
        'format'         => true,
        'type'           => true,
        'prefix'         => true,
        'length'         => true,
        'status'         => true,
        'flows'          => true,
    ];

    /** @var array<string, true> */
    private const SENSITIVE_HEADER_NAMES = [
        'authorization'       => true,
        'proxy-authorization' => true,
        'x-webhook-signature' => true,
        'cookie'              => true,
        'set-cookie'          => true,
    ];

    /** @var array<string, true> */
    private const NON_SENSITIVE_OBJECT_KEYS = [
        'tokens' => true,
    ];

    private const SENSITIVE_OBJECT_KEY_RE = '/(?:secret|token|password|passwd|authorization|signature|apikey|api_key|private_key|webhook_secret|cookie)/i';
    private const MASKED_PK_RE = '/\Apk_(?:live|test)_\*{4}[A-Za-z0-9_-]{0,4}[).]*\z/';
    private const MASKED_PK_TAIL_RE = '/\A\*{4}[A-Za-z0-9_-]{0,4}[).]*\z/';

    private const SGR_FRAME_ESC = 1;
    private const SGR_FRAME_CSI = 2;
    private const SGR_FRAME_CSI_INTER = 3;
    private const SGR_FRAME_NF = 4;
    private const SGR_FRAME_OSC = 5;
    private const SGR_FRAME_ST = 6;
    private const MAX_ESC_NF_INTERMEDIATES = 16;

    /**
     * @var array{
     *     keywords: list<string>,
     *     count: int,
     *     lengths: list<int>,
     *     accept_bits: list<int>,
     *     char_masks: list<array<int, int>>,
     *     active_by_byte: array<int, list<int>>
     * }|null
     */
    private static ?array $nfaTables = null;

    // -------------------------------------------------------------------------
    // Public control-char, UTF-8, and credential validation helpers
    // -------------------------------------------------------------------------

    public static function containsControlChar(?string $value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (preg_match('//u', $value) !== 1) {
            return true;
        }
        if (preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
            return true;
        }

        return preg_match('/[\x{0080}-\x{009F}\x{2028}\x{2029}]/u', $value) === 1;
    }

    public static function containsDisallowedMultilineControlChar(?string $value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (preg_match('//u', $value) !== 1) {
            return true;
        }
        if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $value) === 1) {
            return true;
        }

        return preg_match('/[\x{0080}-\x{009F}\x{2028}\x{2029}]/u', $value) === 1;
    }

    public static function containsFormatChar(?string $value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (preg_match('//u', $value) !== 1) {
            return true;
        }

        return preg_match('/\p{Cf}/u', $value) === 1;
    }

    public static function hasOuterWhitespace(string $value): bool
    {
        if ($value === '') {
            return false;
        }
        if (preg_match('//u', $value) !== 1) {
            return true;
        }

        return preg_match('/\A[\s\p{Z}\x{0085}]|[\s\p{Z}\x{0085}]\z/u', $value) === 1;
    }

    public static function containsWhitespaceOrControl(?string $value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (self::containsControlChar($value)) {
            return true;
        }

        return preg_match('/[\s\p{Z}\x{0085}]/u', $value) === 1;
    }

    public static function containsRawLoneJsonSurrogate(?string $value): bool
    {
        if ($value === null || $value === '' || !str_contains($value, '\\')) {
            return false;
        }
        $n = strlen($value);
        for ($i = 0; $i < $n; $i++) {
            if ($value[$i] !== '\\') {
                continue;
            }
            $bsStart = $i;
            while ($i < $n && $value[$i] === '\\') {
                $i++;
            }
            if ((($i - $bsStart) & 1) === 0 || $i >= $n) {
                $i--;
                continue;
            }
            if (($value[$i] === 'u' || $value[$i] === 'U') && $i + 4 < $n && ctype_xdigit(substr($value, $i + 1, 4))) {
                $cu = (int) hexdec(substr($value, $i + 1, 4));
                if ($cu >= 0xD800 && $cu <= 0xDBFF) {
                    if (
                        $i + 10 < $n
                        && $value[$i + 5] === '\\'
                        && ($value[$i + 6] === 'u' || $value[$i + 6] === 'U')
                        && ctype_xdigit(substr($value, $i + 7, 4))
                    ) {
                        $lo = (int) hexdec(substr($value, $i + 7, 4));
                        if ($lo >= 0xDC00 && $lo <= 0xDFFF) {
                            $i += 10;
                            continue;
                        }
                    }

                    return true;
                }
                if ($cu >= 0xDC00 && $cu <= 0xDFFF) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Return true if $value contains a separator-anchored Paymos server credential prefix
     * (pk_, rk_, sk_, rs_, whsec_). Widget prefixes (wgt_ / WGT_) are intentionally NOT matched
     * here so clean widget order IDs and external IDs survive cleanly.
     */
    public static function containsAnchoredSecretPrefix(?string $value): bool
    {
        if ($value === null || strlen($value) < 3) {
            return false;
        }

        $length = strlen($value);
        for ($i = 0; $i <= $length - 3; $i++) {
            if ($i > 0 && self::isAsciiAlnum($value[$i - 1])) {
                continue;
            }
            $c = $value[$i];
            if (
                $c !== 'p' && $c !== 'P'
                && $c !== 'r' && $c !== 'R'
                && $c !== 's' && $c !== 'S'
                && $c !== 'w' && $c !== 'W'
            ) {
                continue;
            }
            foreach (self::SHORT_ANCHORED_PREFIXES as $prefix) {
                if (self::startsWithAsciiCi($value, $i, $prefix)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Strictly O(N) predicate returning true when $value contains any anchored Paymos credential
     * prefix, auth header secret, webhook signature, explicit secret, or ANSI/percent-evaded secret.
     *
     * @param list<string> $secretValues
     */
    public static function containsSecretOrCredential(?string $value, array $secretValues = []): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (self::containsAnchoredSecretPrefix($value)) {
            return true;
        }

        return self::redactSecrets($value, $secretValues) !== $value;
    }

    public static function utf8Length(string $value): int
    {
        if ($value === '') {
            return 0;
        }
        $count = preg_match_all('/./us', $value);

        return is_int($count) ? $count : strlen($value);
    }

    /**
     * Count UTF-16 code units of a valid UTF-8 string (matching .NET string.Length).
     *
     * @throws InvalidArgumentException
     */
    public static function utf16CodeUnitLength(string $value): int
    {
        if ($value === '') {
            return 0;
        }
        if (preg_match('//u', $value) !== 1) {
            throw new InvalidArgumentException('Value must be valid UTF-8.');
        }

        $len = strlen($value);
        $units = 0;
        $i = 0;
        while ($i < $len) {
            $b = ord($value[$i]);
            if ($b < 0x80) {
                $units += 1;
                $i += 1;
            } elseif ($b < 0xE0) {
                $units += 1;
                $i += 2;
            } elseif ($b < 0xF0) {
                $units += 1;
                $i += 3;
            } else {
                $units += 2;
                $i += 4;
            }
        }

        return $units;
    }

    /**
     * Return a log-safe masked representation of a Paymos key.
     * Public API keys (`pk_live_*` / `pk_test_*`) keep their prefix; secrets return `****`.
     */
    public static function maskKey(?string $key): string
    {
        if ($key === null || trim($key) === '') {
            return '(not configured)';
        }
        if (self::containsControlChar($key)) {
            return '(invalid)';
        }
        if (preg_match('/\A(pk_(?:live|test)_)([\x21-\x7E]+)\z/', $key, $m) === 1) {
            $prefix = $m[1];
            $suffix = $m[2];
            if (strlen($suffix) < 8) {
                return $prefix . '****';
            }

            return $prefix . '****' . substr($suffix, -4);
        }

        return '****';
    }

    /**
     * Validate and classify a Paymos Merchant API key (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`).
     *
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}
     * @throws InvalidArgumentException
     */
    public static function classifyApiKey(string $apiKey): array
    {
        if ($apiKey === '') {
            throw new InvalidArgumentException('API key is required.');
        }
        if (strlen($apiKey) > self::MAX_CREDENTIAL_LENGTH) {
            throw new InvalidArgumentException('API key exceeds maximum allowed length.');
        }
        if (
            self::containsWhitespaceOrControl($apiKey)
            || !self::isPrintableAsciiOnly($apiKey)
            || str_contains($apiKey, ':')
        ) {
            throw new InvalidArgumentException(
                'API key must contain printable ASCII characters without ":", whitespace, or controls.'
            );
        }
        if (self::startsWithAsciiCi($apiKey, 0, 'wgt_')) {
            throw new InvalidArgumentException(
                'Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests.'
            );
        }
        if (preg_match('/\A(pk|rk)_(live|test)_([!-9;-~]+)\z/', $apiKey, $matches) !== 1) {
            throw new InvalidArgumentException(
                'API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_.'
            );
        }

        return [
            'role'        => $matches[1] === 'pk' ? 'payment' : 'payout',
            'environment' => $matches[2] === 'live' ? 'live' : 'sandbox',
            'masked_key'  => self::maskKey($apiKey),
        ];
    }

    /**
     * Validate a Paymos Merchant API signing secret (`sk_live_*` or `sk_test_*`).
     *
     * @return 'live'|'sandbox'
     * @throws InvalidArgumentException
     */
    public static function validateApiSecret(string $apiSecret): string
    {
        if ($apiSecret === '') {
            throw new InvalidArgumentException('API secret is required.');
        }
        if (strlen($apiSecret) > self::MAX_CREDENTIAL_LENGTH) {
            throw new InvalidArgumentException('API secret exceeds maximum allowed length.');
        }
        if (self::containsWhitespaceOrControl($apiSecret) || !self::isPrintableAsciiOnly($apiSecret)) {
            throw new InvalidArgumentException(
                'API secret must contain printable non-whitespace ASCII characters without controls.'
            );
        }
        if (preg_match('/\Ask_(live|test)_([\x21-\x7E]+)\z/', $apiSecret, $matches) !== 1) {
            throw new InvalidArgumentException('API secret must use a strict lowercase prefix: sk_live_ or sk_test_.');
        }

        return $matches[1] === 'live' ? 'live' : 'sandbox';
    }

    /**
     * Validate that apiKey and apiSecret are valid and belong to the same environment.
     *
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}
     * @throws InvalidArgumentException
     */
    public static function validateCredentialPair(string $apiKey, string $apiSecret): array
    {
        $meta = self::classifyApiKey($apiKey);
        $secretEnv = self::validateApiSecret($apiSecret);
        if ($meta['environment'] !== $secretEnv) {
            throw new InvalidArgumentException(
                'API key and API secret environments must match (live with sk_live_, test with sk_test_).'
            );
        }

        return $meta;
    }

    /**
     * Validate a Paymos webhook signing secret (`whsec_<printable-ascii>`).
     *
     * @throws InvalidArgumentException
     */
    public static function validateWebhookSecret(string $secret): string
    {
        if ($secret === '') {
            throw new InvalidArgumentException('Webhook secret is required.');
        }
        if (strlen($secret) > self::MAX_CREDENTIAL_LENGTH) {
            throw new InvalidArgumentException('Webhook secret exceeds maximum allowed length.');
        }
        if (
            self::containsWhitespaceOrControl($secret)
            || !self::isPrintableAsciiOnly($secret)
            || preg_match('/\Awhsec_[\x21-\x7E]+\z/', $secret) !== 1
        ) {
            throw new InvalidArgumentException(
                'Webhook secret must match whsec_<printable-ascii> without whitespace or controls.'
            );
        }

        return $secret;
    }

    /**
     * Return bounded multi-pass escape-decoded text variants (raw + up to 6 passes).
     *
     * @return list<string>
     */
    public static function decodeEscapedVariants(?string $text): array
    {
        if ($text === null || $text === '') {
            return [];
        }

        $variants = [$text];
        if (!str_contains($text, '\\') && !str_contains($text, '%')) {
            return $variants;
        }

        $current = [
            'text'        => $text,
            'starts'      => null,
            'ends'        => null,
            'base_offset' => 0,
        ];

        for ($pass = 0; $pass < self::MAX_DECODE_PASSES; $pass++) {
            $decoded = self::decodeOnePass($current);
            if (!$decoded['changed']) {
                break;
            }
            $current = $decoded['state'];
            $variants[] = $current['text'];
        }

        return $variants;
    }

    // -------------------------------------------------------------------------
    // Public O(N) ANSI scrubbing, redaction, header/object scrubbing, truncation
    // -------------------------------------------------------------------------

    /**
     * Strip ANSI CSI/SGR/OSC/DCS/SOS/PM/APC/nF/2-byte ESC/C1 and C0/DEL/U+2028/U+2029 controls in O(N) time.
     */
    public static function stripAnsiAndControls(?string $text): string
    {
        if ($text === null || $text === '') {
            return '';
        }

        $collapsed = self::collapseNestedAnsi($text);
        if ($collapsed['exceeded']) {
            return self::REDACTED;
        }

        return self::sanitizeWithMap($collapsed['text'], false)['clean'];
    }

    /**
     * Scrub ANSI/control sequences, Paymos credentials, auth headers, webhook signatures,
     * and explicit secrets in single-pass O(N) time and bounded memory.
     *
     * @param list<string> $secretValues
     */
    public static function redactSecrets(?string $value, array $secretValues = []): string
    {
        if ($value === null || $value === '') {
            return '';
        }

        $uniqueSecrets = [];
        $maxSecretLen = 0;
        foreach ($secretValues as $secret) {
            $sLen = strlen($secret);
            if ($sLen >= 4) {
                $uniqueSecrets[$secret] = true;
                if ($sLen > $maxSecretLen) {
                    $maxSecretLen = $sLen;
                }
            }
        }
        $sortedSecrets = array_keys($uniqueSecrets);
        usort($sortedSecrets, static fn(string $a, string $b): int => strlen($b) <=> strlen($a));

        // 0) Single-pass O(N) stack-based nested SGR / embedded ESC / re-fused 2-byte ESC collapser
        $collapsed = self::collapseNestedAnsi($value);
        if ($collapsed['exceeded']) {
            return self::REDACTED;
        }
        $workValue = $collapsed['text'];

        $hasEscOrHigh = preg_match('/[\x1B\x80-\x9F]/', $workValue);
        if ($hasEscOrHigh === false) {
            return self::REDACTED;
        }
        $needsRawMap = $hasEscOrHigh === 1;

        $sanitized = self::sanitizeWithMap($workValue, $needsRawMap, true);
        $clean = $sanitized['clean'];
        $rawToClean = $sanitized['raw_to_clean'];
        if ($clean === '') {
            return '';
        }

        $cleanSpans = [];

        // 1) Unwindowed Pass 0 over full $clean (zero offset-map RAM, zero seam leaks)
        if (!self::collectRedactionSpans($clean, null, null, 0, $sortedSecrets, $cleanSpans)) {
            return self::REDACTED;
        }

        // 2) Safe-boundary cluster-anchored decode passes over $clean when escapes (\ or %) exist
        $exceededDepth = false;
        if (!self::scanDecodeClusters($clean, $sortedSecrets, $maxSecretLen, $cleanSpans, $exceededDepth)) {
            return self::REDACTED;
        }
        if ($exceededDepth) {
            return self::REDACTED;
        }

        // 3) When ESC/C1 bytes exist in raw input, run unwindowed O(1)-RAM Shift-Or Optional-CSI NFA
        if ($needsRawMap && $rawToClean !== null) {
            $rawLen = strlen($workValue);
            $rawSpans = [];
            self::scanRawEscNfa($workValue, $rawSpans);

            if ($sortedSecrets !== []) {
                $windowSize = 65536;
                $overlap = max(2048, min(32768, $maxSecretLen * 4));
                $step = $windowSize - $overlap;
                for ($offset = 0; $offset < $rawLen; $offset += $step) {
                    $slice = $rawLen <= $windowSize ? $workValue : substr($workValue, $offset, $windowSize);
                    $proj = self::buildPreservingProjection($slice, $offset, false);
                    foreach ($sortedSecrets as $secret) {
                        self::collectSubstringSpans($proj['text'], $secret, false, $proj['starts'], $proj['ends'], 0, $rawSpans);
                    }
                    if ($proj['has_non_sgr_params']) {
                        unset($proj);
                        $projFinal = self::buildPreservingProjection($slice, $offset, true);
                        foreach ($sortedSecrets as $secret) {
                            self::collectSubstringSpans($projFinal['text'], $secret, false, $projFinal['starts'], $projFinal['ends'], 0, $rawSpans);
                        }
                        unset($projFinal);
                    } else {
                        unset($proj);
                    }
                    if ($rawLen <= $windowSize || $offset + $windowSize >= $rawLen) {
                        break;
                    }
                }
            }

            foreach ($rawSpans as [$rStart, $rEnd]) {
                if ($rStart < 0 || $rEnd > $rawLen || $rEnd <= $rStart) {
                    continue;
                }
                $cStart = self::u32At($rawToClean, $rStart);
                $cEnd = self::u32At($rawToClean, $rEnd);
                if ($cEnd > $cStart) {
                    $cleanSpans[] = [$cStart, $cEnd];
                }
            }
        }

        if ($cleanSpans === []) {
            return str_replace("\n", ' ', $clean);
        }

        $out = str_replace("\n", ' ', self::applySpans($clean, $cleanSpans));

        // Post-redaction fail-closed residual check
        $residual = [];
        $residualExceeded = false;
        if (
            !self::collectRedactionSpans($out, null, null, 0, $sortedSecrets, $residual)
            || !self::scanDecodeClusters($out, $sortedSecrets, $maxSecretLen, $residual, $residualExceeded)
            || $residualExceeded
            || $residual !== []
        ) {
            return self::REDACTED;
        }

        return $out;
    }

    /**
     * Convenience alias for redactSecrets().
     *
     * @param list<string> $secretValues
     */
    public static function redactText(?string $value, array $secretValues = []): string
    {
        return self::redactSecrets($value, $secretValues);
    }

    /**
     * Redact sensitive HTTP header values unconditionally and scrub secrets in all other headers.
     *
     * @param list<string> $secretValues
     */
    public static function redactHeaderValue(string $headerName, ?string $headerValue, array $secretValues = []): string
    {
        if ($headerValue === null) {
            return '';
        }
        $normalized = strtolower(trim($headerName));
        if (isset(self::SENSITIVE_HEADER_NAMES[$normalized])) {
            return self::REDACTED;
        }

        return self::redactSecrets($headerValue, $secretValues);
    }

    public static function isSensitiveObjectKey(string $key): bool
    {
        $lower = strtolower($key);
        if (isset(self::NON_SENSITIVE_OBJECT_KEYS[$lower])) {
            return false;
        }

        return preg_match(self::SENSITIVE_OBJECT_KEY_RE, $key) === 1;
    }

    /**
     * Deeply scrub secret strings, Throwable objects, arrays, and stdClass/object trees in strictly
     * O(V + E) time with diamond-DAG memoization, cycle protection, and fail-closed depth/node caps.
     * Exempts exact standalone plural key "tokens" (e.g. PaymentChannelNetwork.tokens) while still
     * scrubbing any secret strings nested inside its values.
     *
     * @param list<string> $secretValues
     */
    public static function redactObject(mixed $value, array $secretValues = [], int $depth = 0): mixed
    {
        $state = [
            'active_objects' => [],
            'memo_objects'   => [],
            'visited_nodes'  => 0,
        ];

        return self::redactObjectInternal($value, $secretValues, $depth, $state);
    }

    /**
     * @param list<string> $secretValues
     * @param array{active_objects: array<int, true>, memo_objects: array<int, mixed>, visited_nodes: int} $state
     */
    private static function redactObjectInternal(mixed $value, array $secretValues, int $depth, array &$state): mixed
    {
        if ($value === null || is_bool($value) || is_int($value) || is_float($value)) {
            return $value;
        }
        if (is_string($value)) {
            return self::redactSecrets($value, $secretValues);
        }
        if ($depth > self::MAX_REDACT_OBJECT_DEPTH) {
            return self::REDACTED;
        }

        if (is_object($value)) {
            $oid = spl_object_id($value);
            if (isset($state['active_objects'][$oid])) {
                return '[Circular]';
            }
            if (array_key_exists($oid, $state['memo_objects'])) {
                return $state['memo_objects'][$oid];
            }
            $state['visited_nodes']++;
            if ($state['visited_nodes'] > self::MAX_REDACT_OBJECT_NODES) {
                return self::REDACTED;
            }

            $state['active_objects'][$oid] = true;
            try {
                if ($value instanceof Throwable) {
                    $result = [
                        'name'    => self::redactSecrets($value::class, $secretValues),
                        'message' => self::redactSecrets($value->getMessage(), $secretValues),
                    ];
                    if ($value->getPrevious() !== null) {
                        $result['previous'] = self::redactObjectInternal($value->getPrevious(), $secretValues, $depth + 1, $state);
                    }
                } else {
                    $vars = get_object_vars($value);
                    $out = [];
                    foreach ($vars as $k => $v) {
                        $keyStr = (string) $k;
                        if ($keyStr === '__proto__' || $keyStr === 'constructor' || $keyStr === 'prototype') {
                            continue;
                        }
                        $cleanKey = self::redactSecrets($keyStr, $secretValues);
                        if (self::isSensitiveObjectKey($keyStr) && $v !== null) {
                            $out[$cleanKey] = self::REDACTED;
                        } else {
                            $out[$cleanKey] = self::redactObjectInternal($v, $secretValues, $depth + 1, $state);
                        }
                    }
                    $result = $out;
                }
            } finally {
                unset($state['active_objects'][$oid]);
            }

            $state['memo_objects'][$oid] = $result;

            return $result;
        }

        if (is_array($value)) {
            $state['visited_nodes']++;
            if ($state['visited_nodes'] > self::MAX_REDACT_OBJECT_NODES) {
                return self::REDACTED;
            }

            if (array_is_list($value)) {
                $out = [];
                foreach ($value as $item) {
                    $out[] = self::redactObjectInternal($item, $secretValues, $depth + 1, $state);
                }

                return $out;
            }

            $out = [];
            foreach ($value as $k => $v) {
                if (is_string($k)) {
                    if ($k === '__proto__' || $k === 'constructor' || $k === 'prototype') {
                        continue;
                    }
                    $cleanKey = self::redactSecrets($k, $secretValues);
                    if (self::isSensitiveObjectKey($k) && $v !== null) {
                        $out[$cleanKey] = self::REDACTED;
                    } else {
                        $out[$cleanKey] = self::redactObjectInternal($v, $secretValues, $depth + 1, $state);
                    }
                } else {
                    $out[$k] = self::redactObjectInternal($v, $secretValues, $depth + 1, $state);
                }
            }

            return $out;
        }

        return self::REDACTED;
    }

    /**
     * Redact secrets and scrub ANSI/controls for safe display or logging.
     *
     * @param list<string> $secretValues
     */
    public static function sanitizeForDisplay(?string $text, array $secretValues = []): string
    {
        if ($text === null || $text === '') {
            return '';
        }

        return trim(self::redactSecrets($text, $secretValues));
    }

    /**
     * Redact secrets, scrub controls, sanitize ellipsis, and truncate to <= $maxLen Unicode code points
     * with post-concatenation fail-closed verification.
     *
     * @param list<string> $secretValues
     * @throws InvalidArgumentException
     */
    public static function redactAndTruncate(
        ?string $text,
        int $maxLen,
        array $secretValues = [],
        string $ellipsis = '...'
    ): string {
        if ($maxLen < 0) {
            throw new InvalidArgumentException('maxLen must be a non-negative integer.');
        }
        if (preg_match('//u', $ellipsis) !== 1) {
            throw new InvalidArgumentException('ellipsis must be valid UTF-8.');
        }
        if ($maxLen === 0 || $text === null || $text === '') {
            return '';
        }

        $sanitized = self::sanitizeForDisplay($text, $secretValues);
        if (self::utf8Length($sanitized) <= $maxLen) {
            return $sanitized;
        }

        $safeEllipsis = self::sanitizeForDisplay($ellipsis, $secretValues);
        if (self::containsAnchoredSecretPrefix($safeEllipsis)) {
            $safeEllipsis = '...';
        }
        $ellipsisLen = self::utf8Length($safeEllipsis);

        if ($ellipsisLen >= $maxLen) {
            $truncated = self::utf8Slice($sanitized, $maxLen);
        } else {
            $truncated = self::utf8Slice($sanitized, $maxLen - $ellipsisLen) . $safeEllipsis;
        }

        $verified = self::redactSecrets($truncated, $secretValues);
        if ($verified !== $truncated || self::utf8Length($verified) > $maxLen) {
            return self::utf8Slice(self::REDACTED, $maxLen);
        }

        return $verified;
    }

    // -------------------------------------------------------------------------
    // Internal O(N) Nested ANSI / VT500 Stack Collapser
    // -------------------------------------------------------------------------

    private static function is2ByteEcma48EscCode(int $b): bool
    {
        if ($b < 0x30 || $b > 0x7E) {
            return false;
        }

        return $b !== 0x5B && $b !== 0x5D && $b !== 0x50 && $b !== 0x58 && $b !== 0x5E && $b !== 0x5F;
    }

    /**
     * Strictly O(N) stack-based nested ANSI/VT500 frame stripper.
     * Collapses arbitrarily nested SGR CSI frames (20,000+ depth; fail-closed > 65,536),
     * embedded 2-byte ESC (\x1bM, \x1b7), embedded nF ESC (\x1b(B), embedded control strings
     * (OSC/DCS/SOS/PM/APC), embedded non-SGR CSI inside outer ESC (re-fusing 2-byte ESC),
     * and CAN/SUB-aborted nested frames in a single linear pass while keeping depth-0 standalone
     * sequences intact for sanitizeWithMap / scanRawEscNfa.
     *
     * @return array{text: string, changed: bool, exceeded: bool}
     */
    private static function collapseNestedAnsi(string $text): array
    {
        if (!str_contains($text, "\x1B") && !str_contains($text, "\x9B")) {
            return ['text' => $text, 'changed' => false, 'exceeded' => false];
        }

        $n = strlen($text);
        /** @var list<string> $out */
        $out = [];
        $outLen = 0;
        /** @var list<int> $frameOutStart */
        $frameOutStart = [];
        /** @var list<int> $frameState */
        $frameState = [];
        /** @var list<int> $frameDigits */
        $frameDigits = [];
        $depth = 0;
        $changed = false;

        $i = 0;
        while ($i < $n) {
            $ch = $text[$i];
            $c = ord($ch);

            // Detect UTF-8 2-byte C1 introducers (\xC2\x90..\x9F)
            $utf8C1 = 0;
            if ($c === 0xC2 && $i + 1 < $n) {
                $nb = ord($text[$i + 1]);
                if ($nb >= 0x80 && $nb <= 0x9F) {
                    $utf8C1 = $nb;
                }
            }

            $topSt = $depth > 0 ? $frameState[$depth - 1] : 0;

            if ($topSt === self::SGR_FRAME_OSC || $topSt === self::SGR_FRAME_ST) {
                if (($topSt === self::SGR_FRAME_OSC && $c === 0x07) || $c === 0x9C || $c === 0x18 || $c === 0x1A) {
                    $depth--;
                    $outLen = $frameOutStart[$depth];
                    array_pop($frameOutStart);
                    array_pop($frameState);
                    array_pop($frameDigits);
                    $changed = true;
                    $i++;
                    continue;
                }
                if ($utf8C1 === 0x9C) {
                    $depth--;
                    $outLen = $frameOutStart[$depth];
                    array_pop($frameOutStart);
                    array_pop($frameState);
                    array_pop($frameDigits);
                    $changed = true;
                    $i += 2;
                    continue;
                }
                if ($c === 0x0A || $c === 0x0D) {
                    $frameOutStart = [];
                    $frameState = [];
                    $frameDigits = [];
                    $depth = 0;
                    $out[$outLen++] = $ch;
                    $i++;
                    continue;
                }
                if ($c === 0x1B) {
                    if ($depth >= self::MAX_NESTED_SGR_DEPTH) {
                        return ['text' => self::REDACTED, 'changed' => true, 'exceeded' => true];
                    }
                    $frameOutStart[] = $outLen;
                    $frameState[] = self::SGR_FRAME_ESC;
                    $frameDigits[] = 0;
                    $depth++;
                    $out[$outLen++] = $ch;
                    $i++;
                    continue;
                }
                $out[$outLen++] = $ch;
                $i++;
                continue;
            }

            if ($c === 0x1B) {
                if ($depth >= self::MAX_NESTED_SGR_DEPTH) {
                    return ['text' => self::REDACTED, 'changed' => true, 'exceeded' => true];
                }
                $frameOutStart[] = $outLen;
                $frameState[] = self::SGR_FRAME_ESC;
                $frameDigits[] = 0;
                $depth++;
                $out[$outLen++] = $ch;
                $i++;
                continue;
            }

            if ($c === 0x9B || $utf8C1 === 0x9B) {
                if ($depth >= self::MAX_NESTED_SGR_DEPTH) {
                    return ['text' => self::REDACTED, 'changed' => true, 'exceeded' => true];
                }
                $frameOutStart[] = $outLen;
                $frameState[] = self::SGR_FRAME_CSI;
                $frameDigits[] = 0;
                $depth++;
                $out[$outLen++] = $ch;
                if ($utf8C1 === 0x9B) {
                    $out[$outLen++] = $text[$i + 1];
                    $i += 2;
                } else {
                    $i++;
                }
                continue;
            }

            if ($depth > 0) {
                $c1Byte = $utf8C1 !== 0 ? $utf8C1 : $c;
                if ($c1Byte === 0x9D || $c1Byte === 0x90 || $c1Byte === 0x98 || $c1Byte === 0x9E || $c1Byte === 0x9F) {
                    if ($depth >= self::MAX_NESTED_SGR_DEPTH) {
                        return ['text' => self::REDACTED, 'changed' => true, 'exceeded' => true];
                    }
                    $frameOutStart[] = $outLen;
                    $frameState[] = $c1Byte === 0x9D ? self::SGR_FRAME_OSC : self::SGR_FRAME_ST;
                    $frameDigits[] = 0;
                    $depth++;
                    $out[$outLen++] = $ch;
                    if ($utf8C1 !== 0) {
                        $out[$outLen++] = $text[$i + 1];
                        $i += 2;
                    } else {
                        $i++;
                    }
                    continue;
                }
            }

            if (self::isVt500IgnoredControl($c)) {
                $out[$outLen++] = $ch;
                $i++;
                continue;
            }

            if ($depth > 0) {
                $topIdx = $depth - 1;
                if ($topSt === self::SGR_FRAME_ESC) {
                    // 7-bit ST (`ESC \`) closing an enclosing nested OSC/DCS/SOS/PM/APC frame
                    if (
                        $c === 0x5C
                        && $topIdx >= 1
                        && ($frameState[$topIdx - 1] === self::SGR_FRAME_OSC || $frameState[$topIdx - 1] === self::SGR_FRAME_ST)
                    ) {
                        array_pop($frameOutStart);
                        array_pop($frameState);
                        array_pop($frameDigits);
                        $depth--;
                        $depth--;
                        $outLen = $frameOutStart[$depth];
                        array_pop($frameOutStart);
                        array_pop($frameState);
                        array_pop($frameDigits);
                        $changed = true;
                        $i++;
                        continue;
                    }
                    if ($c === 0x5B && substr($text, $i, 10) !== self::REDACTED) {
                        $frameState[$topIdx] = self::SGR_FRAME_CSI;
                        $frameDigits[$topIdx] = 0;
                        $out[$outLen++] = $ch;
                        $i++;
                        continue;
                    }
                    if ($topIdx >= 1) {
                        // Nested 7-bit control string inside outer ESC/CSI frame
                        if ($c === 0x5D || $c === 0x50 || $c === 0x58 || $c === 0x5E || $c === 0x5F) {
                            $frameState[$topIdx] = $c === 0x5D ? self::SGR_FRAME_OSC : self::SGR_FRAME_ST;
                            $frameDigits[$topIdx] = 0;
                            $out[$outLen++] = $ch;
                            $i++;
                            continue;
                        }
                        // Embedded 2-byte ESC inside outer CSI or ESC frame (e.g. \x1b[3\x1bM1m, \x1b\x1b7M)
                        if (self::is2ByteEcma48EscCode($c)) {
                            $depth--;
                            $outLen = $frameOutStart[$depth];
                            array_pop($frameOutStart);
                            array_pop($frameState);
                            array_pop($frameDigits);
                            $changed = true;
                            $i++;
                            continue;
                        }
                        // Embedded nF ESC inside outer CSI or ESC frame (e.g. \x1b[3\x1b(B1m)
                        if ($c >= 0x20 && $c <= 0x2F) {
                            $frameState[$topIdx] = self::SGR_FRAME_NF;
                            $frameDigits[$topIdx] = 1;
                            $out[$outLen++] = $ch;
                            $i++;
                            continue;
                        }
                    }
                    if ($c === 0x18 || $c === 0x1A) {
                        $depth--;
                        $outLen = $frameOutStart[$depth];
                        array_pop($frameOutStart);
                        array_pop($frameState);
                        array_pop($frameDigits);
                        $changed = true;
                        $i++;
                        continue;
                    }
                    $frameOutStart = [];
                    $frameState = [];
                    $frameDigits = [];
                    $depth = 0;
                    $out[$outLen++] = $ch;
                    $i++;
                    continue;
                }

                if ($topSt === self::SGR_FRAME_NF) {
                    if ($c === 0x18 || $c === 0x1A) {
                        $depth--;
                        $outLen = $frameOutStart[$depth];
                        array_pop($frameOutStart);
                        array_pop($frameState);
                        array_pop($frameDigits);
                        $changed = true;
                        $i++;
                        continue;
                    }
                    if ($c >= 0x20 && $c <= 0x2F && $frameDigits[$topIdx] < self::MAX_ESC_NF_INTERMEDIATES) {
                        $frameDigits[$topIdx]++;
                        $out[$outLen++] = $ch;
                        $i++;
                        continue;
                    }
                    if ($c >= 0x30 && $c <= 0x7E && substr($text, $i, 10) !== self::REDACTED) {
                        $depth--;
                        $outLen = $frameOutStart[$depth];
                        array_pop($frameOutStart);
                        array_pop($frameState);
                        array_pop($frameDigits);
                        $changed = true;
                        $i++;
                        continue;
                    }
                    $frameOutStart = [];
                    $frameState = [];
                    $frameDigits = [];
                    $depth = 0;
                    $out[$outLen++] = $ch;
                    $i++;
                    continue;
                }

                if ($topSt === self::SGR_FRAME_CSI_INTER) {
                    if ($c === 0x18 || $c === 0x1A) {
                        $depth--;
                        $outLen = $frameOutStart[$depth];
                        array_pop($frameOutStart);
                        array_pop($frameState);
                        array_pop($frameDigits);
                        $changed = true;
                        $i++;
                        continue;
                    }
                    if ($c >= 0x20 && $c <= 0x2F && $frameDigits[$topIdx] < self::MAX_ESC_NF_INTERMEDIATES) {
                        $frameDigits[$topIdx]++;
                        $out[$outLen++] = $ch;
                        $i++;
                        continue;
                    }
                    if ($c >= 0x40 && $c <= 0x7E && substr($text, $i, 10) !== self::REDACTED) {
                        $depth--;
                        $outLen = $frameOutStart[$depth];
                        array_pop($frameOutStart);
                        array_pop($frameState);
                        array_pop($frameDigits);
                        $changed = true;
                        $i++;
                        continue;
                    }
                    $frameOutStart = [];
                    $frameState = [];
                    $frameDigits = [];
                    $depth = 0;
                    $out[$outLen++] = $ch;
                    $i++;
                    continue;
                }

                // SGR_FRAME_CSI
                if ($c === 0x18 || $c === 0x1A) {
                    $depth--;
                    $outLen = $frameOutStart[$depth];
                    array_pop($frameOutStart);
                    array_pop($frameState);
                    array_pop($frameDigits);
                    $changed = true;
                    $i++;
                    continue;
                }
                if ($topIdx >= 1) {
                    if ($c >= 0x40 && $c <= 0x7E && substr($text, $i, 10) !== self::REDACTED) {
                        $depth--;
                        $outLen = $frameOutStart[$depth];
                        array_pop($frameOutStart);
                        array_pop($frameState);
                        array_pop($frameDigits);
                        $changed = true;
                        $i++;
                        continue;
                    }
                    if ($c >= 0x30 && $c <= 0x3F) {
                        $out[$outLen++] = $ch;
                        $i++;
                        continue;
                    }
                    if ($c >= 0x20 && $c <= 0x2F) {
                        $frameState[$topIdx] = self::SGR_FRAME_CSI_INTER;
                        $frameDigits[$topIdx] = 1;
                        $out[$outLen++] = $ch;
                        $i++;
                        continue;
                    }
                    $frameOutStart = [];
                    $frameState = [];
                    $frameDigits = [];
                    $depth = 0;
                    $out[$outLen++] = $ch;
                    $i++;
                    continue;
                }

                // Depth-0 CSI frame
                if ($c === 0x6D) {
                    array_pop($frameOutStart);
                    array_pop($frameState);
                    array_pop($frameDigits);
                    $depth--;
                    $out[$outLen++] = $ch;
                    $i++;
                    continue;
                }
                if ($c >= 0x30 && $c <= 0x39) {
                    $nextDigits = $frameDigits[$topIdx] + 1;
                    if ($nextDigits <= 4) {
                        $frameDigits[$topIdx] = $nextDigits;
                        $out[$outLen++] = $ch;
                        $i++;
                        continue;
                    }
                } elseif ($c === 0x3B || $c === 0x3A) {
                    $frameDigits[$topIdx] = 0;
                    $out[$outLen++] = $ch;
                    $i++;
                    continue;
                }
                $frameOutStart = [];
                $frameState = [];
                $frameDigits = [];
                $depth = 0;
            }

            $out[$outLen++] = $ch;
            $i++;
        }

        if (!$changed) {
            return ['text' => $text, 'changed' => false, 'exceeded' => false];
        }

        if ($outLen === 0) {
            return ['text' => '', 'changed' => true, 'exceeded' => false];
        }

        return [
            'text'     => implode('', array_slice($out, 0, $outLen)),
            'changed'  => true,
            'exceeded' => false,
        ];
    }

    // -------------------------------------------------------------------------
    // Internal O(N) ANSI/C1 sanitization & Shift-Or Optional-CSI Bitmask NFA
    // -------------------------------------------------------------------------

    private static function u32At(string $bin, int $idx): int
    {
        $o = $idx * 4;

        return (ord($bin[$o]) << 24)
            | (ord($bin[$o + 1]) << 16)
            | (ord($bin[$o + 2]) << 8)
            | ord($bin[$o + 3]);
    }

    private static function isAsciiAlnum(string $ch): bool
    {
        $o = ord($ch);

        return ($o >= 0x30 && $o <= 0x39)
            || ($o >= 0x41 && $o <= 0x5A)
            || ($o >= 0x61 && $o <= 0x7A);
    }

    private static function isAsciiAlphaOrd(int $o): bool
    {
        return ($o >= 0x41 && $o <= 0x5A) || ($o >= 0x61 && $o <= 0x7A);
    }

    private static function isPrintableAsciiOnly(string $value): bool
    {
        return preg_match('/\A[\x21-\x7E]+\z/', $value) === 1;
    }

    private static function startsWithAsciiCi(string $haystack, int $offset, string $needle): bool
    {
        $needleLen = strlen($needle);
        if ($offset < 0 || $offset + $needleLen > strlen($haystack)) {
            return false;
        }

        return strncasecmp(substr($haystack, $offset, $needleLen), $needle, $needleLen) === 0;
    }

    private static function utf8Slice(string $text, int $maxChars): string
    {
        if ($maxChars <= 0 || $text === '') {
            return '';
        }
        if (preg_match('/\A.{0,' . $maxChars . '}/us', $text, $m) === 1) {
            return $m[0];
        }

        return substr($text, 0, $maxChars);
    }

    private static function validUtf8MultibyteLen(string $text, int $i, int $len): int
    {
        $b0 = ord($text[$i]);
        if ($b0 >= 0xC2 && $b0 <= 0xDF) {
            if ($i + 1 < $len) {
                $b1 = ord($text[$i + 1]);
                if ($b1 >= 0x80 && $b1 <= 0xBF) {
                    return 2;
                }
            }

            return 0;
        }
        if ($b0 >= 0xE0 && $b0 <= 0xEF) {
            if ($i + 2 < $len) {
                $b1 = ord($text[$i + 1]);
                $b2 = ord($text[$i + 2]);
                if ($b2 < 0x80 || $b2 > 0xBF) {
                    return 0;
                }
                if ($b0 === 0xE0) {
                    return ($b1 >= 0xA0 && $b1 <= 0xBF) ? 3 : 0;
                }
                if ($b0 === 0xED) {
                    return ($b1 >= 0x80 && $b1 <= 0x9F) ? 3 : 0;
                }

                return ($b1 >= 0x80 && $b1 <= 0xBF) ? 3 : 0;
            }

            return 0;
        }
        if ($b0 >= 0xF0 && $b0 <= 0xF4) {
            if ($i + 3 < $len) {
                $b1 = ord($text[$i + 1]);
                $b2 = ord($text[$i + 2]);
                $b3 = ord($text[$i + 3]);
                if ($b2 < 0x80 || $b2 > 0xBF || $b3 < 0x80 || $b3 > 0xBF) {
                    return 0;
                }
                if ($b0 === 0xF0) {
                    return ($b1 >= 0x90 && $b1 <= 0xBF) ? 4 : 0;
                }
                if ($b0 === 0xF4) {
                    return ($b1 >= 0x80 && $b1 <= 0x8F) ? 4 : 0;
                }

                return ($b1 >= 0x80 && $b1 <= 0xBF) ? 4 : 0;
            }

            return 0;
        }

        return 0;
    }

    /**
     * Scan OSC/DCS/SOS/PM/APC control string body until explicit terminator (BEL for OSC, ST)
     * or VT500 abort boundary (CAN 0x18, SUB 0x1A, non-ST ESC, C1, CR/LF).
     */
    private static function scanStringEscapeEnd(string $text, int $start, int $len, bool $allowBel): int
    {
        $i = $start;
        while ($i < $len) {
            $cur = ord($text[$i]);
            if ($allowBel && $cur === 0x07) {
                return $i + 1;
            }
            // VT500 CAN / SUB immediately abort the control string without swallowing trailing secrets
            if ($cur === 0x18 || $cur === 0x1A) {
                return $i + 1;
            }
            if ($cur === 0x1B) {
                if ($i + 1 < $len && ord($text[$i + 1]) === 0x5C) {
                    return $i + 2;
                }

                return $i;
            }
            if ($cur === 0xC2 && $i + 1 < $len) {
                $next = ord($text[$i + 1]);
                if ($next === 0x9C) {
                    return $i + 2;
                }
                if ($next >= 0x80 && $next <= 0x9F) {
                    return $i;
                }
            }
            if ($cur >= 0xC2) {
                $utf8Len = self::validUtf8MultibyteLen($text, $i, $len);
                if ($utf8Len > 0) {
                    $i += $utf8Len;
                    continue;
                }
            }
            if ($cur === 0x9C) {
                return $i + 1;
            }
            if ($cur >= 0x80 && $cur <= 0x9F) {
                return $i;
            }
            if ($cur === 0x0A || $cur === 0x0D) {
                return $i;
            }
            $i++;
        }

        return $i;
    }

    private static function scanRefusedStringEscapeEnd(
        string $text,
        int $start,
        int $len,
        bool $allowBel,
        int &$failedHighWater
    ): int {
        if ($start < $failedHighWater) {
            return -1;
        }

        $i = $start;
        while ($i < $len) {
            $cur = ord($text[$i]);
            if ($allowBel && $cur === 0x07) {
                return $i + 1;
            }
            if ($cur === 0x18 || $cur === 0x1A) {
                if ($i > $failedHighWater) {
                    $failedHighWater = $i;
                }

                return -1;
            }
            if ($cur === 0x1B) {
                if ($i + 1 < $len && ord($text[$i + 1]) === 0x5C) {
                    return $i + 2;
                }
                $peek = $i + 1;
                while ($peek < $len && self::isVt500IgnoredControl(ord($text[$peek]))) {
                    $peek++;
                }
                if ($peek < $len && ord($text[$peek]) === 0x5B) {
                    $csi = self::scanCsiSequence($text, $peek + 1, $len);
                    if (self::isStandardStripCsi($text, $peek + 1, $csi['param_end'], $csi['inter_end'], $csi['final_pos'], $csi['final_byte'])) {
                        $i = $csi['next_pos'];
                        continue;
                    }
                }
                if ($i > $failedHighWater) {
                    $failedHighWater = $i;
                }

                return -1;
            }
            if ($cur === 0xC2 && $i + 1 < $len) {
                $next = ord($text[$i + 1]);
                if ($next === 0x9C) {
                    return $i + 2;
                }
                if ($next === 0x9B) {
                    $csi = self::scanCsiSequence($text, $i + 2, $len);
                    if (self::isStandardStripCsi($text, $i + 2, $csi['param_end'], $csi['inter_end'], $csi['final_pos'], $csi['final_byte'])) {
                        $i = $csi['next_pos'];
                        continue;
                    }
                }
                if ($next >= 0x80 && $next <= 0x9F) {
                    if ($i > $failedHighWater) {
                        $failedHighWater = $i;
                    }

                    return -1;
                }
            }
            if ($cur >= 0xC2) {
                $utf8Len = self::validUtf8MultibyteLen($text, $i, $len);
                if ($utf8Len > 0) {
                    $i += $utf8Len;
                    continue;
                }
            }
            if ($cur === 0x9C) {
                return $i + 1;
            }
            if ($cur === 0x9B) {
                $csi = self::scanCsiSequence($text, $i + 1, $len);
                if (self::isStandardStripCsi($text, $i + 1, $csi['param_end'], $csi['inter_end'], $csi['final_pos'], $csi['final_byte'])) {
                    $i = $csi['next_pos'];
                    continue;
                }
            }
            if (($cur >= 0x80 && $cur <= 0x9F) || $cur === 0x0A || $cur === 0x0D) {
                if ($i > $failedHighWater) {
                    $failedHighWater = $i;
                }

                return -1;
            }
            $i++;
        }

        if ($len > $failedHighWater) {
            $failedHighWater = $len;
        }

        return -1;
    }

    private static function isVt500IgnoredControl(int $b): bool
    {
        return $b === 0x7F || ($b >= 0x00 && $b <= 0x1F && $b !== 0x18 && $b !== 0x1A && $b !== 0x1B);
    }

    /**
     * @return array{param_end:int, inter_end:int, final_pos:int, final_byte:int, next_pos:int}
     */
    private static function scanCsiSequence(string $buf, int $paramStart, int $len): array
    {
        $j = $paramStart;
        while ($j < $len) {
            $b = ord($buf[$j]);
            if (($b >= 0x30 && $b <= 0x3F) || self::isVt500IgnoredControl($b)) {
                $j++;
            } else {
                break;
            }
        }
        $paramEnd = $j;
        while ($j < $len) {
            $b = ord($buf[$j]);
            if (($b >= 0x20 && $b <= 0x2F) || self::isVt500IgnoredControl($b)) {
                $j++;
            } else {
                break;
            }
        }
        $interEnd = $j;
        $finalPos = -1;
        $finalByte = 0;
        if ($j < $len) {
            $fb = ord($buf[$j]);
            if ($fb >= 0x40 && $fb <= 0x7E) {
                $finalPos = $j;
                $finalByte = $fb;
                $j++;
            }
        }

        return [
            'param_end'  => $paramEnd,
            'inter_end'  => $interEnd,
            'final_pos'  => $finalPos,
            'final_byte' => $finalByte,
            'next_pos'   => $j,
        ];
    }

    private static function hasNonIgnoredBytes(string $raw, int $start, int $end): bool
    {
        for ($p = $start; $p < $end; $p++) {
            if (!self::isVt500IgnoredControl(ord($raw[$p]))) {
                return true;
            }
        }

        return false;
    }

    private static function csiParamsMatchChars(string $raw, int $start, int $end, string $allowed, bool $requireLeadingQuestion = false): bool
    {
        $seenAny = false;
        for ($p = $start; $p < $end; $p++) {
            $b = ord($raw[$p]);
            if (self::isVt500IgnoredControl($b)) {
                continue;
            }
            if (!$seenAny) {
                $seenAny = true;
                if ($requireLeadingQuestion) {
                    if ($raw[$p] !== '?') {
                        return false;
                    }
                    continue;
                }
            }
            if (!str_contains($allowed, $raw[$p])) {
                return false;
            }
        }

        return $requireLeadingQuestion ? $seenAny : true;
    }

    private static function isSgrCsi(string $raw, int $paramStart, int $paramEnd, int $interEnd, int $finalPos, int $finalByte): bool
    {
        if ($finalPos === -1 || $finalByte !== 0x6D || self::hasNonIgnoredBytes($raw, $paramEnd, $interEnd)) {
            return false;
        }

        return self::csiParamsMatchChars($raw, $paramStart, $paramEnd, '0123456789;:?', false);
    }

    private static function isStandardStripCsi(
        string $raw,
        int $paramStart,
        int $paramEnd,
        int $interEnd,
        int $finalPos,
        int $finalByte
    ): bool {
        if ($finalPos === -1 || self::hasNonIgnoredBytes($raw, $paramEnd, $interEnd)) {
            return false;
        }
        if ($finalByte === 0x6D) {
            return self::csiParamsMatchChars($raw, $paramStart, $paramEnd, '0123456789;:?', false);
        }
        if ($finalByte === 0x4B || $finalByte === 0x4A) {
            return self::csiParamsMatchChars($raw, $paramStart, $paramEnd, '0123456789;?', false);
        }
        if ($finalByte === 0x48 || $finalByte === 0x66) {
            return self::csiParamsMatchChars($raw, $paramStart, $paramEnd, '0123456789;', false);
        }
        if ($finalByte === 0x68 || $finalByte === 0x6C) {
            return self::csiParamsMatchChars($raw, $paramStart, $paramEnd, '0123456789;', true);
        }

        return false;
    }

    /**
     * @return array{clean: string, raw_to_clean: ?string}
     */
    private static function sanitizeWithMap(string $text, bool $buildMap, bool $preserveNewlines = false): array
    {
        $len = strlen($text);
        if ($len === 0) {
            return [
                'clean'        => '',
                'raw_to_clean' => $buildMap ? pack('N', 0) : null,
            ];
        }

        $out = '';
        $map = '';
        $cleanPos = 0;
        $i = 0;

        while ($i < $len) {
            $b = ord($text[$i]);

            if ($b >= 0x20 && $b <= 0x7E) {
                $runStart = $i;
                $i++;
                while ($i < $len) {
                    $nb = ord($text[$i]);
                    if ($nb < 0x20 || $nb > 0x7E) {
                        break;
                    }
                    $i++;
                }
                $runLen = $i - $runStart;
                $out .= substr($text, $runStart, $runLen);
                if ($buildMap) {
                    for ($k = 0; $k < $runLen; $k++) {
                        $map .= pack('N', $cleanPos + $k);
                    }
                }
                $cleanPos += $runLen;
                continue;
            }

            if ($b === 0x1B) {
                $seqStart = $i;
                $p = $i + 1;
                while ($p < $len && self::isVt500IgnoredControl(ord($text[$p]))) {
                    $p++;
                }
                if ($p >= $len) {
                    $i = $p;
                } else {
                    $next = ord($text[$p]);
                    if ($next === 0x5B) {
                        $csi = self::scanCsiSequence($text, $p + 1, $len);
                        $i = $csi['next_pos'];
                    } elseif ($next === 0x5D) {
                        $i = self::scanStringEscapeEnd($text, $p + 1, $len, true);
                    } elseif ($next === 0x50 || $next === 0x58 || $next === 0x5E || $next === 0x5F) {
                        $i = self::scanStringEscapeEnd($text, $p + 1, $len, false);
                    } elseif ($next >= 0x20 && $next <= 0x2F) {
                        $i = $p + 1;
                        while ($i < $len) {
                            $nb = ord($text[$i]);
                            if (($nb >= 0x20 && $nb <= 0x2F) || self::isVt500IgnoredControl($nb)) {
                                $i++;
                            } else {
                                break;
                            }
                        }
                        if ($i < $len && ord($text[$i]) >= 0x30 && ord($text[$i]) <= 0x7E) {
                            $i++;
                        }
                    } elseif ($next >= 0x30 && $next <= 0x7E) {
                        $i = $p + 1;
                    } else {
                        $i = $p;
                    }
                }

                if ($buildMap) {
                    $map .= str_repeat(pack('N', $cleanPos), $i - $seqStart);
                }
                continue;
            }

            if ($b < 0x20 || $b === 0x7F) {
                if ($preserveNewlines && ($b === 0x0A || $b === 0x0D)) {
                    $step = ($b === 0x0D && $i + 1 < $len && ord($text[$i + 1]) === 0x0A) ? 2 : 1;
                    $out .= "\n";
                    if ($buildMap) {
                        $packed = pack('N', $cleanPos);
                        $map .= ($step === 2) ? ($packed . $packed) : $packed;
                    }
                    $cleanPos++;
                    $i += $step;
                    continue;
                }
                $out .= ' ';
                if ($buildMap) {
                    $map .= pack('N', $cleanPos);
                }
                $cleanPos++;
                $i++;
                continue;
            }

            if ($b === 0xC2 && $i + 1 < $len) {
                $next = ord($text[$i + 1]);
                if ($next >= 0x80 && $next <= 0x9F) {
                    $seqStart = $i;
                    if ($next === 0x9B) {
                        $csi = self::scanCsiSequence($text, $i + 2, $len);
                        $i = $csi['next_pos'];
                        if ($buildMap) {
                            $map .= str_repeat(pack('N', $cleanPos), $i - $seqStart);
                        }
                    } elseif ($next === 0x9D) {
                        $i = self::scanStringEscapeEnd($text, $i + 2, $len, true);
                        if ($buildMap) {
                            $map .= str_repeat(pack('N', $cleanPos), $i - $seqStart);
                        }
                    } elseif ($next === 0x90 || $next === 0x98 || $next === 0x9E || $next === 0x9F) {
                        $i = self::scanStringEscapeEnd($text, $i + 2, $len, false);
                        if ($buildMap) {
                            $map .= str_repeat(pack('N', $cleanPos), $i - $seqStart);
                        }
                    } else {
                        $out .= ' ';
                        if ($buildMap) {
                            $packed = pack('N', $cleanPos);
                            $map .= $packed . $packed;
                        }
                        $cleanPos++;
                        $i += 2;
                    }
                    continue;
                }
            }

            if ($b === 0xE2 && $i + 2 < $len && ord($text[$i + 1]) === 0x80) {
                $third = ord($text[$i + 2]);
                if ($third === 0xA8 || $third === 0xA9) {
                    $out .= ' ';
                    if ($buildMap) {
                        $packed = pack('N', $cleanPos);
                        $map .= $packed . $packed . $packed;
                    }
                    $cleanPos++;
                    $i += 3;
                    continue;
                }
            }

            if ($b >= 0xC2) {
                $utf8Len = self::validUtf8MultibyteLen($text, $i, $len);
                if ($utf8Len > 0) {
                    $out .= substr($text, $i, $utf8Len);
                    if ($buildMap) {
                        for ($k = 0; $k < $utf8Len; $k++) {
                            $map .= pack('N', $cleanPos + $k);
                        }
                    }
                    $cleanPos += $utf8Len;
                    $i += $utf8Len;
                    continue;
                }
            }

            if ($b <= 0x9F) {
                $seqStart = $i;
                if ($b === 0x9B) {
                    $csi = self::scanCsiSequence($text, $i + 1, $len);
                    $i = $csi['next_pos'];
                } elseif ($b === 0x9D) {
                    $i = self::scanStringEscapeEnd($text, $i + 1, $len, true);
                } elseif ($b === 0x90 || $b === 0x98 || $b === 0x9E || $b === 0x9F) {
                    $i = self::scanStringEscapeEnd($text, $i + 1, $len, false);
                } else {
                    $i++;
                }
                if ($buildMap) {
                    $map .= str_repeat(pack('N', $cleanPos), $i - $seqStart);
                }
                continue;
            }

            $out .= $text[$i];
            if ($buildMap) {
                $map .= pack('N', $cleanPos);
            }
            $cleanPos++;
            $i++;
        }

        if ($buildMap) {
            $map .= pack('N', $cleanPos);
        }

        return [
            'clean'        => $out,
            'raw_to_clean' => $buildMap ? $map : null,
        ];
    }

    /**
     * @return array{text: string, starts: string, ends: string, has_non_sgr_params: bool}
     */
    private static function buildPreservingProjection(string $slice, int $baseOffset, bool $stripNonSgrCsiParams): array
    {
        $len = strlen($slice);
        $out = '';
        $starts = '';
        $ends = '';
        $hasNonSgrParams = false;
        $pendingBareEsc = false;
        $refusedFailBel = -1;
        $refusedFailSt = -1;
        $i = 0;

        while ($i < $len) {
            $b = ord($slice[$i]);

            $csiIntroLen = 0;
            if ($pendingBareEsc) {
                if (self::isVt500IgnoredControl($b)) {
                    $i++;
                    continue;
                }
                if ($b === 0x5B) {
                    $pendingBareEsc = false;
                    $csiIntroLen = 1;
                } elseif ($b === 0x5D || $b === 0x50 || $b === 0x58 || $b === 0x5E || $b === 0x5F) {
                    $pendingBareEsc = false;
                    if ($b === 0x5D) {
                        $refusedEnd = self::scanRefusedStringEscapeEnd($slice, $i + 1, $len, true, $refusedFailBel);
                    } else {
                        $refusedEnd = self::scanRefusedStringEscapeEnd($slice, $i + 1, $len, false, $refusedFailSt);
                    }
                    if ($refusedEnd !== -1) {
                        $i = $refusedEnd;
                        continue;
                    }
                }
            }

            if ($csiIntroLen === 0 && $b >= 0x20 && $b <= 0x7E) {
                $pendingBareEsc = false;
                $runStart = $i;
                $i++;
                while ($i < $len) {
                    $nb = ord($slice[$i]);
                    if ($nb < 0x20 || $nb > 0x7E) {
                        break;
                    }
                    $i++;
                }
                $out .= substr($slice, $runStart, $i - $runStart);
                for ($k = $runStart; $k < $i; $k++) {
                    $starts .= pack('N', $baseOffset + $k);
                    $ends .= pack('N', $baseOffset + $k + 1);
                }
                continue;
            }

            if ($csiIntroLen === 0) {
                if ($b === 0x1B) {
                    $peekAfterEsc = $i + 1;
                    while ($peekAfterEsc < $len && self::isVt500IgnoredControl(ord($slice[$peekAfterEsc]))) {
                        $peekAfterEsc++;
                    }
                    if ($peekAfterEsc < $len && ord($slice[$peekAfterEsc]) === 0x5B) {
                        $csiIntroLen = $peekAfterEsc - $i + 1;
                    }
                } elseif ($b === 0xC2 && $i + 1 < $len && ord($slice[$i + 1]) === 0x9B) {
                    $csiIntroLen = 2;
                } elseif ($b === 0x9B) {
                    $csiIntroLen = 1;
                }
            }

            if ($csiIntroLen > 0) {
                $paramStart = $i + $csiIntroLen;
                $csi = self::scanCsiSequence($slice, $paramStart, $len);
                $paramEnd = $csi['param_end'];
                $interEnd = $csi['inter_end'];
                $finalPos = $csi['final_pos'];
                $finalByte = $csi['final_byte'];
                $j = $csi['next_pos'];

                if (self::isStandardStripCsi($slice, $paramStart, $paramEnd, $interEnd, $finalPos, $finalByte)) {
                    $i = $j;
                    continue;
                }

                if (self::hasNonIgnoredBytes($slice, $paramStart, $interEnd)) {
                    $hasNonSgrParams = true;
                }

                if ($stripNonSgrCsiParams) {
                    if ($finalPos !== -1) {
                        $out .= chr($finalByte);
                        $starts .= pack('N', $baseOffset + $finalPos);
                        $ends .= pack('N', $baseOffset + $finalPos + 1);
                    }
                    $i = $j;
                    continue;
                }

                for ($k = $paramStart; $k < $j; $k++) {
                    if (!self::isVt500IgnoredControl(ord($slice[$k]))) {
                        $out .= $slice[$k];
                        $starts .= pack('N', $baseOffset + $k);
                        $ends .= pack('N', $baseOffset + $k + 1);
                    }
                }
                $i = $j;
                continue;
            }

            if ($b === 0x1B) {
                $p = $i + 1;
                while ($p < $len && self::isVt500IgnoredControl(ord($slice[$p]))) {
                    $p++;
                }
                if ($p >= $len) {
                    $pendingBareEsc = true;
                    $i = $p;
                    continue;
                }
                $next = ord($slice[$p]);
                if ($next === 0x5D) {
                    $i = self::scanStringEscapeEnd($slice, $p + 1, $len, true);
                    continue;
                }
                if ($next === 0x50 || $next === 0x58 || $next === 0x5E || $next === 0x5F) {
                    $i = self::scanStringEscapeEnd($slice, $p + 1, $len, false);
                    continue;
                }
                if ($next >= 0x20 && $next <= 0x2F) {
                    $interStart = $p;
                    $j = $p + 1;
                    while ($j < $len) {
                        $nb = ord($slice[$j]);
                        if (($nb >= 0x20 && $nb <= 0x2F) || self::isVt500IgnoredControl($nb)) {
                            $j++;
                        } else {
                            break;
                        }
                    }
                    $finalPos = -1;
                    if ($j < $len && ord($slice[$j]) >= 0x30 && ord($slice[$j]) <= 0x7E) {
                        $finalPos = $j;
                        $j++;
                    }
                    $hasNonSgrParams = true;
                    if ($stripNonSgrCsiParams) {
                        if ($finalPos !== -1) {
                            $out .= $slice[$finalPos];
                            $starts .= pack('N', $baseOffset + $finalPos);
                            $ends .= pack('N', $baseOffset + $finalPos + 1);
                        }
                    } else {
                        for ($k = $interStart; $k < $j; $k++) {
                            if (!self::isVt500IgnoredControl(ord($slice[$k]))) {
                                $out .= $slice[$k];
                                $starts .= pack('N', $baseOffset + $k);
                                $ends .= pack('N', $baseOffset + $k + 1);
                            }
                        }
                    }
                    $i = $j;
                    continue;
                }
                if ($next >= 0x30 && $next <= 0x7E) {
                    $out .= $slice[$p];
                    $starts .= pack('N', $baseOffset + $p);
                    $ends .= pack('N', $baseOffset + $p + 1);
                    $i = $p + 1;
                    continue;
                }
                $pendingBareEsc = true;
                $i = $p;
                continue;
            }

            if ($b < 0x20 || $b === 0x7F) {
                $pendingBareEsc = false;
                $out .= ' ';
                $starts .= pack('N', $baseOffset + $i);
                $ends .= pack('N', $baseOffset + $i + 1);
                $i++;
                continue;
            }

            if ($b === 0xC2 && $i + 1 < $len) {
                $next = ord($slice[$i + 1]);
                if ($next >= 0x80 && $next <= 0x9F) {
                    if ($next === 0x9D) {
                        $i = self::scanStringEscapeEnd($slice, $i + 2, $len, true);
                    } elseif ($next === 0x90 || $next === 0x98 || $next === 0x9E || $next === 0x9F) {
                        $i = self::scanStringEscapeEnd($slice, $i + 2, $len, false);
                    } else {
                        $pendingBareEsc = false;
                        $out .= ' ';
                        $starts .= pack('N', $baseOffset + $i);
                        $ends .= pack('N', $baseOffset + $i + 2);
                        $i += 2;
                    }
                    continue;
                }
            }

            if ($b === 0xE2 && $i + 2 < $len && ord($slice[$i + 1]) === 0x80) {
                $third = ord($slice[$i + 2]);
                if ($third === 0xA8 || $third === 0xA9) {
                    $pendingBareEsc = false;
                    $out .= ' ';
                    $starts .= pack('N', $baseOffset + $i);
                    $ends .= pack('N', $baseOffset + $i + 3);
                    $i += 3;
                    continue;
                }
            }

            if ($b >= 0xC2) {
                $utf8Len = self::validUtf8MultibyteLen($slice, $i, $len);
                if ($utf8Len > 0) {
                    $pendingBareEsc = false;
                    $out .= substr($slice, $i, $utf8Len);
                    for ($k = 0; $k < $utf8Len; $k++) {
                        $starts .= pack('N', $baseOffset + $i + $k);
                        $ends .= pack('N', $baseOffset + $i + $k + 1);
                    }
                    $i += $utf8Len;
                    continue;
                }
            }

            if ($b <= 0x9F) {
                if ($b === 0x9D) {
                    $i = self::scanStringEscapeEnd($slice, $i + 1, $len, true);
                } elseif ($b === 0x90 || $b === 0x98 || $b === 0x9E || $b === 0x9F) {
                    $i = self::scanStringEscapeEnd($slice, $i + 1, $len, false);
                } else {
                    $i++;
                }
                continue;
            }

            $out .= $slice[$i];
            $starts .= pack('N', $baseOffset + $i);
            $ends .= pack('N', $baseOffset + $i + 1);
            $i++;
        }

        return [
            'text'               => $out,
            'starts'             => $starts,
            'ends'               => $ends,
            'has_non_sgr_params' => $hasNonSgrParams,
        ];
    }

    private static function parseHexSlice(string $text, int $start, int $length): int
    {
        $end = $start + $length;
        if ($start < 0 || $end > strlen($text)) {
            return -1;
        }
        $slice = substr($text, $start, $length);
        if (!ctype_xdigit($slice)) {
            return -1;
        }

        return (int) hexdec($slice);
    }

    private static function isWordByte(int $ord): bool
    {
        return ($ord >= 0x30 && $ord <= 0x39)
            || ($ord >= 0x41 && $ord <= 0x5A)
            || ($ord >= 0x61 && $ord <= 0x7A)
            || $ord === 0x5F;
    }

    private static function isCredentialPrefixBoundary(string $text, int $idx): bool
    {
        if ($idx <= 0) {
            return true;
        }
        if (!self::isAsciiAlnum($text[$idx - 1])) {
            return true;
        }

        return self::isSecretStartBoundary($text, $idx);
    }

    private static function isSecretStartBoundary(string $text, int $idx): bool
    {
        if ($idx <= 0) {
            return true;
        }
        $prev = ord($text[$idx - 1]);
        if (!self::isWordByte($prev)) {
            return true;
        }
        if ($idx >= 2 && $text[$idx - 2] === '\\' && in_array($prev, [0x6E, 0x72, 0x74, 0x62, 0x66, 0x76, 0x30], true)) {
            return true;
        }
        if ($idx >= 3 && $text[$idx - 3] === '%') {
            $cp = self::parseHexSlice($text, $idx - 2, 2);
            if ($cp >= 0 && ($cp <= 0x1F || $cp === 0x7F)) {
                return true;
            }
        }
        if ($idx >= 4 && $text[$idx - 4] === '\\' && ($text[$idx - 3] === 'x' || $text[$idx - 3] === 'X')) {
            $cp = self::parseHexSlice($text, $idx - 2, 2);
            if ($cp >= 0 && ($cp <= 0x1F || $cp === 0x7F)) {
                return true;
            }
        }
        if ($idx >= 6 && $text[$idx - 6] === '\\' && ($text[$idx - 5] === 'u' || $text[$idx - 5] === 'U')) {
            $cp = self::parseHexSlice($text, $idx - 4, 4);
            if ($cp >= 0 && ($cp <= 0x1F || $cp === 0x7F)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array{text: string, starts: ?string, ends: ?string, base_offset: int} $state
     * @return array{state: array{text: string, starts: string, ends: string, base_offset: int}, changed: bool}
     */
    private static function decodeOnePass(array $state): array
    {
        $text = $state['text'];
        $startsBin = $state['starts'];
        $endsBin = $state['ends'];
        $baseOffset = $state['base_offset'];
        $len = strlen($text);

        $out = '';
        $outStarts = '';
        $outEnds = '';
        $changed = false;
        $i = 0;

        while ($i < $len) {
            $ch = $text[$i];

            if ($ch === '\\') {
                $j = $i;
                while ($j < $len && $text[$j] === '\\') {
                    $j++;
                }

                if ($j < $len) {
                    $next = $text[$j];
                    $runLen = $j - $i;
                    $decodedChar = null;
                    $escapeEnd = -1;

                    if ($next === '/') {
                        $decodedChar = '/';
                        $escapeEnd = $j;
                    } elseif (($runLen % 2) === 1 && in_array($next, ['n', 'r', 't', 'b', 'f', 'v', '0'], true)) {
                        $decodedChar = ' ';
                        $escapeEnd = $j;
                    } elseif (($next === 'x' || $next === 'X') && $j + 2 < $len) {
                        $cp = self::parseHexSlice($text, $j + 1, 2);
                        if ($cp >= 0x20 && $cp <= 0x7E) {
                            $decodedChar = chr($cp);
                            $escapeEnd = $j + 2;
                        } elseif ($cp >= 0x00 && ($cp <= 0x1F || $cp === 0x7F)) {
                            $decodedChar = ' ';
                            $escapeEnd = $j + 2;
                        }
                    } elseif (($next === 'u' || $next === 'U') && $j + 2 < $len && $text[$j + 1] === '{') {
                        $closeIdx = -1;
                        $limit = min($len - 1, $j + 8);
                        for ($k = $j + 2; $k <= $limit; $k++) {
                            if ($text[$k] === '}') {
                                $closeIdx = $k;
                                break;
                            }
                        }
                        $hexLen = $closeIdx - ($j + 2);
                        if ($closeIdx !== -1 && $hexLen >= 1 && $hexLen <= 6) {
                            $cp = self::parseHexSlice($text, $j + 2, $hexLen);
                            if ($cp >= 0x20 && $cp <= 0x7E) {
                                $decodedChar = chr($cp);
                                $escapeEnd = $closeIdx;
                            } elseif ($cp >= 0x00 && ($cp <= 0x1F || $cp === 0x7F)) {
                                $decodedChar = ' ';
                                $escapeEnd = $closeIdx;
                            }
                        }
                    } elseif (($next === 'u' || $next === 'U') && $j + 4 < $len) {
                        $cp = self::parseHexSlice($text, $j + 1, 4);
                        if ($cp >= 0x20 && $cp <= 0x7E) {
                            $decodedChar = chr($cp);
                            $escapeEnd = $j + 4;
                        } elseif ($cp >= 0x00 && ($cp <= 0x1F || $cp === 0x7F)) {
                            $decodedChar = ' ';
                            $escapeEnd = $j + 4;
                        }
                    }

                    if ($decodedChar !== null) {
                        $out .= $decodedChar;
                        if ($startsBin !== null && $endsBin !== null) {
                            $outStarts .= substr($startsBin, $i * 4, 4);
                            $outEnds .= substr($endsBin, $escapeEnd * 4, 4);
                        } else {
                            $outStarts .= pack('N', $baseOffset + $i);
                            $outEnds .= pack('N', $baseOffset + $escapeEnd + 1);
                        }
                        $changed = true;
                        $i = $escapeEnd + 1;
                        continue;
                    }
                }

                $bsLen = $j - $i;
                $out .= substr($text, $i, $bsLen);
                if ($startsBin !== null && $endsBin !== null) {
                    $outStarts .= substr($startsBin, $i * 4, $bsLen * 4);
                    $outEnds .= substr($endsBin, $i * 4, $bsLen * 4);
                } else {
                    for ($k = $i; $k < $j; $k++) {
                        $outStarts .= pack('N', $baseOffset + $k);
                        $outEnds .= pack('N', $baseOffset + $k + 1);
                    }
                }
                $i = $j;
                continue;
            }

            if ($ch === '%' && $i + 2 < $len) {
                $cp = self::parseHexSlice($text, $i + 1, 2);
                if ($cp >= 0x20 && $cp <= 0x7E) {
                    $out .= chr($cp);
                    if ($startsBin !== null && $endsBin !== null) {
                        $outStarts .= substr($startsBin, $i * 4, 4);
                        $outEnds .= substr($endsBin, ($i + 2) * 4, 4);
                    } else {
                        $outStarts .= pack('N', $baseOffset + $i);
                        $outEnds .= pack('N', $baseOffset + $i + 3);
                    }
                    $changed = true;
                    $i += 3;
                    continue;
                }
                if ($cp >= 0x00 && ($cp <= 0x1F || $cp === 0x7F)) {
                    $out .= ' ';
                    if ($startsBin !== null && $endsBin !== null) {
                        $outStarts .= substr($startsBin, $i * 4, 4);
                        $outEnds .= substr($endsBin, ($i + 2) * 4, 4);
                    } else {
                        $outStarts .= pack('N', $baseOffset + $i);
                        $outEnds .= pack('N', $baseOffset + $i + 3);
                    }
                    $changed = true;
                    $i += 3;
                    continue;
                }
            }

            $runStart = $i;
            $i++;
            while ($i < $len && $text[$i] !== '\\' && $text[$i] !== '%') {
                $i++;
            }
            $runLen = $i - $runStart;
            $out .= substr($text, $runStart, $runLen);
            if ($startsBin !== null && $endsBin !== null) {
                $outStarts .= substr($startsBin, $runStart * 4, $runLen * 4);
                $outEnds .= substr($endsBin, $runStart * 4, $runLen * 4);
            } else {
                for ($k = $runStart; $k < $i; $k++) {
                    $outStarts .= pack('N', $baseOffset + $k);
                    $outEnds .= pack('N', $baseOffset + $k + 1);
                }
            }
        }

        return [
            'state' => [
                'text'        => $out,
                'starts'      => $outStarts,
                'ends'        => $outEnds,
                'base_offset' => 0,
            ],
            'changed' => $changed,
        ];
    }

    /**
     * @param list<array{0: int, 1: int}> $spans
     */
    private static function pushMappedSpan(
        int $offset,
        int $endOffset,
        ?string $startsBin,
        ?string $endsBin,
        int $baseOffset,
        array &$spans
    ): void {
        if ($endOffset < $offset) {
            return;
        }
        $spanStart = $startsBin !== null ? self::u32At($startsBin, $offset) : ($baseOffset + $offset);
        $spanEnd = $endsBin !== null ? self::u32At($endsBin, $endOffset) : ($baseOffset + $endOffset + 1);
        if ($spanEnd > $spanStart && $spanStart >= 0) {
            $spans[] = [$spanStart, $spanEnd];
        }
    }

    /**
     * @param list<array{0: int, 1: int}> $spans
     */
    private static function collectSubstringSpans(
        string $haystack,
        string $needle,
        bool $caseInsensitive,
        ?string $startsBin,
        ?string $endsBin,
        int $baseOffset,
        array &$spans
    ): void {
        $needleLen = strlen($needle);
        $hayLen = strlen($haystack);
        if ($needleLen === 0 || $needleLen > $hayLen) {
            return;
        }

        $searchHay = $caseInsensitive ? strtolower($haystack) : $haystack;
        $searchNeedle = $caseInsensitive ? strtolower($needle) : $needle;
        $pos = 0;

        while ($pos <= $hayLen - $needleLen) {
            $idx = strpos($searchHay, $searchNeedle, $pos);
            if ($idx === false) {
                break;
            }
            self::pushMappedSpan($idx, $idx + $needleLen - 1, $startsBin, $endsBin, $baseOffset, $spans);
            $pos = $idx + $needleLen;
        }
    }

    private static function precededByAuthScheme(string $text, int $offset): bool
    {
        foreach (['hmac-sha256', 'bearer', 'basic', 'token', 'digest', 'oauth'] as $scheme) {
            $sLen = strlen($scheme);
            if ($offset >= $sLen && strtolower(substr($text, $offset - $sLen, $sLen)) === $scheme) {
                return true;
            }
        }

        return false;
    }

    private static function matchKnownAuthSchemeLen(string $text, int $pos, int $len): int
    {
        foreach (['hmac-sha256', 'bearer', 'basic', 'token', 'digest', 'oauth'] as $scheme) {
            $sLen = strlen($scheme);
            if ($pos + $sLen <= $len && strncasecmp(substr($text, $pos, $sLen), $scheme, $sLen) === 0) {
                $after = $pos + $sLen;
                if ($after >= $len || !self::isWordByte(ord($text[$after]))) {
                    return $sLen;
                }
            }
        }

        return 0;
    }

    /**
     * Strictly O(N) RFC 9110 AuthHeaderForwardTracker state builder & forward step.
     *
     * @return array<string, mixed>
     */
    private static function createAuthHeaderTracker(): array
    {
        return [
            'pos'                    => 0,
            'word_start'             => -1,
            'word_eligible'          => false,
            'pending_auth_name'      => false,
            'active'                 => false,
            'brace_depth'            => 0,
            'bracket_depth'          => 0,
            'active_brace_depth'     => 0,
            'active_bracket_depth'   => 0,
            'outer_quote_char'       => '',
            'active_outer_quote'     => '',
            'expect_value_quote'     => false,
            'value_quote_char'       => '',
            'inner_quote_char'       => '',
            'started_known_scheme'   => false,
            'bare_tokens'            => 0,
            'in_bare_token'          => false,
            'cur_token_has_eq'       => false,
        ];
    }

    /**
     * Advance AuthHeaderForwardTracker monotonically to $targetIdx in amortized O(1).
     *
     * @param array<string, mixed> $t
     */
    private static function authTrackerIsActiveAt(array &$t, string $text, int $len, int $targetIdx): bool
    {
        $limit = min($targetIdx, $len);

        while ($t['pos'] < $limit) {
            $pos = (int) $t['pos'];
            $ch = $text[$pos];
            $c = ord($ch);

            if ($t['active']) {
                if ($t['expect_value_quote']) {
                    if ($ch === ' ' || $ch === "\t") {
                        $t['pos'] = $pos + 1;
                        continue;
                    }
                    if ($ch === "\r" || $ch === "\n") {
                        $afterNl = $pos + 1;
                        if ($ch === "\r" && $afterNl < $len && $text[$afterNl] === "\n") {
                            $afterNl++;
                        }
                        if ($afterNl < $len && ($text[$afterNl] === ' ' || $text[$afterNl] === "\t")) {
                            $t['pos'] = $afterNl + 1;
                            continue;
                        }
                        $t['active'] = false;
                        $t['expect_value_quote'] = false;
                        $t['started_known_scheme'] = false;
                        $t['bare_tokens'] = 0;
                        $t['in_bare_token'] = false;
                        $t['cur_token_has_eq'] = false;
                        $t['pos'] = $afterNl;
                        continue;
                    }
                    $t['expect_value_quote'] = false;
                    if ($t['active_outer_quote'] !== '' && $ch === $t['active_outer_quote']) {
                        $t['active'] = false;
                        $t['outer_quote_char'] = '';
                        $t['active_outer_quote'] = '';
                        $t['started_known_scheme'] = false;
                        $t['bare_tokens'] = 0;
                        $t['in_bare_token'] = false;
                        $t['cur_token_has_eq'] = false;
                        $t['pos'] = $pos + 1;
                        continue;
                    }
                    if ($ch === '"' || $ch === "'") {
                        $t['value_quote_char'] = $ch;
                        $t['pos'] = $pos + 1;
                        continue;
                    }
                    $t['started_known_scheme'] = false;
                    $t['bare_tokens'] = 0;
                    $t['in_bare_token'] = false;
                    $t['cur_token_has_eq'] = false;
                    if (self::matchKnownAuthSchemeLen($text, $pos, $len) > 0) {
                        $t['started_known_scheme'] = true;
                    }
                }

                if ($t['value_quote_char'] !== '') {
                    if ($ch === '\\' && $pos + 1 < $limit) {
                        $t['pos'] = $pos + 2;
                        continue;
                    }
                    if ($ch === $t['value_quote_char']) {
                        $t['active'] = false;
                        $t['value_quote_char'] = '';
                        $t['inner_quote_char'] = '';
                        $t['started_known_scheme'] = false;
                        $t['bare_tokens'] = 0;
                        $t['in_bare_token'] = false;
                        $t['cur_token_has_eq'] = false;
                        $t['pos'] = $pos + 1;
                        continue;
                    }
                    if ($ch === "\n" || $ch === "\r") {
                        $t['active'] = false;
                        $t['value_quote_char'] = '';
                        $t['inner_quote_char'] = '';
                        $t['started_known_scheme'] = false;
                        $t['bare_tokens'] = 0;
                        $t['in_bare_token'] = false;
                        $t['cur_token_has_eq'] = false;
                    }
                    $t['pos'] = $pos + 1;
                    continue;
                }

                if ($ch === "\r" || $ch === "\n") {
                    $afterNl = $pos + 1;
                    if ($ch === "\r" && $afterNl < $len && $text[$afterNl] === "\n") {
                        $afterNl++;
                    }
                    if ($afterNl < $len && ($text[$afterNl] === ' ' || $text[$afterNl] === "\t")) {
                        if ($t['in_bare_token']) {
                            if (!$t['cur_token_has_eq']) {
                                $t['bare_tokens']++;
                            }
                            $t['in_bare_token'] = false;
                            $t['cur_token_has_eq'] = false;
                        }
                        $t['pos'] = $afterNl + 1;
                        continue;
                    }
                    $t['active'] = false;
                    $t['inner_quote_char'] = '';
                    $t['outer_quote_char'] = '';
                    $t['active_outer_quote'] = '';
                    $t['started_known_scheme'] = false;
                    $t['bare_tokens'] = 0;
                    $t['in_bare_token'] = false;
                    $t['cur_token_has_eq'] = false;
                    $t['pos'] = $afterNl;
                    continue;
                }

                if ($t['inner_quote_char'] !== '') {
                    if ($ch === '\\' && $pos + 1 < $limit) {
                        $t['pos'] = $pos + 2;
                        continue;
                    }
                    if ($t['active_outer_quote'] !== '' && $ch === $t['active_outer_quote']) {
                        $t['active'] = false;
                        $t['inner_quote_char'] = '';
                        $t['outer_quote_char'] = '';
                        $t['active_outer_quote'] = '';
                        $t['started_known_scheme'] = false;
                        $t['bare_tokens'] = 0;
                        $t['in_bare_token'] = false;
                        $t['cur_token_has_eq'] = false;
                        $t['pos'] = $pos + 1;
                        continue;
                    }
                    if ($ch === $t['inner_quote_char']) {
                        $t['inner_quote_char'] = '';
                    }
                    $t['pos'] = $pos + 1;
                    continue;
                }

                if ($t['active_outer_quote'] !== '' && $ch === '\\' && $pos + 1 < $limit) {
                    $t['pos'] = $pos + 2;
                    continue;
                }
                if ($t['active_outer_quote'] !== '' && $ch === $t['active_outer_quote']) {
                    $t['active'] = false;
                    $t['outer_quote_char'] = '';
                    $t['active_outer_quote'] = '';
                    $t['inner_quote_char'] = '';
                    $t['started_known_scheme'] = false;
                    $t['bare_tokens'] = 0;
                    $t['in_bare_token'] = false;
                    $t['cur_token_has_eq'] = false;
                    $t['pos'] = $pos + 1;
                    continue;
                }

                if ($ch === ' ' || $ch === "\t") {
                    if ($t['in_bare_token']) {
                        if (!$t['cur_token_has_eq']) {
                            $t['bare_tokens']++;
                        }
                        $t['in_bare_token'] = false;
                        $t['cur_token_has_eq'] = false;
                    }
                    $t['pos'] = $pos + 1;
                    continue;
                }

                if ($ch === ',' || $ch === ';') {
                    $t['in_bare_token'] = false;
                    $t['cur_token_has_eq'] = false;
                    $t['bare_tokens'] = 0;
                    $t['pos'] = $pos + 1;
                    continue;
                }

                if ($ch === '"' || $ch === "'") {
                    if (!$t['started_known_scheme'] && $t['bare_tokens'] >= 2) {
                        $t['active'] = false;
                        $t['active_outer_quote'] = '';
                        $t['started_known_scheme'] = false;
                        $t['bare_tokens'] = 0;
                        $t['in_bare_token'] = false;
                        $t['cur_token_has_eq'] = false;
                        continue;
                    }
                    $t['in_bare_token'] = false;
                    $t['cur_token_has_eq'] = false;
                    $t['inner_quote_char'] = $ch;
                    $t['pos'] = $pos + 1;
                    continue;
                }

                if ($ch === '{') {
                    if ($t['active_outer_quote'] === '') {
                        $t['brace_depth']++;
                    }
                    $t['pos'] = $pos + 1;
                    continue;
                }

                if ($ch === '}') {
                    if (
                        $t['active_outer_quote'] === ''
                        && $t['brace_depth'] > 0
                        && !($pos + 1 < $len && self::isAsciiAlnum($text[$pos + 1]))
                    ) {
                        $closingEnclosing = $t['brace_depth'] <= $t['active_brace_depth'];
                        $t['brace_depth']--;
                        if ($closingEnclosing) {
                            $t['active'] = false;
                            $t['active_outer_quote'] = '';
                            $t['started_known_scheme'] = false;
                            $t['bare_tokens'] = 0;
                            $t['in_bare_token'] = false;
                            $t['cur_token_has_eq'] = false;
                        }
                        $t['pos'] = $pos + 1;
                        continue;
                    }
                    if (!$t['started_known_scheme'] && !$t['in_bare_token']) {
                        if ($t['bare_tokens'] >= 2) {
                            $t['active'] = false;
                            $t['active_outer_quote'] = '';
                            $t['started_known_scheme'] = false;
                            $t['bare_tokens'] = 0;
                            $t['in_bare_token'] = false;
                            $t['cur_token_has_eq'] = false;
                            continue;
                        }
                        $t['in_bare_token'] = true;
                        $t['cur_token_has_eq'] = false;
                    }
                    $t['pos'] = $pos + 1;
                    continue;
                }

                if ($ch === '[') {
                    if ($t['active_outer_quote'] === '') {
                        $t['bracket_depth']++;
                    }
                    $t['pos'] = $pos + 1;
                    continue;
                }

                if ($ch === ']') {
                    if (
                        $t['active_outer_quote'] === ''
                        && $t['bracket_depth'] > 0
                        && !($pos + 1 < $len && self::isAsciiAlnum($text[$pos + 1]))
                    ) {
                        $closingEnclosing = $t['bracket_depth'] <= $t['active_bracket_depth'];
                        $t['bracket_depth']--;
                        if ($closingEnclosing) {
                            $t['active'] = false;
                            $t['active_outer_quote'] = '';
                            $t['started_known_scheme'] = false;
                            $t['bare_tokens'] = 0;
                            $t['in_bare_token'] = false;
                            $t['cur_token_has_eq'] = false;
                        }
                        $t['pos'] = $pos + 1;
                        continue;
                    }
                    if (!$t['started_known_scheme'] && !$t['in_bare_token']) {
                        if ($t['bare_tokens'] >= 2) {
                            $t['active'] = false;
                            $t['active_outer_quote'] = '';
                            $t['started_known_scheme'] = false;
                            $t['bare_tokens'] = 0;
                            $t['in_bare_token'] = false;
                            $t['cur_token_has_eq'] = false;
                            continue;
                        }
                        $t['in_bare_token'] = true;
                        $t['cur_token_has_eq'] = false;
                    }
                    $t['pos'] = $pos + 1;
                    continue;
                }

                if (!$t['started_known_scheme']) {
                    if (!$t['in_bare_token']) {
                        if ($t['bare_tokens'] >= 2) {
                            $t['active'] = false;
                            $t['active_outer_quote'] = '';
                            $t['started_known_scheme'] = false;
                            $t['bare_tokens'] = 0;
                            $t['in_bare_token'] = false;
                            $t['cur_token_has_eq'] = false;
                            continue;
                        }
                        $t['in_bare_token'] = true;
                        $t['cur_token_has_eq'] = ($ch === '=');
                    } elseif ($ch === '=') {
                        $t['cur_token_has_eq'] = true;
                    }
                }
                $t['pos'] = $pos + 1;
                continue;
            }

            // Inactive mode
            if ($t['outer_quote_char'] !== '' && $ch === '\\' && $pos + 1 < $limit) {
                if ($t['word_start'] !== -1) {
                    $word = strtolower(substr($text, $t['word_start'], $pos - $t['word_start']));
                    $t['pending_auth_name'] = $t['word_eligible']
                        && ($word === 'authorization' || $word === 'proxy-authorization' || $word === 'proxy_authorization');
                    $t['word_start'] = -1;
                    $t['word_eligible'] = false;
                }
                $t['pos'] = $pos + 2;
                continue;
            }

            if (self::isAsciiAlphaOrd($c) || $ch === '-' || $ch === '_') {
                if ($t['word_start'] === -1) {
                    $t['word_start'] = $pos;
                    $t['word_eligible'] = ($pos === 0 || !self::isAsciiAlnum($text[$pos - 1]));
                }
                $t['pending_auth_name'] = false;
            } else {
                if ($t['word_start'] !== -1) {
                    $word = strtolower(substr($text, $t['word_start'], $pos - $t['word_start']));
                    $t['pending_auth_name'] = $t['word_eligible']
                        && ($word === 'authorization' || $word === 'proxy-authorization' || $word === 'proxy_authorization');
                    $t['word_start'] = -1;
                    $t['word_eligible'] = false;
                }
                if ($ch === "\n" || $ch === "\r") {
                    $t['outer_quote_char'] = '';
                } elseif ($ch === '"') {
                    $t['outer_quote_char'] = $t['outer_quote_char'] === '"' ? '' : '"';
                } elseif ($t['outer_quote_char'] === '') {
                    if ($ch === '{') {
                        $t['brace_depth']++;
                    } elseif ($ch === '}' && $t['brace_depth'] > 0) {
                        $t['brace_depth']--;
                    } elseif ($ch === '[') {
                        $t['bracket_depth']++;
                    } elseif ($ch === ']' && $t['bracket_depth'] > 0) {
                        $t['bracket_depth']--;
                    }
                }

                if ($ch === ':' || $ch === '=') {
                    if ($t['pending_auth_name']) {
                        $t['active'] = true;
                        $t['active_brace_depth'] = $t['brace_depth'];
                        $t['active_bracket_depth'] = $t['bracket_depth'];
                        $t['active_outer_quote'] = $t['outer_quote_char'];
                        $t['expect_value_quote'] = true;
                        $t['value_quote_char'] = '';
                        $t['inner_quote_char'] = '';
                        $t['started_known_scheme'] = false;
                        $t['bare_tokens'] = 0;
                        $t['in_bare_token'] = false;
                        $t['cur_token_has_eq'] = false;
                        $t['pending_auth_name'] = false;
                    }
                } elseif ($ch !== ' ' && $ch !== "\t" && $ch !== '"' && $ch !== "'" && $ch !== '\\') {
                    $t['pending_auth_name'] = false;
                }
            }

            $t['pos'] = $pos + 1;
        }

        if (!$t['active']) {
            return false;
        }
        if (
            $t['value_quote_char'] === ''
            && !$t['expect_value_quote']
            && !$t['started_known_scheme']
            && $t['bare_tokens'] >= 2
        ) {
            return false;
        }

        return true;
    }

    private static function isAuthProseWord(string $tok): bool
    {
        if (str_ends_with($tok, '.') && strlen($tok) > 1) {
            $tok = substr($tok, 0, -1);
        }
        $len = strlen($tok);
        if ($len === 0 || $len > 24) {
            return false;
        }
        $allLower = true;
        $allUpper = true;
        $titleCase = ($tok[0] >= 'A' && $tok[0] <= 'Z');
        for ($i = 0; $i < $len; $i++) {
            $c = $tok[$i];
            if ($c >= 'a' && $c <= 'z') {
                $allUpper = false;
            } elseif ($c >= 'A' && $c <= 'Z') {
                $allLower = false;
                if ($i > 0) {
                    $titleCase = false;
                }
            } else {
                return false;
            }
        }
        if (!($allLower || $allUpper || $titleCase)) {
            return false;
        }

        return isset(self::AUTH_PROSE_STOPWORDS[strtolower($tok)]);
    }

    private static function looksLikeAuthCredentialToken(string $tok): bool
    {
        $len = strlen($tok);
        if ($len < 4 || $tok === self::REDACTED || self::isAuthProseWord($tok)) {
            return false;
        }
        if ($len >= 6) {
            return true;
        }
        for ($i = 0; $i < $len; $i++) {
            $o = ord($tok[$i]);
            if (!($o >= 0x61 && $o <= 0x7A)) {
                return true;
            }
        }

        return false;
    }

    private static function isStrictChallengeParam(string $paramNameEq, string $val, bool $wasQuoted, bool $wasEscapedQuote): bool
    {
        $name = strtolower(rtrim($paramNameEq, '='));
        if (!isset(self::CHALLENGE_PARAM_NAMES[$name])) {
            return false;
        }
        if ($wasQuoted) {
            return strlen($val) <= 128 && !$wasEscapedQuote;
        }
        // Unquoted challenge param value: <= 64 tchar chars, no ':', '/', '=', '+', or JWT (>= 2 dots)
        $vLen = strlen($val);
        if ($vLen === 0 || $vLen > 64) {
            return false;
        }
        $dots = 0;
        for ($i = 0; $i < $vLen; $i++) {
            $ch = $val[$i];
            if ($ch === '.') {
                $dots++;
                if ($dots >= 2) {
                    return false;
                }
                continue;
            }
            if (self::isAsciiAlnum($ch) || str_contains('!#$%&\'*-^_`|~', $ch)) {
                continue;
            }

            return false;
        }

        return true;
    }

    private static function quotedEscapeLen(string $text, int $pos, int $len): int
    {
        if ($pos + 1 >= $len || $text[$pos] !== '\\') {
            return 0;
        }
        $next = $text[$pos + 1];
        if ($next === '\\' || $next === '"' || $next === "'" || $next === '/') {
            return 2;
        }
        if (($next === 'x' || $next === 'X') && $pos + 3 < $len && ctype_xdigit(substr($text, $pos + 2, 2))) {
            return 4;
        }
        if (($next === 'u' || $next === 'U') && $pos + 3 < $len && $text[$pos + 2] === '{') {
            $limit = min($len - 1, $pos + 9);
            for ($k = $pos + 3; $k <= $limit; $k++) {
                if ($text[$k] === '}') {
                    $hexLen = $k - ($pos + 3);
                    if ($hexLen >= 1 && $hexLen <= 6 && ctype_xdigit(substr($text, $pos + 3, $hexLen))) {
                        return $k - $pos + 1;
                    }

                    return 0;
                }
            }

            return 0;
        }
        if (($next === 'u' || $next === 'U') && $pos + 5 < $len && ctype_xdigit(substr($text, $pos + 2, 4))) {
            return 6;
        }

        return 0;
    }

    /**
     * @return array{quote:string, bs:int, len:int}
     */
    private static function matchQuoteOpener(string $text, int $pos, int $len): array
    {
        if ($pos >= $len) {
            return ['quote' => '', 'bs' => 0, 'len' => 0];
        }
        $c = $text[$pos];
        if ($c === '"' || $c === "'") {
            return ['quote' => $c, 'bs' => 0, 'len' => 1];
        }
        if ($c === '\\') {
            $p = $pos;
            while ($p < $len && $text[$p] === '\\') {
                $p++;
            }
            $bs = $p - $pos;
            if ($bs > 0 && $p < $len && ($text[$p] === '"' || $text[$p] === "'")) {
                return ['quote' => $text[$p], 'bs' => $bs, 'len' => $bs + 1];
            }
        }

        return ['quote' => '', 'bs' => 0, 'len' => 0];
    }

    /**
     * Returns true if $pos begins a JSON sibling key (`"key":` or `'key':`) immediately after a JSON value separator.
     */
    private static function isJsonSiblingKeyAt(string $text, int $pos, int $len): bool
    {
        if ($pos >= $len || ($text[$pos] !== '"' && $text[$pos] !== "'")) {
            return false;
        }
        $q = $text[$pos];
        $p = $pos + 1;
        while ($p < $len && $p - $pos <= 64) {
            if ($text[$p] === '\\') {
                $p += 2;
                continue;
            }
            if ($text[$p] === $q) {
                $after = $p + 1;
                while ($after < $len && ($text[$after] === ' ' || $text[$after] === "\t")) {
                    $after++;
                }

                return $after < $len && $text[$after] === ':';
            }
            if ($text[$p] === "\n" || $text[$p] === "\r") {
                return false;
            }
            $p++;
        }

        return false;
    }

    /**
     * Scan auth scheme tokens (`HMAC-SHA256`, `Bearer`, `Basic`, `Token`, `Digest`, `OAuth`)
     * in strict O(N) time with RFC 9110 AuthHeaderForwardTracker.
     *
     * @param list<array{0: int, 1: int}> $spans
     */
    private static function collectAuthSpans(
        string $text,
        ?string $startsBin,
        ?string $endsBin,
        int $baseOffset,
        array &$spans
    ): bool {
        $count = preg_match_all('/HMAC-SHA256|Bearer|Basic|Token|Digest|OAuth/i', $text, $matches, PREG_OFFSET_CAPTURE);
        if ($count === false) {
            return false;
        }
        if ($count === 0) {
            return true;
        }

        $len = strlen($text);
        $lastNonSepInToken = -1;
        $tracker = self::createAuthHeaderTracker();

        foreach ($matches[0] as $match) {
            $scheme = $match[0];
            $offset = $match[1];
            $schemeLen = strlen($scheme);
            $schemeEnd = $offset + $schemeLen;

            if ($schemeEnd <= $lastNonSepInToken) {
                continue;
            }

            if (!self::isSecretStartBoundary($text, $offset) && !self::precededByAuthScheme($text, $offset)) {
                continue;
            }

            $inAuthHeader = self::authTrackerIsActiveAt($tracker, $text, $len, $offset);

            $schemeOpenQuote = '';
            $schemeBsCount = 0;
            if ($offset > 0 && ($text[$offset - 1] === '"' || $text[$offset - 1] === "'")) {
                $schemeOpenQuote = $text[$offset - 1];
                $bsCount = 0;
                $bsPos = $offset - 2;
                while ($bsPos >= 0 && $text[$bsPos] === '\\') {
                    $bsCount++;
                    $bsPos--;
                }
                $schemeBsCount = (($bsCount & 1) === 1) ? $bsCount : 0;
            }
            $pos = $schemeEnd;

            if ($schemeOpenQuote !== '') {
                if ($schemeBsCount > 0) {
                    $closeMatch = self::matchQuoteOpener($text, $pos, $len);
                    if ($closeMatch['quote'] === $schemeOpenQuote && $closeMatch['bs'] === $schemeBsCount) {
                        $pos += $closeMatch['len'];
                        $schemeOpenQuote = '';
                        $schemeBsCount = 0;
                    }
                } elseif ($pos < $len && $text[$pos] === $schemeOpenQuote) {
                    $pos++;
                    $schemeOpenQuote = '';
                    $schemeBsCount = 0;
                }
            }

            $afterComma = false;
            $schemeLower = strtolower($scheme);
            $isParamScheme = ($schemeLower === 'digest' || $schemeLower === 'oauth' || $schemeLower === 'hmac-sha256');
            $firstQuotedPos = -1;

            while (true) {
                $sepStart = $pos;
                $hasNonWsSep = false;
                while ($pos < $len) {
                    $c = $text[$pos];
                    if ($c === ' ' || $c === "\t") {
                        $pos++;
                    } elseif ($c === "\r" || $c === "\n") {
                        // RFC 9110 obs-fold continuation (\r\n<SP|HTAB> or \n<SP|HTAB>)
                        $nlEnd = $pos + 1;
                        if ($c === "\r" && $nlEnd < $len && $text[$nlEnd] === "\n") {
                            $nlEnd++;
                        }
                        if ($nlEnd < $len && ($text[$nlEnd] === ' ' || $text[$nlEnd] === "\t")) {
                            $pos = $nlEnd + 1;
                            continue;
                        }
                        break;
                    } elseif ($afterComma && ($c === ',' || $c === ';')) {
                        $pos++;
                    } elseif (!$afterComma && ($c === '=' || $c === '+' || $c === ':')) {
                        $hasNonWsSep = true;
                        $pos++;
                    } else {
                        break;
                    }
                }
                if ((!$afterComma && $pos === $sepStart) || $pos >= $len) {
                    break;
                }
                // Never cross into a JSON sibling key after a comma
                if ($afterComma && self::isJsonSiblingKeyAt($text, $pos, $len)) {
                    break;
                }

                $directQ = self::matchQuoteOpener($text, $pos, $len);
                $quoteChar = $directQ['quote'];
                $quoteBs = $directQ['bs'];
                $escapedQuote = $quoteBs > 0;

                // If we are inside an enclosing JSON string (e.g. `{"msg":"Bearer \"ok\"","id":"..."}`),
                // a raw closing quote `"` closes the outer JSON string rather than opening a token.
                if (
                    $quoteChar !== ''
                    && !$escapedQuote
                    && $schemeOpenQuote !== ''
                    && $schemeBsCount === 0
                    && $quoteChar === $schemeOpenQuote
                ) {
                    break;
                }

                $quoteStart = $pos;
                $pos += $directQ['len'];

                if ($quoteChar !== '') {
                    while ($pos < $len && ($text[$pos] === ' ' || $text[$pos] === "\t")) {
                        $pos++;
                    }
                }

                $tokStart = $pos;
                if (substr($text, $tokStart, 10) === self::REDACTED) {
                    $afterRedactedPos = $tokStart + 10;
                    if ($quoteChar !== '') {
                        $afterQ = $escapedQuote ? self::matchQuoteOpener($text, $afterRedactedPos, $len) : ['quote' => '', 'bs' => 0, 'len' => 0];
                        $afterIsDelim = $afterRedactedPos >= $len
                            || ord($text[$afterRedactedPos]) < 0x20
                            || ord($text[$afterRedactedPos]) >= 0x7F
                            || (!$escapedQuote && $text[$afterRedactedPos] === $quoteChar)
                            || ($escapedQuote && $afterQ['quote'] === $quoteChar && $afterQ['bs'] === $quoteBs);
                    } else {
                        $afterIsDelim = $afterRedactedPos >= $len
                            || ord($text[$afterRedactedPos]) <= 0x20
                            || ord($text[$afterRedactedPos]) >= 0x7F
                            || str_contains(',}];"\'\\', $text[$afterRedactedPos]);
                    }
                    if ($afterIsDelim) {
                        $pos = $afterRedactedPos;
                        if ($quoteChar !== '') {
                            if ($escapedQuote) {
                                $afterClose = self::matchQuoteOpener($text, $pos, $len);
                                if ($afterClose['quote'] === $quoteChar && $afterClose['bs'] === $quoteBs) {
                                    $pos += $afterClose['len'];
                                }
                            } elseif ($pos < $len && $text[$pos] === $quoteChar) {
                                $pos++;
                            }
                        }
                        if ($pos - 1 > $lastNonSepInToken) {
                            $lastNonSepInToken = $pos - 1;
                        }
                        $sepPeek = $pos;
                        while ($sepPeek < $len && ($text[$sepPeek] === ' ' || $text[$sepPeek] === "\t")) {
                            $sepPeek++;
                        }
                        if ($sepPeek < $len && ($text[$sepPeek] === ',' || $text[$sepPeek] === ';')) {
                            $pos = $sepPeek + 1;
                            $afterComma = true;
                            continue;
                        }
                        break;
                    }
                    $pos = $afterRedactedPos;
                }

                $tokLastNonSep = -1;
                while ($pos < $len) {
                    $c = $text[$pos];
                    $ord = ord($c);
                    if ($quoteChar !== '') {
                        if (($ord < 0x20 && $c !== "\t") || $ord >= 0x7F || $c === "\r" || $c === "\n") {
                            break;
                        }
                        if ($escapedQuote && $c === '\\') {
                            $bsEnd = $pos;
                            while ($bsEnd < $len && $text[$bsEnd] === '\\') {
                                $bsEnd++;
                            }
                            $runBs = $bsEnd - $pos;
                            if ($runBs === $quoteBs && $bsEnd < $len && $text[$bsEnd] === $quoteChar) {
                                break;
                            }
                            if (
                                $schemeOpenQuote !== ''
                                && $schemeBsCount > 0
                                && $runBs === $schemeBsCount
                                && $bsEnd < $len
                                && $text[$bsEnd] === $schemeOpenQuote
                            ) {
                                break;
                            }
                            if (($runBs & 1) === 0) {
                                $tokLastNonSep = $bsEnd - 1;
                                $pos = $bsEnd;
                                continue;
                            }
                            $escAdv = self::quotedEscapeLen($text, $bsEnd - 1, $len);
                            if ($escAdv > 0) {
                                $tokLastNonSep = ($bsEnd - 1) + $escAdv - 1;
                                $pos = ($bsEnd - 1) + $escAdv;
                                continue;
                            }
                            if ($runBs > 1) {
                                $tokLastNonSep = $bsEnd - 2;
                                $pos = $bsEnd - 1;
                            }
                            break;
                        }
                        if (!$escapedQuote && $c === $quoteChar) {
                            break;
                        }
                        if ($c === '\\') {
                            $bsEnd = $pos;
                            while ($bsEnd < $len && $text[$bsEnd] === '\\') {
                                $bsEnd++;
                            }
                            $runBs = $bsEnd - $pos;
                            if (($runBs & 1) === 0) {
                                $tokLastNonSep = $bsEnd - 1;
                                $pos = $bsEnd;
                                continue;
                            }
                            $escAdv = self::quotedEscapeLen($text, $bsEnd - 1, $len);
                            if ($escAdv > 0) {
                                $tokLastNonSep = ($bsEnd - 1) + $escAdv - 1;
                                $pos = ($bsEnd - 1) + $escAdv;
                                continue;
                            }
                            if ($runBs > 1) {
                                $tokLastNonSep = $bsEnd - 2;
                                $pos = $bsEnd - 1;
                            }
                            break;
                        }
                        if ($c !== ' ' && $c !== "\t" && $c !== '=' && $c !== '+' && $c !== ':') {
                            $tokLastNonSep = $pos;
                        }
                        $pos++;
                        continue;
                    }
                    if ($ord <= 0x20 || $ord >= 0x7F) {
                        break;
                    }
                    if ($c === ',' || $c === '}' || $c === ']' || $c === ';' || $c === '"' || $c === "'" || $c === '\\') {
                        break;
                    }
                    if ($c !== '=' && $c !== '+' && $c !== ':') {
                        $tokLastNonSep = $pos;
                    }
                    $pos++;
                }

                $tokLen = $pos - $tokStart;
                if ($tokLen === 0) {
                    if ($quoteChar !== '') {
                        if ($escapedQuote) {
                            $emptyClose = self::matchQuoteOpener($text, $pos, $len);
                            if ($emptyClose['quote'] === $quoteChar && $emptyClose['bs'] === $quoteBs) {
                                $pos += $emptyClose['len'];
                                continue;
                            }
                        } elseif ($pos < $len && $text[$pos] === $quoteChar) {
                            $pos++;
                            continue;
                        }
                    }
                    break;
                }

                $tok = substr($text, $tokStart, $tokLen);
                if ($tok === self::REDACTED) {
                    $sepPeek = $pos;
                    while ($sepPeek < $len && ($text[$sepPeek] === ' ' || $text[$sepPeek] === "\t")) {
                        $sepPeek++;
                    }
                    if ($sepPeek < $len && ($text[$sepPeek] === ',' || $text[$sepPeek] === ';')) {
                        $pos = $sepPeek + 1;
                        $afterComma = true;
                        continue;
                    }
                    break;
                }

                // Consume closing quote for quoted tokens
                $afterTokPos = $pos;
                if ($quoteChar !== '') {
                    if ($escapedQuote) {
                        $closeQ = self::matchQuoteOpener($text, $pos, $len);
                        if ($closeQ['quote'] === $quoteChar && $closeQ['bs'] === $quoteBs) {
                            $afterTokPos = $pos + $closeQ['len'];
                        }
                    } elseif ($pos < $len && $text[$pos] === $quoteChar) {
                        $afterTokPos = $pos + 1;
                    }
                }

                $wasAuthParam = false;
                $skippedAllowedChallengeParam = false;
                if ($quoteChar === '') {
                    $paramNameEq = null;
                    $afterEqPos = -1;
                    $hadBwsBeforeEq = false;
                    $inlineVal = null;
                    if (str_ends_with($tok, '=')) {
                        $paramNameEq = $tok;
                        $afterEqPos = $pos;
                        $wasAuthParam = true;
                    } elseif (str_contains($tok, '=')) {
                        $eqIdx = strpos($tok, '=');
                        $paramNameEq = substr($tok, 0, $eqIdx + 1);
                        $inlineVal = substr($tok, $eqIdx + 1);
                        $wasAuthParam = true;
                    } else {
                        $peek = $pos;
                        while ($peek < $len && ($text[$peek] === ' ' || $text[$peek] === "\t")) {
                            $peek++;
                        }
                        if ($peek < $len && $text[$peek] === '=') {
                            $paramNameEq = $tok . '=';
                            $afterEqPos = $peek + 1;
                            $hadBwsBeforeEq = true;
                            $wasAuthParam = true;
                        }
                    }

                    if ($inlineVal !== null && $paramNameEq !== null) {
                        if (
                            !$inAuthHeader
                            && !$hasNonWsSep
                            && self::isStrictChallengeParam($paramNameEq, $inlineVal, false, false)
                        ) {
                            $skippedAllowedChallengeParam = true;
                        }
                    } elseif ($paramNameEq !== null && $afterEqPos >= 0) {
                        $valPos = $afterEqPos;
                        $hadExtraEquals = false;
                        while ($valPos < $len) {
                            $vc = $text[$valPos];
                            if ($vc === ' ' || $vc === "\t") {
                                $valPos++;
                            } elseif ($vc === '=') {
                                $hadExtraEquals = true;
                                $valPos++;
                            } else {
                                break;
                            }
                        }

                        $qMatch = self::matchQuoteOpener($text, $valPos, $len);
                        $valQuoteChar = $qMatch['quote'];
                        $valBsCount = $qMatch['bs'];
                        $valEscQuote = $valBsCount > 0;

                        $isOuterCloseQuote = $valQuoteChar !== ''
                            && $schemeOpenQuote !== ''
                            && $valQuoteChar === $schemeOpenQuote
                            && $valBsCount === $schemeBsCount;

                        if ($valQuoteChar !== '' && !$isOuterCloseQuote) {
                            $valContentStart = $valPos + $qMatch['len'];
                            $pos = $valContentStart;
                            $valContentEnd = $pos;
                            while ($pos < $len) {
                                $vc = $text[$pos];
                                $vOrd = ord($vc);
                                if (($vOrd < 0x20 && $vc !== "\t") || $vOrd >= 0x7F || $vc === "\r" || $vc === "\n") {
                                    $valContentEnd = $pos;
                                    break;
                                }
                                if ($valEscQuote && $vc === '\\') {
                                    $bsEnd = $pos;
                                    while ($bsEnd < $len && $text[$bsEnd] === '\\') {
                                        $bsEnd++;
                                    }
                                    $runBs = $bsEnd - $pos;
                                    if ($runBs === $valBsCount && $bsEnd < $len && $text[$bsEnd] === $valQuoteChar) {
                                        $valContentEnd = $pos;
                                        $pos = $bsEnd + 1;
                                        break;
                                    }
                                    if (
                                        $schemeOpenQuote !== ''
                                        && $schemeBsCount > 0
                                        && $runBs === $schemeBsCount
                                        && $bsEnd < $len
                                        && $text[$bsEnd] === $schemeOpenQuote
                                    ) {
                                        $valContentEnd = $pos;
                                        break;
                                    }
                                    if (($runBs & 1) === 0) {
                                        $tokLastNonSep = $bsEnd - 1;
                                        $pos = $bsEnd;
                                        continue;
                                    }
                                    $escAdv = self::quotedEscapeLen($text, $bsEnd - 1, $len);
                                    if ($escAdv > 0) {
                                        $tokLastNonSep = ($bsEnd - 1) + $escAdv - 1;
                                        $pos = ($bsEnd - 1) + $escAdv;
                                        continue;
                                    }
                                    if ($runBs > 1) {
                                        $tokLastNonSep = $bsEnd - 2;
                                        $pos = $bsEnd - 1;
                                    }
                                    $valContentEnd = $pos;
                                    break;
                                }
                                if (!$valEscQuote && $vc === $valQuoteChar) {
                                    $valContentEnd = $pos;
                                    $pos++;
                                    break;
                                }
                                if ($vc === '\\') {
                                    $bsEnd = $pos;
                                    while ($bsEnd < $len && $text[$bsEnd] === '\\') {
                                        $bsEnd++;
                                    }
                                    $runBs = $bsEnd - $pos;
                                    if (($runBs & 1) === 0) {
                                        $tokLastNonSep = $bsEnd - 1;
                                        $pos = $bsEnd;
                                        continue;
                                    }
                                    $escAdv = self::quotedEscapeLen($text, $bsEnd - 1, $len);
                                    if ($escAdv > 0) {
                                        $tokLastNonSep = ($bsEnd - 1) + $escAdv - 1;
                                        $pos = ($bsEnd - 1) + $escAdv;
                                        continue;
                                    }
                                    if ($runBs > 1) {
                                        $tokLastNonSep = $bsEnd - 2;
                                        $pos = $bsEnd - 1;
                                    }
                                    $valContentEnd = $pos;
                                    break;
                                }
                                if ($vc !== ' ' && $vc !== "\t" && $vc !== '=' && $vc !== '+' && $vc !== ':') {
                                    $tokLastNonSep = $pos;
                                }
                                $pos++;
                                $valContentEnd = $pos;
                            }
                            $afterTokPos = $pos;

                            $valStr = substr($text, $valContentStart, max(0, $valContentEnd - $valContentStart));
                            // Allow challenge param when NOT inside Authorization:/Proxy-Authorization:
                            // (including JSON-escaped `\"Paymos\"` in `{"other":"Basic realm=\"Paymos\""}`)
                            $isChallengeCandidate = !$inAuthHeader
                                && !$hasNonWsSep
                                && !$hadExtraEquals
                                && $valQuoteChar === '"'
                                && isset(self::CHALLENGE_PARAM_NAMES[strtolower(rtrim($paramNameEq, '='))])
                                && strlen($valStr) <= 128;
                            if ($isChallengeCandidate) {
                                $skippedAllowedChallengeParam = true;
                            }
                        } elseif ($valQuoteChar === '' && $valPos < $len && ($hadBwsBeforeEq || $hadExtraEquals || $valPos > $afterEqPos)) {
                            $vOrd0 = ord($text[$valPos]);
                            $vc0 = $text[$valPos];
                            if ($vOrd0 > 0x20 && $vOrd0 < 0x7F && !str_contains(',}];"\'\\', $vc0)) {
                                $pos = $valPos;
                                while ($pos < $len) {
                                    $vc = $text[$pos];
                                    $vOrd = ord($vc);
                                    if ($vOrd <= 0x20 || $vOrd >= 0x7F || str_contains(',}];"\'\\', $vc)) {
                                        break;
                                    }
                                    if ($vc !== '=' && $vc !== '+' && $vc !== ':') {
                                        $tokLastNonSep = $pos;
                                    }
                                    $pos++;
                                }
                                $afterTokPos = $pos;
                                $valStr = substr($text, $valPos, $pos - $valPos);
                                if (
                                    !$inAuthHeader
                                    && !$hasNonWsSep
                                    && !$hadExtraEquals
                                    && self::isStrictChallengeParam($paramNameEq, $valStr, false, false)
                                ) {
                                    $skippedAllowedChallengeParam = true;
                                }
                            }
                        }
                    }
                }

                // Decide whether this token should be redacted
                if ($afterComma && !$wasAuthParam && $quoteChar === '') {
                    if (!$inAuthHeader && !self::looksLikeAuthCredentialToken($tok)) {
                        break;
                    }
                }

                $shouldRedact = true;
                if ($skippedAllowedChallengeParam) {
                    $shouldRedact = false;
                } elseif ($quoteChar !== '') {
                    // Quoted token: ALWAYS redact if inAuthHeader OR looks like a credential (>= 4 chars)
                    if (!$inAuthHeader && !self::looksLikeAuthCredentialToken($tok)) {
                        $shouldRedact = false;
                    }
                } elseif (!$wasAuthParam) {
                    // Bare non-param token: require credential look (prevents Zero-FP on `{Authorization: Basic x}` and `OAuth flows.`)
                    if (!self::looksLikeAuthCredentialToken($tok)) {
                        $shouldRedact = false;
                    }
                }

                if ($tokLastNonSep > $lastNonSepInToken) {
                    $lastNonSepInToken = $tokLastNonSep;
                }

                if ($shouldRedact) {
                    if ($quoteChar !== '' && $inAuthHeader) {
                        self::pushMappedSpan($quoteStart, $afterTokPos - 1, $startsBin, $endsBin, $baseOffset, $spans);
                    } else {
                        self::pushMappedSpan($tokStart, $pos - 1, $startsBin, $endsBin, $baseOffset, $spans);
                    }
                }

                $pos = $afterTokPos;

                // Continue looping over comma/semicolon/BWS-separated params or multi-quoted tokens
                if ($wasAuthParam || $isParamScheme || $quoteChar !== '' || $inAuthHeader) {
                    $sepPeek = $pos;
                    while ($sepPeek < $len && ($text[$sepPeek] === ' ' || $text[$sepPeek] === "\t")) {
                        $sepPeek++;
                    }
                    // If we are right at an enclosing outer closing quote (e.g. `{"msg":"Bearer \"ok\"","id":"..."}`), STOP!
                    if (
                        $sepPeek < $len
                        && $schemeOpenQuote !== ''
                        && $schemeBsCount === 0
                        && $text[$sepPeek] === $schemeOpenQuote
                    ) {
                        break;
                    }
                    if ($sepPeek < $len && ($text[$sepPeek] === ',' || $text[$sepPeek] === ';')) {
                        // Look past comma+OWS to ensure it is NOT a JSON sibling key
                        $afterCommaPeek = $sepPeek + 1;
                        while ($afterCommaPeek < $len && ($text[$afterCommaPeek] === ' ' || $text[$afterCommaPeek] === "\t")) {
                            $afterCommaPeek++;
                        }
                        if ($afterCommaPeek < $len && !self::isJsonSiblingKeyAt($text, $afterCommaPeek, $len)) {
                            $pos = $sepPeek + 1;
                            $afterComma = true;
                            continue;
                        }
                        break;
                    }
                    if (($wasAuthParam || $isParamScheme) && $sepPeek > $pos && $sepPeek < $len) {
                        $nextOrd = ord($text[$sepPeek]);
                        if ($nextOrd >= 0x21 && $nextOrd <= 0x7E && !str_contains('}];"\'\\', $text[$sepPeek])) {
                            $pos = $sepPeek;
                            $afterComma = true;
                            continue;
                        }
                    }
                }
                break;
            }
        }

        return true;
    }

    /**
     * @param list<string> $sortedSecrets
     * @param list<array{0: int, 1: int}> $spans
     */
    private static function collectRedactionSpans(
        string $text,
        ?string $startsBin,
        ?string $endsBin,
        int $baseOffset,
        array $sortedSecrets,
        array &$spans
    ): bool {
        foreach ($sortedSecrets as $secret) {
            self::collectSubstringSpans($text, $secret, false, $startsBin, $endsBin, $baseOffset, $spans);
            if (str_contains($secret, '/')) {
                self::collectSubstringSpans($text, str_replace('/', '\\/', $secret), false, $startsBin, $endsBin, $baseOffset, $spans);
            }
            $urlEncoded = rawurlencode($secret);
            if ($urlEncoded !== $secret) {
                self::collectSubstringSpans($text, $urlEncoded, true, $startsBin, $endsBin, $baseOffset, $spans);
            }
            if (strlen($secret) >= 8) {
                self::collectSubstringSpans($text, base64_encode($secret), false, $startsBin, $endsBin, $baseOffset, $spans);
            }
        }

        if (!self::collectAuthSpans($text, $startsBin, $endsBin, $baseOffset, $spans)) {
            return false;
        }

        // X-Webhook-Signature header values (raw header or JSON-keyed)
        $whHeaderCount = preg_match_all(
            '/(?<![A-Za-z0-9_-])X-Webhook-Signature(?:\\\\?["\'])?[ \t]*+[:=]++[ \t]*+(?:\\\\?["\'])?([^\r\n"\'\\\\]{1,512})/i',
            $text,
            $whHeaderMatches,
            PREG_OFFSET_CAPTURE,
        );
        if ($whHeaderCount === false) {
            return false;
        }
        if ($whHeaderCount > 0) {
            foreach ($whHeaderMatches[1] as $match) {
                $val = $match[0];
                $offset = $match[1];
                if ($val !== self::REDACTED) {
                    self::pushMappedSpan($offset, $offset + strlen($val) - 1, $startsBin, $endsBin, $baseOffset, $spans);
                }
            }
        }

        // Full t=...,v1=... signature strings
        $whValCount = preg_match_all(
            '/(?<![A-Za-z0-9_])t[=:]++[0-9]{1,19}(?:,[ \t]*+v[1-9][0-9]*+[=:]++(?:\\\\?["\'])?[0-9a-f]{16,128}(?:\\\\?["\'])?)+/i',
            $text,
            $whValMatches,
            PREG_OFFSET_CAPTURE,
        );
        if ($whValCount === false) {
            return false;
        }
        if ($whValCount > 0) {
            foreach ($whValMatches[0] as $match) {
                $val = $match[0];
                $offset = $match[1];
                self::pushMappedSpan($offset, $offset + strlen($val) - 1, $startsBin, $endsBin, $baseOffset, $spans);
            }
        }

        // Unquoted key v1=<hex>
        $v1UnquotedCount = preg_match_all(
            '/(?<![A-Za-z0-9_])v[1-9][0-9]*+[ \t]*+[=:]++(?:[ \t]++|\\\\*+["\'])*+([0-9a-f]{16,128})(?![0-9a-fA-F_])/i',
            $text,
            $v1UnquotedMatches,
            PREG_OFFSET_CAPTURE,
        );
        if ($v1UnquotedCount === false) {
            return false;
        }
        if ($v1UnquotedCount > 0) {
            foreach ($v1UnquotedMatches[1] as $match) {
                $val = $match[0];
                $offset = $match[1];
                self::pushMappedSpan($offset, $offset + strlen($val) - 1, $startsBin, $endsBin, $baseOffset, $spans);
            }
        }

        // Quote-matched JSON / dict key {"v1":"<hex>"}
        $v1QuotedCount = preg_match_all(
            '/(?<!\\\\)(?:(?<v1q>(?:\\\\\\\\)*+\\\\["\'])v[1-9][0-9]*+\k<v1q>|(?:\\\\\\\\)*+(?<v1u>["\'])v[1-9][0-9]*+\k<v1u>)[ \t]*+[=:]++(?:[ \t]++|\\\\*+["\'])*+(?<hex>[0-9a-f]{16,128})(?![0-9a-fA-F_])/i',
            $text,
            $v1QuotedMatches,
            PREG_OFFSET_CAPTURE,
        );
        if ($v1QuotedCount === false) {
            return false;
        }
        if ($v1QuotedCount > 0) {
            foreach ($v1QuotedMatches['hex'] as $match) {
                $val = $match[0];
                $offset = $match[1];
                self::pushMappedSpan($offset, $offset + strlen($val) - 1, $startsBin, $endsBin, $baseOffset, $spans);
            }
        }

        // Paymos prefixed server credentials (sk_*, pk_*, rk_*, rs_*, whsec_*) — never wgt_*
        $tokenCount = preg_match_all(
            '/(?:(?:pk|rk|sk|rs)_(?:live|test)_|whsec_)[^\s,"\'}\];\\\\<>]+/i',
            $text,
            $tokenMatches,
            PREG_OFFSET_CAPTURE,
        );
        if ($tokenCount === false) {
            return false;
        }
        if ($tokenCount > 0) {
            foreach ($tokenMatches[0] as $match) {
                $val = $match[0];
                $offset = $match[1];
                if (!self::isCredentialPrefixBoundary($text, $offset)) {
                    continue;
                }
                if (preg_match(self::MASKED_PK_RE, $val) === 1) {
                    continue;
                }
                self::pushMappedSpan($offset, $offset + strlen($val) - 1, $startsBin, $endsBin, $baseOffset, $spans);
            }
        }

        // Embedded URL userinfo credentials
        $urlUserCount = preg_match_all(
            '/https?:\/\/([^\/\s@:]+:[^\/\s@]+)@/i',
            $text,
            $urlUserMatches,
            PREG_OFFSET_CAPTURE,
        );
        if ($urlUserCount === false) {
            return false;
        }
        if ($urlUserCount > 0) {
            foreach ($urlUserMatches[1] as $match) {
                $val = $match[0];
                $offset = $match[1];
                self::pushMappedSpan($offset, $offset + strlen($val) - 1, $startsBin, $endsBin, $baseOffset, $spans);
            }
        }

        return true;
    }

    /**
     * @param list<string> $sortedSecrets
     * @param list<array{0: int, 1: int}> $spans
     */
    private static function scanDecodesOnly(
        string $text,
        ?string $startsBin,
        ?string $endsBin,
        int $baseOffset,
        array $sortedSecrets,
        array &$spans,
        bool &$exceededDepth
    ): bool {
        if (!str_contains($text, '\\') && !str_contains($text, '%')) {
            return true;
        }

        $current = [
            'text'        => $text,
            'starts'      => $startsBin,
            'ends'        => $endsBin,
            'base_offset' => $baseOffset,
        ];

        for ($pass = 0; $pass < self::MAX_DECODE_PASSES; $pass++) {
            $decoded = self::decodeOnePass($current);
            if (!$decoded['changed']) {
                return true;
            }
            $current = $decoded['state'];
            if (!self::collectRedactionSpans(
                $current['text'],
                $current['starts'],
                $current['ends'],
                0,
                $sortedSecrets,
                $spans,
            )) {
                return false;
            }
        }

        if (str_contains($current['text'], '\\') || str_contains($current['text'], '%')) {
            $probe = self::decodeOnePass($current);
            if ($probe['changed']) {
                $exceededDepth = true;
            }
        }

        return true;
    }

    /**
     * @param list<string> $sortedSecrets
     * @param list<array{0: int, 1: int}> $cleanSpans
     */
    private static function scanDecodeClusters(
        string $clean,
        array $sortedSecrets,
        int $maxSecretLen,
        array &$cleanSpans,
        bool &$exceededDepth
    ): bool {
        if (!str_contains($clean, '\\') && !str_contains($clean, '%')) {
            return true;
        }

        $cleanLen = strlen($clean);
        if ($cleanLen <= 65536) {
            return self::scanDecodesOnly($clean, null, null, 0, $sortedSecrets, $cleanSpans, $exceededDepth);
        }

        $minLeadContext = max(512, min(8192, $maxSecretLen * 4));
        $maxWindowBytes = 131072;
        $scanPos = 0;

        while ($scanPos < $cleanLen) {
            $skip = strcspn($clean, '\\%', $scanPos);
            $escPos = $scanPos + $skip;
            if ($escPos >= $cleanLen) {
                break;
            }

            $winStart = max(0, $escPos - $minLeadContext);
            $backLimit = max(0, $escPos - 16384);
            while ($winStart > $backLimit) {
                $prevCh = $clean[$winStart - 1];
                if ($prevCh === ',' || $prevCh === '}' || $prevCh === ']' || $prevCh === ';') {
                    break;
                }
                if ($prevCh === ' ' || $prevCh === "\t" || $prevCh === '=' || $prevCh === '+' || $prevCh === ':') {
                    $sepBack = $winStart - 1;
                    while ($sepBack > $backLimit) {
                        $sc = $clean[$sepBack - 1];
                        if ($sc !== ' ' && $sc !== "\t" && $sc !== '=' && $sc !== '+' && $sc !== ':') {
                            break;
                        }
                        $sepBack--;
                    }
                    $wordBack = $sepBack;
                    while ($wordBack > $backLimit && self::isWordByte(ord($clean[$wordBack - 1]))) {
                        $wordBack--;
                    }
                    $winStart = $wordBack;
                    break;
                }
                $winStart--;
            }

            $winEnd = min($cleanLen, $escPos + 4096);
            $hardEnd = min($cleanLen, $winStart + $maxWindowBytes);
            while ($winEnd < $hardEnd) {
                while ($winEnd < $hardEnd) {
                    $c = $clean[$winEnd];
                    if ($c === ' ' || $c === "\t" || $c === ',' || $c === '}' || $c === ']' || $c === ';') {
                        break;
                    }
                    $winEnd++;
                }
                if ($winEnd >= $hardEnd) {
                    break;
                }
                $nextSkip = strcspn($clean, '\\%', $winEnd);
                if ($nextSkip <= 2048 && ($winEnd + $nextSkip) < $hardEnd) {
                    $winEnd = min($hardEnd, $winEnd + $nextSkip + 1024);
                    continue;
                }
                break;
            }

            $slice = substr($clean, $winStart, $winEnd - $winStart);
            if (!self::scanDecodesOnly($slice, null, null, $winStart, $sortedSecrets, $cleanSpans, $exceededDepth)) {
                return false;
            }
            if ($exceededDepth) {
                return true;
            }

            if ($winEnd >= $cleanLen) {
                break;
            }
            $nextPos = $winEnd - min(2048, $minLeadContext);
            $scanPos = $nextPos > $escPos ? $nextPos : ($escPos + 1);
        }

        return true;
    }

    /**
     * @return array{
     *     keywords: list<string>,
     *     count: int,
     *     lengths: list<int>,
     *     accept_bits: list<int>,
     *     char_masks: list<array<int, int>>,
     *     active_by_byte: array<int, list<int>>
     * }
     */
    private static function nfaTables(): array
    {
        if (self::$nfaTables !== null) {
            return self::$nfaTables;
        }

        $keywords = [
            // 0..8: Paymos prefixed server credentials (NO wgt_)
            'pk_live_',
            'pk_test_',
            'rk_live_',
            'rk_test_',
            'sk_live_',
            'sk_test_',
            'rs_live_',
            'rs_test_',
            'whsec_',
            // 9..14: Auth schemes
            'hmac-sha256',
            'bearer',
            'basic',
            'token',
            'digest',
            'oauth',
            // 15: Webhook v1 prefix
            'v1',
        ];

        $lengths = [];
        $acceptBits = [];
        $charMasks = [];
        $activeByByte = [];

        foreach ($keywords as $idx => $kw) {
            $kwLen = strlen($kw);
            $lengths[$idx] = $kwLen;
            $acceptBits[$idx] = 1 << ($kwLen - 1);
            $map = [];
            for ($b = 0; $b < $kwLen; $b++) {
                $ord = ord($kw[$b]);
                $map[$ord] = ($map[$ord] ?? 0) | (1 << $b);
            }
            $charMasks[$idx] = $map;
            foreach (array_keys($map) as $ord) {
                $activeByByte[$ord][] = $idx;
            }
        }

        self::$nfaTables = [
            'keywords'       => $keywords,
            'count'          => count($keywords),
            'lengths'        => $lengths,
            'accept_bits'    => $acceptBits,
            'char_masks'     => $charMasks,
            'active_by_byte' => $activeByByte,
        ];

        return self::$nfaTables;
    }

    /**
     * @param array<int, int> $masks
     * @param array<int, array<int, int>> $starts
     * @param array{
     *     keywords: list<string>,
     *     count: int,
     *     lengths: list<int>,
     *     accept_bits: list<int>,
     *     char_masks: list<array<int, int>>,
     *     active_by_byte: array<int, list<int>>
     * } $tables
     * @return list<array{0: int, 1: int}>
     */
    private static function nfaFeedByte(
        int $byteOrd,
        int $rawPos,
        bool $allowSeed,
        bool $allowAuthSeed,
        bool $optional,
        array &$masks,
        array &$starts,
        array $tables
    ): array {
        $lower = ($byteOrd >= 0x41 && $byteOrd <= 0x5A) ? ($byteOrd + 32) : $byteOrd;
        $activeList = $tables['active_by_byte'][$lower] ?? null;
        $kwCount = $tables['count'];

        if ($activeList === null) {
            if (!$optional) {
                for ($k = 0; $k < $kwCount; $k++) {
                    $masks[$k] = 0;
                }
            }

            return [];
        }

        $charMasks = $tables['char_masks'];
        $lengths = $tables['lengths'];
        $acceptBits = $tables['accept_bits'];
        $accepted = [];

        if ($optional) {
            foreach ($activeList as $k) {
                $oldMask = $masks[$k];
                $seed = ($allowSeed || ($k >= 9 && $k <= 14 && $allowAuthSeed)) ? 1 : 0;
                if ($oldMask === 0 && $seed === 0) {
                    continue;
                }
                $advMask = (($oldMask << 1) | $seed) & $charMasks[$k][$lower];
                if ($advMask === 0) {
                    continue;
                }
                $kwLen = $lengths[$k];
                for ($b = $kwLen - 1; $b >= 0; $b--) {
                    $bit = 1 << $b;
                    if (($advMask & $bit) !== 0) {
                        $candStart = $b === 0 ? $rawPos : $starts[$k][$b - 1];
                        if (($oldMask & $bit) !== 0) {
                            if ($candStart < $starts[$k][$b]) {
                                $starts[$k][$b] = $candStart;
                            }
                        } else {
                            $starts[$k][$b] = $candStart;
                        }
                    }
                }
                $masks[$k] = $oldMask | $advMask;
                if (($advMask & $acceptBits[$k]) !== 0) {
                    $accepted[] = [$k, $starts[$k][$kwLen - 1]];
                }
            }

            return $accepted;
        }

        for ($k = 0; $k < $kwCount; $k++) {
            $oldMask = $masks[$k];
            $cm = $charMasks[$k][$lower] ?? 0;
            if ($cm === 0) {
                $masks[$k] = 0;
                continue;
            }
            $seed = ($allowSeed || ($k >= 9 && $k <= 14 && $allowAuthSeed)) ? 1 : 0;
            if ($oldMask === 0 && $seed === 0) {
                continue;
            }
            $advMask = (($oldMask << 1) | $seed) & $cm;
            if ($advMask === 0) {
                $masks[$k] = 0;
                continue;
            }
            $kwLen = $lengths[$k];
            for ($b = $kwLen - 1; $b >= 0; $b--) {
                $bit = 1 << $b;
                if (($advMask & $bit) !== 0) {
                    $starts[$k][$b] = $b === 0 ? $rawPos : $starts[$k][$b - 1];
                }
            }
            $masks[$k] = $advMask;
            if (($advMask & $acceptBits[$k]) !== 0) {
                $accepted[] = [$k, $starts[$k][$kwLen - 1]];
            }
        }

        return $accepted;
    }

    /**
     * @param array<string, mixed> $st
     * @param list<array{0: int, 1: int}> $rawSpans
     */
    private static function nfaFlushSecret(array &$st, array &$rawSpans): void
    {
        if ($st['in_secret'] && $st['secret_has_tail'] && $st['secret_end'] > $st['secret_start']) {
            $isMaskedPk = $st['secret_is_pk']
                && preg_match(self::MASKED_PK_TAIL_RE, (string) $st['secret_tail_buf']) === 1;
            if (!$isMaskedPk) {
                $rawSpans[] = [(int) $st['secret_start'], (int) $st['secret_end']];
            }
        }
        $st['in_secret'] = false;
        $st['secret_start'] = -1;
        $st['secret_end'] = -1;
        $st['secret_has_tail'] = false;
        $st['secret_is_pk'] = false;
        $st['secret_tail_buf'] = '';
    }

    /**
     * @param array<string, mixed> $st
     * @param list<array{0: int, 1: int}> $rawSpans
     */
    private static function nfaFlushAuth(array &$st, string $stopChar, array &$rawSpans): void
    {
        if (
            ($st['auth_state'] === 3 || $st['auth_state'] === 4 || $st['auth_state'] === 5)
            && $st['auth_tok_start'] >= 0
            && $st['auth_tok_end'] > $st['auth_tok_start']
            && $st['auth_tok_buf'] !== self::REDACTED
        ) {
            $tokBuf = (string) $st['auth_tok_buf'];
            $isNonParamAfterComma = !empty($st['auth_param_mode'])
                && !$st['auth_in_param_value']
                && ((int) $st['auth_tok_eq_count']) === 0;
            $isChallenge = $st['auth_in_challenge_header']
                && !$st['auth_has_non_ws_sep']
                && !$st['auth_tok_overflow']
                && $st['auth_quote'] === ''
                && !$st['auth_in_param_value']
                && ((int) $st['auth_tok_eq_count']) === 1
                && $stopChar === '"'
                && isset(self::CHALLENGE_PARAM_NAMES[strtolower(rtrim($tokBuf, '='))]);
            $isTooShortBare = !$st['auth_in_param_value']
                && ((int) $st['auth_tok_eq_count']) === 0
                && !self::looksLikeAuthCredentialToken($tokBuf);
            if (!$isChallenge && !$isNonParamAfterComma && !$isTooShortBare) {
                $rawSpans[] = [(int) $st['auth_tok_start'], (int) $st['auth_tok_end']];
            }
        }
        self::nfaResetAuthToken($st);
    }

    /**
     * @param array<string, mixed> $st
     */
    private static function nfaResetAuthToken(array &$st): void
    {
        $st['auth_tok_start'] = -1;
        $st['auth_tok_end'] = -1;
        $st['auth_tok_buf'] = '';
        $st['auth_tok_overflow'] = false;
        $st['auth_tok_last_char'] = '';
        $st['auth_tok_prev_char'] = '';
        $st['auth_tok_eq_count'] = 0;
        $st['auth_in_param_value'] = false;
    }

    /**
     * @param array<string, mixed> $st
     * @param list<array{0: int, 1: int}> $rawSpans
     */
    private static function nfaFlushV1(array &$st, int $stopByteOrd, array &$rawSpans): void
    {
        if (
            $st['v1_state'] === 3
            && $st['v1_hex_count'] >= 16
            && $st['v1_hex_count'] <= 128
            && $st['v1_start'] >= 0
            && $st['v1_end'] > $st['v1_start']
        ) {
            $badFollow = $stopByteOrd === 0x5F
                || ($stopByteOrd >= 0x30 && $stopByteOrd <= 0x39)
                || ($stopByteOrd >= 0x41 && $stopByteOrd <= 0x46)
                || ($stopByteOrd >= 0x61 && $stopByteOrd <= 0x66);
            if (!$badFollow) {
                $rawSpans[] = [(int) $st['v1_start'], (int) $st['v1_end']];
            }
        }
        $st['v1_state'] = 0;
        $st['v1_key_quote'] = '';
        $st['v1_key_esc_quote'] = false;
        $st['v1_key_bs'] = 0;
        $st['v1_hex_count'] = 0;
        $st['v1_esc_hex_credit'] = 0;
        $st['v1_esc_hex_start'] = -1;
        $st['v1_start'] = -1;
        $st['v1_end'] = -1;
    }

    /**
     * @param array<string, mixed> $st
     * @param list<array{0: int, 1: int}> $accepted
     * @param list<array{0: int, 1: int}> $rawSpans
     */
    private static function nfaHandleAccepted(
        array &$st,
        array $accepted,
        int $nextPos,
        string $rawStr,
        int $hdrChallengeTokenStart,
        array &$rawSpans
    ): void {
        foreach ($accepted as [$kwIdx, $matchStart]) {
            if ($kwIdx <= 8) {
                if (!$st['in_secret']) {
                    $st['in_secret'] = true;
                    $st['secret_start'] = $matchStart;
                    $st['secret_end'] = $nextPos;
                    $st['secret_has_tail'] = false;
                    $st['secret_is_pk'] = ($kwIdx === 0 || $kwIdx === 1);
                    $st['secret_tail_buf'] = '';
                } else {
                    $st['secret_end'] = $nextPos;
                }
            } elseif ($kwIdx <= 14) {
                $st['prev_auth_accept'] = true;
                if (
                    ($st['auth_state'] === 3 || $st['auth_state'] === 4 || $st['auth_state'] === 5)
                    && $st['auth_tok_start'] >= 0
                    && $st['auth_tok_end'] > $st['auth_tok_start']
                ) {
                    self::nfaFlushAuth($st, '', $rawSpans);
                }
                if (
                    $st['auth_state'] === 0
                    || $st['auth_state'] === 3
                    || $st['auth_state'] === 4
                    || $st['auth_state'] === 5
                    || $st['auth_state'] === 7
                    || $st['auth_state'] === 8
                ) {
                    $st['auth_state'] = 1;
                    $st['auth_in_challenge_header'] = ($hdrChallengeTokenStart !== -1 && $matchStart === $hdrChallengeTokenStart);
                    $st['auth_has_non_ws_sep'] = false;
                    $st['auth_param_mode'] = false;
                    $st['auth_quote'] = '';
                    $st['auth_esc_quote'] = false;
                    $st['auth_esc_bs'] = 0;
                    $st['auth_esc_tok_start'] = -1;
                    $st['auth_scheme_quote'] = '';
                    $st['auth_scheme_esc_quote'] = false;
                    $st['auth_scheme_open_quote'] = '';
                    $st['auth_scheme_open_bs'] = 0;
                    self::nfaResetAuthToken($st);
                    if ($matchStart > 0 && ($rawStr[$matchStart - 1] === '"' || $rawStr[$matchStart - 1] === "'")) {
                        $bsCount = 0;
                        $bsPos = $matchStart - 2;
                        while ($bsPos >= 0 && $rawStr[$bsPos] === '\\') {
                            $bsCount++;
                            $bsPos--;
                        }
                        $oddBs = (($bsCount & 1) === 1) ? $bsCount : 0;
                        $st['auth_scheme_quote'] = $rawStr[$matchStart - 1];
                        $st['auth_scheme_esc_quote'] = $oddBs > 0;
                        $st['auth_scheme_open_quote'] = $rawStr[$matchStart - 1];
                        $st['auth_scheme_open_bs'] = $oddBs;
                    }
                }
            } elseif ($kwIdx === 15 && $st['v1_state'] === 0) {
                $st['v1_state'] = 1;
                $st['v1_hex_count'] = 0;
                $st['v1_esc_hex_credit'] = 0;
                $st['v1_esc_hex_start'] = -1;
                $st['v1_start'] = -1;
                $st['v1_end'] = -1;
                $st['v1_key_quote'] = '';
                $st['v1_key_esc_quote'] = false;
                $st['v1_key_bs'] = 0;
                if ($matchStart > 0 && ($rawStr[$matchStart - 1] === '"' || $rawStr[$matchStart - 1] === "'")) {
                    $v1Bs = 0;
                    $bsPos = $matchStart - 2;
                    while ($bsPos >= 0 && $rawStr[$bsPos] === '\\') {
                        $v1Bs++;
                        $bsPos--;
                    }
                    $oddV1Bs = (($v1Bs & 1) === 1) ? $v1Bs : 0;
                    $st['v1_key_quote'] = $rawStr[$matchStart - 1];
                    $st['v1_key_esc_quote'] = $oddV1Bs > 0;
                    $st['v1_key_bs'] = $oddV1Bs;
                }
            }
        }
    }

    private static function nfaUpdateHeaderState(
        int &$hdrPhase,
        string &$hdrWord,
        bool &$hdrOverflow,
        bool &$hdrSawOpenQuote,
        int &$hdrChallengeTokenStart,
        int $pos,
        string $ch,
        int $chOrd,
        int $rawByte
    ): void {
        if ($rawByte < 0x20 && $rawByte !== 0x09) {
            $hdrPhase = 0;
            $hdrWord = '';
            $hdrOverflow = false;
            $hdrSawOpenQuote = false;
            $hdrChallengeTokenStart = -1;

            return;
        }

        if ($hdrPhase === 2) {
            if ($ch === ' ' || $ch === "\t") {
                return;
            }
            if (!$hdrSawOpenQuote && ($ch === '"' || $ch === "'")) {
                $hdrSawOpenQuote = true;

                return;
            }
            if (self::isWordByte($chOrd) || $ch === '-') {
                $hdrChallengeTokenStart = $pos;
                $hdrPhase = 0;
                $hdrWord = strtolower($ch);
                $hdrOverflow = false;
                $hdrSawOpenQuote = false;

                return;
            }
            $hdrPhase = 0;
            $hdrWord = '';
            $hdrOverflow = false;
            $hdrSawOpenQuote = false;
            $hdrChallengeTokenStart = -1;

            return;
        }

        if ($hdrPhase === 1) {
            if ($ch === ' ' || $ch === "\t" || $ch === '"' || $ch === "'" || $ch === '\\') {
                return;
            }
            if ($ch === ':') {
                if (!$hdrOverflow && ($hdrWord === 'www-authenticate' || $hdrWord === 'proxy-authenticate')) {
                    $hdrPhase = 2;
                    $hdrSawOpenQuote = false;
                    $hdrChallengeTokenStart = -1;
                } else {
                    $hdrPhase = 0;
                    $hdrChallengeTokenStart = -1;
                }
                $hdrWord = '';
                $hdrOverflow = false;

                return;
            }
            $hdrPhase = 0;
            $hdrChallengeTokenStart = -1;
            if (self::isWordByte($chOrd) || $ch === '-') {
                $hdrWord = strtolower($ch);
                $hdrOverflow = false;
            } else {
                $hdrWord = '';
                $hdrOverflow = false;
            }

            return;
        }

        if (self::isWordByte($chOrd) || $ch === '-') {
            if (strlen($hdrWord) < 24) {
                $hdrWord .= strtolower($ch);
            } else {
                $hdrOverflow = true;
            }

            return;
        }
        if ($ch === ':') {
            if (!$hdrOverflow && ($hdrWord === 'www-authenticate' || $hdrWord === 'proxy-authenticate')) {
                $hdrPhase = 2;
                $hdrSawOpenQuote = false;
                $hdrChallengeTokenStart = -1;
            } else {
                $hdrChallengeTokenStart = -1;
            }
            $hdrWord = '';
            $hdrOverflow = false;

            return;
        }
        if ($hdrWord !== '' && ($ch === ' ' || $ch === "\t" || $ch === '"' || $ch === "'")) {
            $hdrPhase = 1;

            return;
        }
        $hdrWord = '';
        $hdrOverflow = false;
        $hdrChallengeTokenStart = -1;
    }

    /**
     * @param array<string, mixed> $st
     */
    private static function nfaAdvanceTailByteFromEsc(array &$st, int $pos, string $ch, int $chOrd): void
    {
        $nextPos = $pos + 1;

        if ($st['in_secret']) {
            $isTokenChar = $chOrd >= 0x21 && $chOrd <= 0x7E
                && $ch !== ',' && $ch !== '"' && $ch !== "'" && $ch !== '}' && $ch !== ']' && $ch !== ';' && $ch !== '\\' && $ch !== '<' && $ch !== '>';
            if ($isTokenChar) {
                $st['secret_has_tail'] = true;
                $st['secret_end'] = $nextPos;
                if (strlen((string) $st['secret_tail_buf']) < 24) {
                    $st['secret_tail_buf'] .= $ch;
                }
            }
        }

        if ($st['auth_state'] === 1) {
            if ($st['auth_scheme_quote'] !== '' && $ch === $st['auth_scheme_quote'] && !$st['auth_scheme_esc_quote']) {
                $st['auth_scheme_quote'] = '';
                $st['auth_scheme_open_quote'] = '';
                $st['auth_scheme_open_bs'] = 0;
            } elseif ($ch === ' ' || $ch === "\t") {
                $st['auth_state'] = 2;
                $st['auth_esc_tok_start'] = -1;
            } elseif ($ch === '=' || $ch === '+' || $ch === ':') {
                $st['auth_state'] = 2;
                $st['auth_has_non_ws_sep'] = true;
                $st['auth_esc_tok_start'] = -1;
            }
        } elseif ($st['auth_state'] === 2) {
            if ($ch === ' ' || $ch === "\t") {
                $st['auth_esc_tok_start'] = -1;
            } elseif ($ch === '=' || $ch === '+' || $ch === ':') {
                $st['auth_has_non_ws_sep'] = true;
                $st['auth_esc_tok_start'] = -1;
            } elseif ($ch === '"' || $ch === "'") {
                $st['auth_quote'] = $ch;
                $st['auth_esc_quote'] = false;
                $st['auth_esc_bs'] = 0;
                $st['auth_state'] = 3;
                self::nfaResetAuthToken($st);
            } elseif ($chOrd >= 0x21 && $chOrd <= 0x7E && !str_contains(',}];\\', $ch)) {
                if ($st['auth_esc_tok_start'] === -1) {
                    $st['auth_esc_tok_start'] = $pos;
                }
            }
        } elseif ($st['auth_state'] === 3) {
            if ($st['auth_quote'] !== '') {
                if (!$st['auth_esc_quote'] && $ch === $st['auth_quote'] && $st['auth_tok_start'] === -1) {
                    $st['auth_state'] = 2;
                    $st['auth_quote'] = '';
                    $st['auth_esc_quote'] = false;
                    $st['auth_esc_bs'] = 0;
                    $st['auth_esc_tok_start'] = -1;
                } elseif ($chOrd >= 0x21 && $chOrd <= 0x7E) {
                    if ($st['auth_tok_start'] === -1) {
                        $st['auth_tok_start'] = $pos;
                    }
                    $st['auth_tok_end'] = $nextPos;
                    if (strlen((string) $st['auth_tok_buf']) < 64) {
                        $st['auth_tok_buf'] .= $ch;
                    } else {
                        $st['auth_tok_overflow'] = true;
                    }
                }
            } elseif (!$st['auth_in_param_value']) {
                if ($ch === '=') {
                    $st['auth_tok_end'] = $nextPos;
                    $st['auth_tok_prev_char'] = $st['auth_tok_last_char'];
                    $st['auth_tok_last_char'] = '=';
                    $st['auth_tok_eq_count']++;
                    if (strlen((string) $st['auth_tok_buf']) < 64) {
                        $st['auth_tok_buf'] .= '=';
                    } else {
                        $st['auth_tok_overflow'] = true;
                    }
                } elseif ($chOrd >= 0x21 && $chOrd <= 0x7E && !str_contains(',}];"\'\\', $ch)) {
                    $st['auth_tok_end'] = $nextPos;
                    $st['auth_tok_prev_char'] = $st['auth_tok_last_char'];
                    $st['auth_tok_last_char'] = $ch;
                    if (strlen((string) $st['auth_tok_buf']) < 64) {
                        $st['auth_tok_buf'] .= $ch;
                    } else {
                        $st['auth_tok_overflow'] = true;
                    }
                }
            }
        }

        if ($st['v1_state'] === 1) {
            if ($st['v1_key_quote'] === '' && ($ch === '=' || $ch === ':')) {
                $st['v1_state'] = 2;
                $st['v1_esc_hex_credit'] = 0;
                $st['v1_esc_hex_start'] = -1;
            }
        } elseif ($st['v1_state'] === 2) {
            if (ctype_xdigit($ch)) {
                $st['v1_esc_hex_credit']++;
                if ($st['v1_esc_hex_start'] === -1) {
                    $st['v1_esc_hex_start'] = $pos;
                }
            }
        } elseif ($st['v1_state'] === 3) {
            if (ctype_xdigit($ch)) {
                $st['v1_hex_count']++;
                $st['v1_end'] = $nextPos;
            }
        }
    }

    /**
     * @param array<string, mixed> $st
     * @param list<array{0: int, 1: int}> $rawSpans
     */
    private static function nfaAdvanceTailByte(
        array &$st,
        string $raw,
        int $pos,
        int $len,
        string $ch,
        int $chOrd,
        array &$rawSpans
    ): int {
        $nextPos = $pos + 1;

        if ($st['in_secret']) {
            $isTokenChar = $chOrd >= 0x21 && $chOrd <= 0x7E
                && $ch !== ',' && $ch !== '"' && $ch !== "'" && $ch !== '}' && $ch !== ']' && $ch !== ';' && $ch !== '\\' && $ch !== '<' && $ch !== '>';
            if ($isTokenChar) {
                $st['secret_has_tail'] = true;
                $st['secret_end'] = $nextPos;
                if (strlen((string) $st['secret_tail_buf']) < 24) {
                    $st['secret_tail_buf'] .= $ch;
                }
            } else {
                self::nfaFlushSecret($st, $rawSpans);
            }
        }

        if ($st['auth_state'] === 1) {
            if ($st['auth_scheme_quote'] !== '') {
                if (!$st['auth_scheme_esc_quote'] && $ch === $st['auth_scheme_quote']) {
                    $st['auth_scheme_quote'] = '';
                    $st['auth_scheme_open_quote'] = '';
                    $st['auth_scheme_open_bs'] = 0;
                } elseif ($st['auth_scheme_esc_quote'] && $ch === '\\') {
                    $qClose = self::matchQuoteOpener($raw, $pos, $len);
                    if ($qClose['quote'] === $st['auth_scheme_quote'] && $qClose['bs'] === $st['auth_scheme_open_bs']) {
                        $st['auth_scheme_quote'] = '';
                        $st['auth_scheme_esc_quote'] = false;
                        $st['auth_scheme_open_quote'] = '';
                        $st['auth_scheme_open_bs'] = 0;
                        $nextPos = $pos + $qClose['len'];
                    } else {
                        $st['auth_state'] = 0;
                    }
                } else {
                    $st['auth_state'] = 0;
                }
            } elseif ($ch === ' ' || $ch === "\t") {
                $st['auth_state'] = 2;
                $st['auth_esc_tok_start'] = -1;
            } elseif ($ch === '=' || $ch === '+' || $ch === ':') {
                $st['auth_state'] = 2;
                $st['auth_has_non_ws_sep'] = true;
                $st['auth_esc_tok_start'] = -1;
            } else {
                $st['auth_state'] = 0;
            }
        } elseif ($st['auth_state'] === 2) {
            if ($ch === ' ' || $ch === "\t") {
                $st['auth_esc_tok_start'] = -1;
            } elseif ($ch === '=' || $ch === '+' || $ch === ':') {
                $st['auth_has_non_ws_sep'] = true;
                $st['auth_esc_tok_start'] = -1;
            } elseif ($ch === '"' || $ch === "'") {
                $st['auth_quote'] = $ch;
                $st['auth_esc_quote'] = false;
                $st['auth_esc_bs'] = 0;
                $st['auth_state'] = 3;
                self::nfaResetAuthToken($st);
            } elseif ($ch === '\\') {
                $qOpen = self::matchQuoteOpener($raw, $pos, $len);
                if ($qOpen['quote'] !== '') {
                    $st['auth_quote'] = $qOpen['quote'];
                    $st['auth_esc_quote'] = true;
                    $st['auth_esc_bs'] = $qOpen['bs'];
                    $st['auth_state'] = 3;
                    self::nfaResetAuthToken($st);
                    $nextPos = $pos + $qOpen['len'];
                } else {
                    $st['auth_state'] = 0;
                }
            } elseif ($chOrd >= 0x21 && $chOrd <= 0x7E && !str_contains(',}];\\', $ch)) {
                $st['auth_state'] = 3;
                $st['auth_quote'] = '';
                $st['auth_esc_quote'] = false;
                $st['auth_esc_bs'] = 0;
                self::nfaResetAuthToken($st);
                $st['auth_tok_start'] = ($st['auth_esc_tok_start'] >= 0) ? (int) $st['auth_esc_tok_start'] : $pos;
                $st['auth_esc_tok_start'] = -1;
                $st['auth_tok_end'] = $nextPos;
                $st['auth_tok_buf'] = $ch;
                $st['auth_tok_last_char'] = $ch;
                $st['auth_tok_eq_count'] = ($ch === '=') ? 1 : 0;
            } else {
                $st['auth_state'] = 0;
            }
        } elseif ($st['auth_state'] === 3) {
            if ($st['auth_quote'] !== '') {
                $rawByte = ord($raw[$pos]);
                if (($rawByte < 0x20 && $rawByte !== 0x09) || $rawByte >= 0x7F || $raw[$pos] === "\r" || $raw[$pos] === "\n") {
                    self::nfaFlushAuth($st, '', $rawSpans);
                    $st['auth_state'] = 0;
                } elseif (!$st['auth_esc_quote'] && $ch === $st['auth_quote']) {
                    if ($st['auth_tok_start'] === -1) {
                        $st['auth_state'] = 2;
                        $st['auth_quote'] = '';
                    } else {
                        self::nfaFlushAuth($st, $ch, $rawSpans);
                        $st['auth_state'] = 7;
                        $st['auth_quote'] = '';
                    }
                } elseif ($ch === '\\') {
                    $qClose = self::matchQuoteOpener($raw, $pos, $len);
                    if ($st['auth_esc_quote'] && $qClose['quote'] === $st['auth_quote'] && $qClose['bs'] === $st['auth_esc_bs']) {
                        $nextPos = $pos + $qClose['len'];
                        if ($st['auth_tok_start'] === -1) {
                            $st['auth_state'] = 2;
                            $st['auth_quote'] = '';
                            $st['auth_esc_quote'] = false;
                            $st['auth_esc_bs'] = 0;
                        } else {
                            self::nfaFlushAuth($st, $qClose['quote'], $rawSpans);
                            $st['auth_state'] = 7;
                            $st['auth_quote'] = '';
                            $st['auth_esc_quote'] = false;
                            $st['auth_esc_bs'] = 0;
                        }
                    } else {
                        $escAdv = self::quotedEscapeLen($raw, $pos, $len);
                        if ($escAdv > 0) {
                            if ($st['auth_tok_start'] === -1) {
                                $st['auth_tok_start'] = $pos;
                            }
                            $nextPos = $pos + $escAdv;
                            $st['auth_tok_end'] = $nextPos;
                        } else {
                            self::nfaFlushAuth($st, '\\', $rawSpans);
                            $st['auth_state'] = 0;
                        }
                    }
                } elseif ($ch === ' ' || $ch === "\t") {
                    if ($st['auth_tok_start'] !== -1) {
                        $st['auth_tok_end'] = $nextPos;
                    }
                } else {
                    if ($st['auth_tok_start'] === -1) {
                        $st['auth_tok_start'] = $pos;
                    }
                    $st['auth_tok_end'] = $nextPos;
                    if (strlen((string) $st['auth_tok_buf']) < 64) {
                        $st['auth_tok_buf'] .= $ch;
                    } else {
                        $st['auth_tok_overflow'] = true;
                    }
                }
            } else {
                if ($chOrd <= 0x20 || $chOrd >= 0x7F || str_contains(',}];"\'\\', $ch)) {
                    $wasEqParam = ((int) $st['auth_tok_eq_count']) > 0;
                    self::nfaFlushAuth($st, $ch, $rawSpans);
                    if (($ch === ',' || $ch === ';') && $wasEqParam) {
                        $st['auth_state'] = 8;
                    } elseif (($ch === ' ' || $ch === "\t") && $wasEqParam) {
                        $st['auth_state'] = 7;
                        $st['auth_saw_bws'] = true;
                    } else {
                        $st['auth_state'] = 0;
                    }
                } else {
                    $st['auth_tok_end'] = $nextPos;
                    $st['auth_tok_prev_char'] = $st['auth_tok_last_char'];
                    $st['auth_tok_last_char'] = $ch;
                    if ($ch === '=') {
                        $st['auth_tok_eq_count']++;
                    }
                    if (strlen((string) $st['auth_tok_buf']) < 64) {
                        $st['auth_tok_buf'] .= $ch;
                    } else {
                        $st['auth_tok_overflow'] = true;
                    }
                }
            }
        } elseif ($st['auth_state'] === 7) {
            if ($ch === ' ' || $ch === "\t") {
                $st['auth_saw_bws'] = true;
            } elseif ($ch === ',' || $ch === ';') {
                $st['auth_saw_bws'] = false;
                $st['auth_state'] = 8;
            } else {
                $st['auth_state'] = 0;
                $st['auth_saw_bws'] = false;
            }
        } elseif ($st['auth_state'] === 8) {
            if ($ch === ' ' || $ch === "\t" || $ch === ',' || $ch === ';') {
                // skip
            } elseif ($ch === '"' || $ch === "'") {
                $st['auth_quote'] = $ch;
                $st['auth_esc_quote'] = false;
                $st['auth_esc_bs'] = 0;
                $st['auth_state'] = 3;
                self::nfaResetAuthToken($st);
            } elseif ($chOrd >= 0x21 && $chOrd <= 0x7E && !str_contains('}];"\'\\', $ch)) {
                $st['auth_state'] = 3;
                $st['auth_quote'] = '';
                $st['auth_esc_quote'] = false;
                $st['auth_esc_bs'] = 0;
                $st['auth_param_mode'] = true;
                $st['auth_saw_bws'] = false;
                self::nfaResetAuthToken($st);
                $st['auth_tok_start'] = $pos;
                $st['auth_tok_end'] = $nextPos;
                $st['auth_tok_buf'] = $ch;
                $st['auth_tok_last_char'] = $ch;
                $st['auth_tok_eq_count'] = ($ch === '=') ? 1 : 0;
            } else {
                $st['auth_state'] = 0;
            }
        }

        if ($st['v1_state'] === 1) {
            if ($st['v1_key_quote'] !== '') {
                if (!$st['v1_key_esc_quote'] && $ch === $st['v1_key_quote']) {
                    $st['v1_key_quote'] = '';
                } elseif ($st['v1_key_esc_quote'] && $ch === '\\') {
                    $v1Close = self::matchQuoteOpener($raw, $pos, $len);
                    if ($v1Close['quote'] === $st['v1_key_quote'] && $v1Close['bs'] === $st['v1_key_bs']) {
                        $st['v1_key_quote'] = '';
                        $st['v1_key_esc_quote'] = false;
                        $st['v1_key_bs'] = 0;
                        $nextPos = $pos + $v1Close['len'];
                    } else {
                        $st['v1_state'] = 0;
                    }
                } else {
                    $st['v1_state'] = 0;
                }
            } elseif ($ch === ' ' || $ch === "\t") {
                // skip
            } elseif ($ch === '=' || $ch === ':') {
                $st['v1_state'] = 2;
                $st['v1_esc_hex_credit'] = 0;
                $st['v1_esc_hex_start'] = -1;
            } else {
                $st['v1_state'] = 0;
            }
        } elseif ($st['v1_state'] === 2) {
            if ($ch === '=' || $ch === ':' || $ch === ' ' || $ch === "\t" || $ch === '"' || $ch === "'") {
                $st['v1_esc_hex_credit'] = 0;
                $st['v1_esc_hex_start'] = -1;
            } elseif ($ch === '\\') {
                $p = $pos;
                while ($p < $len && $raw[$p] === '\\') {
                    $p++;
                }
                if ($p < $len && ($raw[$p] === '"' || $raw[$p] === "'")) {
                    $st['v1_esc_hex_credit'] = 0;
                    $st['v1_esc_hex_start'] = -1;
                    $nextPos = $p + 1;
                } else {
                    $st['v1_state'] = 0;
                }
            } elseif (ctype_xdigit($ch)) {
                $st['v1_state'] = 3;
                $st['v1_hex_count'] = 1 + (int) $st['v1_esc_hex_credit'];
                $st['v1_start'] = ($st['v1_esc_hex_start'] >= 0) ? (int) $st['v1_esc_hex_start'] : $pos;
                $st['v1_esc_hex_credit'] = 0;
                $st['v1_esc_hex_start'] = -1;
                $st['v1_end'] = $nextPos;
            } else {
                $st['v1_state'] = 0;
            }
        } elseif ($st['v1_state'] === 3) {
            if (ctype_xdigit($ch)) {
                $st['v1_hex_count']++;
                $st['v1_end'] = $nextPos;
            } else {
                self::nfaFlushV1($st, $chOrd, $rawSpans);
            }
        }

        return $nextPos;
    }

    /**
     * @param array<int, int> $masks
     * @param array<int, array<int, int>> $starts
     * @param array<int, int> $savedMasks
     * @param array<int, array<int, int>> $savedStarts
     * @param array{count: int, lengths: list<int>} $tables
     */
    private static function nfaMergeMasks(
        array &$masks,
        array &$starts,
        array $savedMasks,
        array $savedStarts,
        array $tables
    ): void {
        $kwCount = $tables['count'];
        for ($k = 0; $k < $kwCount; $k++) {
            $diff = $savedMasks[$k] & ~$masks[$k];
            $both = $savedMasks[$k] & $masks[$k];
            if ($diff !== 0 || $both !== 0) {
                $kwLen = $tables['lengths'][$k];
                for ($bitIdx = 0; $bitIdx < $kwLen; $bitIdx++) {
                    $bit = 1 << $bitIdx;
                    if (($diff & $bit) !== 0) {
                        $starts[$k][$bitIdx] = $savedStarts[$k][$bitIdx];
                    } elseif (($both & $bit) !== 0 && $savedStarts[$k][$bitIdx] < $starts[$k][$bitIdx]) {
                        $starts[$k][$bitIdx] = $savedStarts[$k][$bitIdx];
                    }
                }
                $masks[$k] |= $savedMasks[$k];
            }
        }
    }

    /**
     * @param list<array{0: int, 1: int}> $rawSpans
     */
    private static function scanRawEscNfa(string $raw, array &$rawSpans): void
    {
        $len = strlen($raw);
        if ($len === 0) {
            return;
        }

        $tables = self::nfaTables();
        $kwCount = $tables['count'];
        /** @var array<int, int> $masks */
        $masks = array_fill(0, $kwCount, 0);
        /** @var array<int, array<int, int>> $starts */
        $starts = [];
        for ($k = 0; $k < $kwCount; $k++) {
            $starts[$k] = array_fill(0, $tables['lengths'][$k], 0);
        }

        $atBoundary = true;
        $pendingBareEsc = false;
        $refusedFailBel = -1;
        $refusedFailSt = -1;
        $hdrPhase = 0;
        $hdrWord = '';
        $hdrOverflow = false;
        $hdrSawOpenQuote = false;
        $hdrChallengeTokenStart = -1;

        $st = [
            'in_secret'                => false,
            'secret_start'             => -1,
            'secret_end'               => -1,
            'secret_has_tail'          => false,
            'secret_is_pk'             => false,
            'secret_tail_buf'          => '',
            'auth_state'               => 0,
            'auth_in_challenge_header' => false,
            'auth_param_mode'          => false,
            'auth_saw_bws'             => false,
            'auth_scheme_quote'        => '',
            'auth_scheme_esc_quote'    => false,
            'auth_scheme_open_quote'   => '',
            'auth_scheme_open_bs'      => 0,
            'auth_has_non_ws_sep'      => false,
            'auth_quote'               => '',
            'auth_esc_quote'           => false,
            'auth_esc_bs'              => 0,
            'auth_esc_tok_start'       => -1,
            'auth_tok_start'           => -1,
            'auth_tok_end'             => -1,
            'auth_tok_buf'             => '',
            'auth_tok_overflow'        => false,
            'auth_tok_last_char'       => '',
            'auth_tok_prev_char'       => '',
            'auth_tok_eq_count'        => 0,
            'auth_in_param_value'      => false,
            'v1_state'                 => 0,
            'v1_key_quote'             => '',
            'v1_key_esc_quote'         => false,
            'v1_key_bs'                => 0,
            'v1_hex_count'             => 0,
            'v1_esc_hex_credit'        => 0,
            'v1_esc_hex_start'         => -1,
            'v1_start'                 => -1,
            'v1_end'                   => -1,
            'prev_auth_accept'         => false,
        ];

        $i = 0;
        while ($i < $len) {
            $b = ord($raw[$i]);

            $csiIntroLen = 0;
            if ($pendingBareEsc) {
                if (self::isVt500IgnoredControl($b)) {
                    $i++;
                    continue;
                }
                if ($b === 0x5B) {
                    $pendingBareEsc = false;
                    $csiIntroLen = 1;
                } elseif ($b === 0x5D || $b === 0x50 || $b === 0x58 || $b === 0x5E || $b === 0x5F) {
                    $pendingBareEsc = false;
                    if ($b === 0x5D) {
                        $refusedEnd = self::scanRefusedStringEscapeEnd($raw, $i + 1, $len, true, $refusedFailBel);
                    } else {
                        $refusedEnd = self::scanRefusedStringEscapeEnd($raw, $i + 1, $len, false, $refusedFailSt);
                    }
                    if ($refusedEnd !== -1) {
                        $i = $refusedEnd;
                        continue;
                    }
                }
            }

            if ($csiIntroLen === 0) {
                if ($b === 0x1B) {
                    $peekAfterEsc = $i + 1;
                    while ($peekAfterEsc < $len && self::isVt500IgnoredControl(ord($raw[$peekAfterEsc]))) {
                        $peekAfterEsc++;
                    }
                    if ($peekAfterEsc < $len && ord($raw[$peekAfterEsc]) === 0x5B) {
                        $csiIntroLen = $peekAfterEsc - $i + 1;
                    }
                } elseif ($b === 0xC2 && $i + 1 < $len && ord($raw[$i + 1]) === 0x9B) {
                    $csiIntroLen = 2;
                } elseif ($b === 0x9B) {
                    $csiIntroLen = 1;
                }
            }

            if ($csiIntroLen > 0) {
                $paramStart = $i + $csiIntroLen;
                $csi = self::scanCsiSequence($raw, $paramStart, $len);
                $paramEnd = $csi['param_end'];
                $interEnd = $csi['inter_end'];
                $finalPos = $csi['final_pos'];
                $finalByte = $csi['final_byte'];
                $j = $csi['next_pos'];

                if (self::isSgrCsi($raw, $paramStart, $paramEnd, $interEnd, $finalPos, $finalByte)) {
                    if (!self::hasNonIgnoredBytes($raw, $paramStart, $paramEnd) && $finalPos !== -1) {
                        $accM = self::nfaFeedByte(0x6D, $finalPos, false, false, true, $masks, $starts, $tables);
                        if ($accM !== []) {
                            self::nfaHandleAccepted($st, $accM, $j, $raw, $hdrChallengeTokenStart, $rawSpans);
                        }
                    }
                    $i = $j;
                    continue;
                }

                $isStdStrip = self::isStandardStripCsi($raw, $paramStart, $paramEnd, $interEnd, $finalPos, $finalByte);
                $savedMasks = $masks;
                $savedStarts = $starts;
                $hasParamsOrInter = self::hasNonIgnoredBytes($raw, $paramStart, $interEnd);

                if ($hasParamsOrInter) {
                    for ($p = $paramStart; $p < $interEnd; $p++) {
                        $pByte = ord($raw[$p]);
                        if (self::isVt500IgnoredControl($pByte)) {
                            continue;
                        }
                        if (!$isStdStrip) {
                            self::nfaAdvanceTailByteFromEsc($st, $p, $raw[$p], $pByte);
                        }
                        $accP = self::nfaFeedByte($pByte, $p, true, (bool) $st['prev_auth_accept'], true, $masks, $starts, $tables);
                        if ($accP !== []) {
                            self::nfaHandleAccepted($st, $accP, $p + 1, $raw, $hdrChallengeTokenStart, $rawSpans);
                        }
                    }

                    if ($finalPos !== -1) {
                        if (!$isStdStrip) {
                            self::nfaAdvanceTailByteFromEsc($st, $finalPos, chr($finalByte), $finalByte);
                        }
                        $accAfterParams = self::nfaFeedByte($finalByte, $finalPos, true, (bool) $st['prev_auth_accept'], true, $masks, $starts, $tables);
                        $accFinalOnly = self::nfaFeedByte($finalByte, $finalPos, true, (bool) $st['prev_auth_accept'], true, $savedMasks, $savedStarts, $tables);
                        self::nfaMergeMasks($masks, $starts, $savedMasks, $savedStarts, $tables);
                        $mergedAccepted = array_merge($accAfterParams, $accFinalOnly);
                        if ($mergedAccepted !== []) {
                            self::nfaHandleAccepted($st, $mergedAccepted, $j, $raw, $hdrChallengeTokenStart, $rawSpans);
                        }
                    }
                } elseif ($finalPos !== -1) {
                    if (!$isStdStrip) {
                        self::nfaAdvanceTailByteFromEsc($st, $finalPos, chr($finalByte), $finalByte);
                    }
                    $accepted = self::nfaFeedByte($finalByte, $finalPos, true, (bool) $st['prev_auth_accept'], true, $masks, $starts, $tables);
                    if ($accepted !== []) {
                        self::nfaHandleAccepted($st, $accepted, $j, $raw, $hdrChallengeTokenStart, $rawSpans);
                    }
                }

                $atBoundary = true;
                $i = $j;
                continue;
            }

            if ($b === 0x1B) {
                $pAfterEsc = $i + 1;
                while ($pAfterEsc < $len && self::isVt500IgnoredControl(ord($raw[$pAfterEsc]))) {
                    $pAfterEsc++;
                }
                if ($pAfterEsc >= $len) {
                    $pendingBareEsc = true;
                    $i = $pAfterEsc;
                    continue;
                }
                $next = ord($raw[$pAfterEsc]);
                if ($next === 0x5D) {
                    $i = self::scanStringEscapeEnd($raw, $pAfterEsc + 1, $len, true);
                    continue;
                }
                if ($next === 0x50 || $next === 0x58 || $next === 0x5E || $next === 0x5F) {
                    $i = self::scanStringEscapeEnd($raw, $pAfterEsc + 1, $len, false);
                    continue;
                }
                if ($next >= 0x20 && $next <= 0x2F) {
                    $interStart = $pAfterEsc;
                    $j = $pAfterEsc + 1;
                    while ($j < $len) {
                        $nb = ord($raw[$j]);
                        if (($nb >= 0x20 && $nb <= 0x2F) || self::isVt500IgnoredControl($nb)) {
                            $j++;
                        } else {
                            break;
                        }
                    }
                    $interEnd = $j;
                    $finalPos = -1;
                    $finalByte = 0;
                    if ($j < $len && ord($raw[$j]) >= 0x30 && ord($raw[$j]) <= 0x7E) {
                        $finalPos = $j;
                        $finalByte = ord($raw[$j]);
                        $j++;
                    }

                    $savedMasks = $masks;
                    $savedStarts = $starts;
                    for ($p = $interStart; $p < $interEnd; $p++) {
                        $pByte = ord($raw[$p]);
                        if (self::isVt500IgnoredControl($pByte)) {
                            continue;
                        }
                        self::nfaAdvanceTailByteFromEsc($st, $p, $raw[$p], $pByte);
                        $accInter = self::nfaFeedByte($pByte, $p, true, (bool) $st['prev_auth_accept'], true, $masks, $starts, $tables);
                        if ($accInter !== []) {
                            self::nfaHandleAccepted($st, $accInter, $p + 1, $raw, $hdrChallengeTokenStart, $rawSpans);
                        }
                    }
                    if ($finalPos !== -1) {
                        self::nfaAdvanceTailByteFromEsc($st, $finalPos, chr($finalByte), $finalByte);
                        $accAfterInter = self::nfaFeedByte($finalByte, $finalPos, true, (bool) $st['prev_auth_accept'], true, $masks, $starts, $tables);
                        $accFinalOnly = self::nfaFeedByte($finalByte, $finalPos, true, (bool) $st['prev_auth_accept'], true, $savedMasks, $savedStarts, $tables);
                        self::nfaMergeMasks($masks, $starts, $savedMasks, $savedStarts, $tables);
                        $mergedNf = array_merge($accAfterInter, $accFinalOnly);
                        if ($mergedNf !== []) {
                            self::nfaHandleAccepted($st, $mergedNf, $j, $raw, $hdrChallengeTokenStart, $rawSpans);
                        }
                    }

                    $atBoundary = true;
                    $i = $j;
                    continue;
                }
                if ($next >= 0x30 && $next <= 0x7E) {
                    self::nfaAdvanceTailByteFromEsc($st, $pAfterEsc, $raw[$pAfterEsc], $next);
                    $acc2 = self::nfaFeedByte($next, $pAfterEsc, true, (bool) $st['prev_auth_accept'], true, $masks, $starts, $tables);
                    $j = $pAfterEsc + 1;
                    if ($acc2 !== []) {
                        self::nfaHandleAccepted($st, $acc2, $j, $raw, $hdrChallengeTokenStart, $rawSpans);
                    }
                    $atBoundary = true;
                    $i = $j;
                    continue;
                }
                $pendingBareEsc = true;
                $i = $pAfterEsc;
                continue;
            }

            if ($b === 0xC2 && $i + 1 < $len) {
                $next = ord($raw[$i + 1]);
                if ($next >= 0x80 && $next <= 0x9F) {
                    if ($next === 0x9D) {
                        $i = self::scanStringEscapeEnd($raw, $i + 2, $len, true);
                        continue;
                    }
                    if ($next === 0x90 || $next === 0x98 || $next === 0x9E || $next === 0x9F) {
                        $i = self::scanStringEscapeEnd($raw, $i + 2, $len, false);
                        continue;
                    }
                    $pendingBareEsc = false;
                    $hdrPhase = 0;
                    $hdrWord = '';
                    $hdrOverflow = false;
                    $hdrSawOpenQuote = false;
                    $hdrChallengeTokenStart = -1;
                    self::nfaFlushSecret($st, $rawSpans);
                    if ($st['auth_state'] === 3 || $st['auth_state'] === 4 || $st['auth_state'] === 5) {
                        self::nfaFlushAuth($st, ' ', $rawSpans);
                        $st['auth_state'] = 0;
                    } elseif ($st['auth_state'] === 1) {
                        $st['auth_state'] = 2;
                    }
                    self::nfaFlushV1($st, 0x20, $rawSpans);
                    $masks = array_fill(0, $kwCount, 0);
                    $atBoundary = true;
                    $st['prev_auth_accept'] = false;
                    $i += 2;
                    continue;
                }
            }

            if ($b >= 0x80 && $b <= 0x9F) {
                if ($b === 0x9D) {
                    $i = self::scanStringEscapeEnd($raw, $i + 1, $len, true);
                } elseif ($b === 0x90 || $b === 0x98 || $b === 0x9E || $b === 0x9F) {
                    $i = self::scanStringEscapeEnd($raw, $i + 1, $len, false);
                } else {
                    $i++;
                }
                continue;
            }

            if ($b >= 0xC2) {
                $utf8Len = self::validUtf8MultibyteLen($raw, $i, $len);
                $stepLen = $utf8Len > 0 ? $utf8Len : 1;
                $pendingBareEsc = false;
                $hdrPhase = 0;
                $hdrWord = '';
                $hdrOverflow = false;
                $hdrSawOpenQuote = false;
                $hdrChallengeTokenStart = -1;
                self::nfaFlushSecret($st, $rawSpans);
                if ($st['auth_state'] === 3 || $st['auth_state'] === 4 || $st['auth_state'] === 5) {
                    self::nfaFlushAuth($st, '', $rawSpans);
                    $st['auth_state'] = 0;
                } elseif ($st['auth_state'] === 1 || $st['auth_state'] === 2) {
                    $st['auth_state'] = 0;
                }
                self::nfaFlushV1($st, $b, $rawSpans);
                $masks = array_fill(0, $kwCount, 0);
                $atBoundary = true;
                $st['prev_auth_accept'] = false;
                $i += $stepLen;
                continue;
            }

            $pendingBareEsc = false;
            $ch = ($b < 0x20 || $b === 0x7F) ? ' ' : $raw[$i];
            $chOrd = ord($ch);

            self::nfaUpdateHeaderState(
                $hdrPhase,
                $hdrWord,
                $hdrOverflow,
                $hdrSawOpenQuote,
                $hdrChallengeTokenStart,
                $i,
                $ch,
                $chOrd,
                $b,
            );

            $nextPos = self::nfaAdvanceTailByte($st, $raw, $i, $len, $ch, $chOrd, $rawSpans);

            $seedBoundary = $atBoundary || self::isSecretStartBoundary($raw, $i);
            $accNorm = self::nfaFeedByte($chOrd, $i, $seedBoundary, (bool) $st['prev_auth_accept'], false, $masks, $starts, $tables);
            $st['prev_auth_accept'] = false;
            if ($accNorm !== []) {
                self::nfaHandleAccepted($st, $accNorm, $nextPos, $raw, $hdrChallengeTokenStart, $rawSpans);
            }

            $atBoundary = !self::isWordByte($chOrd);
            $i = $nextPos;
        }

        self::nfaFlushSecret($st, $rawSpans);
        if ($st['auth_state'] === 3 || $st['auth_state'] === 4 || $st['auth_state'] === 5) {
            self::nfaFlushAuth($st, '', $rawSpans);
        }
        self::nfaFlushV1($st, 0, $rawSpans);
    }

    /**
     * @param list<array{0: int, 1: int}> $spans
     */
    private static function applySpans(string $clean, array $spans): string
    {
        usort(
            $spans,
            static function (array $a, array $b): int {
                if ($a[0] !== $b[0]) {
                    return $a[0] <=> $b[0];
                }

                return $b[1] <=> $a[1];
            },
        );

        $merged = [$spans[0]];
        $spanCount = count($spans);
        for ($i = 1; $i < $spanCount; $i++) {
            $lastIdx = count($merged) - 1;
            $start = $spans[$i][0];
            $end = $spans[$i][1];
            if ($start <= $merged[$lastIdx][1]) {
                if ($end > $merged[$lastIdx][1]) {
                    $merged[$lastIdx][1] = $end;
                }
            } else {
                $merged[] = [$start, $end];
            }
        }

        $cleanLen = strlen($clean);
        $out = '';
        $cursor = 0;
        foreach ($merged as [$start, $end]) {
            if ($start > $cursor) {
                $out .= substr($clean, $cursor, $start - $cursor);
            }
            $out .= self::REDACTED;
            $cursor = $end;
        }
        if ($cursor < $cleanLen) {
            $out .= substr($clean, $cursor);
        }

        return $out;
    }
}
