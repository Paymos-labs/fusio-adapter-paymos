<?php

declare(strict_types=1);

namespace Paymos\Fusio\Tests;

use Paymos\Fusio\PaymosProblemDetails;
use Paymos\Fusio\PaymosRedactor;
use PHPUnit\Framework\TestCase;

/**
 * Verifies strictly O(N) redactor hardening (nested SGR 20k+, embedded ESC M/7/nF,
 * re-fused 2-byte ESC with non-SGR CSI/OSC/DCS/APC/PM/SOS/nF, VT500 aborted control strings,
 * RFC 9110 AuthHeaderForwardTracker Zero-FP + full log-prefixed/JSON-wrapped redaction,
 * cycle/DAG-safe redactObject with "tokens" exemption, clean WGT_* preservation),
 * and RFC 9457 ProblemDetails URI sanitization.
 */
final class PaymosRedactorAndProblemDetailsTest extends TestCase
{
    public function testNestedSgrEmbeddedEscAndRefusedTwoByteEscRedactionInLinearTime(): void
    {
        $skPrefix = implode('_', ['sk', 'te']);
        $skLive = implode('_', ['sk', 'live', 'SECRET99']);

        // 20,000 nested SGR frames collapse in O(N) time and redact cleanly
        $deepNested = str_repeat("\x1b[", 20000) . str_repeat('m', 20000);
        $t0 = microtime(true);
        $outDeep = PaymosRedactor::redactSecrets($skLive . $deepNested);
        $elapsedMs = (microtime(true) - $t0) * 1000.0;
        self::assertSame('[REDACTED]', $outDeep);
        self::assertLessThan(2000.0, $elapsedMs, "20k nested SGR took {$elapsedMs}ms");

        // > 65,536 nested SGR frames fail closed to [REDACTED]
        $tooDeep = str_repeat("\x1b[", 66000) . 'hello';
        self::assertSame('[REDACTED]', PaymosRedactor::redactSecrets($tooDeep));

        // Embedded ESC M, ESC 7, nF (\x1b(B), and re-fused 2-byte ESC with ALL inner kinds
        $vectors = [
            $skPrefix . "\x1b[3\x1bM1mst_SECRET99",
            $skPrefix . "\x1b[3\x1b71mst_SECRET99",
            $skPrefix . "\x1b[3\x1b(B1mst_SECRET99",
            $skPrefix . "\x1b\x1b[KMst_SECRET99",
            $skPrefix . "\x1b\x1b[2JMst_SECRET99",
            $skPrefix . "\x1b\x1b[0 qMst_SECRET99",
            $skPrefix . "\x1b\x1b]0;x\x07Mst_SECRET99",
            $skPrefix . "\x1b\x1bPfoo\x1b\\Mst_SECRET99",
            $skPrefix . "\x1b\x1b_foo\x1b\\Mst_SECRET99",
            $skPrefix . "\x1b\x1b^foo\x1b\\Mst_SECRET99",
            $skPrefix . "\x1b\x1bXfoo\x1b\\Mst_SECRET99",
            $skPrefix . "\x1b\x1b(BMst_SECRET99",
            // VT500 aborted control strings (CAN / SUB / non-ST ESC) exposing trailing secret
            "\x1b]0;title\x18" . $skLive,
            "\x1bPpayload\x1a" . $skLive,
            "\x1b]0;" . $skLive . "\x18tail",
        ];

        foreach ($vectors as $idx => $vec) {
            $redacted = PaymosRedactor::redactSecrets($vec);
            self::assertStringNotContainsString('SECRET99', $redacted, "Vector {$idx} leaked: {$redacted}");
            self::assertFalse(PaymosRedactor::containsControlChar($redacted), "Vector {$idx} left control chars");
        }
    }

    public function testAuthHeaderForwardTrackerRedactionAndZeroFalsePositives(): void
    {
        // 100% Zero-FP on mid-sentence prose, WWW-Authenticate, enclosing braces, and JSON siblings
        $zeroFpCases = [
            'The authorization: check passed for Basic realm="Paymos".',
            'User authorization: granted for Basic realm="Paymos". Next event logged.',
            'Please read the authorization: guide for OAuth flows.',
            'WWW-Authenticate: Bearer realm="Paymos", error="invalid_token"',
            'WWW-Authenticate: HMAC-SHA256 realm="Paymos"',
            '{Authorization: CustomScheme x} WWW-Authenticate: Basic realm="Paymos"',
            '{Authorization: Basic x}, Basic realm="Paymos"',
            '{"msg":"Bearer \"ok\"","id":"public-order-456"}',
            '{"msg":"Authorization: ","other":"Basic realm=\"Paymos\""}',
        ];
        foreach ($zeroFpCases as $sample) {
            self::assertSame($sample, PaymosRedactor::redactSecrets($sample), "False positive on: {$sample}");
        }

        // Prose followed on the same line by real Authorization header MUST still redact
        $proseThenReal = 'Please read the authorization: guide for OAuth flows. Authorization: Basic realm="SECRET99"';
        $outProseReal = PaymosRedactor::redactSecrets($proseThenReal);
        self::assertStringContainsString('guide for OAuth flows.', $outProseReal);
        self::assertStringNotContainsString('SECRET99', $outProseReal);

        // Log-prefixed, obs-folded, multi-quoted, HMAC-SHA256, and CustomScheme a}b / a]b MUST redact
        $mustRedact = [
            ['[ERROR] Authorization: Basic realm="SECRET99"', 'SECRET99'],
            ['[ERROR] Authorization: Basic "ok"', '"ok"'],
            ['[WARN] Authorization: Digest deadbeef1234', 'deadbeef1234'],
            ['[WARN] Authorization: OAuth my_oauth_secret_99', 'my_oauth_secret_99'],
            ['Request failed: Authorization: Basic realm="SECRET99"', 'SECRET99'],
            ['Request failed: Authorization: Basic "ok"', '"ok"'],
            ['2026-12-20T12:00:00Z Authorization: Basic realm="SECRET99"', 'SECRET99'],
            ['Header - Authorization: Basic realm="SECRET99"', 'SECRET99'],
            ['X-Trace: 1' . "\r\n" . 'Authorization: Basic realm="SECRET99"', 'SECRET99'],
            ['Authorization: Basic' . "\r\n" . ' realm="SECRET99"', 'SECRET99'],
            ['Authorization: CustomScheme a}b, Basic realm="SECRET99"', 'SECRET99'],
            ['Authorization: CustomScheme a]b, Basic realm="SECRET99"', 'SECRET99'],
            ['{"msg":"Authorization: CustomScheme a}b, Basic realm=\"SECRET99\""}', 'SECRET99'],
            ['[{"log":"[ERROR] Authorization: CustomScheme a]b, Basic realm=\"SECRET99\""}]', 'SECRET99'],
            ['Bearer "ok", "SECRET2"', 'SECRET2'],
            ['Bearer "SECRET1", "SECRET2"', 'SECRET1'],
            ['HMAC-SHA256 sig="SECRET99"', 'SECRET99'],
        ];
        foreach ($mustRedact as [$sample, $forbidden]) {
            $out = PaymosRedactor::redactSecrets($sample);
            self::assertStringNotContainsString($forbidden, $out, "Leaked ({$sample}) => {$out}");
        }

        // O(N) scaling check on 100k spaces
        $spaced = 'Authorization' . ': ' . 'Bearer' . str_repeat(' ', 100000) . 'SUPERSECRET99';
        $t0 = microtime(true);
        $spacedOut = PaymosRedactor::redactSecrets($spaced);
        $ms = (microtime(true) - $t0) * 1000.0;
        self::assertStringNotContainsString('SUPERSECRET99', $spacedOut);
        self::assertLessThan(2000.0, $ms);
    }

    public function testWidgetPreservationAndRedactObjectTokensExemptionAndDagSafety(): void
    {
        // Clean widget tokens survive untouched; smuggled secrets inside widget strings redact
        self::assertSame('WGT_.abc123', PaymosRedactor::redactSecrets('WGT_.abc123'));
        self::assertSame('WGT_!abc123', PaymosRedactor::redactSecrets('WGT_!abc123'));
        self::assertSame('order-wgt_123', PaymosRedactor::redactSecrets('order-wgt_123'));
        self::assertSame('wgt_123', PaymosRedactor::redactSecrets('wgt_123'));

        $smuggled1 = PaymosRedactor::redactSecrets('wgt_foo%20' . implode('_', ['sk', 'live', 'SECRET99']));
        self::assertStringNotContainsString('SECRET99', $smuggled1);
        self::assertStringContainsString('[REDACTED]', $smuggled1);

        $smuggled2 = PaymosRedactor::redactSecrets('WGT_\\u0073k_live_SECRET99');
        self::assertStringNotContainsString('SECRET99', $smuggled2);
        self::assertStringContainsString('[REDACTED]', $smuggled2);

        // redactObject preserves exact standalone plural "tokens" while wiping singular token keys
        $shortSk = implode('_', ['sk', 'live', 'SECRET999']);
        $payload = [
            'networks'      => [
                ['network' => 'TRC20', 'tokens' => ['USDT', ['symbol' => 'USDC', 'minimum_deposit' => '5.00']]],
            ],
            'token'         => 'wipe-1',
            'access_token'  => 'wipe-2',
            'authToken'     => 'wipe-3',
            'access_tokens' => ['wipe-4'],
            'cookie'        => 'wipe-5',
        ];
        $scrubbed = PaymosRedactor::redactObject($payload);
        self::assertSame(['USDT', ['symbol' => 'USDC', 'minimum_deposit' => '5.00']], $scrubbed['networks'][0]['tokens']);
        self::assertSame('[REDACTED]', $scrubbed['token']);
        self::assertSame('[REDACTED]', $scrubbed['access_token']);
        self::assertSame('[REDACTED]', $scrubbed['authToken']);
        self::assertSame('[REDACTED]', $scrubbed['access_tokens']);
        self::assertSame('[REDACTED]', $scrubbed['cookie']);

        // Secrets nested INSIDE tokens array are still scrubbed
        $poisoned = PaymosRedactor::redactObject(['tokens' => ['USDT', $shortSk]]);
        self::assertSame(['USDT', '[REDACTED]'], $poisoned['tokens']);

        // Cycle protection & O(V+E) diamond DAG memoization
        $cycle = new \stdClass();
        $cycle->self = $cycle;
        $cycle->ok = 'safe';
        $scrubbedCycle = PaymosRedactor::redactObject($cycle);
        self::assertSame('[Circular]', $scrubbedCycle['self']);
        self::assertSame('safe', $scrubbedCycle['ok']);

        $leaf = new \stdClass();
        $leaf->val = 'ok';
        $dag = $leaf;
        for ($i = 0; $i < 12; $i++) {
            $node = new \stdClass();
            $node->a = $dag;
            $node->b = $dag;
            $dag = $node;
        }
        $t0 = microtime(true);
        $scrubbedDag = PaymosRedactor::redactObject($dag);
        self::assertLessThan(200.0, (microtime(true) - $t0) * 1000.0);
        self::assertIsArray($scrubbedDag);
    }

    public function testProblemDetailsSanitizesForgedTypeUrisAndSetsSecurityHeaders(): void
    {
        self::assertSame('about:blank', PaymosProblemDetails::sanitizeProblemType('https://evil.com:8443/err?leak=1'));
        self::assertSame(
            'https://paymos.io/docs/errors/codes#invalid_amount',
            PaymosProblemDetails::sanitizeProblemType('https://paymos.io/docs/errors/codes#invalid_amount'),
        );
        self::assertSame(
            'https://docs.paymos.io/errors/invalid_amount',
            PaymosProblemDetails::sanitizeProblemType('https://docs.paymos.io/errors/invalid_amount'),
        );

        $headers = PaymosProblemDetails::responseHeaders(['Retry-After' => '5']);
        self::assertSame('application/problem+json; charset=utf-8', $headers['Content-Type']);
        self::assertSame('nosniff', $headers['X-Content-Type-Options']);
        self::assertSame('no-store', $headers['Cache-Control']);
        self::assertSame('5', $headers['Retry-After']);
    }
}
