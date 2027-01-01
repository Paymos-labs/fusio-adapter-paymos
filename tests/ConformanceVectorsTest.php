<?php

declare(strict_types=1);

namespace Paymos\Fusio\Tests;

use Paymos\Fusio\PaymosCatalog;
use Paymos\Fusio\PaymosInvoiceReconciler;
use Paymos\Fusio\PaymosProblemDetails;
use Paymos\Fusio\PaymosSigner;
use Paymos\Fusio\PaymosWebhookVerifier;
use PHPUnit\Framework\TestCase;

/**
 * Pins and verifies ALL 20/20 canonical Paymos SDK conformance vectors from
 * tests/fixtures/contract.json (SHA-256 verified), plus RFC 9457 ProblemDetails
 * and invoice product wire vectors.
 */
final class ConformanceVectorsTest extends TestCase
{
    private const CONTRACT_SHA256 = 'd1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975';

    /** @var array<string, mixed> */
    private array $contract;

    protected function setUp(): void
    {
        $path = __DIR__ . '/fixtures/contract.json';
        self::assertFileExists($path);
        $raw = file_get_contents($path);
        self::assertIsString($raw);
        self::assertSame(self::CONTRACT_SHA256, hash('sha256', str_replace("\r\n", "\n", $raw)));

        $decoded = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        $this->contract = $decoded;
    }

    public function testPostSigningVector(): void
    {
        $v = $this->contract['vectors']['post_signing'];
        $signed = PaymosSigner::signRequest(
            apiKey: $v['api_key'],
            apiSecret: $v['api_secret'],
            method: $v['method'],
            path: $v['path'],
            canonicalQuery: $v['query'],
            body: $v['body'],
            timestamp: (int) $v['timestamp'],
        );

        self::assertSame($v['body_sha256'], $signed['body_sha256']);
        self::assertSame('AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=', $signed['signature']);
        self::assertSame($v['signature'], $signed['signature']);
        self::assertSame($v['authorization'], $signed['authorization']);
        self::assertSame($v['authorization'], $signed['headers']['Authorization']);
        self::assertSame($v['timestamp'], $signed['headers']['X-Request-Timestamp']);
    }

    public function testPostEmptyBodySigningVector(): void
    {
        $v = $this->contract['vectors']['post_empty_body_signing'];
        $signed = PaymosSigner::signRequest(
            apiKey: $v['api_key'],
            apiSecret: $v['api_secret'],
            method: $v['method'],
            path: $v['path'],
            canonicalQuery: $v['query'],
            body: $v['body'],
            timestamp: (int) $v['timestamp'],
        );

        self::assertSame('', $signed['body_sha256']);
        self::assertSame('3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=', $signed['signature']);
        self::assertSame($v['signature'], $signed['signature']);
        self::assertSame($v['authorization'], $signed['authorization']);
    }

    public function testGetQuerySigningVector(): void
    {
        $v = $this->contract['vectors']['get_query_signing'];

        $signedFromStr = PaymosSigner::signRequest(
            apiKey: $v['api_key'],
            apiSecret: $v['api_secret'],
            method: $v['method'],
            path: $v['path'],
            canonicalQuery: $v['query'],
            body: $v['body'],
            timestamp: (int) $v['timestamp'],
        );
        self::assertSame('O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=', $signedFromStr['signature']);
        self::assertSame($v['signature'], $signedFromStr['signature']);

        $canonicalQuery = PaymosSigner::buildCanonicalQuery([
            'status'     => ['paid_over', 'paid'],
            'project_id' => 'prj/a',
            'limit'      => 50,
        ]);
        self::assertSame($v['query'], $canonicalQuery);

        $signedFromMap = PaymosSigner::signRequest(
            apiKey: $v['api_key'],
            apiSecret: $v['api_secret'],
            method: $v['method'],
            path: $v['path'],
            canonicalQuery: $canonicalQuery,
            body: '',
            timestamp: (int) $v['timestamp'],
        );
        self::assertSame($v['signature'], $signedFromMap['signature']);
    }

    public function testCanonicalWebhookVector(): void
    {
        $v = $this->contract['vectors']['webhook'];

        $expectedHeader = PaymosWebhookVerifier::signPayload($v['raw_body'], $v['secret'], (int) $v['timestamp']);
        self::assertSame(
            't=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
            $expectedHeader,
        );

        $verifier = new PaymosWebhookVerifier(
            webhookSecret: $v['secret'],
            toleranceSeconds: (int) $v['tolerance_seconds'],
            expectedEnvironment: null,
        );

        $sigRes = $verifier->verifySignature($v['raw_body'], $v['header'], (int) $v['now']);
        self::assertTrue($sigRes['valid']);
        self::assertSame('primary', $sigRes['matched_secret']);

        $event = $verifier->verifyHttpRequest(
            method: 'POST',
            headers: [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => $v['header'],
            ],
            rawBody: $v['raw_body'],
            nowSeconds: (int) $v['now'],
        );
        self::assertSame('evt_123', $event['event_id']);
        self::assertSame('invoice.paid', $event['event_type']);
        self::assertSame(1, $event['version']);
        self::assertSame('inv_123', $event['data']['invoice_id']);
    }

    public function testAllSixteenTonWebhookVectors(): void
    {
        $ton = $this->contract['vectors']['ton_webhooks'];
        $vectors = $ton['vectors'];
        self::assertCount(16, $vectors);

        $verifier = new PaymosWebhookVerifier(
            webhookSecret: $ton['secret'],
            toleranceSeconds: 300,
            expectedEnvironment: 'live',
        );

        foreach ($vectors as $vec) {
            $event = $verifier->verifyHttpRequest(
                method: 'POST',
                headers: [
                    'Content-Type'        => 'application/json',
                    'X-Webhook-Signature' => $vec['header'],
                ],
                rawBody: $vec['raw_body'],
                nowSeconds: (int) $ton['now'],
            );

            self::assertSame($vec['event_id'], $event['event_id'], "Failed vector {$vec['name']}");
            self::assertSame($vec['event_type'], $event['event_type'], "Failed vector {$vec['name']}");
            self::assertSame($vec['version'], $event['version'], "Failed vector {$vec['name']}");

            foreach ($vec['expect'] as $check) {
                $cursor = $event['data'];
                foreach ($check['path'] as $segment) {
                    self::assertIsArray($cursor, "Vector {$vec['name']} path segment {$segment}");
                    self::assertArrayHasKey($segment, $cursor, "Vector {$vec['name']} missing {$segment}");
                    $cursor = $cursor[$segment];
                }
                self::assertSame($check['value'], $cursor, "Vector {$vec['name']} mismatch");
            }
        }
    }

    public function testProblemDetailsAndInvoiceProductVectors(): void
    {
        $flatRaw = json_encode($this->contract['vectors']['problem_details']['flat'], JSON_THROW_ON_ERROR);
        $flat = PaymosProblemDetails::fromUpstreamResponse(409, $flatRaw);
        self::assertSame('about:blank', $flat->type);
        self::assertSame('Conflict', $flat->title);
        self::assertSame(409, $flat->status);
        self::assertSame('Conflict.', $flat->detail);
        self::assertSame('conflict', $flat->code);
        self::assertSame('client_request_id', $flat->field);
        self::assertNull($flat->fieldErrors);

        $multiRaw = json_encode($this->contract['vectors']['problem_details']['multi'], JSON_THROW_ON_ERROR);
        $multi = PaymosProblemDetails::fromUpstreamResponse(400, $multiRaw);
        self::assertSame('about:blank', $multi->type);
        self::assertSame(400, $multi->status);
        self::assertSame('validation_failed', $multi->code);
        self::assertNull($multi->field);
        $fieldErrs = $multi->fieldErrors;
        self::assertIsArray($fieldErrs);
        self::assertCount(1, $fieldErrs);
        [$firstErr] = $fieldErrs;
        self::assertSame('field_required', $firstErr['code']);
        self::assertSame('address', $firstErr['field']);
        self::assertSame('Required.', $firstErr['message']);

        // Verify all 4 invoice product contract vectors validate cleanly
        $invoices = $this->contract['vectors']['invoices'];
        foreach (['create_single_product', 'create_multi_product', 'legacy_without_products', 'null_products'] as $case) {
            $validated = PaymosInvoiceReconciler::validateCreateInvoiceInput($invoices[$case]['body']);
            self::assertSame($invoices[$case]['body']['amount'], $validated['amount']);
            $sanitizedResp = PaymosInvoiceReconciler::sanitizeInvoiceState($invoices[$case]['response']);
            self::assertSame($invoices[$case]['response']['invoice_id'], $sanitizedResp['invoice_id']);
        }

        // Verify all contract resources pass PaymosSigner route allowlist
        foreach ($this->contract['resources'] as $group => $endpoints) {
            foreach ($endpoints as $ep) {
                $path = str_replace(
                    ['{id}', '{project_id}'],
                    ['inv_74BPZFhr9qy9Uz2fbRkdJX', 'prj_74BPZFhr9qy9Uz2fbRkdJX'],
                    $ep['path'],
                );
                $route = PaymosSigner::validateRoute($ep['method'], $path);
                self::assertContains($route['role'], ['unsigned', 'payment', 'payout'], "Group {$group}");
            }
        }

        // Verify base URL & error category table parity
        self::assertSame($this->contract['base_url'], PaymosCatalog::API_BASE_URL);
        foreach ($this->contract['errors'] as $statusStr => $cat) {
            self::assertSame($cat, PaymosCatalog::httpErrorCategory((int) $statusStr));
        }
    }
}
