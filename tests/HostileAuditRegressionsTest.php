<?php

declare(strict_types=1);

namespace Paymos\Fusio\Tests;

use Fusio\Engine\Action\Runtime;
use Fusio\Engine\Action\RuntimeInterface;
use Fusio\Engine\ConnectorInterface;
use Fusio\Engine\Context;
use Fusio\Engine\DispatcherInterface;
use Fusio\Engine\Model\User;
use Fusio\Engine\Parameters;
use Fusio\Engine\ProcessorInterface;
use Fusio\Engine\Request;
use Fusio\Engine\Request\HttpRequestContext;
use Fusio\Engine\Response\Factory as ResponseFactory;
use Fusio\Engine\Test\EngineTestCaseTrait;
use InvalidArgumentException;
use Paymos\Fusio\Action\CreateInvoiceAction;
use Paymos\Fusio\Action\GetInvoiceAction;
use Paymos\Fusio\Action\VerifyWebhookAction;
use Paymos\Fusio\Adapter;
use Paymos\Fusio\Connection\PaymosConnection;
use Paymos\Fusio\Http\HttpResponse;
use Paymos\Fusio\PaymosCatalog;
use Paymos\Fusio\PaymosClient;
use Paymos\Fusio\PaymosConfig;
use Paymos\Fusio\PaymosException;
use Paymos\Fusio\PaymosInvoiceReconciler;
use Paymos\Fusio\PaymosJsonGuard;
use Paymos\Fusio\PaymosRedactor;
use Paymos\Fusio\PaymosSigner;
use Paymos\Fusio\PaymosStateException;
use Paymos\Fusio\PaymosWebhookVerifier;
use Paymos\Fusio\Replay\FileReplayStore;
use Paymos\Fusio\Replay\InMemoryReplayStore;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\StreamInterface;
use Psr\Log\NullLogger;
use Psr\SimpleCache\CacheInterface;
use PSX\Http\Request as PsxHttpRequest;
use PSX\Http\Stream\StringStream;
use PSX\Record\Record;
use PSX\Uri\Uri;
use ReflectionProperty;
use RuntimeException;

/**
 * Dedicated regression suite locking down every Round-1 Hostile Audit defect
 * (C1..C2, H1..H14, M1..M6, L1..L2) plus Redactor/Signer edge cases.
 */
final class HostileAuditRegressionsTest extends TestCase
{
    use EngineTestCaseTrait;

    private string $pkLive;
    private string $skLive;
    private string $rkLive;
    private string $pkTest;
    private string $skTest;
    private string $rkTest;
    private string $whSecret;

    protected function setUp(): void
    {
        parent::setUp();
        $this->pkLive = implode('_', ['pk', 'live', 'audit0123456789abcdef']);
        $this->skLive = implode('_', ['sk', 'live', 'audit0123456789abcdef']);
        $this->rkLive = implode('_', ['rk', 'live', 'audit0123456789abcdef']);
        $this->pkTest = implode('_', ['pk', 'test', 'audit0123456789abcdef']);
        $this->skTest = implode('_', ['sk', 'test', 'audit0123456789abcdef']);
        $this->rkTest = implode('_', ['rk', 'test', 'audit0123456789abcdef']);
        $this->whSecret = implode('_', ['whsec', 'audit', 'regress', '0123456789']);
    }

    protected function getAdapterClass(): string
    {
        return Adapter::class;
    }

    // -------------------------------------------------------------------------
    // [C1] Stale-event reconciliation suppresses downstream fulfillment hooks
    // -------------------------------------------------------------------------

    public function testC1StaleReconciledEventSuppressesFulfillmentHook(): void
    {
        $now = 1750000500;
        $client = $this->makeLiveClient(new MockTransport());
        $runtime = $this->makeRuntime($client);
        $store = new InMemoryReplayStore();

        $invoked = [];
        $action = (new VerifyWebhookAction($runtime))
            ->withReplayStore($store)
            ->withClock(static fn(): int => $now)
            ->withEventHandler(static function (array $event) use (&$invoked): void {
                $invoked[] = $event['event_id'];
            });

        $params = new Parameters(['connection' => 'paymos', 'reconcile_invoices' => true]);

        // 1) Confirming event arrives first (occurred_at = $now)
        $confirmingBody = json_encode([
            'event_id'    => 'evt_c1_confirming',
            'event_type'  => 'invoice.confirming',
            'version'     => 1,
            'occurred_at' => $now,
            'data'        => [
                'invoice_id' => 'inv_c1_1',
                'status'     => 'confirming',
                'is_final'   => false,
                'is_test'    => false,
            ],
        ], JSON_THROW_ON_ERROR);

        $r1 = $action->handle(
            $this->makePsxRequest('POST', '/webhooks/paymos', [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($confirmingBody, $this->whSecret, $now),
            ], $confirmingBody),
            $params,
            $this->getContext(),
        );
        self::assertSame(200, $r1->getStatusCode());
        self::assertSame(['evt_c1_confirming'], $invoked);

        // 2) Stale earlier non-terminal event arrives out-of-order (occurred_at = $now - 60) -> suppressed!
        $staleBody = json_encode([
            'event_id'    => 'evt_c1_stale_awaiting',
            'event_type'  => 'invoice.awaiting_payment',
            'version'     => 1,
            'occurred_at' => $now - 60,
            'data'        => [
                'invoice_id' => 'inv_c1_1',
                'status'     => 'awaiting_payment',
                'is_final'   => false,
                'is_test'    => false,
            ],
        ], JSON_THROW_ON_ERROR);

        $r2 = $action->handle(
            $this->makePsxRequest('POST', '/webhooks/paymos', [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($staleBody, $this->whSecret, $now),
            ], $staleBody),
            $params,
            $this->getContext(),
        );
        self::assertSame(200, $r2->getStatusCode());
        self::assertSame(['evt_c1_confirming'], $invoked, 'Stale reconciled event MUST NOT invoke downstream fulfillment hook');
        $body2 = $r2->getBody();
        self::assertIsArray($body2);
        self::assertFalse($body2['result']['applied']);
        self::assertSame('stale_event_ignored', $body2['result']['reason']);

        // 3) Paid terminal event advances state and invokes hook; subsequent confirming event is monotonically suppressed!
        $paidBody = json_encode([
            'event_id'    => 'evt_c1_paid',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => $now + 10,
            'data'        => [
                'invoice_id' => 'inv_c1_1',
                'status'     => 'paid',
                'is_final'   => true,
                'is_test'    => false,
            ],
        ], JSON_THROW_ON_ERROR);
        $r3 = $action->handle(
            $this->makePsxRequest('POST', '/webhooks/paymos', [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($paidBody, $this->whSecret, $now),
            ], $paidBody),
            $params,
            $this->getContext(),
        );
        self::assertSame(200, $r3->getStatusCode());
        self::assertSame(['evt_c1_confirming', 'evt_c1_paid'], $invoked);

        $lateConfirming = json_encode([
            'event_id'    => 'evt_c1_after_paid',
            'event_type'  => 'invoice.confirming',
            'version'     => 1,
            'occurred_at' => $now + 20,
            'data'        => [
                'invoice_id' => 'inv_c1_1',
                'status'     => 'confirming',
                'is_final'   => false,
                'is_test'    => false,
            ],
        ], JSON_THROW_ON_ERROR);
        $r4 = $action->handle(
            $this->makePsxRequest('POST', '/webhooks/paymos', [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($lateConfirming, $this->whSecret, $now),
            ], $lateConfirming),
            $params,
            $this->getContext(),
        );
        self::assertSame(200, $r4->getStatusCode());
        self::assertSame(['evt_c1_confirming', 'evt_c1_paid'], $invoked, 'Monotonically rejected event MUST NOT invoke hook');
        self::assertFalse($r4->getBody()['result']['applied']);
        self::assertSame('monotonic_status_preserved', $r4->getBody()['result']['reason']);
    }

    // -------------------------------------------------------------------------
    // [C2] payment_channel.deposit.reorged is_final === false & deposit is_final
    // -------------------------------------------------------------------------

    public function testC2DepositReorgedIsFinalFalseAndNormalizerStrictIsFinal(): void
    {
        $now = 1750000100;
        $verifier = new PaymosWebhookVerifier($this->whSecret, null, 300, 'live');

        // reorged + is_final: false => ACCEPTED (200)
        $okBody = json_encode([
            'event_id'    => 'evt_c2_reorg_ok',
            'event_type'  => 'payment_channel.deposit.reorged',
            'version'     => 1,
            'occurred_at' => $now,
            'data'        => [
                'id'       => 'pcd_c2_1',
                'status'   => 'reorged',
                'is_final' => false,
                'is_test'  => false,
                'network'  => 'TRC20',
                'chain_id' => 728126428,
                'currency' => 'USDT',
                'gross'    => '10.00',
            ],
        ], JSON_THROW_ON_ERROR);

        $okRes = $verifier->handleHttpRequest(
            'POST',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($okBody, $this->whSecret, $now)],
            $okBody,
            null,
            null,
            '/webhooks/paymos',
            $now,
        );
        self::assertSame(200, $okRes['status']);

        // reorged + is_final: true => REJECTED (400 is_final_mismatch)
        $badBody = json_encode([
            'event_id'    => 'evt_c2_reorg_bad',
            'event_type'  => 'payment_channel.deposit.reorged',
            'version'     => 1,
            'occurred_at' => $now,
            'data'        => [
                'id'       => 'pcd_c2_1',
                'status'   => 'reorged',
                'is_final' => true,
                'is_test'  => false,
                'network'  => 'TRC20',
                'chain_id' => 728126428,
                'currency' => 'USDT',
                'gross'    => '10.00',
            ],
        ], JSON_THROW_ON_ERROR);

        $badRes = $verifier->handleHttpRequest(
            'POST',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($badBody, $this->whSecret, $now)],
            $badBody,
            null,
            null,
            '/webhooks/paymos',
            $now,
        );
        self::assertSame(400, $badRes['status']);
        self::assertSame('is_final_mismatch', $badRes['body']['code']);

        // PaymosClient::normalizePaymentChannelDepositRecord enforces is_final === ($status === 'confirmed')
        $base = ['id' => 'pcd_1', 'is_test' => false, 'network' => 'TRC20', 'chain_id' => 728126428, 'currency' => 'USDT', 'gross' => '10.00'];
        self::assertSame('reorged', PaymosClient::normalizePaymentChannelDepositRecord(array_merge($base, ['status' => 'reorged', 'is_final' => false]), false)['status']);
        self::assertSame('confirming', PaymosClient::normalizePaymentChannelDepositRecord(array_merge($base, ['status' => 'confirming', 'is_final' => false]), false)['status']);
        self::assertSame('confirmed', PaymosClient::normalizePaymentChannelDepositRecord(array_merge($base, ['status' => 'confirmed', 'is_final' => true]), false)['status']);

        foreach ([
            array_merge($base, ['status' => 'reorged', 'is_final' => true]),
            array_merge($base, ['status' => 'confirming', 'is_final' => true]),
            array_merge($base, ['status' => 'confirmed', 'is_final' => false]),
            array_merge($base, ['status' => 'confirmed']), // missing is_final
        ] as $invalid) {
            try {
                PaymosClient::normalizePaymentChannelDepositRecord($invalid, false);
                self::fail('Expected PaymosStateException for invalid deposit is_final');
            } catch (PaymosStateException) {
                self::assertTrue(true);
            }
        }
    }

    // -------------------------------------------------------------------------
    // [H1], [H2], [H3], [H4] Webhook URI query, Connection: close, preflight order, no detail leaks
    // -------------------------------------------------------------------------

    public function testH1H2H3H4WebhookPreflightQuerySmugglingAndZeroDetailLeak(): void
    {
        $now = 1750000100;
        $client = $this->makeLiveClient(new MockTransport());
        $runtime = $this->makeRuntime($client);

        // [H3] Point replay_store_path at an INVALID path (a file, not a dir) AND use a throwing stream
        // to prove pre-body preflight (405, 413-CL, 415, 400) runs BEFORE reading stream or touching ReplayStore!
        $notADir = tempnam(sys_get_temp_dir(), 'paymos_h3_file_');
        self::assertIsString($notADir);
        try {
            $action = (new VerifyWebhookAction($runtime))->withClock(static fn(): int => $now);
            $badStoreParams = new Parameters(['connection' => 'paymos', 'replay_store_path' => $notADir]);

            $readCount = 0;
            $spyStream = $this->makeCountingStream('{"a":1}', $readCount);

            // 405 before body read & before ReplayStore
            $r405 = $action->handle($this->makePsxRequestWithStream('GET', '/webhooks/paymos', ['Content-Type' => 'application/json'], $spyStream), $badStoreParams, $this->getContext());
            self::assertSame(405, $r405->getStatusCode());
            self::assertSame('close', $r405->getHeader('Connection'));
            self::assertSame(0, $readCount);

            // 415 before body read & before ReplayStore
            $r415 = $action->handle($this->makePsxRequestWithStream('POST', '/webhooks/paymos', ['Content-Type' => 'text/plain'], $spyStream), $badStoreParams, $this->getContext());
            self::assertSame(415, $r415->getStatusCode());
            self::assertSame('close', $r415->getHeader('Connection'));
            self::assertSame(0, $readCount);

            // [H1] Query string preserved: %00, %1f, %7F, %ZZ in query rejected with 400 + Connection: close BEFORE reading body!
            foreach (['/webhooks/paymos?a=%00', '/webhooks/paymos?a=%1f', '/webhooks/paymos?a=%7F', '/webhooks/paymos?a=%ZZ', '/webhooks/%0A/paymos'] as $badUri) {
                $rUri = $action->handle($this->makePsxRequestWithStream('POST', $badUri, ['Content-Type' => 'application/json'], $spyStream), $badStoreParams, $this->getContext());
                self::assertSame(400, $rUri->getStatusCode(), "Expected 400 for {$badUri}");
                self::assertSame('invalid_request_uri', $rUri->getBody()['code']);
                self::assertSame('close', $rUri->getHeader('Connection'));
                self::assertSame(0, $readCount);
            }

            // [H2] CL + TE smuggling, bad TE, duplicate CL, invalid CL, duplicate sig, alias sig -> ALL 400 + Connection: close!
            $aliasSigHeader = implode('-', ['X', 'Paymos', 'Signature']);
            $smuggleCases = [
                ['Content-Type' => 'application/json', 'Content-Length' => '2', 'Transfer-Encoding' => 'chunked'],
                ['Content-Type' => 'application/json', 'Transfer-Encoding' => 'gzip'],
                ['Content-Type' => 'application/json', 'Content-Length' => ['2', '2']],
                ['Content-Type' => 'application/json', 'Content-Length' => 'abc'],
                ['Content-Type' => 'application/json', 'X-Webhook-Signature' => ['t=1,v1=aa', 't=2,v1=bb']],
                ['Content-Type' => 'application/json', $aliasSigHeader => 't=1,v1=aa'],
            ];
            foreach ($smuggleCases as $hdrs) {
                $rBad = $action->handle($this->makePsxRequestWithStream('POST', '/webhooks/paymos?ok=1', $hdrs, $spyStream), $badStoreParams, $this->getContext());
                self::assertSame(400, $rBad->getStatusCode());
                self::assertSame('close', $rBad->getHeader('Connection'));
                self::assertSame(0, $readCount);
            }
        } finally {
            @unlink($notADir);
        }

        // [H4] Malformed order/payment/deposit payloads return static scrubbed messages (zero raw exception leaks)
        $verifier = new PaymosWebhookVerifier($this->whSecret, null, 300, 'live');
        $sentinel = 'UNIQUE_INTERNAL_SENTINEL_998877';
        $badOrderBody = json_encode([
            'event_id'    => 'evt_h4_leak',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => $now,
            'data'        => [
                'invoice_id' => 'inv_h4_1',
                'status'     => 'paid',
                'is_final'   => true,
                'is_test'    => false,
                'order'      => ['currency' => $sentinel, 'amount' => '10.00'],
            ],
        ], JSON_THROW_ON_ERROR);
        $rH4 = $verifier->handleHttpRequest(
            'POST',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($badOrderBody, $this->whSecret, $now)],
            $badOrderBody,
            null,
            null,
            '/webhooks/paymos',
            $now,
        );
        self::assertSame(400, $rH4['status']);
        self::assertStringNotContainsString($sentinel, json_encode($rH4['body'], JSON_THROW_ON_ERROR));
    }

    // -------------------------------------------------------------------------
    // [H5], [H6], [H7], [H8] FileReplayStore hardening
    // -------------------------------------------------------------------------

    public function testH5H6H7H8FileReplayStoreHardening(): void
    {
        $root = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'paymos_h58_' . bin2hex(random_bytes(5));
        mkdir($root, 0700, true);

        try {
            // [H5] Ancestor symlink rejected BEFORE mkdir/realpath
            $realTarget = $root . DIRECTORY_SEPARATOR . 'real_target';
            mkdir($realTarget, 0700, true);
            $symAncestor = $root . DIRECTORY_SEPARATOR . 'sym_ancestor';
            if (@symlink($realTarget, $symAncestor)) {
                $nestedUnderSymlink = $symAncestor . DIRECTORY_SEPARATOR . 'child' . DIRECTORY_SEPARATOR . 'store';
                try {
                    new FileReplayStore($nestedUnderSymlink);
                    self::fail('Expected FileReplayStore to reject symlink ancestor');
                } catch (PaymosException) {
                    self::assertTrue(true);
                }
                self::assertDirectoryDoesNotExist($realTarget . DIRECTORY_SEPARATOR . 'child');
                @unlink($symAncestor);
            }

            // [H6] Corrupt/tampered replay file fails CLOSED (throws PaymosException -> never treated as unseen!)
            $storeDir = $root . DIRECTORY_SEPARATOR . 'store_corrupt';
            $store = new FileReplayStore($storeDir, leaseTtlSeconds: 60, ttlSeconds: 300, maxEntries: 3);
            $beg = $store->begin('evt_tamper', 1000);
            self::assertSame('acquired', $beg['status']);
            $files = glob($storeDir . DIRECTORY_SEPARATOR . '*.replay.json') ?: [];
            self::assertCount(1, $files);
            file_put_contents($files[0], '{corrupt-not-json');
            try {
                $store->begin('evt_tamper', 1001);
                self::fail('Expected FileReplayStore to fail closed on corrupt entry');
            } catch (PaymosException) {
                self::assertTrue(true);
            }

            // [H8] Verify POSIX 0600 permissions & symlink entry throws in complete()/release()
            $storeDir2 = $root . DIRECTORY_SEPARATOR . 'store_cap';
            $capStore = new FileReplayStore($storeDir2, leaseTtlSeconds: 60, ttlSeconds: 120, maxEntries: 2);
            $b1 = $capStore->begin('evt_cap_1', 1000);
            $b2 = $capStore->begin('evt_cap_2', 1000);
            self::assertSame('acquired', $b1['status']);
            self::assertSame('acquired', $b2['status']);

            if (DIRECTORY_SEPARATOR === '/') {
                $capFiles = glob($storeDir2 . DIRECTORY_SEPARATOR . '*.replay.json') ?: [];
                self::assertCount(2, $capFiles);
                foreach ($capFiles as $cf) {
                    $st = lstat($cf);
                    self::assertIsArray($st);
                    self::assertSame(0, $st['mode'] & 0077, 'Replay file must be 0600 (no group/other permissions)');
                }
            }

            // [H7] Full with unexpired entries -> fails CLOSED!
            try {
                $capStore->begin('evt_cap_3', 1010);
                self::fail('Expected capacity exhaustion to fail closed');
            } catch (PaymosException) {
                self::assertTrue(true);
            }

            // Once earlier leases expire (at t=1200 > 1000+60), pruning evicts expired entries and admits evt_cap_3!
            $b3 = $capStore->begin('evt_cap_3', 1200);
            self::assertSame('acquired', $b3['status']);
            self::assertTrue($capStore->release('evt_cap_3', $b3['lease_token']));

            // [H8] Symlink file entry in complete()/release() throws PaymosException
            $entryHash = hash('sha256', 'evt_sym_entry');
            $entryPath = $storeDir2 . DIRECTORY_SEPARATOR . $entryHash . '.replay.json';
            $decoy = $root . DIRECTORY_SEPARATOR . 'decoy.json';
            file_put_contents($decoy, '{}');
            if (@symlink($decoy, $entryPath)) {
                try {
                    $capStore->complete('evt_sym_entry', 'tok', 1200);
                    self::fail('Expected complete() to throw on symlink entry');
                } catch (PaymosException) {
                    self::assertTrue(true);
                }
                try {
                    $capStore->release('evt_sym_entry', 'tok');
                    self::fail('Expected release() to throw on symlink entry');
                } catch (PaymosException) {
                    self::assertTrue(true);
                }
                @unlink($entryPath);
            }
        } finally {
            $this->rmTree($root);
        }
    }

    // -------------------------------------------------------------------------
    // [H9] invoice.paid_late stale updated_at, invalid timestamps, order.amount immutability
    // -------------------------------------------------------------------------

    public function testH9InvoicePaidLateMonotonicityTimestampsAndAmountImmutability(): void
    {
        $existing = PaymosInvoiceReconciler::sanitizeInvoiceState([
            'invoice_id'       => 'inv_h9_1',
            'status'           => 'expired',
            'is_final'         => true,
            'is_test'          => false,
            'expires_at'       => 1750000000,
            'updated_at'       => 1750000500,
            'last_occurred_at' => 1750000500,
            'amount'           => '50.00',
            'currency'         => 'USD',
            'order'            => ['amount' => '50.00', 'currency' => 'USD'],
        ]);

        // Stale updated_at (< 1750000500) on invoice.paid_late -> ignored (applied: false)
        $staleUpd = PaymosInvoiceReconciler::reconcileInvoiceEvent($existing, [
            'event_id'    => 'evt_h9_stale_upd',
            'event_type'  => 'invoice.paid_late',
            'occurred_at' => 1750000600,
            'data'        => [
                'invoice_id'   => 'inv_h9_1',
                'status'       => 'expired',
                'is_final'     => true,
                'is_test'      => false,
                'updated_at'   => 1750000400,
                'paid_late_at' => 1750000600,
            ],
        ]);
        self::assertFalse($staleUpd['applied']);
        self::assertSame('stale_event_ignored', $staleUpd['reason']);

        // Malformed expires_at rejected fail-closed (not swallowed!)
        try {
            PaymosInvoiceReconciler::reconcileInvoiceEvent($existing, [
                'event_id'    => 'evt_h9_bad_ts',
                'event_type'  => 'invoice.paid_late',
                'occurred_at' => 1750000600,
                'data'        => [
                    'invoice_id' => 'inv_h9_1',
                    'status'     => 'expired',
                    'is_final'   => true,
                    'is_test'    => false,
                    'expires_at' => 'not-a-timestamp',
                ],
            ]);
            self::fail('Expected invalid expires_at to throw');
        } catch (PaymosStateException) {
            self::assertTrue(true);
        }

        // Order.amount mutation rejected on invoice.paid_late!
        try {
            PaymosInvoiceReconciler::reconcileInvoiceEvent($existing, [
                'event_id'    => 'evt_h9_mut_amt',
                'event_type'  => 'invoice.paid_late',
                'occurred_at' => 1750000600,
                'data'        => [
                    'invoice_id'   => 'inv_h9_1',
                    'status'       => 'expired',
                    'is_final'     => true,
                    'is_test'      => false,
                    'paid_late_at' => 1750000600,
                    'order'        => ['amount' => '99.00', 'currency' => 'USD'],
                ],
            ]);
            self::fail('Expected order.amount mutation to throw on invoice.paid_late');
        } catch (PaymosStateException) {
            self::assertTrue(true);
        }
    }

    // -------------------------------------------------------------------------
    // [H10], [L2] Deposits non-null next_cursor, repeated cursor allowed, bounded map
    // -------------------------------------------------------------------------

    public function testH10AndL2DepositsCursorContractAndBoundedBindings(): void
    {
        $transport = new MockTransport();
        $client = $this->makeLiveClient($transport);

        // [H10] Reject null next_cursor on payment-channel-deposits
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'items'       => [],
            'next_cursor' => null,
        ], JSON_THROW_ON_ERROR)));
        try {
            $client->listPaymentChannelDeposits();
            self::fail('Expected null next_cursor on payment-channel-deposits to throw PaymosStateException');
        } catch (PaymosStateException) {
            self::assertTrue(true);
        }

        // [H10] Repeated cursor on quiet/blocked feed succeeds!
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'items'       => [],
            'next_cursor' => 'cur_same_watermark',
        ], JSON_THROW_ON_ERROR)));
        $samePage = $client->listPaymentChannelDeposits(['cursor' => 'cur_same_watermark']);
        self::assertSame('cur_same_watermark', $samePage['next_cursor']);

        // [L2] Bound $depositCursorConfirmedFrom map at 1024 entries (FIFO eviction)
        for ($i = 0; $i < 1030; $i++) {
            $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
                'items'       => [],
                'next_cursor' => "cur_bound_{$i}",
            ], JSON_THROW_ON_ERROR)));
            $client->listPaymentChannelDeposits(['confirmed_from' => 1750000000 + $i]);
        }
        $prop = new ReflectionProperty(PaymosClient::class, 'depositCursorConfirmedFrom');
        $map = $prop->getValue($client);
        self::assertIsArray($map);
        self::assertCount(1024, $map);
        self::assertArrayNotHasKey('cur_bound_0', $map);
        self::assertArrayHasKey('cur_bound_1029', $map);
    }

    // -------------------------------------------------------------------------
    // [H11], [H12], [L1], [M6] Sandbox simulators, TON_TESTNET, coupled/standalone chain_id
    // -------------------------------------------------------------------------

    public function testH11H12L1M6SimulatorsChainIdsAndSandboxTonTestnet(): void
    {
        // [H12] PaymosCatalog::isAssetCompatibleWithNetwork TON_TESTNET sandbox vs live
        self::assertFalse(PaymosCatalog::isAssetCompatibleWithNetwork('USDT', 'TON_TESTNET', false, false));
        self::assertFalse(PaymosCatalog::isAssetCompatibleWithNetwork('USDT', 'TON_TESTNET', true, false));
        self::assertTrue(PaymosCatalog::isAssetCompatibleWithNetwork('USDT', 'TON_TESTNET', false, true));
        self::assertTrue(PaymosCatalog::isAssetCompatibleWithNetwork('USDT', 'TON_TESTNET', true, true));
        self::assertFalse(PaymosCatalog::isAssetCompatibleWithNetwork('XAUT', 'TON_TESTNET', true, true));

        // [H12] normalizePaymentChannelRecord validates networks[].chain_id & throws PaymosStateException [M6]
        try {
            PaymosClient::normalizePaymentChannelRecord([
                'id'       => 'pc_h12',
                'status'   => 'active',
                'is_test'  => false,
                'networks' => [['network' => 'TRC20', 'chain_id' => 1, 'tokens' => ['USDT']]],
            ], false);
            self::fail('Expected mismatched channel network chain_id to throw PaymosStateException');
        } catch (PaymosStateException) {
            self::assertTrue(true);
        }

        // Sandbox channel with TON_TESTNET (-3) + USDT succeeds!
        $sbChan = PaymosClient::normalizePaymentChannelRecord([
            'id'       => 'pc_sb_ton',
            'status'   => 'active',
            'is_test'  => true,
            'networks' => [['network' => 'TON_TESTNET', 'chain_id' => -3, 'tokens' => ['USDT']]],
        ], true);
        self::assertSame('TON_TESTNET', $sbChan['networks'][0]['network']);

        // [H11] & [L1] All 4 sandbox simulators validate inputs & normalize responses
        $sbTransport = new MockTransport();
        $sbClient = new PaymosClient(
            new PaymosConfig(apiKey: $this->pkTest, apiSecret: $this->skTest, payoutApiKey: $this->rkTest),
            $sbTransport,
            static fn(): int => 1750000000,
        );

        // Reject invalid stage on simulateInvoicePayment
        try {
            $sbClient->simulateInvoicePayment('inv_sb_1', 'bogus_stage');
            self::fail('Expected invalid stage to throw');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        // simulateWithdrawalCompletion sends EMPTY body and rejects missing is_test / bad standalone chain_id!
        $sbTransport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'withdrawal_id' => 'wdr_sb_1',
            'status'        => 'completed',
            'is_test'       => true,
            'chain_id'      => 999999999,
        ], JSON_THROW_ON_ERROR)));
        try {
            $sbClient->simulateWithdrawalCompletion('wdr_sb_1');
            self::fail('Expected invalid standalone chain_id on withdrawal to throw PaymosStateException');
        } catch (PaymosStateException) {
            self::assertSame('', $sbTransport->requests[0]['body']);
        }

        // simulateSandboxRefund alias + validates refund chain_id
        $sbTransport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'withdrawal_id' => 'wdr_ref_1',
            'status'        => 'completed',
            'mode'          => 'full',
            'is_test'       => true,
            'network'       => 'TON_TESTNET',
            'chain_id'      => -3,
            'currency'      => 'USDT',
        ], JSON_THROW_ON_ERROR)));
        $ref = $sbClient->simulateSandboxRefund('wdr_ref_1', 'completed');
        self::assertSame('TON_TESTNET', $ref['network']);

        // Bad refund chain_id rejected
        $sbTransport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'withdrawal_id' => 'wdr_ref_2',
            'status'        => 'completed',
            'mode'          => 'full',
            'is_test'       => true,
            'network'       => 'TRC20',
            'chain_id'      => 1,
            'currency'      => 'USDT',
        ], JSON_THROW_ON_ERROR)));
        try {
            $sbClient->simulateRefund('wdr_ref_2', 'completed');
            self::fail('Expected bad refund chain_id to throw PaymosStateException');
        } catch (PaymosStateException) {
            self::assertTrue(true);
        }

        // simulatePaymentChannelDeposit validates inputs and normalizes response
        $sbTransport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'id'       => 'pcd_sb_1',
            'status'   => 'confirmed',
            'is_final' => true,
            'is_test'  => true,
            'network'  => 'TON_TESTNET',
            'chain_id' => -3,
            'currency' => 'USDT',
            'gross'    => '25.00',
        ], JSON_THROW_ON_ERROR)));
        $dep = $sbClient->simulatePaymentChannelDeposit('pc_sb_1', [
            'amount'   => '25.00',
            'currency' => 'USDT',
            'network'  => 'TON_TESTNET',
            'stage'    => 'confirmed',
        ]);
        self::assertTrue($dep['is_final']);
    }

    // -------------------------------------------------------------------------
    // [H13], [H14], [M2], [M3] Required external_order_id, strict RFC 3339, mb_strlen, preserved fields
    // -------------------------------------------------------------------------

    public function testH13H14M2M3MandatoryExternalOrderIdStrictRfc3339UnicodeAndFields(): void
    {
        // [H13] Missing external_order_id rejected on POST /v1/invoices & POST /v1/refunds
        try {
            PaymosInvoiceReconciler::validateCreateInvoiceInput([
                'project_id' => 'prj_1',
                'amount'     => '10.00',
                'currency'   => 'USD',
            ]);
            self::fail('Expected missing external_order_id on createInvoice to throw');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        try {
            PaymosInvoiceReconciler::validateCreateRefundInput([
                'invoice_id' => 'inv_1',
                'mode'       => 'full',
            ]);
            self::fail('Expected missing external_order_id on createRefund to throw');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        // [H14] Strict calendar validation (2026-02-30 rejected) + sub-second comparison (.100Z < .200Z passes!)
        $transport = new MockTransport();
        $client = $this->makeLiveClient($transport);

        foreach (['2026-02-30T00:00:00Z', '2025-02-29T00:00:00Z', '2026-04-31T12:00:00Z'] as $badDate) {
            try {
                $client->listRefunds(['created_from' => $badDate]);
                self::fail("Expected invalid calendar RFC 3339 date {$badDate} to throw");
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }

        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], '{"items":[],"next_cursor":null}'));
        $subSec = $client->listRefunds([
            'created_from' => '2026-01-01T00:00:00.100Z',
            'created_to'   => '2026-01-01T00:00:00.200Z',
        ]);
        self::assertSame([], $subSec['items']);

        // Equal instants across timezone offsets rejected!
        try {
            $client->listRefunds([
                'created_from' => '2026-01-01T01:00:00.200+01:00',
                'created_to'   => '2026-01-01T00:00:00.200Z',
            ]);
            self::fail('Expected equal RFC 3339 instants to be rejected');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        // [M2] Unicode scalar length (80 Cyrillic chars = 160 UTF-8 bytes <= 128 Unicode scalars => ACCEPTED!)
        $unicode80 = str_repeat('Ж', 80);
        self::assertGreaterThan(128, strlen($unicode80));
        self::assertSame($unicode80, PaymosInvoiceReconciler::validateExternalOrderId($unicode80, 128, true));
        self::assertSame($unicode80, PaymosInvoiceReconciler::validateExternalId($unicode80));

        // 129 Unicode chars => REJECTED
        try {
            PaymosInvoiceReconciler::validateExternalOrderId(str_repeat('Ж', 129), 128, true);
            self::fail('Expected 129 Unicode chars to throw');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        // [M3] Preserve order.network, order.price_id, payment.fee, payment.net
        $ord = PaymosInvoiceReconciler::normalizeOrderInfo([
            'currency' => 'USDT',
            'amount'   => '25.00',
            'network'  => 'TRC20',
            'price_id' => 'prc_tier_1',
        ]);
        self::assertSame('TRC20', $ord['network']);
        self::assertSame('prc_tier_1', $ord['price_id']);

        $pay = PaymosInvoiceReconciler::normalizePaymentInfo([
            'network'  => 'TRC20',
            'chain_id' => 728126428,
            'currency' => 'USDT',
            'expected' => '25.00',
            'paid'     => '25.00',
            'fee'      => '0.25',
            'net'      => '24.75',
        ], false);
        self::assertSame('0.25', $pay['fee']);
        self::assertSame('24.75', $pay['net']);
    }

    // -------------------------------------------------------------------------
    // [M1], [M4], [M5] Duplicate JSON keys, bounded CreateInvoice stream/depth, raw control chars before trim
    // -------------------------------------------------------------------------

    public function testM1M4M5DuplicateJsonKeysBoundedActionAndPreTrimControlChecks(): void
    {
        // [M1] Duplicate JSON object keys (including Unicode escape collision) rejected
        foreach ([
            '{"is_test":true,"is_test":false}',
            '{"is_test":true,"is_\u0074est":false}',
            '{"nested":{"a":1,"a":2}}',
        ] as $dupJson) {
            try {
                PaymosJsonGuard::assertNoDuplicateKeys($dupJson);
                self::fail("Expected duplicate JSON key failure for {$dupJson}");
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }

        // Upstream duplicate JSON key rejected by PaymosClient with PaymosStateException
        $transport = new MockTransport();
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], '{"server_time":1,"server_time":2}'));
        $client = $this->makeLiveClient($transport);
        try {
            $client->getTime();
            self::fail('Expected duplicate JSON key in upstream response to throw PaymosStateException');
        } catch (PaymosStateException) {
            self::assertTrue(true);
        }

        // Webhook duplicate JSON key rejected with 400
        $now = 1750000100;
        $dupWebhook = '{"event_id":"evt_m1","event_type":"invoice.paid","version":1,"occurred_at":1750000100,"data":{"invoice_id":"inv_1","is_test":true,"is_test":false}}';
        $verifier = new PaymosWebhookVerifier($this->whSecret, null, 300, 'live');
        $resDup = $verifier->handleHttpRequest(
            'POST',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($dupWebhook, $this->whSecret, $now)],
            $dupWebhook,
            null,
            null,
            '/webhooks/paymos',
            $now,
        );
        self::assertSame(400, $resDup['status']);

        // [M4] CreateInvoiceAction: duplicate keys -> 400; depth > 16 -> 400; > 1 MiB stream -> 413 + Connection: close
        $runtime = $this->makeRuntime($client);
        $createAction = new CreateInvoiceAction($runtime);
        $params = new Parameters(['connection' => 'paymos']);
        $userContext = $this->makeUserContext(42);

        $rDupCreate = $createAction->handle(
            $this->makePsxRequest('POST', '/invoices', ['Content-Type' => 'application/json'], '{"amount":"10.00","amount":"0.01","currency":"USD","external_order_id":"ord_1"}'),
            $params,
            $userContext,
        );
        self::assertSame(400, $rDupCreate->getStatusCode());

        // Deep nesting (> 16) via Record payload fails closed with 400 (not silent [])
        $deep = ['leaf' => 'x'];
        for ($i = 0; $i < 18; $i++) {
            $deep = ['n' => $deep];
        }
        $rDeep = $createAction->handle(
            $this->getRequest('POST', [], [], [], Record::fromArray($deep)),
            $params,
            $userContext,
        );
        self::assertSame(400, $rDeep->getStatusCode());

        // > 1 MiB body in CreateInvoiceAction returns 413 + Connection: close via bounded read
        $rTooBig = $createAction->handle(
            $this->makePsxRequest('POST', '/invoices', ['Content-Type' => 'application/json'], str_repeat('x', 1048577)),
            $params,
            $userContext,
        );
        self::assertSame(413, $rTooBig->getStatusCode());
        self::assertSame('close', $rTooBig->getHeader('Connection'));

        // [M5] Control chars rejected BEFORE trim() in PaymosConnection, GetInvoiceAction, and PaymosConfig
        $conn = new PaymosConnection();
        try {
            $conn->getConnection(new Parameters([
                'api_key'    => $this->pkLive,
                'api_secret' => $this->skLive . "\n",
            ]));
            self::fail('Expected trailing newline in api_secret to throw');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        $getAction = new GetInvoiceAction($runtime);
        $rBadId = $getAction->handle(
            $this->getRequest('GET', ['id' => "inv_123\n"]),
            $params,
            $userContext,
        );
        self::assertSame(400, $rBadId->getStatusCode());
        self::assertSame('invalid_invoice_id', $rBadId->getBody()['code']);

        try {
            PaymosConfig::validateBaseUrl("https://api.paymos.io\n");
            self::fail('Expected trailing newline in baseUrl to throw');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }
    }

    // -------------------------------------------------------------------------
    // Bonus checks: plural possessive apostrophes, access_tokens vs tokens, active secret in URL path
    // -------------------------------------------------------------------------

    public function testBonusRedactorPossessiveApostropheAccessTokensAndSignerSecretInPath(): void
    {
        // Plural possessive apostrophe: real Authorization header redacted, mid-sentence prose Zero-FP
        $authLine = "users' logs: " . 'Authoriz' . 'ation' . ': Basic dXNlcjpzZWNyZXQ=';
        self::assertStringNotContainsString('dXNlcjpzZWNyZXQ=', PaymosRedactor::redactSecrets($authLine));
        self::assertStringContainsString('[REDACTED]', PaymosRedactor::redactSecrets($authLine));

        $proseLine = "users' logs: Basic realm=\"Paymos\" auth check passed";
        self::assertSame($proseLine, PaymosRedactor::redactSecrets($proseLine));

        // Compound key access_tokens is redacted while standalone plural tokens: ["USDT"] survives!
        $scrubbed = PaymosRedactor::redactObject([
            'tokens'        => ['USDT', 'USDC'],
            'access_tokens' => ['tok_secret_value_1', 'tok_secret_value_2'],
        ]);
        self::assertSame(['USDT', 'USDC'], $scrubbed['tokens']);
        self::assertSame('[REDACTED]', $scrubbed['access_tokens']);

        // PaymosSigner rejects active api_secret embedded in URL path (raw or percent-encoded)
        $pathSecret = 'sk_test_embedded999';
        try {
            PaymosSigner::signRequest(
                apiKey: 'pk_test_key',
                apiSecret: $pathSecret,
                method: 'GET',
                path: "/v1/invoices/inv_{$pathSecret}",
                canonicalQuery: '',
                body: '',
                timestamp: 1700000000,
                enforceRoutePolicy: false,
            );
            self::fail('Expected active api_secret in URL path to throw');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }
    }

    public function testSecurityAuditClass3AuthIdorAndParameterOverrideRegressions(): void
    {
        $transport = new MockTransport();
        $client = $this->makeLiveClient($transport);
        $runtime = $this->makeRuntime($client);
        $createAction = new CreateInvoiceAction($runtime);
        $getAction = new GetInvoiceAction($runtime);
        $params = new Parameters(['connection' => 'paymos']);

        $anonContext = $this->makeUserContext(0, true);
        $user42Context = $this->makeUserContext(42);

        // Oversized > 1 MiB request from anonymous user hits 413 BEFORE 401 auth
        $rAnonTooBig = $createAction->handle(
            $this->makePsxRequest('POST', '/invoices', ['Content-Type' => 'application/json'], str_repeat('z', 1048577)),
            $params,
            $anonContext,
        );
        self::assertSame(413, $rAnonTooBig->getStatusCode());
        self::assertSame('close', $rAnonTooBig->getHeader('Connection'));

        // Anonymous callers rejected with 401 authentication_required on both actions
        $rAnonCreate = $createAction->handle(
            $this->makePsxRequest('POST', '/invoices', ['Content-Type' => 'application/json'], '{"amount":"10.00","currency":"USD","external_order_id":"ord_1"}'),
            $params,
            $anonContext,
        );
        self::assertSame(401, $rAnonCreate->getStatusCode());
        self::assertSame('authentication_required', $rAnonCreate->getBody()['code']);

        $rAnonGet = $getAction->handle(
            $this->getRequest('GET', ['id' => 'inv_secret_99']),
            $params,
            $anonContext,
        );
        self::assertSame(401, $rAnonGet->getStatusCode());
        self::assertSame('authentication_required', $rAnonGet->getBody()['code']);
        self::assertCount(0, $transport->requests);

        // Cross-user GetInvoiceAction IDOR returns 403 and leaks zero invoice fields
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'invoice_id'  => 'inv_victim_99',
            'status'      => 'paid',
            'is_final'    => true,
            'is_test'     => false,
            'payment_url' => 'https://pay.paymos.io/i/inv_victim_99',
            'order'       => ['client_id' => '99', 'amount' => '999.00', 'currency' => 'USD'],
        ], JSON_THROW_ON_ERROR)));
        $rIdor = $getAction->handle(
            $this->getRequest('GET', ['id' => 'inv_victim_99']),
            $params,
            $user42Context,
        );
        self::assertSame(403, $rIdor->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $rIdor->getHeader('Content-Type'));
        self::assertSame('nosniff', $rIdor->getHeader('X-Content-Type-Options'));
        self::assertSame('no-store', $rIdor->getHeader('Cache-Control'));
        self::assertSame('forbidden_invoice_access', $rIdor->getBody()['code']);
        $idorJson = json_encode($rIdor->getBody(), JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('inv_victim_99', $idorJson);
        self::assertStringNotContainsString('999.00', $idorJson);

        // Tampered project_id, customer_fee_percent, and client_id fail closed with 403
        foreach ([
            ['payload' => ['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'o1', 'project_id' => 'prj_evil'], 'code' => 'forbidden_project_id'],
            ['payload' => ['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'o2', 'customer_fee_percent' => 0], 'code' => 'forbidden_customer_fee_percent'],
            ['payload' => ['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'o3', 'client_id' => '99'], 'code' => 'forbidden_client_id'],
        ] as $case) {
            $rTamper = $createAction->handle(
                $this->getRequest('POST', [], [], [], Record::fromArray($case['payload'])),
                $params,
                $user42Context,
            );
            self::assertSame(403, $rTamper->getStatusCode());
            self::assertSame($case['code'], $rTamper->getBody()['code']);
        }
        self::assertCount(1, $transport->requests);

        // Action-level customer_fee_percent pins the fee and rejects mismatched caller values
        $feeParams = new Parameters(['connection' => 'paymos', 'customer_fee_percent' => 5]);
        $rFeeMismatch = $createAction->handle(
            $this->getRequest('POST', [], [], [], Record::fromArray([
                'amount'               => '10.00',
                'currency'             => 'USD',
                'external_order_id'    => 'o_fee_bad',
                'customer_fee_percent' => 0,
            ])),
            $feeParams,
            $user42Context,
        );
        self::assertSame(403, $rFeeMismatch->getStatusCode());
        self::assertSame('forbidden_customer_fee_percent', $rFeeMismatch->getBody()['code']);

        // Long 128-char external_order_id is user-prefixed and clamped cleanly to 128 Unicode scalars
        $longOrder = str_repeat('a', 128);
        $expectedScoped = 'u42_' . str_repeat('a', 124);
        $transport->enqueue(new HttpResponse(201, ['Content-Type' => 'application/json'], json_encode([
            'invoice_id'        => 'inv_long_scoped',
            'project_id'        => 'prj_audit_1',
            'status'            => 'awaiting_client',
            'is_final'          => false,
            'is_test'           => false,
            'external_order_id' => $expectedScoped,
            'order'             => ['client_id' => '42', 'amount' => '10.00', 'currency' => 'USD'],
        ], JSON_THROW_ON_ERROR)));
        $rScoped = $createAction->handle(
            $this->getRequest('POST', [], [], [], Record::fromArray([
                'amount'            => '10.00',
                'currency'          => 'USD',
                'external_order_id' => $longOrder,
            ])),
            $feeParams,
            $user42Context,
        );
        self::assertSame(201, $rScoped->getStatusCode());
        $sentScoped = json_decode($transport->requests[1]['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame($expectedScoped, $sentScoped['external_order_id']);
        self::assertSame(128, mb_strlen($sentScoped['external_order_id'], 'UTF-8'));
        self::assertSame('42', $sentScoped['client_id']);
        self::assertSame(5, $sentScoped['customer_fee_percent']);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private function makeUserContext(int $userId, bool $anonymous = false): Context
    {
        $base = $this->getContext();
        $user = new User(
            $anonymous,
            $anonymous ? 0 : $userId,
            $anonymous ? 0 : 1,
            $anonymous ? 0 : 1,
            $anonymous ? 0 : 1,
            $anonymous ? '' : "User{$userId}",
            $anonymous ? '' : "user{$userId}@example.com",
            0,
        );

        return new Context(34, 'http://127.0.0.1', $base->getApp(), $user);
    }

    private function makeLiveClient(MockTransport $transport): PaymosClient
    {
        return new PaymosClient(
            new PaymosConfig(
                apiKey: $this->pkLive,
                apiSecret: $this->skLive,
                payoutApiKey: $this->rkLive,
                projectId: 'prj_audit_1',
                webhookSecret: $this->whSecret,
                maxRetries: 0,
            ),
            $transport,
            static fn(): int => 1750000000,
            static function (int $ms): void {},
        );
    }

    private function makeRuntime(PaymosClient $client): RuntimeInterface
    {
        $connector = new class ($client) implements ConnectorInterface {
            public function __construct(private readonly PaymosClient $client)
            {
            }

            public function getConnection(string|int $connectionId): mixed
            {
                if ($connectionId === 'paymos') {
                    return $this->client;
                }
                throw new InvalidArgumentException('Unknown connection');
            }
        };

        return new Runtime(
            $connector,
            new ResponseFactory(),
            $this->createStub(ProcessorInterface::class),
            $this->createStub(DispatcherInterface::class),
            new NullLogger(),
            $this->createStub(CacheInterface::class),
        );
    }

    /**
     * @param array<string, string|list<string>> $headers
     */
    private function makePsxRequest(string $method, string $uri, array $headers, string $body): Request
    {
        return $this->makePsxRequestWithStream($method, $uri, $headers, new StringStream($body));
    }

    /**
     * @param array<string, string|list<string>> $headers
     */
    private function makePsxRequestWithStream(string $method, string $uri, array $headers, StreamInterface $stream): Request
    {
        $httpReq = new PsxHttpRequest(Uri::parse($uri), $method, $headers, $stream);

        return new Request([], new Record(), new HttpRequestContext($httpReq, []));
    }

    private function makeCountingStream(string $content, int &$readCount): StreamInterface
    {
        return new class ($content, $readCount) implements StreamInterface {
            private int $pos = 0;

            public function __construct(private readonly string $content, private int &$readCount)
            {
            }

            public function __toString(): string
            {
                $this->readCount++;

                return $this->content;
            }

            public function close(): void {}
            public function detach() { return null; }
            public function getSize(): ?int { return null; }
            public function tell(): int { return $this->pos; }
            public function eof(): bool { return $this->pos >= strlen($this->content); }
            public function isSeekable(): bool { return true; }
            public function seek(int $offset, int $whence = SEEK_SET): void { $this->pos = $offset; }
            public function rewind(): void { $this->pos = 0; }
            public function isWritable(): bool { return false; }
            public function write(string $string): int { throw new RuntimeException('Read-only'); }
            public function isReadable(): bool { return true; }

            public function read(int $length): string
            {
                $this->readCount++;
                $chunk = substr($this->content, $this->pos, $length);
                $this->pos += strlen($chunk);

                return $chunk;
            }

            public function getContents(): string
            {
                $this->readCount++;

                return substr($this->content, $this->pos);
            }

            public function getMetadata(?string $key = null): mixed { return null; }
        };
    }

    private function rmTree(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach (scandir($dir) ?: [] as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $full = $dir . DIRECTORY_SEPARATOR . $entry;
            if (is_link($full) || is_file($full)) {
                @unlink($full);
            } elseif (is_dir($full)) {
                $this->rmTree($full);
            }
        }
        @rmdir($dir);
    }

    public function testR2L1RegularInvoiceWebhookRejectsMalformedTimestamps(): void
    {
        $now = 1750000100;
        foreach (['updated_at' => -999, 'expires_at' => 'bad', 'created_at' => -1] as $field => $badVal) {
            try {
                PaymosInvoiceReconciler::reconcileInvoiceEvent(null, [
                    'event_id'    => "evt_r2l1_{$field}",
                    'event_type'  => 'invoice.paid',
                    'version'     => 1,
                    'occurred_at' => $now,
                    'data'        => [
                        'invoice_id' => 'inv_r2l1',
                        'status'     => 'paid',
                        'is_final'   => true,
                        'is_test'    => false,
                        $field       => $badVal,
                    ],
                ]);
                self::fail("Expected reconcileInvoiceEvent to reject invalid {$field}");
            } catch (PaymosStateException) {
                self::assertTrue(true);
            }
        }

        $verifier = new PaymosWebhookVerifier(
            webhookSecret: $this->whSecret,
            expectedEnvironment: 'live',
        );
        foreach (['updated_at' => -999, 'paid_late_at' => -5, 'completed_at' => 'bad'] as $field => $badVal) {
            $payload = json_encode([
                'event_id'    => "evt_r2l1_http_{$field}",
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => $now,
                'data'        => [
                    'invoice_id' => 'inv_r2l1_http',
                    'status'     => 'paid',
                    'is_final'   => true,
                    'is_test'    => false,
                    $field       => $badVal,
                ],
            ], JSON_THROW_ON_ERROR);
            $sig = PaymosWebhookVerifier::signPayload($payload, $this->whSecret, $now);
            $res = $verifier->handleHttpRequest(
                method: 'POST',
                headers: ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sig],
                rawBody: $payload,
                requestUrl: '/webhooks/paymos',
                nowSeconds: $now,
            );
            self::assertSame(400, $res['status'], "Expected 400 for malformed {$field}");
        }
    }
}
