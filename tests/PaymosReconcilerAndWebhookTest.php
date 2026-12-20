<?php

declare(strict_types=1);

namespace Paymos\Fusio\Tests;

use Paymos\Fusio\PaymosException;
use Paymos\Fusio\PaymosInvoiceReconciler;
use Paymos\Fusio\PaymosPartitionConflictException;
use Paymos\Fusio\PaymosStateException;
use Paymos\Fusio\PaymosWebhookVerifier;
use Paymos\Fusio\Replay\FileReplayStore;
use Paymos\Fusio\Replay\InMemoryReplayStore;
use PHPUnit\Framework\TestCase;

/**
 * Verifies monotonic 9-state invoice reconciliation, reorg rewinds, stale/untimestamped rejection,
 * order/terminal immutability, paid_late validation, all 3 webhook families' 1-to-1 status & is_final,
 * min-heap replay store eviction, and FileReplayStore symlink hardening.
 */
final class PaymosReconcilerAndWebhookTest extends TestCase
{
    private string $whSecret;

    protected function setUp(): void
    {
        $this->whSecret = implode('_', ['whsec', 'reconcile', 'audit', '0123456789abcdef']);
    }

    public function testMonotonicNineStateReconcilerReorgRewindAndImmutability(): void
    {
        $initial = PaymosInvoiceReconciler::sanitizeInvoiceState([
            'invoice_id'       => 'inv_rec_1',
            'status'           => 'awaiting_client',
            'is_final'         => false,
            'is_test'          => false,
            'expires_at'       => 1750001000,
            'updated_at'       => 1750000100,
            'last_occurred_at' => 1750000100,
            'order'            => [
                'amount'      => '1000',
                'currency'    => 'JPY',
                'external_id' => 'wgt_incoming_widget_order',
            ],
        ]);
        self::assertSame('wgt_incoming_widget_order', $initial['order']['external_id']);

        // Move to awaiting_payment -> confirming
        $r1 = PaymosInvoiceReconciler::reconcileInvoiceEvent($initial, [
            'event_id'    => 'evt_1',
            'event_type'  => 'invoice.awaiting_payment',
            'occurred_at' => 1750000150,
            'data'        => ['invoice_id' => 'inv_rec_1', 'status' => 'awaiting_payment', 'is_final' => false, 'is_test' => false],
        ]);
        self::assertTrue($r1['applied']);
        self::assertSame('awaiting_payment', $r1['invoice']['status']);

        // Cancelled is ONLY allowed from awaiting_client — rejected from awaiting_payment!
        $cancelRejected = PaymosInvoiceReconciler::reconcileInvoiceEvent($r1['invoice'], [
            'event_id'    => 'evt_cancel_late',
            'event_type'  => 'invoice.cancelled',
            'occurred_at' => 1750000160,
            'data'        => ['invoice_id' => 'inv_rec_1', 'status' => 'cancelled', 'is_final' => true, 'is_test' => false],
        ]);
        self::assertFalse($cancelRejected['applied']);
        self::assertSame('monotonic_status_preserved', $cancelRejected['reason']);

        // Move to confirming, then non-stale reorg rewind back to awaiting_payment!
        $r2 = PaymosInvoiceReconciler::reconcileInvoiceEvent($r1['invoice'], [
            'event_id'    => 'evt_2',
            'event_type'  => 'invoice.confirming',
            'occurred_at' => 1750000200,
            'data'        => ['invoice_id' => 'inv_rec_1', 'status' => 'confirming', 'is_final' => false, 'is_test' => false],
        ]);
        self::assertSame('confirming', $r2['invoice']['status']);

        // Stale event (occurred_at < highWater) is ignored
        $stale = PaymosInvoiceReconciler::reconcileInvoiceEvent($r2['invoice'], [
            'event_id'    => 'evt_stale',
            'event_type'  => 'invoice.awaiting_payment',
            'occurred_at' => 1750000199,
            'data'        => ['invoice_id' => 'inv_rec_1', 'status' => 'awaiting_payment', 'is_final' => false, 'is_test' => false],
        ]);
        self::assertFalse($stale['applied']);
        self::assertSame('stale_event_ignored', $stale['reason']);

        // Stale updated_at is also ignored
        $staleUpdated = PaymosInvoiceReconciler::reconcileInvoiceEvent($r2['invoice'], [
            'event_id'    => 'evt_stale_upd',
            'event_type'  => 'invoice.awaiting_payment',
            'occurred_at' => 1750000210,
            'data'        => [
                'invoice_id' => 'inv_rec_1',
                'status'     => 'awaiting_payment',
                'is_final'   => false,
                'is_test'    => false,
                'updated_at' => 1750000190,
            ],
        ]);
        self::assertFalse($staleUpdated['applied']);
        self::assertSame('stale_event_ignored', $staleUpdated['reason']);

        // Non-stale reorg rewind succeeds!
        $rewound = PaymosInvoiceReconciler::reconcileInvoiceEvent($r2['invoice'], [
            'event_id'    => 'evt_reorg',
            'event_type'  => 'invoice.awaiting_payment',
            'occurred_at' => 1750000250,
            'data'        => ['invoice_id' => 'inv_rec_1', 'status' => 'awaiting_payment', 'is_final' => false, 'is_test' => false],
        ]);
        self::assertTrue($rewound['applied']);
        self::assertTrue($rewound['reorg_rewound']);
        self::assertSame('reorg_rewound', $rewound['reason']);
        self::assertSame('awaiting_payment', $rewound['invoice']['status']);

        // Immutable order blocks JPY -> USDT even on non-terminal state!
        try {
            PaymosInvoiceReconciler::reconcileInvoiceEvent($rewound['invoice'], [
                'event_id'    => 'evt_mut_cur',
                'event_type'  => 'invoice.confirming',
                'occurred_at' => 1750000300,
                'data'        => [
                    'invoice_id' => 'inv_rec_1',
                    'status'     => 'confirming',
                    'is_final'   => false,
                    'is_test'    => false,
                    'order'      => ['amount' => '10.00', 'currency' => 'USDT'],
                ],
            ]);
            self::fail('Expected cross-domain JPY -> USDT order mutation to throw');
        } catch (PaymosStateException) {
            self::assertTrue(true);
        }

        // Partition conflict (live vs test) throws PaymosPartitionConflictException
        try {
            PaymosInvoiceReconciler::reconcileInvoiceEvent($rewound['invoice'], [
                'event_id'    => 'evt_part_conflict',
                'event_type'  => 'invoice.paid',
                'occurred_at' => 1750000310,
                'data'        => ['invoice_id' => 'inv_rec_1', 'status' => 'paid', 'is_final' => true, 'is_test' => true],
            ]);
            self::fail('Expected PaymosPartitionConflictException');
        } catch (PaymosPartitionConflictException) {
            self::assertTrue(true);
        }

        // Immutable expires_at preserved even if incoming snapshot attempts to shift it
        $paid = PaymosInvoiceReconciler::reconcileInvoiceEvent($rewound['invoice'], [
            'event_id'    => 'evt_paid',
            'event_type'  => 'invoice.paid',
            'occurred_at' => 1750000400,
            'data'        => [
                'invoice_id' => 'inv_rec_1',
                'status'     => 'paid',
                'is_final'   => true,
                'is_test'    => false,
                'expires_at' => 1750099999,
            ],
        ]);
        self::assertSame('paid', $paid['invoice']['status']);
        self::assertSame(1750001000, $paid['invoice']['expires_at']);
    }

    public function testInvoicePaidLateAlwaysValidatesOrderAndPaymentEvenWithExisting(): void
    {
        $existing = PaymosInvoiceReconciler::sanitizeInvoiceState([
            'invoice_id'       => 'inv_late_1',
            'status'           => 'expired',
            'is_final'         => true,
            'is_test'          => false,
            'expires_at'       => 1750000000,
            'updated_at'       => 1750000050,
            'last_occurred_at' => 1750000050,
        ]);

        // Bad payment chain_id with existing !== null MUST throw
        try {
            PaymosInvoiceReconciler::reconcileInvoiceEvent($existing, [
                'event_id'    => 'evt_late_bad_pay',
                'event_type'  => 'invoice.paid_late',
                'occurred_at' => 1750000200,
                'data'        => [
                    'invoice_id'   => 'inv_late_1',
                    'status'       => 'expired',
                    'is_final'     => true,
                    'is_test'      => false,
                    'paid_late_at' => 1750000200,
                    'payment'      => ['network' => 'TRC20', 'chain_id' => 1, 'currency' => 'USDT'],
                ],
            ]);
            self::fail('Expected bad payment chain_id to throw');
        } catch (PaymosStateException) {
            self::assertTrue(true);
        }

        // Bad order currency with existing !== null MUST throw
        try {
            PaymosInvoiceReconciler::reconcileInvoiceEvent($existing, [
                'event_id'    => 'evt_late_bad_order',
                'event_type'  => 'invoice.paid_late',
                'occurred_at' => 1750000200,
                'data'        => [
                    'invoice_id'   => 'inv_late_1',
                    'status'       => 'expired',
                    'is_final'     => true,
                    'is_test'      => false,
                    'paid_late_at' => 1750000200,
                    'order'        => ['amount' => '10.00', 'currency' => 'FAKECOIN'],
                ],
            ]);
            self::fail('Expected bad order currency to throw');
        } catch (PaymosStateException) {
            self::assertTrue(true);
        }

        // paid_late_at < expires_at MUST throw
        try {
            PaymosInvoiceReconciler::reconcileInvoiceEvent($existing, [
                'event_id'    => 'evt_late_early',
                'event_type'  => 'invoice.paid_late',
                'occurred_at' => 1750000200,
                'data'        => [
                    'invoice_id'   => 'inv_late_1',
                    'status'       => 'expired',
                    'is_final'     => true,
                    'is_test'      => false,
                    'paid_late_at' => 1749999999,
                ],
            ]);
            self::fail('Expected paid_late_at < expires_at to throw');
        } catch (PaymosStateException) {
            self::assertTrue(true);
        }

        // Valid paid_late with existing succeeds
        $ok = PaymosInvoiceReconciler::reconcileInvoiceEvent($existing, [
            'event_id'    => 'evt_late_ok',
            'event_type'  => 'invoice.paid_late',
            'occurred_at' => 1750000200,
            'data'        => [
                'invoice_id'   => 'inv_late_1',
                'status'       => 'expired',
                'is_final'     => true,
                'is_test'      => false,
                'paid_late_at' => 1750000200,
                'order'        => ['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'wgt_legacy_1'],
                'payment'      => ['network' => 'TRC20', 'chain_id' => 728126428, 'currency' => 'USDT'],
            ],
        ]);
        self::assertTrue($ok['applied']);
        self::assertSame(1750000200, $ok['invoice']['paid_late_at']);
    }

    public function testAllThreeWebhookFamiliesStrictStatusAndIsFinalRules(): void
    {
        $now = 1750000100;
        $verifier = new PaymosWebhookVerifier($this->whSecret, null, 300, 'live');

        // withdrawal.processing ONLY permits pending_review | signed | cancelling — NOT "processing"!
        foreach (['pending_review', 'signed', 'cancelling'] as $validProcStatus) {
            $body = json_encode([
                'event_id'    => "evt_wproc_{$validProcStatus}",
                'event_type'  => 'withdrawal.processing',
                'version'     => 1,
                'occurred_at' => $now,
                'data'        => [
                    'withdrawal_id' => 'wdr_1',
                    'status'        => $validProcStatus,
                    'is_final'      => false,
                    'is_test'       => false,
                ],
            ], JSON_THROW_ON_ERROR);
            $res = $verifier->handleHttpRequest(
                'POST',
                [
                    'Content-Type'        => 'application/json',
                    'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($body, $this->whSecret, $now),
                ],
                $body,
                null,
                null,
                '/webhooks/paymos',
                $now,
            );
            self::assertSame(200, $res['status'], "Expected 200 for withdrawal.processing with status={$validProcStatus}");
        }

        // Invalid status "processing" on withdrawal.processing MUST return 400!
        $badProcBody = json_encode([
            'event_id'    => 'evt_wproc_bad',
            'event_type'  => 'withdrawal.processing',
            'version'     => 1,
            'occurred_at' => $now,
            'data'        => ['withdrawal_id' => 'wdr_1', 'status' => 'processing', 'is_final' => false, 'is_test' => false],
        ], JSON_THROW_ON_ERROR);
        $badProcRes = $verifier->handleHttpRequest(
            'POST',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($badProcBody, $this->whSecret, $now)],
            $badProcBody,
            null,
            null,
            '/webhooks/paymos',
            $now,
        );
        self::assertSame(400, $badProcRes['status']);
        self::assertSame('status_mismatch', $badProcRes['body']['code']);

        // withdrawal.completion_rewound -> signed + is_final === false
        $rewoundOk = json_encode([
            'event_id'    => 'evt_wrew_ok',
            'event_type'  => 'withdrawal.completion_rewound',
            'version'     => 1,
            'occurred_at' => $now,
            'data'        => ['withdrawal_id' => 'wdr_1', 'status' => 'signed', 'is_final' => false, 'is_test' => false],
        ], JSON_THROW_ON_ERROR);
        self::assertSame(200, $verifier->handleHttpRequest(
            'POST',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($rewoundOk, $this->whSecret, $now)],
            $rewoundOk,
            null,
            null,
            '/webhooks/paymos',
            $now,
        )['status']);

        // Coupled chain_id mismatch in payment_channel.deposit.confirmed returns 400 invalid_chain_id
        $badDep = json_encode([
            'event_id'    => 'evt_dep_bad_chain',
            'event_type'  => 'payment_channel.deposit.confirmed',
            'version'     => 1,
            'occurred_at' => $now,
            'data'        => [
                'deposit_id' => 'pcd_1',
                'status'     => 'confirmed',
                'is_final'   => true,
                'is_test'    => false,
                'network'    => 'ERC20',
                'chain_id'   => 728126428,
                'currency'   => 'USDT',
                'gross'      => '10.00',
            ],
        ], JSON_THROW_ON_ERROR);
        $badDepRes = $verifier->handleHttpRequest(
            'POST',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($badDep, $this->whSecret, $now)],
            $badDep,
            null,
            null,
            '/webhooks/paymos',
            $now,
        );
        self::assertSame(400, $badDepRes['status']);
        self::assertSame('invalid_chain_id', $badDepRes['body']['code']);
    }

    public function testInMemoryReplayStoreMinHeapOutOfOrderEviction(): void
    {
        $store = new InMemoryReplayStore(maxEntries: 10, leaseTtlSeconds: 300, ttlSeconds: 600);

        $a1 = $store->begin('evt_a', 2000);
        self::assertSame('acquired', $a1['status']);
        $b1 = $store->begin('evt_b', 1000);
        self::assertSame('acquired', $b1['status']);

        // At t=1500, evt_b (expires 1300) MUST be evicted and re-acquired while evt_a (expires 2300) stays in_flight
        $b2 = $store->begin('evt_b', 1500);
        self::assertSame('acquired', $b2['status']);
        $a2 = $store->begin('evt_a', 1500);
        self::assertSame('in_flight', $a2['status']);

        self::assertTrue($store->complete('evt_a', $a1['lease_token'], 2000));
        self::assertTrue($store->complete('evt_b', $b2['lease_token'], 1100));

        // At t=1800, evt_b (expires 1700) MUST be evicted while evt_a (expires 2600) stays processed
        self::assertSame('processed', $store->begin('evt_a', 1800)['status']);
        self::assertSame('acquired', $store->begin('evt_b', 1800)['status']);
    }

    public function testFileReplayStoreRejectsSymlinkDirectory(): void
    {
        $base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'paymos_sym_base_' . bin2hex(random_bytes(5));
        $link = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'paymos_sym_link_' . bin2hex(random_bytes(5));
        mkdir($base, 0700, true);
        $created = @symlink($base, $link);
        if (!$created) {
            rmdir($base);
            self::markTestSkipped('Symlink creation unavailable in this environment.');
        }

        try {
            $this->expectException(PaymosException::class);
            new FileReplayStore($link);
        } finally {
            @unlink($link);
            @rmdir($base);
        }
    }
}
