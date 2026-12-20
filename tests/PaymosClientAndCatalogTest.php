<?php

declare(strict_types=1);

namespace Paymos\Fusio\Tests;

use InvalidArgumentException;
use Paymos\Fusio\Http\HttpResponse;
use Paymos\Fusio\PaymosCatalog;
use Paymos\Fusio\PaymosClient;
use Paymos\Fusio\PaymosConfig;
use Paymos\Fusio\PaymosException;
use Paymos\Fusio\PaymosInvoiceReconciler;
use Paymos\Fusio\PaymosRedirectException;
use Paymos\Fusio\PaymosSigner;
use Paymos\Fusio\PaymosStateException;
use PHPUnit\Framework\TestCase;

/**
 * Verifies canonical Paymos catalog invariants, address checksum validators,
 * full PaymosClient v1 operations, cursor-bound confirmed_from, provisioning checks,
 * retry policy, and sandbox simulators.
 */
final class PaymosClientAndCatalogTest extends TestCase
{
    private string $pkLive;
    private string $skLive;
    private string $rkLive;
    private string $pkTest;
    private string $skTest;
    private string $rkTest;

    protected function setUp(): void
    {
        $this->pkLive = implode('_', ['pk', 'live', 'client0123456789abcdef']);
        $this->skLive = implode('_', ['sk', 'live', 'client0123456789abcdef']);
        $this->rkLive = implode('_', ['rk', 'live', 'client0123456789abcdef']);
        $this->pkTest = implode('_', ['pk', 'test', 'client0123456789abcdef']);
        $this->skTest = implode('_', ['sk', 'test', 'client0123456789abcdef']);
        $this->rkTest = implode('_', ['rk', 'test', 'client0123456789abcdef']);
    }

    public function testCatalogCountsChainIdsAndAssetSeparation(): void
    {
        self::assertCount(4, PaymosCatalog::STABLECOINS);
        self::assertCount(1, PaymosCatalog::GOLD_BACKED_ASSETS);
        self::assertFalse(PaymosCatalog::isStablecoin('XAUT'));
        self::assertTrue(PaymosCatalog::isGoldBackedAsset('XAUT'));
        self::assertSame('gold_backed', PaymosCatalog::assetKind('XAUT'));
        self::assertSame(6, PaymosCatalog::currencyMinorUnits('XAUT'));
        self::assertSame(['ERC20'], PaymosCatalog::networksForCryptoAsset('XAUT'));
        self::assertFalse(PaymosCatalog::isAssetCompatibleWithNetwork('XAUT', 'TRC20', false));

        self::assertCount(45, PaymosCatalog::FIAT_MINOR_UNITS);
        self::assertSame(0, PaymosCatalog::currencyMinorUnits('JPY'));
        self::assertSame(0, PaymosCatalog::currencyMinorUnits('CLP'));
        self::assertSame(0, PaymosCatalog::currencyMinorUnits('KRW'));
        self::assertSame(0, PaymosCatalog::currencyMinorUnits('VND'));
        self::assertSame(3, PaymosCatalog::currencyMinorUnits('BHD'));
        self::assertSame(3, PaymosCatalog::currencyMinorUnits('KWD'));
        self::assertSame(2, PaymosCatalog::currencyMinorUnits('USD'));

        self::assertCount(13, PaymosCatalog::DEPOSIT_NETWORKS);
        self::assertCount(11, PaymosCatalog::WITHDRAWAL_NETWORKS);
        self::assertCount(11, PaymosCatalog::PAYMENT_CHANNEL_NETWORKS);
        self::assertTrue(PaymosCatalog::isDepositNetwork('NEAR'));
        self::assertTrue(PaymosCatalog::isDepositNetwork('SUI'));
        self::assertFalse(PaymosCatalog::isWithdrawalNetwork('NEAR'));
        self::assertFalse(PaymosCatalog::isWithdrawalNetwork('SUI'));

        // Exact signed chain_ids + strict integer coupled validation
        self::assertTrue(PaymosCatalog::isValidCoupledNetworkChainId('TRC20', 728126428, false));
        self::assertTrue(PaymosCatalog::isValidCoupledNetworkChainId('SOL', -2, false));
        self::assertTrue(PaymosCatalog::isValidCoupledNetworkChainId('TON', -239, false));
        self::assertTrue(PaymosCatalog::isValidCoupledNetworkChainId('NEAR', -15, false));
        self::assertTrue(PaymosCatalog::isValidCoupledNetworkChainId('SUI', -21, false));
        self::assertFalse(PaymosCatalog::isValidCoupledNetworkChainId('TON_TESTNET', -3, false));
        self::assertFalse(PaymosCatalog::isValidCoupledNetworkChainId('TON', -3, false));
        self::assertTrue(PaymosCatalog::isValidCoupledNetworkChainId('TON_TESTNET', -3, true));
        self::assertTrue(PaymosCatalog::isValidCoupledNetworkChainId('TON', -3, true));
        self::assertFalse(PaymosCatalog::isValidCoupledNetworkChainId('TON', '-3', true));
        self::assertFalse(PaymosCatalog::isValidCoupledNetworkChainId('ERC20', '1', false));
        self::assertFalse(PaymosCatalog::isValidCoupledNetworkChainId('ERC20', 1.5, false));
        self::assertFalse(PaymosCatalog::isValidCoupledNetworkChainId('TRC20', 1, false));
    }

    public function testDestinationAddressValidators(): void
    {
        // Valid addresses
        self::assertSame(
            '0xdAC17F958D2ee523a2206206994597C13D831ec7',
            PaymosCatalog::validateDestinationAddress('0xdAC17F958D2ee523a2206206994597C13D831ec7', 'ERC20'),
        );
        self::assertSame(
            'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
            PaymosCatalog::validateDestinationAddress('TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', 'TRC20'),
        );
        self::assertSame(
            'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
            PaymosCatalog::validateDestinationAddress('UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA', 'TON'),
        );
        self::assertSame(
            '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
            PaymosCatalog::validateDestinationAddress('0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e', 'TON'),
        );
        self::assertSame(
            'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB',
            PaymosCatalog::validateDestinationAddress('Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', 'SOL'),
        );

        // Corrupt TRON Base58Check checksum must fail
        try {
            PaymosCatalog::validateDestinationAddress('TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u', 'TRC20');
            self::fail('Expected TRON bad checksum to throw');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        // Corrupt TON CRC16 must fail
        try {
            PaymosCatalog::validateDestinationAddress('UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwB', 'TON');
            self::fail('Expected TON bad CRC16 to throw');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }
    }

    public function testCreateInvoiceProductsWidgetPrefixAndClientIdRules(): void
    {
        foreach (['WGT_123', 'WGT_.abc123', 'WGT_!abc123', 'order-wgt_123'] as $validExtId) {
            $out = PaymosInvoiceReconciler::validateCreateInvoiceInput([
                'project_id'           => 'prj_1',
                'amount'               => '100',
                'currency'             => 'JPY',
                'external_order_id'    => $validExtId,
                'client_id'            => 'wgt_client_allowed',
                'customer_fee_percent' => 50,
                'products'             => [
                    [
                        'title'       => '  Pro Plan  ',
                        'description' => "Line 1\r\nLine 2\nLine 3",
                        'unit_amount' => '0.000000000000000000',
                        'quantity'    => 2147483647,
                    ],
                ],
            ]);
            self::assertSame($validExtId, $out['external_order_id']);
            self::assertSame('wgt_client_allowed', $out['client_id']);
            self::assertSame('Pro Plan', $out['products'][0]['title']);
            self::assertSame("Line 1\r\nLine 2\nLine 3", $out['products'][0]['description']);
        }

        // Lowercase wgt_ banned on POST /v1/invoices external_order_id
        $blockedCases = [
            ['project_id' => 'prj_1', 'amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'wgt_123'],
            ['project_id' => 'prj_1', 'amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'wgt_foo%20' . implode('_', ['sk', 'live', 'SECRET99'])],
            ['project_id' => 'prj_1', 'amount' => '10.00', 'currency' => 'USD', 'network' => 'TRC20'],
            ['project_id' => 'prj_1', 'amount' => '10.00', 'currency' => 'USD', 'customer_fee_percent' => 101],
            ['project_id' => 'prj_1', 'amount' => '10.00', 'currency' => 'USD', 'products' => []],
            ['project_id' => 'prj_1', 'amount' => '10.00', 'currency' => 'USD', 'client_id' => 'wgt_foo%20' . implode('_', ['sk', 'live', 'SECRET99'])],
        ];
        foreach ($blockedCases as $case) {
            try {
                PaymosInvoiceReconciler::validateCreateInvoiceInput($case);
                self::fail('Expected InvalidArgumentException');
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }
    }

    public function testCancelReasonUtf16CodeUnitCap(): void
    {
        // 250 supplementary-plane emojis = 500 UTF-16 code units (VALID)
        $exact500 = str_repeat("\u{1F600}", 250);
        self::assertSame(500, strlen(mb_convert_encoding($exact500, 'UTF-16BE', 'UTF-8')) / 2);
        self::assertSame($exact500, PaymosInvoiceReconciler::validateCancelReason($exact500));

        // 251 emojis = 502 UTF-16 code units (REJECTED)
        $this->expectException(InvalidArgumentException::class);
        PaymosInvoiceReconciler::validateCancelReason(str_repeat("\u{1F600}", 251));
    }

    public function testPaymentChannelProvisioningAndDepositsCursorBinding(): void
    {
        $baseChannel = [
            'id'         => 'pc_1',
            'project_id' => 'prj_1',
            'external_id' => 'wgt_user_1',
            'status'     => 'provisioning',
            'is_test'    => false,
            'networks'   => [
                ['network' => 'TRC20', 'tokens' => [['symbol' => 'USDT']]],
            ],
        ];
        $ok = PaymosClient::normalizePaymentChannelRecord($baseChannel, false);
        self::assertSame('provisioning', $ok['networks'][0]['status']);

        $badChannels = [
            array_merge($baseChannel, ['address' => 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t']),
            array_merge($baseChannel, ['minimum_deposit' => '5.00']),
            array_merge($baseChannel, ['networks' => [['network' => 'TRC20', 'address' => 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', 'tokens' => ['USDT']]]]),
            array_merge($baseChannel, ['networks' => [['network' => 'TRC20', 'minimum_deposit' => '5.00', 'tokens' => ['USDT']]]]),
            array_merge($baseChannel, ['networks' => [['network' => 'TRC20', 'tokens' => [['symbol' => 'USDT', 'minimum_deposit' => '5.00']]]]]),
            array_merge($baseChannel, ['status' => 'active', 'networks' => [['network' => 'TRC20', 'status' => 'provisioning', 'address' => 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', 'tokens' => ['USDT']]]]),
            array_merge($baseChannel, ['status' => 'active', 'networks' => [['network' => 'TRC20', 'status' => 'invalid_magic', 'tokens' => ['USDT']]]]),
        ];
        foreach ($badChannels as $bad) {
            try {
                PaymosClient::normalizePaymentChannelRecord($bad, false);
                self::fail('Expected invalid/provisioning channel to throw PaymosStateException');
            } catch (PaymosStateException) {
                self::assertTrue(true);
            }
        }

        // Deposits pagination binds confirmed_from and auto-re-sends on page 2+
        $transport = new MockTransport();
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'items'       => [
                [
                    'id'       => 'pcd_1',
                    'status'   => 'confirmed',
                    'is_final' => true,
                    'is_test'  => false,
                    'network'  => 'TRC20',
                    'chain_id' => 728126428,
                    'currency' => 'USDT',
                    'gross'    => '100.00',
                ],
            ],
            'next_cursor' => 'cur_page_2',
            'blocked'     => ['deposit_id' => 'pcd_blk_1', 'reason' => 'AML review'],
        ], JSON_THROW_ON_ERROR)));
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'items'       => [],
            'next_cursor' => 'cur_page_2',
        ], JSON_THROW_ON_ERROR)));

        $client = $this->makeLiveClient($transport);
        $page1 = $client->listPaymentChannelDeposits(['confirmed_from' => 1750000000, 'limit' => 10]);
        self::assertSame('cur_page_2', $page1['next_cursor']);
        self::assertSame('pcd_blk_1', $page1['blocked']['deposit_id']);

        // Mismatched confirmed_from on page 2 MUST fail
        try {
            $client->listPaymentChannelDeposits(['cursor' => 'cur_page_2', 'confirmed_from' => 1750000999]);
            self::fail('Expected confirmed_from mismatch to throw');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        // Omitting confirmed_from on page 2 auto-re-sends 1750000000 and allows repeated next_cursor on quiet feed!
        $page2 = $client->listPaymentChannelDeposits(['cursor' => 'cur_page_2']);
        self::assertSame('cur_page_2', $page2['next_cursor']);
        self::assertStringContainsString('confirmed_from=1750000000', $transport->requests[1]['url']);
        self::assertStringContainsString('cursor=cur_page_2', $transport->requests[1]['url']);
    }

    public function testBalancesPayoutKeyListClosedParamsRefundsAndSandboxSimulators(): void
    {
        $transport = new MockTransport();
        $liveClient = $this->makeLiveClient($transport);

        // Payout-only GET /v1/balances returns top-level array
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], '[{"currency":"USDT","available":"150.00"}]'));
        $balances = $liveClient->getBalances();
        self::assertCount(1, $balances);
        self::assertStringContainsString($this->rkLive, $transport->requests[0]['headers']['Authorization']);

        // Payment-only client cannot call getBalances
        $paymentOnly = new PaymosClient(new PaymosConfig(apiKey: $this->pkLive, apiSecret: $this->skLive), $transport);
        try {
            $paymentOnly->getBalances();
            self::fail('Expected payment-only client to fail getBalances');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        // Closed filter bans: GET /v1/invoices bans client_id; GET /v1/withdrawals bans currency/network; POST /v1/withdrawals bans project_id
        foreach ([
            fn() => $liveClient->listInvoices(['client_id' => 'c1']),
            fn() => $liveClient->listInvoices(['status' => ['paid', 'paid']]),
            fn() => $liveClient->listInvoices(['created_from' => 200, 'created_to' => 100]),
            fn() => $liveClient->listWithdrawals(['currency' => 'USDT']),
            fn() => $liveClient->listWithdrawals(['network' => 'TRC20']),
            fn() => $liveClient->createWithdrawal([
                'project_id'          => 'prj_1',
                'destination_address' => 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
                'network'             => 'TRC20',
                'currency'            => 'USDT',
                'amount'              => '10.00',
            ]),
            fn() => $liveClient->createRefund(['invoice_id' => 'inv_1', 'mode' => 'full', 'amount' => '10.00']),
            fn() => $liveClient->listRefunds(['created_from' => '2026-05-02T00:00:00Z', 'created_to' => '2026-05-01T00:00:00Z']),
            fn() => $liveClient->simulateInvoicePayment('inv_1'),
            fn() => PaymosSigner::buildCanonicalQuery(['cursor' => 'Bearer SECRET99']),
        ] as $fn) {
            try {
                $fn();
                self::fail('Expected InvalidArgumentException');
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }

        // Sandbox simulators work with sandbox dual keys and normalize responses
        $sbTransport = new MockTransport();
        $sbTransport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'invoice_id' => 'inv_sb_1',
            'status'     => 'paid',
            'is_final'   => true,
            'is_test'    => true,
        ], JSON_THROW_ON_ERROR)));
        $sbTransport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'withdrawal_id' => 'wdr_sb_1',
            'status'        => 'completed',
            'is_test'       => true,
            'network'       => 'TRC20',
            'chain_id'      => 728126428,
            'currency'      => 'USDT',
            'amount'        => '10.00',
        ], JSON_THROW_ON_ERROR)));
        $sbClient = new PaymosClient(
            new PaymosConfig(apiKey: $this->pkTest, apiSecret: $this->skTest, payoutApiKey: $this->rkTest),
            $sbTransport,
            static fn(): int => 1750000000,
        );
        self::assertSame('paid', $sbClient->simulateInvoicePayment('inv_sb_1', 'paid')['status']);
        self::assertSame('{"stage":"paid"}', $sbTransport->requests[0]['body']);
        self::assertSame('completed', $sbClient->simulateWithdrawalCompletion('wdr_sb_1')['status']);
        self::assertSame('', $sbTransport->requests[1]['body']);
    }

    public function testRetryPolicyAndRedirectBlocking(): void
    {
        $transport = new MockTransport();
        $slept = [];
        $client = new PaymosClient(
            new PaymosConfig(
                apiKey: $this->pkLive,
                apiSecret: $this->skLive,
                maxRetries: 2,
                baseRetryDelayMs: 10,
            ),
            $transport,
            static fn(): int => 1750000000,
            static function (int $ms) use (&$slept): void {
                $slept[] = $ms;
            },
        );

        // GET retries on transport error and 503
        $transport->enqueue(new PaymosException('Transient socket drop'));
        $transport->enqueue(new HttpResponse(503, [], '{"detail":"busy"}'));
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], '{"server_time":1750000001}'));
        $time = $client->getTime();
        self::assertSame(1750000001, $time['server_time']);
        self::assertCount(3, $transport->requests);
        self::assertCount(2, $slept);

        // POST retries on 429 honoring Retry-After, NEVER on 500
        $transport->enqueue(new HttpResponse(429, ['Retry-After' => '2'], '{"detail":"rate limited"}'));
        $transport->enqueue(new HttpResponse(201, ['Content-Type' => 'application/json'], json_encode([
            'invoice_id' => 'inv_ok_429',
            'status'     => 'awaiting_client',
            'is_final'   => false,
            'is_test'    => false,
        ], JSON_THROW_ON_ERROR)));
        $inv = $client->createInvoice([
            'project_id'        => 'prj_1',
            'amount'            => '10.00',
            'currency'          => 'USD',
            'external_order_id' => 'order-retry-429',
        ]);
        self::assertSame('inv_ok_429', $inv['invoice_id']);
        self::assertSame(2000, $slept[2]);

        // HTTP 302 throws PaymosRedirectException immediately without retry
        $transport->enqueue(new HttpResponse(302, ['Location' => 'https://evil.example.com'], ''));
        $this->expectException(PaymosRedirectException::class);
        $client->getTime();
    }

    private function makeLiveClient(MockTransport $transport): PaymosClient
    {
        return new PaymosClient(
            new PaymosConfig(
                apiKey: $this->pkLive,
                apiSecret: $this->skLive,
                payoutApiKey: $this->rkLive,
                maxRetries: 0,
            ),
            $transport,
            static fn(): int => 1750000000,
            static function (int $ms): void {},
        );
    }
}
