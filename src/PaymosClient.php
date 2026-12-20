<?php

declare(strict_types=1);

namespace Paymos\Fusio;

use DateTimeImmutable;
use InvalidArgumentException;
use JsonException;
use Paymos\Fusio\Http\CurlPaymosTransport;
use Paymos\Fusio\Http\HttpResponse;
use Paymos\Fusio\Http\PaymosTransportInterface;

/**
 * Full Paymos Merchant API v1 client for Fusio API Management.
 *
 * Covers:
 * - System: unsigned GET /v1/time
 * - Balances: Payout-key-only GET /v1/balances (top-level JSON array)
 * - Invoices: POST/GET /v1/invoices, GET /v1/invoices/{id}, cancel, confirm-payment, sandbox simulate-payment
 * - Payment Channels: POST/GET /v1/payment-channels, GET /v1/payment-channels/{id}, block, unblock, sandbox simulate-deposit
 * - Payment Channel Deposits: GET /v1/payment-channel-deposits (with cursor-bound confirmed_from auto-resend), GET /v1/payment-channel-deposits/{id}
 * - Withdrawals: POST/GET /v1/withdrawals, GET /v1/withdrawals/{id}, cancel, sandbox simulate-completion
 * - Refunds: POST/GET /v1/refunds, GET /v1/refunds/{id}, sandbox simulate
 */
final class PaymosClient
{
    public const DEFAULT_MAX_PAGES = 100;
    private const MAX_DEPOSIT_CURSOR_BINDINGS = 1024;

    private readonly PaymosConfig $config;
    private readonly PaymosTransportInterface $transport;

    /** @var (callable(): int)|null */
    private $clock;

    /** @var (callable(int): void)|null */
    private $sleeper;

    /**
     * Maps deposit `next_cursor` -> bound `confirmed_from` so page 2+ automatically re-sends
     * the exact `confirmed_from` parameter and rejects mismatched values.
     *
     * @var array<string, int>
     */
    private array $depositCursorConfirmedFrom = [];

    /**
     * @param (callable(): int)|null $clock
     * @param (callable(int): void)|null $sleeper
     */
    public function __construct(
        PaymosConfig $config,
        ?PaymosTransportInterface $transport = null,
        ?callable $clock = null,
        ?callable $sleeper = null
    ) {
        $this->config = $config;
        $this->transport = $transport ?? new CurlPaymosTransport();
        $this->clock = $clock;
        $this->sleeper = $sleeper;
    }

    public function config(): PaymosConfig
    {
        return $this->config;
    }

    // -------------------------------------------------------------------------
    // System & Balances
    // -------------------------------------------------------------------------

    /**
     * Unsigned GET /v1/time returning `{"server_time": <unix_seconds>}`.
     *
     * @return array{server_time: int}
     */
    public function getTime(): array
    {
        $data = $this->requestJson('GET', '/v1/time', [], null, 'unsigned');
        if (!isset($data['server_time']) || !is_int($data['server_time']) || $data['server_time'] < 1) {
            throw new PaymosStateException('GET /v1/time returned invalid server_time.');
        }

        return ['server_time' => $data['server_time']];
    }

    /**
     * Payout-key-only GET /v1/balances returning top-level JSON array of asset balances.
     *
     * @return list<array<string, mixed>>
     */
    public function getBalances(): array
    {
        $data = $this->requestJson('GET', '/v1/balances', [], null, 'payout', expectList: true);
        foreach ($data as $item) {
            if (!is_array($item) || array_is_list($item)) {
                throw new PaymosStateException('GET /v1/balances items must be objects.');
            }
            PaymosInvoiceReconciler::assertNoNumericFinancialFields($item);
            if (isset($item['currency']) && !PaymosCatalog::isCryptoCurrency($item['currency'])) {
                throw new PaymosStateException('GET /v1/balances returned unsupported currency.');
            }
        }

        /** @var list<array<string, mixed>> $data */
        return $data;
    }

    // -------------------------------------------------------------------------
    // Invoices
    // -------------------------------------------------------------------------

    /**
     * POST /v1/invoices (closed 8-field payload).
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createInvoice(array $input): array
    {
        $payload = PaymosInvoiceReconciler::validateCreateInvoiceInput($input, $this->config->projectId);
        $raw = $this->requestJson('POST', '/v1/invoices', [], $payload, 'payment');

        return $this->normalizeInvoiceRecord($raw);
    }

    /**
     * GET /v1/invoices/{id}
     *
     * @return array<string, mixed>
     */
    public function getInvoice(string $invoiceId): array
    {
        $id = PaymosCatalog::validateInvoiceId($invoiceId);
        $raw = $this->requestJson('GET', "/v1/invoices/{$id}", [], null, 'payment');

        return $this->normalizeInvoiceRecord($raw);
    }

    /**
     * GET /v1/invoices — closed 7 query parameters (NO client_id!).
     *
     * @param array<string, mixed> $filters
     * @return array{items: list<array<string, mixed>>, next_cursor: ?string}
     */
    public function listInvoices(array $filters = []): array
    {
        $allowed = [
            'limit'             => true,
            'cursor'            => true,
            'project_id'        => true,
            'status'            => true,
            'external_order_id' => true,
            'created_from'      => true,
            'created_to'        => true,
        ];
        self::assertClosedFilterKeys($filters, $allowed, 'GET /v1/invoices');

        $query = [];
        if (isset($filters['limit'])) {
            $query['limit'] = self::validateLimit($filters['limit']);
        }
        if (isset($filters['cursor'])) {
            $query['cursor'] = self::validateCursor($filters['cursor']);
        }
        if (isset($filters['project_id'])) {
            if (!is_string($filters['project_id'])) {
                throw new InvalidArgumentException('project_id must be a string.');
            }
            $query['project_id'] = PaymosCatalog::validateProjectId($filters['project_id']);
        }
        if (isset($filters['status'])) {
            $query['status'] = self::validateUniqueStatuses($filters['status'], PaymosCatalog::INVOICE_STATUSES);
        }
        if (isset($filters['external_order_id'])) {
            // Query filter permits clean WGT_* / order-wgt_* / wgt_* IDs while blocking secrets
            $query['external_order_id'] = PaymosInvoiceReconciler::validateExternalOrderId(
                $filters['external_order_id'],
                PaymosInvoiceReconciler::MAX_ID_LENGTH,
                false,
            );
        }
        self::applyUnixRangeFilter($filters, $query);

        $raw = $this->requestJson('GET', '/v1/invoices', $query, null, 'payment');

        return $this->normalizePaginatedResponse($raw, fn(array $item): array => $this->normalizeInvoiceRecord($item));
    }

    /**
     * POST /v1/invoices/{id}/confirm-payment (`currency` + `network` + deposit compat).
     *
     * @return array<string, mixed>
     */
    public function confirmInvoicePayment(string $invoiceId, string $currency, string $network): array
    {
        $id = PaymosCatalog::validateInvoiceId($invoiceId);
        if (!PaymosCatalog::isCryptoCurrency($currency)) {
            throw new InvalidArgumentException('confirm-payment currency must be a supported Paymos crypto asset.');
        }
        if (!PaymosCatalog::isDepositNetwork($network)) {
            throw new InvalidArgumentException('confirm-payment network must be one of the 13 supported deposit networks.');
        }
        if (!PaymosCatalog::isAssetCompatibleWithNetwork($currency, $network, false)) {
            throw new InvalidArgumentException("Currency {$currency} is not supported on deposit network {$network}.");
        }

        $raw = $this->requestJson(
            'POST',
            "/v1/invoices/{$id}/confirm-payment",
            [],
            ['currency' => $currency, 'network' => $network],
            'payment',
        );

        return $this->normalizeInvoiceRecord($raw);
    }

    /**
     * POST /v1/invoices/{id}/cancel (required `reason`, 1..500 UTF-16 code units).
     *
     * @return array<string, mixed>
     */
    public function cancelInvoice(string $invoiceId, string $reason): array
    {
        $id = PaymosCatalog::validateInvoiceId($invoiceId);
        $cleanReason = PaymosInvoiceReconciler::validateCancelReason($reason);

        $raw = $this->requestJson(
            'POST',
            "/v1/invoices/{$id}/cancel",
            [],
            ['reason' => $cleanReason],
            'payment',
        );

        return $this->normalizeInvoiceRecord($raw);
    }

    // -------------------------------------------------------------------------
    // Payment Channels & Payment Channel Deposits
    // -------------------------------------------------------------------------

    /**
     * POST /v1/payment-channels — strictly `{project_id, external_id}` (<= 128, NO wgt_ ban).
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createPaymentChannel(array $input): array
    {
        $payload = PaymosInvoiceReconciler::validateCreatePaymentChannelInput($input, $this->config->projectId);
        $raw = $this->requestJson('POST', '/v1/payment-channels', [], $payload, 'payment');

        return self::normalizePaymentChannelRecord($raw, $this->config->isSandbox());
    }

    /**
     * GET /v1/payment-channels/{id}
     *
     * @return array<string, mixed>
     */
    public function getPaymentChannel(string $channelId): array
    {
        $id = PaymosCatalog::validatePaymentChannelId($channelId);
        $raw = $this->requestJson('GET', "/v1/payment-channels/{$id}", [], null, 'payment');

        return self::normalizePaymentChannelRecord($raw, $this->config->isSandbox());
    }

    /**
     * GET /v1/payment-channels (unique repeated status: active|blocked|provisioning).
     *
     * @param array<string, mixed> $filters
     * @return array{items: list<array<string, mixed>>, next_cursor: ?string}
     */
    public function listPaymentChannels(array $filters = []): array
    {
        $allowed = [
            'limit'       => true,
            'cursor'      => true,
            'project_id'  => true,
            'external_id' => true,
            'status'      => true,
        ];
        self::assertClosedFilterKeys($filters, $allowed, 'GET /v1/payment-channels');

        $query = [];
        if (isset($filters['limit'])) {
            $query['limit'] = self::validateLimit($filters['limit']);
        }
        if (isset($filters['cursor'])) {
            $query['cursor'] = self::validateCursor($filters['cursor']);
        }
        if (isset($filters['project_id'])) {
            if (!is_string($filters['project_id'])) {
                throw new InvalidArgumentException('project_id must be a string.');
            }
            $query['project_id'] = PaymosCatalog::validateProjectId($filters['project_id']);
        }
        if (isset($filters['external_id'])) {
            $query['external_id'] = PaymosInvoiceReconciler::validateExternalId($filters['external_id']);
        }
        if (isset($filters['status'])) {
            $query['status'] = self::validateUniqueStatuses($filters['status'], PaymosCatalog::PAYMENT_CHANNEL_STATUSES);
        }

        $raw = $this->requestJson('GET', '/v1/payment-channels', $query, null, 'payment');

        return $this->normalizePaginatedResponse(
            $raw,
            fn(array $item): array => self::normalizePaymentChannelRecord($item, $this->config->isSandbox()),
        );
    }

    /**
     * POST /v1/payment-channels/{id}/block
     *
     * @return array<string, mixed>
     */
    public function blockPaymentChannel(string $channelId): array
    {
        $id = PaymosCatalog::validatePaymentChannelId($channelId);
        $raw = $this->requestJson('POST', "/v1/payment-channels/{$id}/block", [], null, 'payment');

        return self::normalizePaymentChannelRecord($raw, $this->config->isSandbox());
    }

    /**
     * POST /v1/payment-channels/{id}/unblock
     *
     * @return array<string, mixed>
     */
    public function unblockPaymentChannel(string $channelId): array
    {
        $id = PaymosCatalog::validatePaymentChannelId($channelId);
        $raw = $this->requestJson('POST', "/v1/payment-channels/{$id}/unblock", [], null, 'payment');

        return self::normalizePaymentChannelRecord($raw, $this->config->isSandbox());
    }

    /**
     * GET /v1/payment-channel-deposits — closed 5 params, cursor-bound `confirmed_from` auto-re-sent
     * on page 2+, requires non-null non-empty `next_cursor`, validates paired `blocked`, strict bool `is_test`,
     * and strict bool `is_final === (status === 'confirmed')`.
     *
     * @param array<string, mixed> $filters
     * @return array{items: list<array<string, mixed>>, next_cursor: string, blocked?: array{deposit_id: string, reason: string}}
     */
    public function listPaymentChannelDeposits(array $filters = []): array
    {
        $allowed = [
            'limit'              => true,
            'cursor'             => true,
            'project_id'         => true,
            'payment_channel_id' => true,
            'confirmed_from'     => true,
        ];
        self::assertClosedFilterKeys($filters, $allowed, 'GET /v1/payment-channel-deposits');

        $query = [];
        if (isset($filters['limit'])) {
            $query['limit'] = self::validateLimit($filters['limit']);
        }
        $cursor = null;
        if (isset($filters['cursor'])) {
            $cursor = self::validateCursor($filters['cursor']);
            $query['cursor'] = $cursor;
        }
        if (isset($filters['project_id'])) {
            if (!is_string($filters['project_id'])) {
                throw new InvalidArgumentException('project_id must be a string.');
            }
            $query['project_id'] = PaymosCatalog::validateProjectId($filters['project_id']);
        }
        if (isset($filters['payment_channel_id'])) {
            if (!is_string($filters['payment_channel_id'])) {
                throw new InvalidArgumentException('payment_channel_id must be a string.');
            }
            $query['payment_channel_id'] = PaymosCatalog::validatePaymentChannelId($filters['payment_channel_id']);
        }

        $confirmedFrom = null;
        if (array_key_exists('confirmed_from', $filters) && $filters['confirmed_from'] !== null) {
            if (
                !is_int($filters['confirmed_from'])
                || $filters['confirmed_from'] < 0
                || $filters['confirmed_from'] > PaymosCatalog::MAX_CREATED_AT_TIMESTAMP
            ) {
                throw new InvalidArgumentException(
                    'confirmed_from must be a valid integer Unix timestamp (0..253402300799).'
                );
            }
            $confirmedFrom = $filters['confirmed_from'];
        }

        // Bind/re-send confirmed_from across cursor pages
        if ($cursor !== null && isset($this->depositCursorConfirmedFrom[$cursor])) {
            $bound = $this->depositCursorConfirmedFrom[$cursor];
            if ($confirmedFrom !== null && $confirmedFrom !== $bound) {
                throw new InvalidArgumentException(
                    'confirmed_from does not match the value bound to this payment-channel-deposits cursor.'
                );
            }
            $confirmedFrom = $bound;
        }
        if ($confirmedFrom !== null) {
            $query['confirmed_from'] = $confirmedFrom;
        }

        $raw = $this->requestJson('GET', '/v1/payment-channel-deposits', $query, null, 'payment');

        if (!isset($raw['items']) || !is_array($raw['items']) || !array_is_list($raw['items'])) {
            throw new PaymosStateException('GET /v1/payment-channel-deposits response missing items array.');
        }

        // next_cursor MUST be a non-null non-empty string on every page of the watermark feed;
        // quiet or blocked feeds intentionally repeat the same cursor (NOT a cycle error).
        if (!array_key_exists('next_cursor', $raw) || !is_string($raw['next_cursor']) || trim($raw['next_cursor']) === '') {
            throw new PaymosStateException('GET /v1/payment-channel-deposits requires a non-null non-empty next_cursor string.');
        }
        try {
            $nextCursor = self::validateCursor($raw['next_cursor']);
        } catch (InvalidArgumentException $e) {
            throw new PaymosStateException('GET /v1/payment-channel-deposits returned an invalid next_cursor.', 0, $e);
        }
        if ($confirmedFrom !== null) {
            if (
                !isset($this->depositCursorConfirmedFrom[$nextCursor])
                && count($this->depositCursorConfirmedFrom) >= self::MAX_DEPOSIT_CURSOR_BINDINGS
            ) {
                $oldestCursor = array_key_first($this->depositCursorConfirmedFrom);
                if ($oldestCursor !== null) {
                    unset($this->depositCursorConfirmedFrom[$oldestCursor]);
                }
            }
            $this->depositCursorConfirmedFrom[$nextCursor] = $confirmedFrom;
        }

        $items = [];
        foreach ($raw['items'] as $entry) {
            if (!is_array($entry) || array_is_list($entry)) {
                throw new PaymosStateException('Payment channel deposit item must be an object.');
            }
            $items[] = self::normalizePaymentChannelDepositRecord($entry, $this->config->isSandbox());
        }

        $result = [
            'items'       => $items,
            'next_cursor' => $nextCursor,
        ];

        if (array_key_exists('blocked', $raw) && $raw['blocked'] !== null) {
            $blocked = $raw['blocked'];
            if (
                !is_array($blocked)
                || array_is_list($blocked)
                || !isset($blocked['deposit_id'], $blocked['reason'])
                || !is_string($blocked['deposit_id'])
                || trim($blocked['deposit_id']) === ''
                || !is_string($blocked['reason'])
                || trim($blocked['reason']) === ''
            ) {
                throw new PaymosStateException(
                    'GET /v1/payment-channel-deposits blocked descriptor must pair non-empty deposit_id and reason.'
                );
            }
            try {
                $blockedDepositId = PaymosCatalog::validatePaymentChannelDepositId($blocked['deposit_id']);
            } catch (InvalidArgumentException $e) {
                throw new PaymosStateException(
                    'GET /v1/payment-channel-deposits blocked.deposit_id is invalid.',
                    0,
                    $e,
                );
            }
            $result['blocked'] = [
                'deposit_id' => $blockedDepositId,
                'reason'     => PaymosRedactor::sanitizeForDisplay($blocked['reason']),
            ];
        }

        return $result;
    }

    /**
     * GET /v1/payment-channel-deposits/{id}
     *
     * @return array<string, mixed>
     */
    public function getPaymentChannelDeposit(string $depositId): array
    {
        $id = PaymosCatalog::validatePaymentChannelDepositId($depositId);
        $raw = $this->requestJson('GET', "/v1/payment-channel-deposits/{$id}", [], null, 'payment');

        return self::normalizePaymentChannelDepositRecord($raw, $this->config->isSandbox());
    }

    // -------------------------------------------------------------------------
    // Withdrawals (Payout rk_* key ONLY)
    // -------------------------------------------------------------------------

    /**
     * POST /v1/withdrawals — closed 5 fields (NO project_id, EVM/TRON/TON/SOL address & withdrawal compat).
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createWithdrawal(array $input): array
    {
        $payload = PaymosInvoiceReconciler::validateCreateWithdrawalInput($input);
        $raw = $this->requestJson('POST', '/v1/withdrawals', [], $payload, 'payout');

        return $this->normalizeWithdrawalRecord($raw);
    }

    /**
     * GET /v1/withdrawals/{id}
     *
     * @return array<string, mixed>
     */
    public function getWithdrawal(string $withdrawalId): array
    {
        $id = PaymosCatalog::validateWithdrawalId($withdrawalId);
        $raw = $this->requestJson('GET', "/v1/withdrawals/{$id}", [], null, 'payout');

        return $this->normalizeWithdrawalRecord($raw);
    }

    /**
     * GET /v1/withdrawals — closed 6 params (NO currency/network/project_id; external_order_id <= 200).
     *
     * @param array<string, mixed> $filters
     * @return array{items: list<array<string, mixed>>, next_cursor: ?string}
     */
    public function listWithdrawals(array $filters = []): array
    {
        $allowed = [
            'limit'             => true,
            'cursor'            => true,
            'status'            => true,
            'external_order_id' => true,
            'created_from'      => true,
            'created_to'        => true,
        ];
        self::assertClosedFilterKeys($filters, $allowed, 'GET /v1/withdrawals');

        $query = [];
        if (isset($filters['limit'])) {
            $query['limit'] = self::validateLimit($filters['limit']);
        }
        if (isset($filters['cursor'])) {
            $query['cursor'] = self::validateCursor($filters['cursor']);
        }
        if (isset($filters['status'])) {
            $query['status'] = self::validateUniqueStatuses($filters['status'], PaymosCatalog::WITHDRAWAL_STATUSES);
        }
        if (isset($filters['external_order_id'])) {
            $query['external_order_id'] = PaymosInvoiceReconciler::validateExternalOrderId(
                $filters['external_order_id'],
                PaymosInvoiceReconciler::MAX_EXT_ORDER_LONG_LENGTH,
                false,
            );
        }
        self::applyUnixRangeFilter($filters, $query);

        $raw = $this->requestJson('GET', '/v1/withdrawals', $query, null, 'payout');

        return $this->normalizePaginatedResponse($raw, fn(array $item): array => $this->normalizeWithdrawalRecord($item));
    }

    /**
     * POST /v1/withdrawals/{id}/cancel (required `reason`, 1..500 UTF-16 code units).
     *
     * @return array<string, mixed>
     */
    public function cancelWithdrawal(string $withdrawalId, string $reason): array
    {
        $id = PaymosCatalog::validateWithdrawalId($withdrawalId);
        $cleanReason = PaymosInvoiceReconciler::validateCancelReason($reason);

        $raw = $this->requestJson(
            'POST',
            "/v1/withdrawals/{$id}/cancel",
            [],
            ['reason' => $cleanReason],
            'payout',
        );

        return $this->normalizeWithdrawalRecord($raw);
    }

    // -------------------------------------------------------------------------
    // Refunds (Payment pk_* key ONLY per contract.json)
    // -------------------------------------------------------------------------

    /**
     * POST /v1/refunds (forbids amount/currency/network/destination_address/address/parts).
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createRefund(array $input): array
    {
        $payload = PaymosInvoiceReconciler::validateCreateRefundInput($input);
        $raw = $this->requestJson('POST', '/v1/refunds', [], $payload, 'payment');

        return $this->normalizeRefundRecord($raw);
    }

    /**
     * GET /v1/refunds/{id}
     *
     * @return array<string, mixed>
     */
    public function getRefund(string $refundId): array
    {
        $id = PaymosCatalog::validateWithdrawalId($refundId);
        $raw = $this->requestJson('GET', "/v1/refunds/{$id}", [], null, 'payment');

        return $this->normalizeRefundRecord($raw);
    }

    /**
     * GET /v1/refunds (strict RFC 3339 created_from < created_to).
     *
     * @param array<string, mixed> $filters
     * @return array{items: list<array<string, mixed>>, next_cursor: ?string}
     */
    public function listRefunds(array $filters = []): array
    {
        $allowed = [
            'limit'        => true,
            'cursor'       => true,
            'invoice_id'   => true,
            'status'       => true,
            'created_from' => true,
            'created_to'   => true,
        ];
        self::assertClosedFilterKeys($filters, $allowed, 'GET /v1/refunds');

        $query = [];
        if (isset($filters['limit'])) {
            $query['limit'] = self::validateLimit($filters['limit']);
        }
        if (isset($filters['cursor'])) {
            $query['cursor'] = self::validateCursor($filters['cursor']);
        }
        if (isset($filters['invoice_id'])) {
            if (!is_string($filters['invoice_id'])) {
                throw new InvalidArgumentException('invoice_id must be a string.');
            }
            $query['invoice_id'] = PaymosCatalog::validateInvoiceId($filters['invoice_id']);
        }
        if (isset($filters['status'])) {
            $query['status'] = self::validateUniqueStatuses($filters['status'], PaymosCatalog::WITHDRAWAL_STATUSES);
        }

        $fromTuple = null;
        $toTuple = null;
        if (array_key_exists('created_from', $filters) && $filters['created_from'] !== null) {
            [$rfcFrom, $fromSec, $fromNanos] = self::parseStrictRfc3339($filters['created_from'], 'created_from');
            $query['created_from'] = $rfcFrom;
            $fromTuple = [$fromSec, $fromNanos];
        }
        if (array_key_exists('created_to', $filters) && $filters['created_to'] !== null) {
            [$rfcTo, $toSec, $toNanos] = self::parseStrictRfc3339($filters['created_to'], 'created_to');
            $query['created_to'] = $rfcTo;
            $toTuple = [$toSec, $toNanos];
        }
        if ($fromTuple !== null && $toTuple !== null && ($fromTuple <=> $toTuple) >= 0) {
            throw new InvalidArgumentException('GET /v1/refunds created_from must be strictly earlier than created_to.');
        }

        $raw = $this->requestJson('GET', '/v1/refunds', $query, null, 'payment');

        return $this->normalizePaginatedResponse($raw, fn(array $item): array => $this->normalizeRefundRecord($item));
    }

    // -------------------------------------------------------------------------
    // Sandbox Simulators (sandbox keys ONLY)
    // -------------------------------------------------------------------------

    /**
     * POST /v1/sandbox/invoices/{id}/simulate-payment
     *
     * Accepts a stage slug (`paid`, `overpaid`, `underpay`, `cancel`) or `['stage' => ...]`.
     *
     * @param string|array<string, mixed> $stageOrBody
     * @return array<string, mixed>
     */
    public function simulateInvoicePayment(string $invoiceId, string|array $stageOrBody = 'paid'): array
    {
        $id = PaymosCatalog::validateInvoiceId($invoiceId);
        if (is_array($stageOrBody)) {
            self::assertClosedFilterKeys($stageOrBody, ['stage' => true], 'POST /v1/sandbox/invoices/{id}/simulate-payment');
            $stage = $stageOrBody['stage'] ?? 'paid';
        } else {
            $stage = $stageOrBody;
        }
        if (!is_string($stage) || !in_array($stage, ['paid', 'overpaid', 'underpay', 'cancel'], true)) {
            throw new InvalidArgumentException('Simulated invoice payment stage must be paid, overpaid, underpay, or cancel.');
        }

        $raw = $this->requestJson(
            'POST',
            "/v1/sandbox/invoices/{$id}/simulate-payment",
            [],
            ['stage' => $stage],
            'payment',
        );

        return $this->normalizeInvoiceRecord($raw);
    }

    /**
     * POST /v1/sandbox/withdrawals/{id}/simulate-completion (takes NO request body).
     *
     * @return array<string, mixed>
     */
    public function simulateWithdrawalCompletion(string $withdrawalId): array
    {
        $id = PaymosCatalog::validateWithdrawalId($withdrawalId);

        $raw = $this->requestJson(
            'POST',
            "/v1/sandbox/withdrawals/{$id}/simulate-completion",
            [],
            null,
            'payout',
        );

        return $this->normalizeWithdrawalRecord($raw);
    }

    /**
     * POST /v1/sandbox/refunds/{id}/simulate
     *
     * @return array<string, mixed>
     */
    public function simulateRefund(string $refundId, string $status = 'completed'): array
    {
        $id = PaymosCatalog::validateWithdrawalId($refundId);
        if (!in_array($status, ['completed', 'failed', 'cancelled'], true)) {
            throw new InvalidArgumentException('Simulated refund status must be completed, failed, or cancelled.');
        }

        $raw = $this->requestJson(
            'POST',
            "/v1/sandbox/refunds/{$id}/simulate",
            [],
            ['status' => $status],
            'payment',
        );

        return $this->normalizeRefundRecord($raw);
    }

    /**
     * SDK-parity alias for simulateRefund().
     *
     * @return array<string, mixed>
     */
    public function simulateSandboxRefund(string $refundId, string $status = 'completed'): array
    {
        return $this->simulateRefund($refundId, $status);
    }

    /**
     * POST /v1/sandbox/payment-channels/{id}/simulate-deposit
     *
     * @param array<string, mixed> $body
     * @return array<string, mixed>
     */
    public function simulatePaymentChannelDeposit(string $channelId, array $body): array
    {
        $id = PaymosCatalog::validatePaymentChannelId($channelId);
        $allowed = [
            'amount'   => true,
            'currency' => true,
            'network'  => true,
            'stage'    => true,
        ];
        self::assertClosedFilterKeys($body, $allowed, 'POST /v1/sandbox/payment-channels/{id}/simulate-deposit');

        $currency = $body['currency'] ?? null;
        if (!PaymosCatalog::isCryptoCurrency($currency)) {
            throw new InvalidArgumentException('Simulated deposit currency must be a supported Paymos crypto asset.');
        }

        $network = $body['network'] ?? null;
        if ($network !== 'TON_TESTNET' && !PaymosCatalog::isPaymentChannelNetwork($network)) {
            throw new InvalidArgumentException('Simulated deposit network must be a supported payment channel network or TON_TESTNET.');
        }
        if (!PaymosCatalog::isAssetCompatibleWithNetwork($currency, $network, true, true)) {
            throw new InvalidArgumentException("Currency {$currency} is not supported on payment channel network {$network}.");
        }

        $rawAmount = $body['amount'] ?? null;
        if (!is_string($rawAmount)) {
            throw new InvalidArgumentException('Simulated deposit amount must be a positive canonical decimal string.');
        }
        $amount = PaymosCatalog::validateAmountForCurrency($rawAmount, $currency);

        $payload = [
            'amount'   => $amount,
            'currency' => $currency,
            'network'  => $network,
        ];

        if (array_key_exists('stage', $body) && $body['stage'] !== null) {
            if (!PaymosCatalog::isPaymentChannelDepositStatus($body['stage'])) {
                throw new InvalidArgumentException('Simulated deposit stage must be confirming, reorged, or confirmed.');
            }
            $payload['stage'] = $body['stage'];
        }

        $raw = $this->requestJson(
            'POST',
            "/v1/sandbox/payment-channels/{$id}/simulate-deposit",
            [],
            $payload,
            'payment',
        );

        return self::normalizePaymentChannelDepositRecord($raw, true);
    }

    // -------------------------------------------------------------------------
    // Public Canonical Response Normalizers (reused by tests & Fusio Actions)
    // -------------------------------------------------------------------------

    /**
     * Strictly normalize & validate a Payment Channel record:
     * - Rejects invalid top-level `status` AND invalid `networks[].status`
     * - While `"provisioning"` (top-level OR inherited on network), rejects ANY populated
     *   top-level, network-level, OR token-level `address` / `minimum_deposit`
     * - Validates 11 payment-channel networks (plus sandbox TON_TESTNET), coupled `(network, chain_id)`,
     *   and asset-network compatibility
     *
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     * @throws PaymosStateException
     */
    public static function normalizePaymentChannelRecord(array $raw, ?bool $expectedIsTest = null): array
    {
        PaymosInvoiceReconciler::assertNoNumericFinancialFields($raw);

        $status = $raw['status'] ?? null;
        if (!PaymosCatalog::isPaymentChannelStatus($status)) {
            throw new PaymosStateException('Payment channel status must be active, blocked, or provisioning.');
        }

        if (!array_key_exists('is_test', $raw) || !is_bool($raw['is_test'])) {
            throw new PaymosStateException('Payment channel requires strict boolean is_test.');
        }
        $isTest = $raw['is_test'];
        if ($expectedIsTest !== null && $isTest !== $expectedIsTest) {
            throw new PaymosStateException('Payment channel is_test mismatches client environment.');
        }

        $isTopProvisioning = ($status === 'provisioning');
        if ($isTopProvisioning) {
            if (array_key_exists('address', $raw) && $raw['address'] !== null && $raw['address'] !== '') {
                throw new PaymosStateException('Provisioning payment channel must not populate top-level address.');
            }
            if (array_key_exists('minimum_deposit', $raw) && $raw['minimum_deposit'] !== null && $raw['minimum_deposit'] !== '') {
                throw new PaymosStateException('Provisioning payment channel must not populate top-level minimum_deposit.');
            }
        }

        $out = $raw;
        if (array_key_exists('networks', $raw) && $raw['networks'] !== null) {
            if (!is_array($raw['networks']) || !array_is_list($raw['networks'])) {
                throw new PaymosStateException('Payment channel networks must be a list.');
            }
            $normalizedNetworks = [];
            foreach ($raw['networks'] as $idx => $net) {
                if (!is_array($net) || array_is_list($net)) {
                    throw new PaymosStateException("Payment channel networks[{$idx}] must be an object.");
                }
                $netName = $net['network'] ?? null;
                if ($netName === 'TON_TESTNET') {
                    if (!$isTest) {
                        throw new PaymosStateException('TON_TESTNET is rejected on live payment channels.');
                    }
                } elseif (!PaymosCatalog::isPaymentChannelNetwork($netName)) {
                    throw new PaymosStateException("Payment channel networks[{$idx}].network is unsupported.");
                }

                if (array_key_exists('chain_id', $net) && $net['chain_id'] !== null) {
                    if (!PaymosCatalog::isValidCoupledNetworkChainId($netName, $net['chain_id'], $isTest)) {
                        throw new PaymosStateException(
                            "Payment channel networks[{$idx}].chain_id must be a strict integer matching network and environment."
                        );
                    }
                }

                $netStatus = array_key_exists('status', $net) && $net['status'] !== null
                    ? $net['status']
                    : $status;
                if (!PaymosCatalog::isPaymentChannelStatus($netStatus)) {
                    throw new PaymosStateException("Payment channel networks[{$idx}].status is invalid.");
                }

                $effectiveProvisioning = ($isTopProvisioning || $netStatus === 'provisioning');
                if ($effectiveProvisioning) {
                    if (array_key_exists('address', $net) && $net['address'] !== null && $net['address'] !== '') {
                        throw new PaymosStateException(
                            "Provisioning payment channel network {$netName} must not populate address."
                        );
                    }
                    if (array_key_exists('minimum_deposit', $net) && $net['minimum_deposit'] !== null && $net['minimum_deposit'] !== '') {
                        throw new PaymosStateException(
                            "Provisioning payment channel network {$netName} must not populate minimum_deposit."
                        );
                    }
                }

                if (array_key_exists('tokens', $net) && $net['tokens'] !== null) {
                    if (!is_array($net['tokens']) || !array_is_list($net['tokens'])) {
                        throw new PaymosStateException("Payment channel networks[{$idx}].tokens must be a list.");
                    }
                    foreach ($net['tokens'] as $tIdx => $tok) {
                        if (is_string($tok)) {
                            if (!PaymosCatalog::isAssetCompatibleWithNetwork($tok, $netName, true, $isTest)) {
                                throw new PaymosStateException(
                                    "Token {$tok} is not compatible with payment channel network {$netName}."
                                );
                            }
                        } elseif (is_array($tok) && !array_is_list($tok)) {
                            $sym = $tok['symbol'] ?? ($tok['currency'] ?? null);
                            if (!PaymosCatalog::isAssetCompatibleWithNetwork($sym, $netName, true, $isTest)) {
                                throw new PaymosStateException(
                                    "Token object at networks[{$idx}].tokens[{$tIdx}] has incompatible symbol for {$netName}."
                                );
                            }
                            if ($effectiveProvisioning) {
                                if (array_key_exists('address', $tok) && $tok['address'] !== null && $tok['address'] !== '') {
                                    throw new PaymosStateException(
                                        "Provisioning payment channel token {$sym} must not populate address."
                                    );
                                }
                                if (array_key_exists('minimum_deposit', $tok) && $tok['minimum_deposit'] !== null && $tok['minimum_deposit'] !== '') {
                                    throw new PaymosStateException(
                                        "Provisioning payment channel token {$sym} must not populate minimum_deposit."
                                    );
                                }
                            }
                        } else {
                            throw new PaymosStateException("Invalid token entry in networks[{$idx}].tokens[{$tIdx}].");
                        }
                    }
                }

                $netCopy = $net;
                $netCopy['status'] = $netStatus;
                $normalizedNetworks[] = $netCopy;
            }
            $out['networks'] = $normalizedNetworks;
        }

        return $out;
    }

    /**
     * Strictly normalize & validate a Payment Channel Deposit record:
     * - Requires strict bool `is_test`
     * - Requires strict bool `is_final` matching `($status === 'confirmed')`
     * - Strict integer coupled `(network, chain_id)` + asset-network compatibility
     * - Decimal-string financial fields
     *
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     * @throws PaymosStateException
     */
    public static function normalizePaymentChannelDepositRecord(array $raw, ?bool $expectedIsTest = null): array
    {
        PaymosInvoiceReconciler::assertNoNumericFinancialFields($raw);

        if (!array_key_exists('is_test', $raw) || !is_bool($raw['is_test'])) {
            throw new PaymosStateException('Payment channel deposit requires strict boolean is_test.');
        }
        $isTest = $raw['is_test'];
        if ($expectedIsTest !== null && $isTest !== $expectedIsTest) {
            throw new PaymosStateException('Payment channel deposit is_test mismatches client environment.');
        }

        $status = $raw['status'] ?? null;
        if (!PaymosCatalog::isPaymentChannelDepositStatus($status)) {
            throw new PaymosStateException('Payment channel deposit status must be confirming, reorged, or confirmed.');
        }

        $expectedIsFinal = ($status === 'confirmed');
        if (!array_key_exists('is_final', $raw) || !is_bool($raw['is_final']) || $raw['is_final'] !== $expectedIsFinal) {
            throw new PaymosStateException(
                'Payment channel deposit requires strict boolean is_final matching status (true only when confirmed).'
            );
        }

        $network = $raw['network'] ?? null;
        if ($network === 'TON_TESTNET') {
            if (!$isTest) {
                throw new PaymosStateException('TON_TESTNET is rejected on live deposits.');
            }
        } elseif (!PaymosCatalog::isPaymentChannelNetwork($network)) {
            throw new PaymosStateException('Payment channel deposit network is not supported.');
        }

        if (array_key_exists('chain_id', $raw) && $raw['chain_id'] !== null) {
            if (!PaymosCatalog::isValidCoupledNetworkChainId($network, $raw['chain_id'], $isTest)) {
                throw new PaymosStateException('Payment channel deposit chain_id must be a strict integer matching network and environment.');
            }
        }

        $currency = $raw['currency'] ?? null;
        if (!PaymosCatalog::isAssetCompatibleWithNetwork($currency, $network, true, $isTest)) {
            throw new PaymosStateException('Payment channel deposit currency is incompatible with network.');
        }

        return $raw;
    }

    // -------------------------------------------------------------------------
    // Internal HTTP Execution, Retries, and Normalizers
    // -------------------------------------------------------------------------

    /**
     * @param array<string, mixed> $query
     * @param array<string, mixed>|null $jsonBody
     * @param 'unsigned'|'payment'|'payout' $role
     * @return array<mixed>
     */
    private function requestJson(
        string $method,
        string $path,
        array $query,
        ?array $jsonBody,
        string $role,
        bool $expectList = false
    ): array {
        $upperMethod = strtoupper($method);
        $routeMeta = PaymosSigner::validateRoute($upperMethod, $path);
        if ($routeMeta['role'] !== $role) {
            throw new InvalidArgumentException("Route {$path} requires role '{$routeMeta['role']}', not '{$role}'.");
        }
        if ($routeMeta['sandbox_only'] && !$this->config->isSandbox()) {
            throw new InvalidArgumentException('Sandbox simulator routes require sandbox (pk_test_*/rk_test_*) credentials.');
        }

        $canonicalQuery = PaymosSigner::buildCanonicalQuery($query);
        $bodyString = '';
        if ($jsonBody !== null) {
            try {
                $bodyString = json_encode($jsonBody, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
            } catch (JsonException $e) {
                throw new InvalidArgumentException('Failed to encode JSON request payload.', 0, $e);
            }
        }

        $url = $this->config->baseUrl . $path . $canonicalQuery;
        $maxAttempts = 1 + $this->config->maxRetries;
        $isIdempotentRead = in_array($upperMethod, ['GET', 'HEAD', 'OPTIONS'], true);

        for ($attempt = 1; $attempt <= $maxAttempts; $attempt++) {
            $headers = [
                'Accept'     => 'application/json, application/problem+json',
                'User-Agent' => $this->config->userAgent,
            ];
            if ($bodyString !== '') {
                $headers['Content-Type'] = 'application/json; charset=utf-8';
            }

            if ($role !== 'unsigned') {
                $creds = $this->config->credentialsForRole($role);
                $ts = $this->clock !== null ? ($this->clock)() : time();
                $signed = PaymosSigner::signRequest(
                    apiKey: $creds['api_key'],
                    apiSecret: $creds['api_secret'],
                    method: $upperMethod,
                    path: $path,
                    canonicalQuery: $canonicalQuery,
                    body: $bodyString,
                    timestamp: $ts,
                    enforceRoutePolicy: true,
                );
                $headers[PaymosCatalog::AUTHORIZATION_HEADER] = $signed['authorization'];
                $headers[PaymosCatalog::REQUEST_TIMESTAMP_HEADER] = $signed['timestamp'];
            }

            try {
                $response = $this->transport->send(
                    method: $upperMethod,
                    url: $url,
                    headers: $headers,
                    body: $bodyString,
                    timeoutSeconds: $this->config->timeoutSeconds,
                    allowLoopbackHttp: $this->config->allowLoopbackHttp,
                );
            } catch (PaymosException $e) {
                if ($isIdempotentRead && $attempt < $maxAttempts) {
                    $this->sleepMs($this->computeBackoffMs($attempt, null));
                    continue;
                }
                throw $e;
            }

            $status = $response->statusCode;
            if ($status >= 300 && $status < 400) {
                throw new PaymosRedirectException($status);
            }

            if ($status >= 200 && $status < 300) {
                return $this->decodeSuccessJson($response, $expectList);
            }

            $retryAfter = self::parseRetryAfterSeconds($response->header('retry-after'));
            $canRetry = ($status === 429 && in_array($upperMethod, ['GET', 'HEAD', 'OPTIONS', 'POST'], true))
                || ($status >= 500 && $status <= 599 && $isIdempotentRead);

            if ($canRetry && $attempt < $maxAttempts) {
                $this->sleepMs($this->computeBackoffMs($attempt, $retryAfter));
                continue;
            }

            $problem = PaymosProblemDetails::fromUpstreamResponse(
                $status,
                $response->body,
                $this->config->secretValues(),
            );
            throw new PaymosApiException(
                statusCode: $status,
                problem: $problem,
                requestId: $response->header('x-request-id'),
                retryAfterSeconds: $retryAfter,
                retryable: $canRetry,
            );
        }

        throw new PaymosException('Paymos API request failed after exhausting retries.');
    }

    /**
     * @return array<mixed>
     */
    private function decodeSuccessJson(HttpResponse $response, bool $expectList): array
    {
        $raw = $response->body;
        if (preg_match('//u', $raw) !== 1 || PaymosRedactor::containsRawLoneJsonSurrogate($raw)) {
            throw new PaymosStateException('Paymos API returned non-UTF-8 or lone-surrogate JSON.');
        }

        try {
            PaymosJsonGuard::assertNoDuplicateKeys($raw, 32);
        } catch (InvalidArgumentException $e) {
            throw new PaymosStateException('Paymos API returned malformed or duplicate-key JSON body.', 0, $e);
        }

        try {
            $decoded = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new PaymosStateException('Paymos API returned malformed JSON body.', 0, $e);
        }

        if (!is_array($decoded)) {
            throw new PaymosStateException('Paymos API returned unexpected non-container JSON root.');
        }
        if ($expectList && !array_is_list($decoded)) {
            throw new PaymosStateException('Expected top-level JSON array from Paymos API endpoint.');
        }
        if (!$expectList && array_is_list($decoded) && $decoded !== []) {
            throw new PaymosStateException('Expected top-level JSON object from Paymos API endpoint.');
        }

        return $decoded;
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function normalizeInvoiceRecord(array $raw): array
    {
        $normalized = PaymosInvoiceReconciler::sanitizeInvoiceState($raw);
        if ($normalized['is_test'] !== $this->config->isSandbox()) {
            throw new PaymosPartitionConflictException(
                (string) $normalized['invoice_id'],
                $this->config->isSandbox(),
                (bool) $normalized['is_test'],
            );
        }

        return $normalized;
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function normalizeWithdrawalRecord(array $raw): array
    {
        PaymosInvoiceReconciler::assertNoNumericFinancialFields($raw);
        if (!array_key_exists('is_test', $raw) || !is_bool($raw['is_test'])) {
            throw new PaymosStateException('Withdrawal response requires strict boolean is_test.');
        }
        $isTest = $raw['is_test'];
        if ($isTest !== $this->config->isSandbox()) {
            throw new PaymosStateException('Withdrawal response is_test mismatches client environment.');
        }
        if (isset($raw['status']) && !PaymosCatalog::isWithdrawalStatus($raw['status'])) {
            throw new PaymosStateException('Withdrawal response contains invalid status.');
        }
        $network = $raw['network'] ?? null;
        if ($network !== null) {
            if ($network === 'TON_TESTNET') {
                if (!$isTest) {
                    throw new PaymosStateException('TON_TESTNET is rejected on live withdrawals.');
                }
            } elseif (!PaymosCatalog::isWithdrawalNetwork($network)) {
                throw new PaymosStateException('Withdrawal response network is unsupported.');
            }
        }
        if ($network !== null && isset($raw['currency'])) {
            if (!PaymosCatalog::isAssetCompatibleWithNetwork($raw['currency'], $network, true, $isTest)) {
                throw new PaymosStateException('Withdrawal response currency is incompatible with network.');
            }
        }
        if (array_key_exists('chain_id', $raw) && $raw['chain_id'] !== null) {
            if ($network !== null) {
                if (!PaymosCatalog::isValidCoupledNetworkChainId($network, $raw['chain_id'], $isTest)) {
                    throw new PaymosStateException('Withdrawal response chain_id mismatches network or environment.');
                }
            } elseif (!PaymosCatalog::isValidChainId($raw['chain_id'], $isTest)) {
                throw new PaymosStateException('Withdrawal response standalone chain_id is invalid for environment.');
            }
        }

        return $raw;
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function normalizeRefundRecord(array $raw): array
    {
        PaymosInvoiceReconciler::assertNoNumericFinancialFields($raw);
        if (!array_key_exists('is_test', $raw) || !is_bool($raw['is_test'])) {
            throw new PaymosStateException('Refund response requires strict boolean is_test.');
        }
        $isTest = $raw['is_test'];
        if ($isTest !== $this->config->isSandbox()) {
            throw new PaymosStateException('Refund response is_test mismatches client environment.');
        }
        if (isset($raw['mode']) && !PaymosCatalog::isRefundMode($raw['mode'])) {
            throw new PaymosStateException('Refund response has invalid mode.');
        }
        if (isset($raw['status']) && !PaymosCatalog::isWithdrawalStatus($raw['status'])) {
            throw new PaymosStateException('Refund response has invalid status.');
        }
        $network = $raw['network'] ?? null;
        if ($network !== null) {
            if ($network === 'TON_TESTNET') {
                if (!$isTest) {
                    throw new PaymosStateException('TON_TESTNET is rejected on live refunds.');
                }
            } elseif (!PaymosCatalog::isWithdrawalNetwork($network)) {
                throw new PaymosStateException('Refund response network is unsupported.');
            }
        }
        if ($network !== null && isset($raw['currency'])) {
            if (!PaymosCatalog::isAssetCompatibleWithNetwork($raw['currency'], $network, true, $isTest)) {
                throw new PaymosStateException('Refund response currency is incompatible with network.');
            }
        }
        if (array_key_exists('chain_id', $raw) && $raw['chain_id'] !== null) {
            if ($network !== null) {
                if (!PaymosCatalog::isValidCoupledNetworkChainId($network, $raw['chain_id'], $isTest)) {
                    throw new PaymosStateException('Refund response chain_id mismatches network or environment.');
                }
            } elseif (!PaymosCatalog::isValidChainId($raw['chain_id'], $isTest)) {
                throw new PaymosStateException('Refund response standalone chain_id is invalid for environment.');
            }
        }

        return $raw;
    }

    /**
     * @param array<string, mixed> $raw
     * @param callable(array<string, mixed>): array<string, mixed> $itemNormalizer
     * @return array{items: list<array<string, mixed>>, next_cursor: ?string}
     */
    private function normalizePaginatedResponse(array $raw, callable $itemNormalizer): array
    {
        if (!isset($raw['items']) || !is_array($raw['items']) || !array_is_list($raw['items'])) {
            throw new PaymosStateException('Paginated response missing items array.');
        }
        $nextCursor = $raw['next_cursor'] ?? null;
        if ($nextCursor !== null) {
            if (!is_string($nextCursor) || trim($nextCursor) === '') {
                throw new PaymosStateException('Paginated next_cursor must be a non-empty string or null.');
            }
            try {
                $nextCursor = self::validateCursor($nextCursor);
            } catch (InvalidArgumentException $e) {
                throw new PaymosStateException('Paginated next_cursor is invalid.', 0, $e);
            }
        }

        $items = [];
        foreach ($raw['items'] as $entry) {
            if (!is_array($entry) || array_is_list($entry)) {
                throw new PaymosStateException('Paginated list item must be an object.');
            }
            $items[] = $itemNormalizer($entry);
        }

        return [
            'items'       => $items,
            'next_cursor' => $nextCursor,
        ];
    }

    /**
     * @param array<string, mixed> $filters
     * @param array<string, true> $allowed
     */
    private static function assertClosedFilterKeys(array $filters, array $allowed, string $endpoint): void
    {
        foreach ($filters as $key => $_) {
            if (!is_string($key) || !isset($allowed[$key])) {
                throw new InvalidArgumentException("Disallowed query filter '{$key}' for {$endpoint}.");
            }
        }
    }

    private static function validateLimit(mixed $limit): int
    {
        if (!is_int($limit) || $limit < 1 || $limit > 100) {
            throw new InvalidArgumentException('limit must be a strict integer between 1 and 100.');
        }

        return $limit;
    }

    private static function validateCursor(mixed $cursor): string
    {
        if (
            !is_string($cursor)
            || trim($cursor) === ''
            || strlen($cursor) > 512
            || PaymosRedactor::containsControlChar($cursor)
            || PaymosRedactor::containsAnchoredSecretPrefix($cursor)
            || PaymosRedactor::redactSecrets($cursor) !== $cursor
        ) {
            throw new InvalidArgumentException('cursor must be a valid non-empty token without controls or credentials.');
        }

        return $cursor;
    }

    /**
     * Validate single or list of statuses, rejecting duplicates and unknown values.
     *
     * @param list<string> $allowedStatuses
     * @return list<string>
     */
    private static function validateUniqueStatuses(mixed $rawStatuses, array $allowedStatuses): array
    {
        $list = is_string($rawStatuses) ? [$rawStatuses] : $rawStatuses;
        if (!is_array($list) || !array_is_list($list) || $list === []) {
            throw new InvalidArgumentException('status filter must be a non-empty string or list of unique statuses.');
        }

        $seen = [];
        $out = [];
        foreach ($list as $s) {
            if (!is_string($s) || !in_array($s, $allowedStatuses, true)) {
                throw new InvalidArgumentException('Invalid status filter value.');
            }
            if (isset($seen[$s])) {
                throw new InvalidArgumentException("Duplicate status filter value: {$s}.");
            }
            $seen[$s] = true;
            $out[] = $s;
        }

        return $out;
    }

    /**
     * Validate strict Unix timestamp range: `0 <= created_from < created_to <= 253_402_300_799`.
     *
     * @param array<string, mixed> $filters
     * @param array<string, mixed> $query
     */
    private static function applyUnixRangeFilter(array $filters, array &$query): void
    {
        $from = null;
        $to = null;
        if (array_key_exists('created_from', $filters) && $filters['created_from'] !== null) {
            if (!is_int($filters['created_from']) || $filters['created_from'] < 0 || $filters['created_from'] > PaymosCatalog::MAX_CREATED_AT_TIMESTAMP) {
                throw new InvalidArgumentException('created_from must be an integer Unix timestamp in 0..253402300799.');
            }
            $from = $filters['created_from'];
            $query['created_from'] = $from;
        }
        if (array_key_exists('created_to', $filters) && $filters['created_to'] !== null) {
            if (!is_int($filters['created_to']) || $filters['created_to'] < 0 || $filters['created_to'] > PaymosCatalog::MAX_CREATED_AT_TIMESTAMP) {
                throw new InvalidArgumentException('created_to must be an integer Unix timestamp in 0..253402300799.');
            }
            $to = $filters['created_to'];
            $query['created_to'] = $to;
        }
        if ($from !== null && $to !== null && $from >= $to) {
            throw new InvalidArgumentException('created_from must be strictly less than created_to.');
        }
    }

    /**
     * Validate strict RFC 3339 timestamp string (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|[+-]HH:MM)`),
     * enforcing strict Gregorian calendar validity (rejecting e.g. 2026-02-30) and nanosecond precision.
     *
     * @return array{0: string, 1: int, 2: int}
     */
    private static function parseStrictRfc3339(mixed $value, string $fieldName): array
    {
        if (
            !is_string($value)
            || preg_match(
                '/\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))\z/',
                $value,
                $m,
            ) !== 1
        ) {
            throw new InvalidArgumentException("{$fieldName} must be a strict RFC 3339 timestamp (e.g. 2026-01-01T00:00:00Z).");
        }

        $year = (int) $m[1];
        $month = (int) $m[2];
        $day = (int) $m[3];
        $hour = (int) $m[4];
        $minute = (int) $m[5];
        $second = (int) $m[6];
        $frac = $m[7];
        $tz = $m[8];

        if (!checkdate($month, $day, $year)) {
            throw new InvalidArgumentException("{$fieldName} is not a valid calendar date.");
        }
        if ($hour > 23 || $minute > 59 || $second > 59) {
            throw new InvalidArgumentException("{$fieldName} has out-of-range time components.");
        }
        if ($tz !== 'Z') {
            $tzHour = (int) $m[10];
            $tzMin = (int) $m[11];
            if ($tzHour > 23 || $tzMin > 59) {
                throw new InvalidArgumentException("{$fieldName} has out-of-range timezone offset.");
            }
        }

        $baseIso = sprintf('%04d-%02d-%02dT%02d:%02d:%02d%s', $year, $month, $day, $hour, $minute, $second, $tz);
        $dt = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i:sP', $baseIso);
        $errors = DateTimeImmutable::getLastErrors();
        if (
            $dt === false
            || (is_array($errors) && (($errors['warning_count'] ?? 0) > 0 || ($errors['error_count'] ?? 0) > 0))
        ) {
            throw new InvalidArgumentException("{$fieldName} is not a valid calendar RFC 3339 timestamp.");
        }

        $ts = $dt->getTimestamp();
        if ($ts < 0 || $ts > PaymosCatalog::MAX_CREATED_AT_TIMESTAMP) {
            throw new InvalidArgumentException("{$fieldName} timestamp is out of allowed bounds.");
        }

        $nanos = $frac !== '' ? (int) str_pad($frac, 9, '0', STR_PAD_RIGHT) : 0;

        return [$value, $ts, $nanos];
    }

    private static function parseRetryAfterSeconds(?string $header): ?int
    {
        if ($header === null || trim($header) === '') {
            return null;
        }
        $trimmed = trim($header);
        if (preg_match('/\A[0-9]{1,5}\z/', $trimmed) === 1) {
            return min(60, (int) $trimmed);
        }

        return null;
    }

    private function computeBackoffMs(int $attempt, ?int $retryAfterSeconds): int
    {
        if ($retryAfterSeconds !== null && $retryAfterSeconds > 0) {
            return $retryAfterSeconds * 1000;
        }

        return min(30000, $this->config->baseRetryDelayMs * (1 << ($attempt - 1)));
    }

    private function sleepMs(int $ms): void
    {
        if ($ms <= 0) {
            return;
        }
        if ($this->sleeper !== null) {
            ($this->sleeper)($ms);

            return;
        }
        usleep($ms * 1000);
    }
}
