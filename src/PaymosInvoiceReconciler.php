<?php

declare(strict_types=1);

namespace Paymos\Fusio;

use InvalidArgumentException;

/**
 * Pure Paymos domain validators, environment-partitioned key helper (`<live|test>:<invoice_id>`),
 * invoice state sanitizer, and monotonic 9-state reconciler.
 *
 * Enforces:
 * - 9 strict lowercase InvoiceStatus values (`cancelled` strictly from `awaiting_client` ONLY)
 * - Non-stale reorg rewinds (`confirming` / `underpaid_waiting` -> `awaiting_payment`)
 * - Stale & untimestamped rejection (including stale `updated_at < highWater`)
 * - Immutable `order` (non-terminal AND terminal -> blocks cross-domain `JPY -> USDT` replacement)
 * - Immutable `expires_at` and terminal financial fields (`order`, `amount`, `currency`, `payment`, `completed_at`)
 * - Incoming widget `order.external_id = "wgt_..."` allowed; outgoing POST /v1/invoices `external_order_id`
 *   forbids lowercase `^wgt_` ONLY while `WGT_*`, `order-wgt_*`, and `client_id` are valid
 * - `invoice.paid_late` requires strict `is_final === true`, `paid_late_at || occurred_at >= expires_at`,
 *   and ALWAYS validates `order` & `payment` even when `$existing !== null`
 * - Strict integer coupled `(network, chain_id)` + asset-network compatibility across ALL normalizers
 */
final class PaymosInvoiceReconciler
{
    public const MAX_ID_LENGTH = 128;
    public const MAX_CANCEL_REASON_LENGTH = 500;
    public const MAX_CLIENT_ID_LENGTH = 200;
    public const MAX_EXT_ORDER_LONG_LENGTH = 200;
    public const MAX_PRODUCT_TITLE_SCALARS = 200;
    public const MAX_PRODUCT_DESCRIPTION_SCALARS = 2000;
    public const MAX_PRODUCTS_COUNT = 50;
    public const MAX_INT32_QUANTITY = 2147483647;
    public const MAX_PAYMENT_TRANSFERS = 500;

    /** @var array<string, true> */
    private const ALLOWED_CREATE_INVOICE_FIELDS = [
        'project_id'           => true,
        'amount'               => true,
        'currency'             => true,
        'external_order_id'    => true,
        'network'              => true,
        'customer_fee_percent' => true,
        'client_id'            => true,
        'products'             => true,
    ];

    /** @var array<string, true> */
    private const ALLOWED_CREATE_WITHDRAWAL_FIELDS = [
        'destination_address' => true,
        'network'             => true,
        'currency'            => true,
        'amount'              => true,
        'external_order_id'   => true,
    ];

    /** @var array<string, true> */
    private const ALLOWED_CREATE_PAYMENT_CHANNEL_FIELDS = [
        'project_id'  => true,
        'external_id' => true,
    ];

    /** @var array<string, true> */
    private const ALLOWED_CREATE_REFUND_FIELDS = [
        'invoice_id'        => true,
        'mode'              => true,
        'external_order_id' => true,
    ];

    /** @var array<string, true> */
    private const FINANCIAL_AMOUNT_FIELD_NAMES = [
        'amount'          => true,
        'unit_amount'     => true,
        'expected'        => true,
        'paid'            => true,
        'remaining'       => true,
        'received'        => true,
        'exchange_rate'   => true,
        'minimum_deposit' => true,
        'gross'           => true,
        'net'             => true,
        'fee'             => true,
        'network_fee'     => true,
        'processing_fee'  => true,
        'balance'         => true,
        'available'       => true,
        'pending'         => true,
        'locked'          => true,
        'total'           => true,
        'price'           => true,
        'subtotal'        => true,
        'paid_amount'     => true,
        'overpayment'     => true,
        'underpayment'    => true,
        'refund_amount'   => true,
    ];

    /** @var array<string, string> */
    public const INVOICE_WEBHOOK_EVENT_TO_STATUS = [
        'invoice.awaiting_payment'  => 'awaiting_payment',
        'invoice.confirming'        => 'confirming',
        'invoice.underpaid_waiting' => 'underpaid_waiting',
        'invoice.paid'              => 'paid',
        'invoice.paid_over'         => 'paid_over',
        'invoice.underpaid'         => 'underpaid',
        'invoice.expired'           => 'expired',
        'invoice.cancelled'         => 'cancelled',
    ];

    public static function formatPartitionKey(bool $isTest, string $invoiceId): string
    {
        $cleanId = PaymosCatalog::validateInvoiceId($invoiceId);

        return ($isTest ? 'test' : 'live') . ':' . $cleanId;
    }

    /**
     * @return array{is_test: bool, environment: 'live'|'test', invoice_id: string}|null
     */
    public static function parsePartitionKey(string $rawKey): ?array
    {
        if (preg_match('/\A(live|test):(inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123})\z/', $rawKey, $m) !== 1) {
            return null;
        }
        if (PaymosRedactor::containsAnchoredSecretPrefix($m[2])) {
            return null;
        }
        $env = $m[1] === 'test' ? 'test' : 'live';

        return [
            'is_test'     => $env === 'test',
            'environment' => $env,
            'invoice_id'  => $m[2],
        ];
    }

    public static function isValidUnixSeconds(mixed $value): bool
    {
        return is_int($value) && $value >= 1 && $value <= PaymosCatalog::MAX_CREATED_AT_TIMESTAMP;
    }

    /**
     * Validate required external_order_id:
     * - Invoices: maxLen = 128, bans case-sensitive lowercase `^wgt_` ONLY (`WGT_*`, `WGT_.abc123`,
     *   `WGT_!abc123`, `order-wgt_123` VALID; `wgt_foo%20sk_live_SECRET99` BLOCKED!).
     * - Withdrawals/Refunds: maxLen = 200, NO `wgt_` ban.
     *
     * @throws InvalidArgumentException
     */
    public static function validateExternalOrderId(
        mixed $raw,
        int $maxLen = self::MAX_ID_LENGTH,
        bool $disallowLowercaseWidgetPrefix = true
    ): string {
        if (
            !is_string($raw)
            || $raw === ''
            || strlen($raw) > ($maxLen * 4)
            || PaymosRedactor::containsControlChar($raw)
            || mb_strlen($raw, 'UTF-8') > $maxLen
            || PaymosRedactor::containsAnchoredSecretPrefix($raw)
        ) {
            throw new InvalidArgumentException(
                "external_order_id must be a valid non-empty UTF-8 string (<= {$maxLen} chars) without controls or credentials."
            );
        }
        $trimmed = trim($raw);
        if ($trimmed === '' || mb_strlen($trimmed, 'UTF-8') > $maxLen) {
            throw new InvalidArgumentException(
                "external_order_id must be a valid non-empty UTF-8 string (<= {$maxLen} chars)."
            );
        }
        if ($disallowLowercaseWidgetPrefix && str_starts_with($trimmed, 'wgt_')) {
            throw new InvalidArgumentException(
                'external_order_id must not start with the reserved lowercase "wgt_" prefix.'
            );
        }
        if (PaymosRedactor::redactSecrets($trimmed) !== $trimmed) {
            throw new InvalidArgumentException('external_order_id must not contain credentials or secrets.');
        }

        return $trimmed;
    }

    /**
     * Validate optional invoice `client_id` (<= 200 Unicode scalars; NO `wgt_` ban!).
     *
     * @throws InvalidArgumentException
     */
    public static function validateClientId(mixed $raw): string
    {
        if (
            !is_string($raw)
            || $raw === ''
            || strlen($raw) > (self::MAX_CLIENT_ID_LENGTH * 4)
            || PaymosRedactor::containsControlChar($raw)
            || mb_strlen($raw, 'UTF-8') > self::MAX_CLIENT_ID_LENGTH
            || PaymosRedactor::containsAnchoredSecretPrefix($raw)
        ) {
            throw new InvalidArgumentException('client_id must be a valid non-empty UTF-8 string (<= 200 chars).');
        }
        $trimmed = trim($raw);
        if ($trimmed === '' || mb_strlen($trimmed, 'UTF-8') > self::MAX_CLIENT_ID_LENGTH) {
            throw new InvalidArgumentException('client_id must be a valid non-empty UTF-8 string (<= 200 chars).');
        }
        if (PaymosRedactor::redactSecrets($trimmed) !== $trimmed) {
            throw new InvalidArgumentException('client_id must not contain credentials or secrets.');
        }

        return $trimmed;
    }

    /**
     * Validate required Payment Channel `external_id` (1..128 Unicode scalars; NO `wgt_` ban).
     *
     * @throws InvalidArgumentException
     */
    public static function validateExternalId(mixed $raw, int $maxLen = self::MAX_ID_LENGTH): string
    {
        if (
            !is_string($raw)
            || $raw === ''
            || strlen($raw) > ($maxLen * 4)
            || PaymosRedactor::containsControlChar($raw)
            || mb_strlen($raw, 'UTF-8') > $maxLen
            || PaymosRedactor::containsAnchoredSecretPrefix($raw)
        ) {
            throw new InvalidArgumentException("external_id must be a valid non-empty UTF-8 string (<= {$maxLen} chars).");
        }
        $trimmed = trim($raw);
        if ($trimmed === '' || mb_strlen($trimmed, 'UTF-8') > $maxLen) {
            throw new InvalidArgumentException("external_id must be a valid non-empty UTF-8 string (<= {$maxLen} chars).");
        }
        if (PaymosRedactor::redactSecrets($trimmed) !== $trimmed) {
            throw new InvalidArgumentException('external_id must not contain credentials or secrets.');
        }

        return $trimmed;
    }

    /**
     * Validate required cancel `reason` (1..500 UTF-16 code units).
     *
     * @throws InvalidArgumentException
     */
    public static function validateCancelReason(mixed $raw): string
    {
        if (
            !is_string($raw)
            || $raw === ''
            || PaymosRedactor::containsControlChar($raw)
            || PaymosRedactor::containsAnchoredSecretPrefix($raw)
        ) {
            throw new InvalidArgumentException(
                'Cancel reason is required and must be a non-empty UTF-8 string (1..500 UTF-16 code units).'
            );
        }
        $trimmed = trim($raw);
        if ($trimmed === '') {
            throw new InvalidArgumentException('Cancel reason must not be empty or whitespace-only.');
        }
        $utf16Len = PaymosRedactor::utf16CodeUnitLength($trimmed);
        if ($utf16Len < 1 || $utf16Len > self::MAX_CANCEL_REASON_LENGTH) {
            throw new InvalidArgumentException(
                'Cancel reason must be between 1 and 500 UTF-16 code units.'
            );
        }
        if (PaymosRedactor::redactSecrets($trimmed) !== $trimmed) {
            throw new InvalidArgumentException('Cancel reason must not contain credentials or secrets.');
        }

        return $trimmed;
    }

    /**
     * Validate closed-schema POST /v1/invoices input.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     * @throws InvalidArgumentException
     */
    public static function validateCreateInvoiceInput(array $input, ?string $defaultProjectId = null): array
    {
        foreach ($input as $k => $_) {
            if (!is_string($k) || !isset(self::ALLOWED_CREATE_INVOICE_FIELDS[$k])) {
                throw new InvalidArgumentException("Unknown POST /v1/invoices field: {$k}.");
            }
        }

        $rawProjectId = $input['project_id'] ?? $defaultProjectId;
        if (!is_string($rawProjectId) || $rawProjectId === '') {
            throw new InvalidArgumentException('project_id is required for POST /v1/invoices.');
        }
        $projectId = PaymosCatalog::validateProjectId($rawProjectId);

        $currency = $input['currency'] ?? null;
        if (!PaymosCatalog::isSupportedCurrency($currency)) {
            throw new InvalidArgumentException(
                'currency must be one of the 45 supported ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.'
            );
        }

        $amount = $input['amount'] ?? null;
        if (!is_string($amount)) {
            throw new InvalidArgumentException('amount must be a canonical decimal string (never a numeric float).');
        }
        $cleanAmount = PaymosCatalog::validateAmountForCurrency($amount, $currency);

        if (!array_key_exists('external_order_id', $input) || $input['external_order_id'] === null) {
            throw new InvalidArgumentException('external_order_id is required for POST /v1/invoices.');
        }
        $externalOrderId = self::validateExternalOrderId(
            $input['external_order_id'],
            self::MAX_ID_LENGTH,
            true,
        );

        $payload = [
            'project_id'        => $projectId,
            'amount'            => $cleanAmount,
            'currency'          => $currency,
            'external_order_id' => $externalOrderId,
        ];

        if (array_key_exists('network', $input) && $input['network'] !== null) {
            if (PaymosCatalog::isFiatCurrency($currency)) {
                throw new InvalidArgumentException(
                    'network must be omitted when creating a fiat-denominated invoice.'
                );
            }
            $network = $input['network'];
            if (!PaymosCatalog::isDepositNetwork($network)) {
                throw new InvalidArgumentException('network must be one of the 13 supported Paymos deposit networks.');
            }
            if (!PaymosCatalog::isAssetCompatibleWithNetwork($currency, $network, false)) {
                throw new InvalidArgumentException("Currency {$currency} is not supported on deposit network {$network}.");
            }
            $payload['network'] = $network;
        }

        if (array_key_exists('customer_fee_percent', $input) && $input['customer_fee_percent'] !== null) {
            $feePct = $input['customer_fee_percent'];
            if (!is_int($feePct) || $feePct < 0 || $feePct > 100) {
                throw new InvalidArgumentException('customer_fee_percent must be a strict integer between 0 and 100.');
            }
            $payload['customer_fee_percent'] = $feePct;
        }

        if (array_key_exists('client_id', $input) && $input['client_id'] !== null) {
            $payload['client_id'] = self::validateClientId($input['client_id']);
        }

        if (array_key_exists('products', $input) && $input['products'] !== null) {
            $payload['products'] = self::validateProducts($input['products']);
        }

        return $payload;
    }

    /**
     * Validate invoice line items (`products`: 1..50 items, trimmed `title <= 200` scalars non-whitespace,
     * optional trimmed multiline `description <= 2000` scalars allowing `\n`/`\r\n`,
     * `unit_amount` allowing `"0"`/`"0.00"` up to 18dp / 20 int digits WITHOUT currency minor-unit cap,
     * `quantity` strict int `1..2_147_483_647`).
     *
     * @return list<array<string, mixed>>
     * @throws InvalidArgumentException
     */
    public static function validateProducts(mixed $rawProducts): array
    {
        if (!is_array($rawProducts) || !array_is_list($rawProducts)) {
            throw new InvalidArgumentException('products must be a JSON array of 1 to 50 line items.');
        }
        $count = count($rawProducts);
        if ($count < 1 || $count > self::MAX_PRODUCTS_COUNT) {
            throw new InvalidArgumentException('products must contain between 1 and 50 items.');
        }

        $allowedItemKeys = ['title' => true, 'description' => true, 'unit_amount' => true, 'quantity' => true];
        $normalized = [];

        foreach ($rawProducts as $idx => $item) {
            if (!is_array($item) || array_is_list($item)) {
                throw new InvalidArgumentException("products[{$idx}] must be an object.");
            }
            foreach ($item as $k => $_) {
                if (!is_string($k) || !isset($allowedItemKeys[$k])) {
                    throw new InvalidArgumentException("Unknown product field '{$k}' in products[{$idx}].");
                }
            }

            $rawTitle = $item['title'] ?? null;
            if (!is_string($rawTitle) || PaymosRedactor::containsControlChar($rawTitle)) {
                throw new InvalidArgumentException("products[{$idx}].title must be a valid single-line UTF-8 string.");
            }
            $title = trim($rawTitle);
            if ($title === '' || PaymosRedactor::utf8Length($title) > self::MAX_PRODUCT_TITLE_SCALARS) {
                throw new InvalidArgumentException(
                    "products[{$idx}].title must be non-empty and <= 200 Unicode scalar values."
                );
            }
            if (PaymosRedactor::containsAnchoredSecretPrefix($title) || PaymosRedactor::redactSecrets($title) !== $title) {
                throw new InvalidArgumentException("products[{$idx}].title must not contain credentials or secrets.");
            }

            $rawUnitAmount = $item['unit_amount'] ?? null;
            if (!PaymosCatalog::isValidNonNegativeDecimal($rawUnitAmount)) {
                throw new InvalidArgumentException(
                    "products[{$idx}].unit_amount must be a canonical non-negative decimal string (up to 20 integer digits and 18 decimal places)."
                );
            }

            $qty = $item['quantity'] ?? null;
            if (!is_int($qty) || $qty < 1 || $qty > self::MAX_INT32_QUANTITY) {
                throw new InvalidArgumentException(
                    "products[{$idx}].quantity must be a strict integer between 1 and 2147483647."
                );
            }

            $entry = [
                'title'       => $title,
                'unit_amount' => $rawUnitAmount,
                'quantity'    => $qty,
            ];

            if (array_key_exists('description', $item) && $item['description'] !== null) {
                $rawDesc = $item['description'];
                if (!is_string($rawDesc) || PaymosRedactor::containsDisallowedMultilineControlChar($rawDesc)) {
                    throw new InvalidArgumentException(
                        "products[{$idx}].description contains disallowed control characters."
                    );
                }
                $desc = trim($rawDesc);
                if ($desc !== '') {
                    if (PaymosRedactor::utf8Length($desc) > self::MAX_PRODUCT_DESCRIPTION_SCALARS) {
                        throw new InvalidArgumentException(
                            "products[{$idx}].description must be <= 2000 Unicode scalar values."
                        );
                    }
                    // Check line-by-line or redacted content for secrets while preserving legitimate \n/\r\n
                    if (PaymosRedactor::containsAnchoredSecretPrefix($desc)) {
                        throw new InvalidArgumentException(
                            "products[{$idx}].description must not contain credentials or secrets."
                        );
                    }
                    $descFlat = str_replace(["\r\n", "\r", "\n"], ' ', $desc);
                    if (PaymosRedactor::redactSecrets($descFlat) !== $descFlat) {
                        throw new InvalidArgumentException(
                            "products[{$idx}].description must not contain credentials or secrets."
                        );
                    }
                    $entry['description'] = $desc;
                }
            }

            $normalized[] = $entry;
        }

        return $normalized;
    }

    /**
     * Validate closed 5-field POST /v1/withdrawals payload (NO project_id!).
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     * @throws InvalidArgumentException
     */
    public static function validateCreateWithdrawalInput(array $input): array
    {
        foreach ($input as $k => $_) {
            if (!is_string($k) || !isset(self::ALLOWED_CREATE_WITHDRAWAL_FIELDS[$k])) {
                throw new InvalidArgumentException("Unknown or disallowed POST /v1/withdrawals field: {$k}.");
            }
        }

        $network = $input['network'] ?? null;
        if (!PaymosCatalog::isWithdrawalNetwork($network)) {
            throw new InvalidArgumentException('network must be one of the 11 supported Paymos withdrawal networks.');
        }

        $currency = $input['currency'] ?? null;
        if (!PaymosCatalog::isCryptoCurrency($currency)) {
            throw new InvalidArgumentException('Withdrawal currency must be a supported Paymos crypto asset.');
        }
        if (!PaymosCatalog::isAssetCompatibleWithNetwork($currency, $network, true)) {
            throw new InvalidArgumentException("Currency {$currency} is not supported for withdrawal on {$network}.");
        }

        $amount = $input['amount'] ?? null;
        if (!is_string($amount)) {
            throw new InvalidArgumentException('amount must be a canonical decimal string.');
        }
        $cleanAmount = PaymosCatalog::validateAmountForCurrency($amount, $currency);

        $address = $input['destination_address'] ?? null;
        if (!is_string($address)) {
            throw new InvalidArgumentException('destination_address is required.');
        }
        $cleanAddress = PaymosCatalog::validateDestinationAddress($address, $network);

        $payload = [
            'destination_address' => $cleanAddress,
            'network'             => $network,
            'currency'            => $currency,
            'amount'              => $cleanAmount,
        ];

        if (array_key_exists('external_order_id', $input) && $input['external_order_id'] !== null) {
            $payload['external_order_id'] = self::validateExternalOrderId(
                $input['external_order_id'],
                self::MAX_EXT_ORDER_LONG_LENGTH,
                false,
            );
        }

        return $payload;
    }

    /**
     * Validate closed 2-field POST /v1/payment-channels payload ({project_id, external_id}).
     *
     * @param array<string, mixed> $input
     * @return array{project_id: string, external_id: string}
     * @throws InvalidArgumentException
     */
    public static function validateCreatePaymentChannelInput(array $input, ?string $defaultProjectId = null): array
    {
        foreach ($input as $k => $_) {
            if (!is_string($k) || !isset(self::ALLOWED_CREATE_PAYMENT_CHANNEL_FIELDS[$k])) {
                throw new InvalidArgumentException("Unknown POST /v1/payment-channels field: {$k}.");
            }
        }
        $rawProjectId = $input['project_id'] ?? $defaultProjectId;
        if (!is_string($rawProjectId) || $rawProjectId === '') {
            throw new InvalidArgumentException('project_id is required for POST /v1/payment-channels.');
        }

        return [
            'project_id'  => PaymosCatalog::validateProjectId($rawProjectId),
            'external_id' => self::validateExternalId($input['external_id'] ?? null, self::MAX_ID_LENGTH),
        ];
    }

    /**
     * Validate closed 3-field POST /v1/refunds payload (forbids amount/currency/network/destination_address/address/parts).
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     * @throws InvalidArgumentException
     */
    public static function validateCreateRefundInput(array $input): array
    {
        foreach ($input as $k => $_) {
            if (!is_string($k)) {
                throw new InvalidArgumentException('Invalid field key in POST /v1/refunds.');
            }
            if (in_array($k, PaymosCatalog::REFUND_FORBIDDEN_FIELDS, true)) {
                throw new InvalidArgumentException(
                    "Field '{$k}' is forbidden on POST /v1/refunds (refund amounts and destinations are server-calculated)."
                );
            }
            if (!isset(self::ALLOWED_CREATE_REFUND_FIELDS[$k])) {
                throw new InvalidArgumentException("Unknown POST /v1/refunds field: {$k}.");
            }
        }

        $invoiceId = $input['invoice_id'] ?? null;
        if (!is_string($invoiceId)) {
            throw new InvalidArgumentException('invoice_id is required for POST /v1/refunds.');
        }
        $cleanInvoiceId = PaymosCatalog::validateInvoiceId($invoiceId);

        $mode = $input['mode'] ?? null;
        if (!PaymosCatalog::isRefundMode($mode)) {
            throw new InvalidArgumentException('mode must be "full" or "overpayment".');
        }

        if (!array_key_exists('external_order_id', $input) || $input['external_order_id'] === null) {
            throw new InvalidArgumentException('external_order_id is required for POST /v1/refunds.');
        }
        $externalOrderId = self::validateExternalOrderId(
            $input['external_order_id'],
            self::MAX_EXT_ORDER_LONG_LENGTH,
            false,
        );

        return [
            'invoice_id'        => $cleanInvoiceId,
            'mode'              => $mode,
            'external_order_id' => $externalOrderId,
        ];
    }

    /**
     * Reject numeric (int/float) financial amount fields in wire payloads (financial values must be strings).
     *
     * @param array<mixed> $data
     * @throws PaymosStateException
     */
    public static function assertNoNumericFinancialFields(array $data, int $depth = 0): void
    {
        if ($depth > 16) {
            throw new PaymosStateException('Payload exceeded maximum structural depth.');
        }
        foreach ($data as $k => $v) {
            if (is_string($k) && isset(self::FINANCIAL_AMOUNT_FIELD_NAMES[strtolower($k)])) {
                if (is_int($v) || is_float($v)) {
                    throw new PaymosStateException("Financial field '{$k}' must be a decimal string, never a numeric float/int.");
                }
            }
            if (is_array($v)) {
                self::assertNoNumericFinancialFields($v, $depth + 1);
            }
        }
    }

    /**
     * Normalize and validate an invoice `order` sub-object (accepts incoming widget `external_id = "wgt_..."`).
     *
     * @param array<string, mixed> $order
     * @return array<string, mixed>
     * @throws PaymosStateException
     */
    public static function normalizeOrderInfo(mixed $order): array
    {
        if (!is_array($order) || array_is_list($order)) {
            throw new PaymosStateException('Invoice order field must be an object.');
        }
        self::assertNoNumericFinancialFields($order);

        $out = [];
        if (array_key_exists('currency', $order) && $order['currency'] !== null) {
            if (!PaymosCatalog::isSupportedCurrency($order['currency'])) {
                throw new PaymosStateException('Invoice order.currency is not a supported Paymos currency.');
            }
            $out['currency'] = $order['currency'];
        }
        if (array_key_exists('amount', $order) && $order['amount'] !== null) {
            if (!is_string($order['amount']) || !PaymosCatalog::isValidPositiveDecimal($order['amount'])) {
                throw new PaymosStateException('Invoice order.amount must be a positive canonical decimal string.');
            }
            if (isset($out['currency'])) {
                try {
                    PaymosCatalog::validateAmountForCurrency($order['amount'], $out['currency']);
                } catch (InvalidArgumentException $e) {
                    throw new PaymosStateException($e->getMessage(), 0, $e);
                }
            }
            $out['amount'] = $order['amount'];
        }
        foreach (['external_order_id', 'external_id'] as $extKey) {
            if (array_key_exists($extKey, $order) && $order[$extKey] !== null) {
                try {
                    // Incoming webhook/API snapshots allow widget external_id ("wgt_...")
                    $out[$extKey] = self::validateExternalOrderId($order[$extKey], self::MAX_EXT_ORDER_LONG_LENGTH, false);
                } catch (InvalidArgumentException $e) {
                    throw new PaymosStateException($e->getMessage(), 0, $e);
                }
            }
        }
        if (array_key_exists('client_id', $order) && $order['client_id'] !== null) {
            try {
                $out['client_id'] = self::validateClientId($order['client_id']);
            } catch (InvalidArgumentException $e) {
                throw new PaymosStateException($e->getMessage(), 0, $e);
            }
        }
        if (array_key_exists('network', $order) && $order['network'] !== null) {
            $ordNet = $order['network'];
            if (!PaymosCatalog::isDepositNetwork($ordNet)) {
                throw new PaymosStateException('Invoice order.network is not a supported Paymos deposit network.');
            }
            if (isset($out['currency'])) {
                if (PaymosCatalog::isFiatCurrency($out['currency'])) {
                    throw new PaymosStateException('Invoice order.network must not be set for a fiat currency.');
                }
                if (!PaymosCatalog::isAssetCompatibleWithNetwork($out['currency'], $ordNet, false)) {
                    throw new PaymosStateException('Invoice order.currency is incompatible with order.network.');
                }
            }
            $out['network'] = $ordNet;
        }
        if (array_key_exists('price_id', $order) && $order['price_id'] !== null) {
            $priceId = $order['price_id'];
            if (
                !is_string($priceId)
                || strlen($priceId) > (self::MAX_ID_LENGTH * 4)
                || PaymosRedactor::containsControlChar($priceId)
                || mb_strlen($priceId, 'UTF-8') > self::MAX_ID_LENGTH
                || trim($priceId) === ''
                || PaymosRedactor::containsAnchoredSecretPrefix($priceId)
                || PaymosRedactor::redactSecrets($priceId) !== $priceId
            ) {
                throw new PaymosStateException('Invoice order.price_id is invalid.');
            }
            $out['price_id'] = trim($priceId);
        }
        if (array_key_exists('products', $order) && $order['products'] !== null) {
            try {
                $out['products'] = self::validateProducts($order['products']);
            } catch (InvalidArgumentException $e) {
                throw new PaymosStateException($e->getMessage(), 0, $e);
            }
        }

        return $out;
    }

    /**
     * Normalize and validate an invoice `payment` sub-object:
     * - Strict integer coupled `(network, chain_id)` validation (rejects string `"-3"`, float `1.5`, live `TON_TESTNET`)
     * - Asset-network compatibility for `(currency, network)`
     * - Decimal-string validation for financial fields
     *
     * @return array<string, mixed>
     * @throws PaymosStateException
     */
    public static function normalizePaymentInfo(mixed $payment, bool $isTest): array
    {
        if (!is_array($payment) || array_is_list($payment)) {
            throw new PaymosStateException('Invoice payment field must be an object.');
        }
        self::assertNoNumericFinancialFields($payment);

        $out = [];
        $network = null;
        if (array_key_exists('network', $payment) && $payment['network'] !== null) {
            $rawNet = $payment['network'];
            if ($rawNet === 'TON_TESTNET') {
                if (!$isTest) {
                    throw new PaymosStateException('TON_TESTNET is rejected on live (is_test=false) payloads.');
                }
                $network = 'TON_TESTNET';
            } elseif (PaymosCatalog::isDepositNetwork($rawNet)) {
                $network = $rawNet;
            } else {
                throw new PaymosStateException('Invoice payment.network is not a supported Paymos deposit network.');
            }
            $out['network'] = $network;
        }

        if (array_key_exists('chain_id', $payment) && $payment['chain_id'] !== null) {
            $chainId = $payment['chain_id'];
            if (!is_int($chainId)) {
                throw new PaymosStateException('payment.chain_id must be a strict integer (strings and floats are rejected).');
            }
            if ($chainId === -3 && !$isTest) {
                throw new PaymosStateException('TON_TESTNET chain_id (-3) is rejected on live (is_test=false) payloads.');
            }
            if ($network !== null) {
                if (!PaymosCatalog::isValidCoupledNetworkChainId($network, $chainId, $isTest)) {
                    throw new PaymosStateException(
                        "payment.chain_id ({$chainId}) does not match network {$network}."
                    );
                }
            } elseif (!PaymosCatalog::isValidChainId($chainId, $isTest)) {
                throw new PaymosStateException("Invalid payment.chain_id ({$chainId}).");
            }
            $out['chain_id'] = $chainId;
        }

        if (array_key_exists('currency', $payment) && $payment['currency'] !== null) {
            $cur = $payment['currency'];
            if (!PaymosCatalog::isCryptoCurrency($cur)) {
                throw new PaymosStateException('Invoice payment.currency must be a supported Paymos crypto asset.');
            }
            if ($network !== null) {
                $compatNet = ($network === 'TON_TESTNET') ? 'TON' : $network;
                if (!PaymosCatalog::isAssetCompatibleWithNetwork($cur, $compatNet, false)) {
                    throw new PaymosStateException("payment.currency {$cur} is not compatible with network {$network}.");
                }
            }
            $out['currency'] = $cur;
        }

        foreach (['expected', 'paid', 'remaining', 'received', 'exchange_rate', 'fee', 'net'] as $decField) {
            if (array_key_exists($decField, $payment) && $payment[$decField] !== null) {
                $val = $payment[$decField];
                if (!PaymosCatalog::isValidNonNegativeDecimal($val)) {
                    throw new PaymosStateException("payment.{$decField} must be a canonical non-negative decimal string.");
                }
                $out[$decField] = $val;
            }
        }

        foreach (['address', 'contract_address', 'memo', 'tx_hash'] as $strField) {
            if (array_key_exists($strField, $payment) && $payment[$strField] !== null) {
                $val = $payment[$strField];
                if (
                    !is_string($val)
                    || strlen($val) > 256
                    || PaymosRedactor::containsControlChar($val)
                    || PaymosRedactor::containsAnchoredSecretPrefix($val)
                    || PaymosRedactor::redactSecrets($val) !== $val
                ) {
                    throw new PaymosStateException("payment.{$strField} contains invalid characters or credentials.");
                }
                $out[$strField] = $val;
            }
        }

        if (array_key_exists('transfers', $payment) && $payment['transfers'] !== null) {
            if (!is_array($payment['transfers']) || !array_is_list($payment['transfers']) || count($payment['transfers']) > self::MAX_PAYMENT_TRANSFERS) {
                throw new PaymosStateException('payment.transfers must be an array of at most 500 items.');
            }
            $out['transfers'] = $payment['transfers'];
        }

        return $out;
    }

    /**
     * Sanitize and validate an invoice snapshot into canonical shape.
     *
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     * @throws PaymosStateException
     */
    public static function sanitizeInvoiceState(array $raw): array
    {
        self::assertNoNumericFinancialFields($raw);

        $rawId = $raw['invoice_id'] ?? ($raw['id'] ?? null);
        if (!is_string($rawId)) {
            throw new PaymosStateException('Invoice state requires a valid invoice_id.');
        }
        try {
            $invoiceId = PaymosCatalog::validateInvoiceId($rawId);
        } catch (InvalidArgumentException $e) {
            throw new PaymosStateException($e->getMessage(), 0, $e);
        }

        $status = $raw['status'] ?? null;
        if (!PaymosCatalog::isInvoiceStatus($status)) {
            throw new PaymosStateException('Invoice status must be one of the 9 canonical lowercase wire statuses.');
        }

        $expectedFinal = PaymosCatalog::isTerminalInvoiceStatus($status);
        if (array_key_exists('is_final', $raw) && $raw['is_final'] !== null) {
            if (!is_bool($raw['is_final'])) {
                throw new PaymosStateException('Invoice is_final must be a strict boolean.');
            }
            if ($raw['is_final'] !== $expectedFinal) {
                throw new PaymosStateException("Invoice is_final contradicts status '{$status}'.");
            }
        }

        if (!array_key_exists('is_test', $raw) || !is_bool($raw['is_test'])) {
            throw new PaymosStateException('Invoice state requires strict boolean field is_test.');
        }
        $isTest = $raw['is_test'];

        $sanitized = [
            'invoice_id' => $invoiceId,
            'status'     => $status,
            'is_final'   => $expectedFinal,
            'is_test'    => $isTest,
        ];

        if (array_key_exists('project_id', $raw) && $raw['project_id'] !== null) {
            if (!is_string($raw['project_id'])) {
                throw new PaymosStateException('Invoice project_id must be a string.');
            }
            try {
                $sanitized['project_id'] = PaymosCatalog::validateProjectId($raw['project_id']);
            } catch (InvalidArgumentException $e) {
                throw new PaymosStateException($e->getMessage(), 0, $e);
            }
        }

        foreach (['hosted_checkout_url', 'payment_url'] as $urlField) {
            if (array_key_exists($urlField, $raw) && $raw[$urlField] !== null) {
                if (!is_string($raw[$urlField])) {
                    throw new PaymosStateException("Invoice {$urlField} must be a string URL.");
                }
                try {
                    $sanitized[$urlField] = PaymosCatalog::validateHostedCheckoutUrl($raw[$urlField], $invoiceId);
                } catch (InvalidArgumentException $e) {
                    throw new PaymosStateException($e->getMessage(), 0, $e);
                }
            }
        }

        if (array_key_exists('external_order_id', $raw) && $raw['external_order_id'] !== null) {
            try {
                $sanitized['external_order_id'] = self::validateExternalOrderId($raw['external_order_id'], self::MAX_EXT_ORDER_LONG_LENGTH, false);
            } catch (InvalidArgumentException $e) {
                throw new PaymosStateException($e->getMessage(), 0, $e);
            }
        }

        $order = null;
        if (array_key_exists('order', $raw) && $raw['order'] !== null) {
            $order = self::normalizeOrderInfo($raw['order']);
            $sanitized['order'] = $order;
        }

        if (array_key_exists('currency', $raw) && $raw['currency'] !== null) {
            if (!PaymosCatalog::isSupportedCurrency($raw['currency'])) {
                throw new PaymosStateException('Invoice currency is not a supported Paymos currency.');
            }
            if ($order !== null && isset($order['currency']) && $order['currency'] !== $raw['currency']) {
                throw new PaymosStateException('Top-level currency conflicts with order.currency.');
            }
            $sanitized['currency'] = $raw['currency'];
        } elseif ($order !== null && isset($order['currency'])) {
            $sanitized['currency'] = $order['currency'];
        }

        if (array_key_exists('amount', $raw) && $raw['amount'] !== null) {
            if (!is_string($raw['amount']) || !PaymosCatalog::isValidPositiveDecimal($raw['amount'])) {
                throw new PaymosStateException('Invoice amount must be a positive canonical decimal string.');
            }
            if (isset($sanitized['currency'])) {
                try {
                    PaymosCatalog::validateAmountForCurrency($raw['amount'], $sanitized['currency']);
                } catch (InvalidArgumentException $e) {
                    throw new PaymosStateException($e->getMessage(), 0, $e);
                }
            }
            $sanitized['amount'] = $raw['amount'];
        } elseif ($order !== null && isset($order['amount'])) {
            $sanitized['amount'] = $order['amount'];
        }

        if (array_key_exists('payment', $raw) && $raw['payment'] !== null) {
            $sanitized['payment'] = self::normalizePaymentInfo($raw['payment'], $isTest);
        }

        foreach (['created_at', 'updated_at', 'expires_at', 'completed_at', 'paid_late_at', 'last_occurred_at'] as $tsField) {
            if (array_key_exists($tsField, $raw) && $raw[$tsField] !== null) {
                if (!self::isValidUnixSeconds($raw[$tsField])) {
                    throw new PaymosStateException("Invoice {$tsField} must be a valid positive Unix timestamp in seconds.");
                }
                $sanitized[$tsField] = $raw[$tsField];
            }
        }

        if (
            isset($sanitized['paid_late_at'], $sanitized['expires_at'])
            && $sanitized['paid_late_at'] < $sanitized['expires_at']
        ) {
            throw new PaymosStateException('paid_late_at must be greater than or equal to expires_at.');
        }

        if (array_key_exists('last_event_id', $raw) && $raw['last_event_id'] !== null) {
            $evId = $raw['last_event_id'];
            if (
                !is_string($evId)
                || trim($evId) === ''
                || strlen($evId) > 256
                || PaymosRedactor::containsControlChar($evId)
                || PaymosRedactor::containsAnchoredSecretPrefix($evId)
                || PaymosRedactor::redactSecrets($evId) !== $evId
            ) {
                throw new PaymosStateException('Invalid last_event_id.');
            }
            $sanitized['last_event_id'] = trim($evId);
        }

        return $sanitized;
    }

    /**
     * Reconcile an incoming sanitized invoice snapshot against an optional existing snapshot.
     *
     * @param array<string, mixed>|null $existing
     * @param array<string, mixed> $incoming
     * @return array{applied: bool, created: bool, reorg_rewound: bool, key: string, reason: string, invoice: array<string, mixed>}
     * @throws PaymosStateException|PaymosPartitionConflictException
     */
    public static function reconcileInvoiceState(?array $existing, array $incoming): array
    {
        $incomingClean = self::sanitizeInvoiceState($incoming);
        $incomingStatus = (string) $incomingClean['status'];
        $incomingIsFinal = (bool) $incomingClean['is_final'];
        $key = self::formatPartitionKey((bool) $incomingClean['is_test'], (string) $incomingClean['invoice_id']);

        if ($existing === null) {
            return [
                'applied'       => true,
                'created'       => true,
                'reorg_rewound' => false,
                'key'           => $key,
                'reason'        => 'created',
                'invoice'       => $incomingClean,
            ];
        }

        $existingClean = self::sanitizeInvoiceState($existing);
        if ($existingClean['invoice_id'] !== $incomingClean['invoice_id']) {
            throw new PaymosStateException('Cannot reconcile invoices with different invoice_id values.');
        }
        if ($existingClean['is_test'] !== $incomingClean['is_test']) {
            throw new PaymosPartitionConflictException(
                (string) $existingClean['invoice_id'],
                (bool) $existingClean['is_test'],
                (bool) $incomingClean['is_test'],
            );
        }

        // Reject cross-domain or conflicting currency/order mutation on BOTH non-terminal and terminal states
        if (
            isset($existingClean['currency'], $incomingClean['currency'])
            && $existingClean['currency'] !== $incomingClean['currency']
        ) {
            throw new PaymosStateException(
                "Cannot replace invoice currency '{$existingClean['currency']}' with '{$incomingClean['currency']}'."
            );
        }
        if (
            isset($existingClean['order']['currency'], $incomingClean['order']['currency'])
            && $existingClean['order']['currency'] !== $incomingClean['order']['currency']
        ) {
            throw new PaymosStateException('Cannot replace invoice order currency during reconciliation.');
        }
        if (
            isset($existingClean['order']['amount'], $incomingClean['order']['amount'])
            && $existingClean['order']['amount'] !== $incomingClean['order']['amount']
        ) {
            throw new PaymosStateException('Cannot mutate immutable invoice order amount during reconciliation.');
        }

        if (
            isset($existingClean['last_event_id'], $incomingClean['last_event_id'])
            && $existingClean['last_event_id'] === $incomingClean['last_event_id']
        ) {
            return [
                'applied'       => false,
                'created'       => false,
                'reorg_rewound' => false,
                'key'           => $key,
                'reason'        => 'duplicate_event',
                'invoice'       => $existingClean,
            ];
        }

        $existingStatus = (string) $existingClean['status'];
        if (!PaymosCatalog::canTransitionInvoiceStatus($existingStatus, $incomingStatus)) {
            return [
                'applied'       => false,
                'created'       => false,
                'reorg_rewound' => false,
                'key'           => $key,
                'reason'        => 'monotonic_status_preserved',
                'invoice'       => $existingClean,
            ];
        }

        $existingHighWater = self::highWaterTimestamp($existingClean);
        $incomingStamp = $incomingClean['last_occurred_at'] ?? ($incomingClean['updated_at'] ?? null);
        $existingIsFinal = (bool) $existingClean['is_final'];

        if (
            $existingHighWater !== null
            && ($incomingStamp === null || $incomingStamp < $existingHighWater)
            && ((!$existingIsFinal && !$incomingIsFinal)
                || ($existingIsFinal && $incomingIsFinal && $existingStatus === $incomingStatus))
        ) {
            return [
                'applied'       => false,
                'created'       => false,
                'reorg_rewound' => false,
                'key'           => $key,
                'reason'        => 'stale_event_ignored',
                'invoice'       => $existingClean,
            ];
        }

        $reorgRewound = PaymosCatalog::isReorgRewindTransition($existingStatus, $incomingStatus);

        // Immutable expires_at once recorded
        $resolvedExpiresAt = $existingClean['expires_at'] ?? ($incomingClean['expires_at'] ?? null);

        // Write-once paid_late_at (>= expires_at)
        $mergedPaidLateAt = $existingClean['paid_late_at'] ?? ($incomingClean['paid_late_at'] ?? null);
        if ($mergedPaidLateAt !== null && $resolvedExpiresAt !== null && $mergedPaidLateAt < $resolvedExpiresAt) {
            throw new PaymosStateException('paid_late_at must be greater than or equal to expires_at.');
        }

        // Order is immutable once recorded; terminal financial fields are strictly immutable
        $mergedOrder = $existingClean['order'] ?? ($incomingClean['order'] ?? null);
        $mergedPayment = $existingIsFinal
            ? ($existingClean['payment'] ?? ($incomingClean['payment'] ?? null))
            : ($incomingClean['payment'] ?? ($existingClean['payment'] ?? null));
        $mergedCompletedAt = $existingIsFinal
            ? ($existingClean['completed_at'] ?? ($incomingClean['completed_at'] ?? null))
            : ($incomingClean['completed_at'] ?? ($existingClean['completed_at'] ?? null));

        $mergedAmount = null;
        $mergedCurrency = null;
        if ($existingIsFinal && isset($existingClean['amount'], $existingClean['currency'])) {
            $mergedAmount = $existingClean['amount'];
            $mergedCurrency = $existingClean['currency'];
        } elseif ($mergedOrder !== null && isset($mergedOrder['amount'], $mergedOrder['currency'])) {
            $mergedAmount = $mergedOrder['amount'];
            $mergedCurrency = $mergedOrder['currency'];
        } elseif (isset($existingClean['amount'], $existingClean['currency'])) {
            $mergedAmount = $existingClean['amount'];
            $mergedCurrency = $existingClean['currency'];
        } elseif (isset($incomingClean['amount'], $incomingClean['currency'])) {
            $mergedAmount = $incomingClean['amount'];
            $mergedCurrency = $incomingClean['currency'];
        } else {
            $mergedCurrency = $incomingClean['currency'] ?? ($existingClean['currency'] ?? null);
        }

        $merged = [
            'invoice_id' => $existingClean['invoice_id'],
            'status'     => $incomingStatus,
            'is_final'   => $incomingIsFinal,
            'is_test'    => $existingClean['is_test'],
        ];

        foreach (['hosted_checkout_url', 'payment_url', 'project_id', 'external_order_id'] as $opt) {
            $val = $incomingClean[$opt] ?? ($existingClean[$opt] ?? null);
            if ($val !== null) {
                $merged[$opt] = $val;
            }
        }
        if ($mergedPaidLateAt !== null) {
            $merged['paid_late_at'] = $mergedPaidLateAt;
        }
        if ($mergedAmount !== null) {
            $merged['amount'] = $mergedAmount;
        }
        if ($mergedCurrency !== null) {
            $merged['currency'] = $mergedCurrency;
        }
        if ($mergedOrder !== null) {
            $merged['order'] = $mergedOrder;
        }
        if ($mergedPayment !== null) {
            $merged['payment'] = $mergedPayment;
        }
        if (isset($existingClean['created_at']) || isset($incomingClean['created_at'])) {
            $merged['created_at'] = isset($existingClean['created_at'], $incomingClean['created_at'])
                ? min($existingClean['created_at'], $incomingClean['created_at'])
                : ($incomingClean['created_at'] ?? $existingClean['created_at']);
        }
        if (isset($existingClean['updated_at']) || isset($incomingClean['updated_at'])) {
            $merged['updated_at'] = isset($existingClean['updated_at'], $incomingClean['updated_at'])
                ? max($existingClean['updated_at'], $incomingClean['updated_at'])
                : ($incomingClean['updated_at'] ?? $existingClean['updated_at']);
        }
        if ($resolvedExpiresAt !== null) {
            $merged['expires_at'] = $resolvedExpiresAt;
        }
        if ($mergedCompletedAt !== null) {
            $merged['completed_at'] = $mergedCompletedAt;
        }
        if (isset($existingClean['last_occurred_at']) || isset($incomingClean['last_occurred_at'])) {
            $merged['last_occurred_at'] = isset($existingClean['last_occurred_at'], $incomingClean['last_occurred_at'])
                ? max($existingClean['last_occurred_at'], $incomingClean['last_occurred_at'])
                : ($incomingClean['last_occurred_at'] ?? $existingClean['last_occurred_at']);
        }
        $lastEv = $incomingClean['last_event_id'] ?? ($existingClean['last_event_id'] ?? null);
        if ($lastEv !== null) {
            $merged['last_event_id'] = $lastEv;
        }

        $changed = json_encode($merged) !== json_encode($existingClean);

        return [
            'applied'       => $changed,
            'created'       => false,
            'reorg_rewound' => $changed && $reorgRewound,
            'key'           => $key,
            'reason'        => !$changed ? 'unchanged' : ($reorgRewound ? 'reorg_rewound' : 'updated'),
            'invoice'       => $changed ? $merged : $existingClean,
        ];
    }

    /**
     * Reconcile a verified invoice webhook envelope against an optional existing invoice state.
     *
     * @param array<string, mixed>|null $existing
     * @param array<string, mixed> $event
     * @return array{applied: bool, created: bool, reorg_rewound: bool, key: string, reason: string, invoice: array<string, mixed>}
     * @throws PaymosStateException|PaymosPartitionConflictException
     */
    public static function reconcileInvoiceEvent(?array $existing, array $event): array
    {
        $eventId = $event['event_id'] ?? null;
        if (!is_string($eventId) || trim($eventId) === '' || strlen($eventId) > 256 || PaymosRedactor::containsControlChar($eventId)) {
            throw new PaymosStateException('Webhook event envelope requires a valid event_id.');
        }
        $eventId = trim($eventId);

        $eventType = $event['event_type'] ?? null;
        if (!is_string($eventType) || $eventType === '') {
            throw new PaymosStateException('Webhook event envelope requires a valid event_type.');
        }

        $occurredAt = $event['occurred_at'] ?? null;
        if (!self::isValidUnixSeconds($occurredAt)) {
            throw new PaymosStateException('Webhook event envelope requires a valid Unix timestamp occurred_at.');
        }

        $data = $event['data'] ?? null;
        if (!is_array($data) || array_is_list($data)) {
            throw new PaymosStateException('Webhook event envelope requires a data object.');
        }

        if (!str_starts_with($eventType, 'invoice.')) {
            if (array_key_exists('payment_url', $data) || array_key_exists('hosted_checkout_url', $data)) {
                throw new PaymosStateException('Non-invoice webhook events must not carry payment_url or hosted_checkout_url.');
            }
            throw new PaymosStateException('Unsupported non-invoice webhook event_type for invoice reconciliation.');
        }

        $rawInvId = $data['invoice_id'] ?? null;
        if (!is_string($rawInvId)) {
            throw new PaymosStateException('Invoice webhook data requires a valid invoice_id.');
        }
        try {
            $invoiceId = PaymosCatalog::validateInvoiceId($rawInvId);
        } catch (InvalidArgumentException $e) {
            throw new PaymosStateException($e->getMessage(), 0, $e);
        }

        $existingClean = $existing !== null ? self::sanitizeInvoiceState($existing) : null;
        $isTest = is_bool($data['is_test'] ?? null)
            ? $data['is_test']
            : ($existingClean !== null ? (bool) $existingClean['is_test'] : null);
        if (!is_bool($isTest)) {
            throw new PaymosStateException('Invoice webhook payload requires strict boolean field is_test.');
        }
        if ($existingClean !== null && $existingClean['is_test'] !== $isTest) {
            throw new PaymosPartitionConflictException($invoiceId, (bool) $existingClean['is_test'], $isTest);
        }

        $key = self::formatPartitionKey($isTest, $invoiceId);

        if ($existingClean !== null && ($existingClean['last_event_id'] ?? null) === $eventId) {
            return [
                'applied'       => false,
                'created'       => false,
                'reorg_rewound' => false,
                'key'           => $key,
                'reason'        => 'duplicate_event',
                'invoice'       => $existingClean,
            ];
        }

        if ($eventType === 'invoice.paid_late') {
            self::assertNoNumericFinancialFields($data);
            foreach (['hosted_checkout_url', 'payment_url'] as $uField) {
                if (array_key_exists($uField, $data) && $data[$uField] !== null) {
                    if (!is_string($data[$uField])) {
                        throw new PaymosStateException("invoice.paid_late {$uField} must be a string URL.");
                    }
                    try {
                        PaymosCatalog::validateHostedCheckoutUrl($data[$uField], $invoiceId);
                    } catch (InvalidArgumentException $e) {
                        throw new PaymosStateException($e->getMessage(), 0, $e);
                    }
                }
            }
            // ALWAYS validate order, top-level amount/currency, payment, & timestamps even when $existing !== null
            $validatedOrder = null;
            if (array_key_exists('order', $data) && $data['order'] !== null) {
                $validatedOrder = self::normalizeOrderInfo($data['order']);
                if ($existingClean !== null) {
                    if (
                        isset($existingClean['order']['currency'], $validatedOrder['currency'])
                        && $existingClean['order']['currency'] !== $validatedOrder['currency']
                    ) {
                        throw new PaymosStateException('invoice.paid_late order.currency conflicts with existing order.');
                    }
                    if (
                        isset($existingClean['order']['amount'], $validatedOrder['amount'])
                        && $existingClean['order']['amount'] !== $validatedOrder['amount']
                    ) {
                        throw new PaymosStateException('invoice.paid_late order.amount conflicts with existing order.');
                    }
                    if (
                        isset($existingClean['currency'], $validatedOrder['currency'])
                        && $existingClean['currency'] !== $validatedOrder['currency']
                    ) {
                        throw new PaymosStateException('invoice.paid_late order.currency conflicts with existing currency.');
                    }
                    if (
                        isset($existingClean['amount'], $validatedOrder['amount'])
                        && $existingClean['amount'] !== $validatedOrder['amount']
                    ) {
                        throw new PaymosStateException('invoice.paid_late order.amount conflicts with existing amount.');
                    }
                }
            }
            if (array_key_exists('currency', $data) && $data['currency'] !== null) {
                if (!PaymosCatalog::isSupportedCurrency($data['currency'])) {
                    throw new PaymosStateException('invoice.paid_late currency is unsupported.');
                }
                if ($validatedOrder !== null && isset($validatedOrder['currency']) && $validatedOrder['currency'] !== $data['currency']) {
                    throw new PaymosStateException('invoice.paid_late currency conflicts with order.currency.');
                }
                if ($existingClean !== null && isset($existingClean['currency']) && $existingClean['currency'] !== $data['currency']) {
                    throw new PaymosStateException('invoice.paid_late currency conflicts with existing invoice currency.');
                }
            }
            if (array_key_exists('amount', $data) && $data['amount'] !== null) {
                if (!is_string($data['amount']) || !PaymosCatalog::isValidPositiveDecimal($data['amount'])) {
                    throw new PaymosStateException('invoice.paid_late amount must be a positive canonical decimal string.');
                }
                $effCurrency = is_string($data['currency'] ?? null)
                    ? $data['currency']
                    : ($validatedOrder['currency'] ?? ($existingClean['currency'] ?? null));
                if (is_string($effCurrency)) {
                    try {
                        PaymosCatalog::validateAmountForCurrency($data['amount'], $effCurrency);
                    } catch (InvalidArgumentException $e) {
                        throw new PaymosStateException($e->getMessage(), 0, $e);
                    }
                }
                if ($validatedOrder !== null && isset($validatedOrder['amount']) && $validatedOrder['amount'] !== $data['amount']) {
                    throw new PaymosStateException('invoice.paid_late amount conflicts with order.amount.');
                }
                if ($existingClean !== null && isset($existingClean['amount']) && $existingClean['amount'] !== $data['amount']) {
                    throw new PaymosStateException('invoice.paid_late amount conflicts with existing invoice amount.');
                }
            }
            if (array_key_exists('payment', $data) && $data['payment'] !== null) {
                self::normalizePaymentInfo($data['payment'], $isTest);
            }

            // [H9] Reject malformed timestamps fail-closed (never silently ignore bad expires_at/updated_at/created_at)
            $incExpiresAt = null;
            if (array_key_exists('expires_at', $data) && $data['expires_at'] !== null) {
                if (!self::isValidUnixSeconds($data['expires_at'])) {
                    throw new PaymosStateException('invoice.paid_late expires_at must be a valid Unix timestamp.');
                }
                $incExpiresAt = $data['expires_at'];
            }
            $incUpdatedAt = null;
            if (array_key_exists('updated_at', $data) && $data['updated_at'] !== null) {
                if (!self::isValidUnixSeconds($data['updated_at'])) {
                    throw new PaymosStateException('invoice.paid_late updated_at must be a valid Unix timestamp.');
                }
                $incUpdatedAt = $data['updated_at'];
            }
            $incCreatedAt = null;
            if (array_key_exists('created_at', $data) && $data['created_at'] !== null) {
                if (!self::isValidUnixSeconds($data['created_at'])) {
                    throw new PaymosStateException('invoice.paid_late created_at must be a valid Unix timestamp.');
                }
                $incCreatedAt = $data['created_at'];
            }

            if (
                array_key_exists('status', $data)
                && $data['status'] !== null
                && $data['status'] !== 'expired'
                && $data['status'] !== 'underpaid'
            ) {
                throw new PaymosStateException(
                    'invoice.paid_late payload cannot carry a status other than "expired" or "underpaid".'
                );
            }
            if (($data['is_final'] ?? null) !== true) {
                throw new PaymosStateException('invoice.paid_late payload requires strict is_final === true.');
            }

            if (array_key_exists('paid_late_at', $data) && $data['paid_late_at'] !== null) {
                if (!self::isValidUnixSeconds($data['paid_late_at'])) {
                    throw new PaymosStateException('invoice.paid_late paid_late_at must be a valid Unix timestamp.');
                }
                $paidLateAt = $data['paid_late_at'];
            } else {
                $paidLateAt = $occurredAt;
            }

            $resolvedExpiresAt = $existingClean['expires_at'] ?? $incExpiresAt;

            if ($resolvedExpiresAt !== null && $paidLateAt < $resolvedExpiresAt) {
                throw new PaymosStateException('invoice.paid_late paid_late_at must be greater than or equal to expires_at.');
            }

            if ($existingClean !== null) {
                $exStatus = (string) $existingClean['status'];
                if ($exStatus === 'paid' || $exStatus === 'paid_over' || $exStatus === 'cancelled') {
                    return [
                        'applied'       => false,
                        'created'       => false,
                        'reorg_rewound' => false,
                        'key'           => $key,
                        'reason'        => 'monotonic_status_preserved',
                        'invoice'       => $existingClean,
                    ];
                }

                // [H9] Enforce both occurred_at >= highWater AND per-field monotonic updated_at >= existing.updated_at
                $highWater = self::highWaterTimestamp($existingClean);
                $staleUpdated = isset($existingClean['updated_at']) && $incUpdatedAt !== null && $incUpdatedAt < $existingClean['updated_at'];
                if (($highWater !== null && $occurredAt < $highWater) || $staleUpdated) {
                    return [
                        'applied'       => false,
                        'created'       => false,
                        'reorg_rewound' => false,
                        'key'           => $key,
                        'reason'        => 'stale_event_ignored',
                        'invoice'       => $existingClean,
                    ];
                }

                $resolvedStatus = ($exStatus === 'expired' || $exStatus === 'underpaid')
                    ? $exStatus
                    : (($data['status'] ?? null) === 'expired' || ($data['status'] ?? null) === 'underpaid'
                        ? (string) $data['status']
                        : ($exStatus === 'underpaid_waiting' ? 'underpaid' : 'expired'));

                $finalPaidLateAt = $existingClean['paid_late_at'] ?? $paidLateAt;
                $alreadyRecorded = ($exStatus === $resolvedStatus && isset($existingClean['paid_late_at']));

                $updated = $existingClean;
                $updated['status'] = $resolvedStatus;
                $updated['is_final'] = true;
                $updated['paid_late_at'] = $finalPaidLateAt;
                if ($resolvedExpiresAt !== null) {
                    $updated['expires_at'] = $resolvedExpiresAt;
                }
                $targetUpdated = $incUpdatedAt !== null ? max($incUpdatedAt, $occurredAt) : $occurredAt;
                $updated['updated_at'] = isset($existingClean['updated_at'])
                    ? max($existingClean['updated_at'], $targetUpdated)
                    : $targetUpdated;
                $updated['last_occurred_at'] = isset($existingClean['last_occurred_at'])
                    ? max($existingClean['last_occurred_at'], $occurredAt)
                    : $occurredAt;
                $updated['last_event_id'] = $eventId;

                return [
                    'applied'       => !$alreadyRecorded,
                    'created'       => false,
                    'reorg_rewound' => false,
                    'key'           => $key,
                    'reason'        => $alreadyRecorded ? 'unchanged' : 'paid_late_recorded',
                    'invoice'       => $alreadyRecorded ? $existingClean : $updated,
                ];
            }

            $lateStatus = (($data['status'] ?? null) === 'expired' || ($data['status'] ?? null) === 'underpaid')
                ? (string) $data['status']
                : null;
            if ($lateStatus === null) {
                throw new PaymosStateException(
                    'invoice.paid_late requires an existing invoice or explicit data.status of "expired" or "underpaid".'
                );
            }

            $createdInput = $data;
            $createdInput['invoice_id'] = $invoiceId;
            $createdInput['status'] = $lateStatus;
            $createdInput['is_final'] = true;
            $createdInput['is_test'] = $isTest;
            $createdInput['paid_late_at'] = $paidLateAt;
            if ($resolvedExpiresAt !== null) {
                $createdInput['expires_at'] = $resolvedExpiresAt;
            }
            $createdInput['updated_at'] = $incUpdatedAt ?? $occurredAt;
            $createdInput['created_at'] = $incCreatedAt ?? $occurredAt;
            $createdInput['last_occurred_at'] = $occurredAt;
            $createdInput['last_event_id'] = $eventId;

            return [
                'applied'       => true,
                'created'       => true,
                'reorg_rewound' => false,
                'key'           => $key,
                'reason'        => 'paid_late_recorded',
                'invoice'       => self::sanitizeInvoiceState($createdInput),
            ];
        }

        if (!isset(self::INVOICE_WEBHOOK_EVENT_TO_STATUS[$eventType])) {
            throw new PaymosStateException("Unsupported invoice webhook event_type: {$eventType}.");
        }
        $mappedStatus = self::INVOICE_WEBHOOK_EVENT_TO_STATUS[$eventType];
        if (array_key_exists('status', $data) && $data['status'] !== null && $data['status'] !== $mappedStatus) {
            throw new PaymosStateException('Webhook data.status conflicts with event_type.');
        }
        foreach (['expires_at', 'updated_at', 'created_at', 'paid_late_at', 'completed_at'] as $tsField) {
            if (array_key_exists($tsField, $data) && $data[$tsField] !== null && !self::isValidUnixSeconds($data[$tsField])) {
                throw new PaymosStateException("Invoice {$tsField} must be a valid positive Unix timestamp in seconds.");
            }
        }

        $highWater = $existingClean !== null ? self::highWaterTimestamp($existingClean) : null;
        $existingTerminal = $existingClean !== null && (bool) $existingClean['is_final'];
        $incomingTerminal = PaymosCatalog::isTerminalInvoiceStatus($mappedStatus);

        if (
            $existingClean !== null
            && $highWater !== null
            && ((!$existingTerminal && !$incomingTerminal)
                || ($existingTerminal && $incomingTerminal && $existingClean['status'] === $mappedStatus))
            && ($occurredAt < $highWater
                || (self::isValidUnixSeconds($data['updated_at'] ?? null) && $data['updated_at'] < $highWater))
        ) {
            return [
                'applied'       => false,
                'created'       => false,
                'reorg_rewound' => false,
                'key'           => $key,
                'reason'        => 'stale_event_ignored',
                'invoice'       => $existingClean,
            ];
        }

        $incomingInput = $data;
        $hasIncomingOrderDomain = isset($data['amount']) || isset($data['currency']) || isset($data['order']);
        if ($existingClean !== null && !$hasIncomingOrderDomain) {
            if (isset($existingClean['amount'])) {
                $incomingInput['amount'] = $existingClean['amount'];
            }
            if (isset($existingClean['currency'])) {
                $incomingInput['currency'] = $existingClean['currency'];
            }
            if (isset($existingClean['order'])) {
                $incomingInput['order'] = $existingClean['order'];
            }
        }
        $incomingInput['invoice_id'] = $invoiceId;
        $incomingInput['status'] = $mappedStatus;
        $incomingInput['is_test'] = $isTest;
        $incomingInput['updated_at'] = (array_key_exists('updated_at', $data) && $data['updated_at'] !== null) ? $data['updated_at'] : $occurredAt;
        $incomingInput['last_occurred_at'] = $occurredAt;
        $incomingInput['last_event_id'] = $eventId;

        return self::reconcileInvoiceState($existingClean, $incomingInput);
    }

    /**
     * @param array<string, mixed> $state
     */
    private static function highWaterTimestamp(array $state): ?int
    {
        $lo = isset($state['last_occurred_at']) && is_int($state['last_occurred_at']) ? $state['last_occurred_at'] : null;
        $up = isset($state['updated_at']) && is_int($state['updated_at']) ? $state['updated_at'] : null;
        if ($lo !== null && $up !== null) {
            return max($lo, $up);
        }

        return $lo ?? $up;
    }
}
