<?php

declare(strict_types=1);

namespace Paymos\Fusio\Connection;

use Fusio\Engine\Connection\PingableInterface;
use Fusio\Engine\ConnectionAbstract;
use Fusio\Engine\Form\BuilderInterface;
use Fusio\Engine\Form\ElementFactoryInterface;
use Fusio\Engine\ParametersInterface;
use InvalidArgumentException;
use Paymos\Fusio\Http\PaymosTransportInterface;
use Paymos\Fusio\PaymosCatalog;
use Paymos\Fusio\PaymosClient;
use Paymos\Fusio\PaymosConfig;
use Paymos\Fusio\PaymosRedactor;
use Throwable;

/**
 * Fusio Connection providing a configured, authenticated `PaymosClient`.
 *
 * Implements `PingableInterface` using Paymos's unsigned `GET /v1/time` endpoint.
 */
final class PaymosConnection extends ConnectionAbstract implements PingableInterface
{
    private ?PaymosTransportInterface $transport;

    public function __construct(?PaymosTransportInterface $transport = null)
    {
        $this->transport = $transport;
    }

    public function getName(): string
    {
        return 'Paymos';
    }

    public function getConnection(ParametersInterface $config): PaymosClient
    {
        $apiKey = self::readOptionalString($config, 'api_key');
        $apiSecret = self::readOptionalString($config, 'api_secret');
        if ($apiKey === null || $apiSecret === null) {
            throw new InvalidArgumentException('Paymos connection requires both api_key and api_secret.');
        }

        $payoutApiKey = self::readOptionalString($config, 'payout_api_key');
        $payoutApiSecret = self::readOptionalString($config, 'payout_api_secret');
        $projectId = self::readOptionalString($config, 'project_id');
        $webhookSecret = self::readOptionalString($config, 'webhook_secret');
        $previousWebhookSecret = self::readOptionalString($config, 'previous_webhook_secret');
        $baseUrl = self::readOptionalString($config, 'base_url') ?? PaymosCatalog::API_BASE_URL;
        $allowLoopbackHttp = ($config->get('allow_loopback_http') === true);
        $timeoutSeconds = self::readOptionalInt($config, 'timeout_seconds', PaymosCatalog::DEFAULT_TIMEOUT_SECONDS);
        $webhookTolerance = self::readOptionalInt(
            $config,
            'webhook_tolerance_seconds',
            PaymosCatalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        );

        $paymosConfig = new PaymosConfig(
            apiKey: $apiKey,
            apiSecret: $apiSecret,
            payoutApiKey: $payoutApiKey,
            payoutApiSecret: $payoutApiSecret,
            projectId: $projectId,
            webhookSecret: $webhookSecret,
            previousWebhookSecret: $previousWebhookSecret,
            baseUrl: $baseUrl,
            allowLoopbackHttp: $allowLoopbackHttp,
            timeoutSeconds: $timeoutSeconds,
            webhookToleranceSeconds: $webhookTolerance,
        );

        return new PaymosClient($paymosConfig, $this->transport);
    }

    public function configure(BuilderInterface $builder, ElementFactoryInterface $elementFactory): void
    {
        $builder->add($elementFactory->newInput(
            'api_key',
            'API Key',
            'text',
            'Paymos Payment API key (pk_live_* or pk_test_*)',
        ));
        $builder->add($elementFactory->newInput(
            'payout_api_key',
            'Payout API Key',
            'text',
            'Optional Paymos Payout API key (rk_live_* or rk_test_*) for balances and withdrawals',
        ));
        $builder->add($elementFactory->newInput(
            'api_secret',
            'API Secret',
            'password',
            'Paymos HMAC-SHA256 signing secret (sk_live_* or sk_test_*) matching the key environment',
        ));
        $builder->add($elementFactory->newInput(
            'payout_api_secret',
            'Payout API Secret',
            'password',
            'Optional separate signing secret for payout_api_key (defaults to api_secret)',
        ));
        $builder->add($elementFactory->newInput(
            'project_id',
            'Default Project ID',
            'text',
            'Optional default Paymos project_id (prj_*)',
        ));
        $builder->add($elementFactory->newInput(
            'webhook_secret',
            'Webhook Secret',
            'password',
            'Optional primary Paymos webhook signing secret for X-Webhook-Signature verification',
        ));
        $builder->add($elementFactory->newInput(
            'previous_webhook_secret',
            'Previous Webhook Secret',
            'password',
            'Optional previous webhook signing secret for zero-downtime secret rotation',
        ));
        $builder->add($elementFactory->newInput(
            'base_url',
            'Base URL',
            'text',
            'Paymos Merchant API v1 base URL (default: https://api.paymos.io)',
        ));
        $builder->add($elementFactory->newInput(
            'timeout_seconds',
            'Timeout (seconds)',
            'number',
            'Request wall-clock timeout in seconds (1..120, default: 15)',
        ));
    }

    public function ping(mixed $connection): bool
    {
        if (!$connection instanceof PaymosClient) {
            return false;
        }

        try {
            $result = $connection->getTime();

            return isset($result['server_time']) && $result['server_time'] > 0;
        } catch (Throwable) {
            return false;
        }
    }

    private static function readOptionalString(ParametersInterface $config, string $key): ?string
    {
        $raw = $config->get($key);
        if (!is_string($raw)) {
            return null;
        }
        if (PaymosRedactor::containsControlChar($raw)) {
            throw new InvalidArgumentException("Connection parameter '{$key}' must not contain control characters.");
        }
        $trimmed = trim($raw);

        return $trimmed !== '' ? $trimmed : null;
    }

    private static function readOptionalInt(ParametersInterface $config, string $key, int $default): int
    {
        $raw = $config->get($key);
        if ($raw === null || $raw === '') {
            return $default;
        }
        if (is_int($raw)) {
            return $raw;
        }
        if (is_string($raw)) {
            if (PaymosRedactor::containsControlChar($raw)) {
                throw new InvalidArgumentException("Connection parameter '{$key}' must not contain control characters.");
            }
            if (preg_match('/\A[0-9]{1,6}\z/', trim($raw)) === 1) {
                return (int) trim($raw);
            }
        }

        throw new InvalidArgumentException("Connection parameter '{$key}' must be a valid integer.");
    }
}
