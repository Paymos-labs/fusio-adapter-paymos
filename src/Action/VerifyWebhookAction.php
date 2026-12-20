<?php

declare(strict_types=1);

namespace Paymos\Fusio\Action;

use Fusio\Engine\Action\RuntimeInterface;
use Fusio\Engine\ActionAbstract;
use Fusio\Engine\ContextInterface;
use Fusio\Engine\Form\BuilderInterface;
use Fusio\Engine\Form\ElementFactoryInterface;
use Fusio\Engine\ParametersInterface;
use Fusio\Engine\Request\HttpRequestContext;
use Fusio\Engine\RequestInterface;
use Paymos\Fusio\PaymosCatalog;
use Paymos\Fusio\PaymosClient;
use Paymos\Fusio\PaymosInvoiceReconciler;
use Paymos\Fusio\PaymosProblemDetails;
use Paymos\Fusio\PaymosWebhookVerifier;
use Paymos\Fusio\WebhookVerificationException;
use Paymos\Fusio\Replay\FileReplayStore;
use Paymos\Fusio\Replay\InMemoryReplayStore;
use Paymos\Fusio\Replay\ReplayStoreInterface;
use Psr\Http\Message\StreamInterface;
use PSX\Http\Environment\HttpResponseInterface;
use Throwable;

/**
 * Fusio Action that verifies and processes incoming Paymos webhooks (`X-Webhook-Signature`).
 *
 * Security invariants:
 * - Enforces strict HTTP framing order: `405 -> 413 -> 415 -> 400`, `Connection: close`, `<= 1 MiB` bounded read.
 * - Constant-time dual-secret HMAC-SHA256 verification (`webhook_secret` + `previous_webhook_secret`).
 * - Enforces `403` live/sandbox environment mismatch BEFORE touching the replay store.
 * - Two-stage idempotent replay protection (`InMemoryReplayStore` or symlink/inode-hardened `FileReplayStore`).
 * - Supports monotonic 9-state invoice reconciliation across deliveries.
 * - Isolates any throwing downstream callback/hook into a scrubbed `503 Service Unavailable` + `Retry-After: 5`
 *   with RFC 9457 `application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.
 */
final class VerifyWebhookAction extends ActionAbstract
{
    private ?ReplayStoreInterface $replayStore;

    /** @var (callable(array<string, mixed>): mixed)|null */
    private $onEvent;

    /** @var (callable(): int)|null */
    private $clock;

    /** @var array<string, array<string, mixed>> In-memory invoice state map for optional reconciliation */
    private array $invoiceStates = [];

    private ?InMemoryReplayStore $defaultReplayStore = null;

    public function __construct(RuntimeInterface $runtime)
    {
        parent::__construct($runtime);
        $this->replayStore = null;
        $this->onEvent = null;
        $this->clock = null;
    }

    public function withReplayStore(?ReplayStoreInterface $replayStore): self
    {
        $clone = clone $this;
        $clone->replayStore = $replayStore;

        return $clone;
    }

    /**
     * @param (callable(array<string, mixed>): mixed)|null $onEvent
     */
    public function withEventHandler(?callable $onEvent): self
    {
        $clone = clone $this;
        $clone->onEvent = $onEvent;

        return $clone;
    }

    /**
     * @param (callable(): int)|null $clock
     */
    public function withClock(?callable $clock): self
    {
        $clone = clone $this;
        $clone->clock = $clock;

        return $clone;
    }

    public function getName(): string
    {
        return 'Paymos-Verify-Webhook';
    }

    public function configure(BuilderInterface $builder, ElementFactoryInterface $elementFactory): void
    {
        $builder->add($elementFactory->newConnection(
            'connection',
            'Connection',
            'The Paymos connection supplying webhook_secret and environment parity',
        ));
        $builder->add($elementFactory->newInput(
            'replay_store_path',
            'Replay Store Directory',
            'text',
            'Optional directory path for FileReplayStore persistence (defaults to in-memory replay store)',
        ));
        $builder->add($elementFactory->newCheckbox(
            'reconcile_invoices',
            'Reconcile Invoices',
            'Enable monotonic 9-state reconciliation for invoice.* webhook events',
        ));
    }

    public function handle(
        RequestInterface $request,
        ParametersInterface $configuration,
        ContextInterface $context
    ): HttpResponseInterface {
        $ctx = $request->getContext();
        if (!$ctx instanceof HttpRequestContext) {
            return $this->problemResponse(
                PaymosProblemDetails::fromError(400, 'http_context_required', 'Webhook verification requires an HTTP request context.')
            );
        }

        $httpRequest = $ctx->getRequest();
        $method = $httpRequest->getMethod();
        $headers = $httpRequest->getHeaders();
        $uri = $httpRequest->getUri();
        $rawPath = $uri->getPath();
        $rawQuery = $uri->getQuery();
        $requestUrl = $rawPath . (is_string($rawQuery) && $rawQuery !== '' ? '?' . $rawQuery : '');

        // Resolve Paymos connection & verifier
        try {
            $connectionId = $configuration->get('connection');
            if (!is_string($connectionId) && !is_int($connectionId)) {
                return $this->problemResponse(
                    PaymosProblemDetails::fromError(500, 'connection_not_configured', 'Paymos connection is not configured.')
                );
            }
            $client = $this->connector->getConnection($connectionId);
            if (!$client instanceof PaymosClient) {
                return $this->problemResponse(
                    PaymosProblemDetails::fromError(500, 'invalid_connection', 'Configured Fusio connection is not a Paymos client.')
                );
            }
            $verifier = PaymosWebhookVerifier::fromConfig($client->config());
        } catch (Throwable) {
            return $this->problemResponse(
                PaymosProblemDetails::fromError(500, 'webhook_config_error', 'Paymos webhook verifier is not properly configured.')
            );
        }

        // Strict pre-body framing preflight (405 -> 413 -> 415 -> 400) BEFORE reading body stream or touching ReplayStore
        try {
            $verifier->preflightHttpRequest($method, $headers, $requestUrl);
        } catch (WebhookVerificationException $e) {
            return $this->problemResponse($e->problem, $e->headers);
        }

        // Bounded raw body read (<= 1 MiB + 1 byte) AFTER pre-body preflight
        $rawBodyResult = self::readBoundedPsrStream($httpRequest->getBody());
        if ($rawBodyResult['too_large']) {
            return $this->problemResponse(
                PaymosProblemDetails::fromError(413, 'payload_too_large', 'Webhook payload exceeds the 1 MiB maximum allowed size.'),
                ['Connection' => 'close'],
            );
        }
        $rawBody = $rawBodyResult['body'];

        // Resolve ReplayStore AFTER preflight & bounded body check
        try {
            $store = $this->resolveReplayStore($configuration);
        } catch (Throwable) {
            return $this->problemResponse(
                PaymosProblemDetails::fromError(503, 'replay_store_unavailable', 'Webhook replay store is temporarily unavailable.'),
                ['Retry-After' => '5'],
            );
        }

        $reconcileEnabled = ($configuration->get('reconcile_invoices') === true);
        $nowSeconds = $this->clock !== null ? ($this->clock)() : null;

        $callback = function (array $event) use ($reconcileEnabled): mixed {
            $reconciled = null;
            $stateKey = null;
            if ($reconcileEnabled && str_starts_with((string) $event['event_type'], 'invoice.')) {
                $invoiceId = (string) ($event['data']['invoice_id'] ?? '');
                $stateKey = PaymosInvoiceReconciler::formatPartitionKey((bool) $event['is_test'], $invoiceId);
                $existing = $this->invoiceStates[$stateKey] ?? null;
                $reconciled = PaymosInvoiceReconciler::reconcileInvoiceEvent($existing, $event);
                if (!$reconciled['applied']) {
                    // Suppress downstream fulfillment hooks on stale/ignored events
                    return [
                        'applied'       => false,
                        'reconciled'    => false,
                        'reason'        => $reconciled['reason'],
                        'reorg_rewound' => false,
                        'invoice'       => $reconciled['invoice'],
                    ];
                }
            }

            $userResult = null;
            if ($this->onEvent !== null) {
                $userResult = ($this->onEvent)($event);
            }

            if ($reconciled !== null && $stateKey !== null) {
                $this->invoiceStates[$stateKey] = $reconciled['invoice'];
            }

            if (is_array($userResult)) {
                return $userResult;
            }

            return $reconciled !== null
                ? [
                    'applied'       => true,
                    'reconciled'    => true,
                    'reason'        => $reconciled['reason'],
                    'reorg_rewound' => $reconciled['reorg_rewound'],
                    'invoice'       => $reconciled['invoice'],
                ]
                : null;
        };

        $result = $verifier->handleHttpRequest(
            method: $method,
            headers: $headers,
            rawBody: $rawBody,
            replayStore: $store,
            onEvent: $callback,
            requestUrl: $requestUrl,
            nowSeconds: $nowSeconds,
        );

        return $this->response->build($result['status'], $result['headers'], $result['body']);
    }

    /**
     * Inspect reconciled invoice state (useful for unit tests and stateful workers).
     *
     * @return array<string, mixed>|null
     */
    public function getReconciledInvoiceState(bool $isTest, string $invoiceId): ?array
    {
        $key = PaymosInvoiceReconciler::formatPartitionKey($isTest, $invoiceId);

        return $this->invoiceStates[$key] ?? null;
    }

    private function resolveReplayStore(ParametersInterface $configuration): ReplayStoreInterface
    {
        if ($this->replayStore !== null) {
            return $this->replayStore;
        }
        $dir = $configuration->get('replay_store_path');
        if (is_string($dir) && trim($dir) !== '') {
            return new FileReplayStore(trim($dir));
        }
        if ($this->defaultReplayStore === null) {
            $this->defaultReplayStore = new InMemoryReplayStore();
        }

        return $this->defaultReplayStore;
    }

    /**
     * Read at most `MAX_WEBHOOK_BODY_BYTES + 1` bytes from a PSR-7 StreamInterface without unbounded buffering.
     *
     * @return array{body: string, too_large: bool}
     */
    private static function readBoundedPsrStream(StreamInterface $stream): array
    {
        $maxBytes = PaymosCatalog::MAX_WEBHOOK_BODY_BYTES;
        $reportedSize = $stream->getSize();
        if (is_int($reportedSize) && $reportedSize > $maxBytes) {
            return ['body' => '', 'too_large' => true];
        }

        if ($stream->isSeekable()) {
            $stream->rewind();
        }

        $buf = '';
        $limit = $maxBytes + 1;
        while (!$stream->eof() && strlen($buf) < $limit) {
            $remaining = $limit - strlen($buf);
            $chunk = $stream->read(min(8192, $remaining));
            if ($chunk === '') {
                break;
            }
            $buf .= $chunk;
        }

        if (strlen($buf) > $maxBytes) {
            return ['body' => '', 'too_large' => true];
        }

        return ['body' => $buf, 'too_large' => false];
    }

    /**
     * @param array<string, string> $extraHeaders
     */
    private function problemResponse(PaymosProblemDetails $problem, array $extraHeaders = []): HttpResponseInterface
    {
        return $this->response->build(
            $problem->status,
            PaymosProblemDetails::responseHeaders($extraHeaders),
            $problem->toArray(),
        );
    }
}
