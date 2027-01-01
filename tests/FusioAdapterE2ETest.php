<?php

declare(strict_types=1);

namespace Paymos\Fusio\Tests;

use Fusio\Engine\Action\Runtime;
use Fusio\Engine\Action\RuntimeInterface;
use Fusio\Engine\ConnectorInterface;
use Fusio\Engine\Context;
use Fusio\Engine\DispatcherInterface;
use Fusio\Engine\Form\Builder;
use Fusio\Engine\Model\User;
use Fusio\Engine\Parameters;
use Fusio\Engine\ProcessorInterface;
use Fusio\Engine\Response\Factory as ResponseFactory;
use Fusio\Engine\Test\EngineTestCaseTrait;
use InvalidArgumentException;
use Paymos\Fusio\Action\CreateInvoiceAction;
use Paymos\Fusio\Action\GetInvoiceAction;
use Paymos\Fusio\Action\VerifyWebhookAction;
use Paymos\Fusio\Adapter;
use Paymos\Fusio\Connection\PaymosConnection;
use Paymos\Fusio\Http\HttpResponse;
use Paymos\Fusio\PaymosClient;
use Paymos\Fusio\PaymosConfig;
use Paymos\Fusio\PaymosStateException;
use Paymos\Fusio\PaymosWebhookVerifier;
use Paymos\Fusio\Replay\FileReplayStore;
use Paymos\Fusio\Replay\InMemoryReplayStore;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Psr\SimpleCache\CacheInterface;
use PSX\Http\Stream\StringStream;
use PSX\Record\Record;

/**
 * End-to-end tests against real `fusio/engine` interfaces, Symfony DI container compilation,
 * `PaymosConnection` + `ping()`, `CreateInvoiceAction`, `GetInvoiceAction`, and `VerifyWebhookAction`.
 */
final class FusioAdapterE2ETest extends TestCase
{
    use EngineTestCaseTrait;

    private string $pkLive;
    private string $skLive;
    private string $rkLive;
    private string $whPrimary;
    private string $whPrevious;

    protected function setUp(): void
    {
        parent::setUp();
        $this->pkLive = implode('_', ['pk', 'live', 'fusio0123456789abcdef']);
        $this->skLive = implode('_', ['sk', 'live', 'fusio0123456789abcdef']);
        $this->rkLive = implode('_', ['rk', 'live', 'fusio0123456789abcdef']);
        $this->whPrimary = implode('_', ['whsec', 'fusio', 'primary', 'secret01']);
        $this->whPrevious = implode('_', ['whsec', 'fusio', 'previous', 'secret02']);
    }

    protected function getAdapterClass(): string
    {
        return Adapter::class;
    }

    public function testAdapterRegistersConnectionAndActionsInRealFusioContainer(): void
    {
        $adapter = new Adapter();
        self::assertFileExists($adapter->getContainerFile());
        self::assertSame($adapter->getContainerFile(), $adapter->getDefinitionFile());

        $connFactory = $this->getConnectionFactory();
        $connection = $connFactory->factory(PaymosConnection::class);
        self::assertInstanceOf(PaymosConnection::class, $connection);
        self::assertSame('Paymos', $connection->getName());

        $formBuilder = new Builder();
        $connection->configure($formBuilder, $this->getFormElementFactory());
        $form = $formBuilder->getForm();
        $elements = method_exists($form, 'getElements') ? $form->getElements() : ($form->getElement() ?? []);
        $names = array_map(static fn($el): ?string => $el->getName(), $elements);
        self::assertContains('api_key', $names);
        self::assertContains('payout_api_key', $names);
        self::assertContains('api_secret', $names);
        self::assertContains('webhook_secret', $names);
        self::assertContains('previous_webhook_secret', $names);
        self::assertContains('base_url', $names);
        self::assertContains('timeout_seconds', $names);

        $actionFactory = $this->getActionFactory();
        $createAction = $actionFactory->factory(CreateInvoiceAction::class);
        $getAction = $actionFactory->factory(GetInvoiceAction::class);
        $webhookAction = $actionFactory->factory(VerifyWebhookAction::class);

        self::assertInstanceOf(CreateInvoiceAction::class, $createAction);
        self::assertInstanceOf(GetInvoiceAction::class, $getAction);
        self::assertInstanceOf(VerifyWebhookAction::class, $webhookAction);
        self::assertSame('Paymos-Create-Invoice', $createAction->getName());
        self::assertSame('Paymos-Get-Invoice', $getAction->getName());
        self::assertSame('Paymos-Verify-Webhook', $webhookAction->getName());

        foreach ([$createAction, $getAction, $webhookAction] as $act) {
            $ab = new Builder();
            $act->configure($ab, $this->getFormElementFactory());
            $af = $ab->getForm();
            $aEls = method_exists($af, 'getElements') ? $af->getElements() : ($af->getElement() ?? []);
            $aNames = array_map(static fn($el): ?string => $el->getName(), $aEls);
            self::assertContains('connection', $aNames);
        }
    }

    public function testPaymosConnectionGetConnectionAndUnsignedPing(): void
    {
        $transport = new MockTransport();
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], '{"server_time":1750000000}'));
        $transport->enqueue(new HttpResponse(503, ['Content-Type' => 'application/json'], '{"detail":"down"}'));

        $connection = new PaymosConnection($transport);
        $client = $connection->getConnection(new Parameters([
            'api_key'                 => $this->pkLive,
            'payout_api_key'          => $this->rkLive,
            'api_secret'              => $this->skLive,
            'project_id'              => 'prj_fusio_1',
            'webhook_secret'          => $this->whPrimary,
            'previous_webhook_secret' => $this->whPrevious,
            'base_url'                => 'https://api.paymos.io',
            'timeout_seconds'         => '12',
        ]));

        self::assertInstanceOf(PaymosClient::class, $client);
        self::assertTrue($connection->ping($client));
        self::assertCount(1, $transport->requests);
        self::assertSame('GET', $transport->requests[0]['method']);
        self::assertSame('https://api.paymos.io/v1/time', $transport->requests[0]['url']);
        self::assertArrayNotHasKey('Authorization', $transport->requests[0]['headers']);
        self::assertArrayNotHasKey('X-Request-Timestamp', $transport->requests[0]['headers']);

        // Second ping fails gracefully returning false (never throws)
        self::assertFalse($connection->ping($client));
        self::assertFalse($connection->ping('not-a-client'));
    }

    public function testCreateAndGetInvoiceActionsEndToEnd(): void
    {
        $transport = new MockTransport();
        $client = $this->makeClient($transport);
        $runtime = $this->makeRuntime($client);
        $userContext = $this->makeUserContext(42);

        // 1) CreateInvoiceAction success (201) — binds client_id & scopes external_order_id to user 42
        $transport->enqueue(new HttpResponse(201, ['Content-Type' => 'application/json'], json_encode([
            'invoice_id'        => 'inv_fusio_101',
            'project_id'        => 'prj_fusio_1',
            'status'            => 'awaiting_client',
            'is_final'          => false,
            'is_test'           => false,
            'payment_url'       => 'https://pay.paymos.io/i/inv_fusio_101',
            'external_order_id' => 'u42_WGT_.abc123',
            'order'             => [
                'amount'      => '49.99',
                'currency'    => 'USD',
                'external_id' => 'u42_WGT_.abc123',
                'client_id'   => '42',
            ],
            'created_at'        => 1750000000,
            'updated_at'        => 1750000000,
        ], JSON_THROW_ON_ERROR)));

        $createAction = new CreateInvoiceAction($runtime);
        $req = $this->getRequest(
            method: 'POST',
            parsedBody: Record::fromArray([
                'amount'            => '49.99',
                'currency'          => 'USD',
                'external_order_id' => 'WGT_.abc123',
            ]),
        );

        $res = $createAction->handle($req, new Parameters(['connection' => 'paymos']), $userContext);
        self::assertSame(201, $res->getStatusCode());
        self::assertSame('nosniff', $res->getHeader('X-Content-Type-Options'));
        self::assertSame('no-store', $res->getHeader('Cache-Control'));
        $body = $res->getBody();
        self::assertIsArray($body);
        self::assertSame('inv_fusio_101', $body['invoice_id']);
        self::assertSame('https://pay.paymos.io/i/inv_fusio_101', $body['payment_url']);
        self::assertSame('u42_WGT_.abc123', $body['external_order_id']);

        $sentPayload = json_decode($transport->requests[0]['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('42', $sentPayload['client_id']);
        self::assertSame('prj_fusio_1', $sentPayload['project_id']);
        self::assertSame('u42_WGT_.abc123', $sentPayload['external_order_id']);

        // 2) CreateInvoiceAction rejects lowercase wgt_ external_order_id with RFC 9457 400
        $badReq = $this->getRequest(
            method: 'POST',
            parsedBody: Record::fromArray([
                'amount'            => '10.00',
                'currency'          => 'USD',
                'external_order_id' => 'wgt_blocked',
            ]),
        );
        $badRes = $createAction->handle($badReq, new Parameters(['connection' => 'paymos']), $userContext);
        self::assertSame(400, $badRes->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $badRes->getHeader('Content-Type'));
        self::assertSame('nosniff', $badRes->getHeader('X-Content-Type-Options'));
        self::assertSame('no-store', $badRes->getHeader('Cache-Control'));
        self::assertSame('validation_error', $badRes->getBody()['code']);

        // 3) GetInvoiceAction succeeds with valid checkout URL for owner and fails closed (502) on forged checkout URL
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'invoice_id'          => 'inv_fusio_101',
            'status'              => 'paid',
            'is_final'            => true,
            'is_test'             => false,
            'hosted_checkout_url' => 'https://checkout.paymos.io/invoice/inv_fusio_101',
            'order'               => [
                'client_id' => '42',
            ],
            'payment'             => [
                'network'  => 'TRC20',
                'chain_id' => 728126428,
                'currency' => 'USDT',
                'expected' => '49.99',
                'paid'     => '49.99',
            ],
        ], JSON_THROW_ON_ERROR)));

        $getAction = new GetInvoiceAction($runtime);
        $getRes = $getAction->handle(
            $this->getRequest('GET', ['id' => 'inv_fusio_101']),
            new Parameters(['connection' => 'paymos']),
            $userContext,
        );
        self::assertSame(200, $getRes->getStatusCode());
        self::assertSame('paid', $getRes->getBody()['status']);

        // Forged checkout URL -> fail-closed 502 RFC 9457
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'invoice_id'  => 'inv_fusio_101',
            'status'      => 'awaiting_client',
            'is_final'    => false,
            'is_test'     => false,
            'payment_url' => 'https://evil.example.com/i/inv_fusio_101',
            'order'       => ['client_id' => '42'],
        ], JSON_THROW_ON_ERROR)));

        $forgedRes = $getAction->handle(
            $this->getRequest('GET', ['id' => 'inv_fusio_101']),
            new Parameters(['connection' => 'paymos']),
            $userContext,
        );
        self::assertSame(502, $forgedRes->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $forgedRes->getHeader('Content-Type'));
        self::assertSame('invalid_upstream_response', $forgedRes->getBody()['code']);
    }

    public function testCreateAndGetInvoiceActionsEnforceAuthOwnershipAndParameterLocks(): void
    {
        $transport = new MockTransport();
        $client = $this->makeClient($transport);
        $runtime = $this->makeRuntime($client);
        $createAction = new CreateInvoiceAction($runtime);
        $getAction = new GetInvoiceAction($runtime);
        $params = new Parameters(['connection' => 'paymos']);

        $anonContext = $this->makeUserContext(0, true);
        $user42Context = $this->makeUserContext(42);

        // Anonymous calls fail closed with RFC 9457 401 and zero upstream requests
        $anonCreate = $createAction->handle(
            $this->getRequest('POST', [], [], [], Record::fromArray([
                'amount'            => '10.00',
                'currency'          => 'USD',
                'external_order_id' => 'ord_anon_1',
            ])),
            $params,
            $anonContext,
        );
        self::assertSame(401, $anonCreate->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $anonCreate->getHeader('Content-Type'));
        self::assertSame('authentication_required', $anonCreate->getBody()['code']);

        $anonGet = $getAction->handle(
            $this->getRequest('GET', ['id' => 'inv_fusio_101']),
            $params,
            $anonContext,
        );
        self::assertSame(401, $anonGet->getStatusCode());
        self::assertSame('authentication_required', $anonGet->getBody()['code']);
        self::assertCount(0, $transport->requests);

        // Non-overridable client_id, project_id, and customer_fee_percent fail closed with 403
        $spoofClient = $createAction->handle(
            $this->getRequest('POST', [], [], [], Record::fromArray([
                'amount'            => '10.00',
                'currency'          => 'USD',
                'external_order_id' => 'ord_spoof_client',
                'client_id'         => '99',
            ])),
            $params,
            $user42Context,
        );
        self::assertSame(403, $spoofClient->getStatusCode());
        self::assertSame('forbidden_client_id', $spoofClient->getBody()['code']);

        $spoofProject = $createAction->handle(
            $this->getRequest('POST', [], [], [], Record::fromArray([
                'amount'            => '10.00',
                'currency'          => 'USD',
                'external_order_id' => 'ord_spoof_project',
                'project_id'        => 'prj_other_99',
            ])),
            $params,
            $user42Context,
        );
        self::assertSame(403, $spoofProject->getStatusCode());
        self::assertSame('forbidden_project_id', $spoofProject->getBody()['code']);

        $spoofFee = $createAction->handle(
            $this->getRequest('POST', [], [], [], Record::fromArray([
                'amount'               => '10.00',
                'currency'             => 'USD',
                'external_order_id'    => 'ord_spoof_fee',
                'customer_fee_percent' => 10,
            ])),
            $params,
            $user42Context,
        );
        self::assertSame(403, $spoofFee->getStatusCode());
        self::assertSame('forbidden_customer_fee_percent', $spoofFee->getBody()['code']);
        self::assertCount(0, $transport->requests);

        // Already-prefixed external_order_id is not double-prefixed
        $transport->enqueue(new HttpResponse(201, ['Content-Type' => 'application/json'], json_encode([
            'invoice_id'        => 'inv_fusio_prefixed',
            'project_id'        => 'prj_fusio_1',
            'status'            => 'awaiting_client',
            'is_final'          => false,
            'is_test'           => false,
            'external_order_id' => 'u42_already_scoped',
            'order'             => ['client_id' => '42', 'amount' => '10.00', 'currency' => 'USD'],
        ], JSON_THROW_ON_ERROR)));
        $prefixedRes = $createAction->handle(
            $this->getRequest('POST', [], [], [], Record::fromArray([
                'amount'            => '10.00',
                'currency'          => 'USD',
                'external_order_id' => 'u42_already_scoped',
                'client_id'         => '42',
            ])),
            $params,
            $user42Context,
        );
        self::assertSame(201, $prefixedRes->getStatusCode());
        $sentPrefixed = json_decode($transport->requests[0]['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('u42_already_scoped', $sentPrefixed['external_order_id']);
        self::assertSame('42', $sentPrefixed['client_id']);

        // Cross-user invoice read in GetInvoiceAction returns 403 forbidden_invoice_access
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'invoice_id' => 'inv_fusio_other',
            'status'     => 'paid',
            'is_final'   => true,
            'is_test'    => false,
            'order'      => ['client_id' => '99'],
        ], JSON_THROW_ON_ERROR)));
        $crossUserGet = $getAction->handle(
            $this->getRequest('GET', ['id' => 'inv_fusio_other']),
            $params,
            $user42Context,
        );
        self::assertSame(403, $crossUserGet->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $crossUserGet->getHeader('Content-Type'));
        self::assertSame('forbidden_invoice_access', $crossUserGet->getBody()['code']);

        // Invoice with missing order.client_id fails closed with 403
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'invoice_id' => 'inv_fusio_unowned',
            'status'     => 'paid',
            'is_final'   => true,
            'is_test'    => false,
        ], JSON_THROW_ON_ERROR)));
        $unownedGet = $getAction->handle(
            $this->getRequest('GET', ['id' => 'inv_fusio_unowned']),
            $params,
            $user42Context,
        );
        self::assertSame(403, $unownedGet->getStatusCode());
        self::assertSame('forbidden_invoice_access', $unownedGet->getBody()['code']);

        // Explicit opt-in allows cross-user read and override flags when action configuration enables them
        $transport->enqueue(new HttpResponse(200, ['Content-Type' => 'application/json'], json_encode([
            'invoice_id' => 'inv_fusio_other',
            'status'     => 'paid',
            'is_final'   => true,
            'is_test'    => false,
            'order'      => ['client_id' => '99'],
        ], JSON_THROW_ON_ERROR)));
        $optInGet = $getAction->handle(
            $this->getRequest('GET', ['id' => 'inv_fusio_other']),
            new Parameters(['connection' => 'paymos', 'allow_cross_user_invoice_access' => true]),
            $user42Context,
        );
        self::assertSame(200, $optInGet->getStatusCode());
        self::assertSame('inv_fusio_other', $optInGet->getBody()['invoice_id']);
    }

    public function testVerifyWebhookActionFramingDualSecretReplayReconcileAnd503(): void
    {
        $now = 1750000100;
        $transport = new MockTransport();
        $client = $this->makeClient($transport);
        $runtime = $this->makeRuntime($client);
        $store = new InMemoryReplayStore();

        $handledEvents = [];
        $action = (new VerifyWebhookAction($runtime))
            ->withReplayStore($store)
            ->withClock(static fn(): int => $now)
            ->withEventHandler(static function (array $event) use (&$handledEvents): void {
                $handledEvents[] = $event['event_id'];
            });

        $params = new Parameters(['connection' => 'paymos', 'reconcile_invoices' => true]);

        // 405 before 413/415/400 with Allow: POST + Connection: close
        $res405 = $action->handle(
            $this->getRequest('GET', [], [], ['Content-Type' => 'text/plain', 'Content-Length' => '9999999'], null, new StringStream('{}')),
            $params,
            $this->getContext(),
        );
        self::assertSame(405, $res405->getStatusCode());
        self::assertSame('POST', $res405->getHeader('Allow'));
        self::assertSame('close', $res405->getHeader('Connection'));
        self::assertSame('application/problem+json; charset=utf-8', $res405->getHeader('Content-Type'));

        // 413 before 415/400 when Content-Length > 1 MiB (before reading body), and 413 on chunked > 1 MiB body
        $oversized = str_repeat('a', 1048577);
        $res413Header = $action->handle(
            $this->getRequest('POST', [], [], ['Content-Type' => 'text/plain', 'Content-Length' => '1048577'], null, new StringStream('{}')),
            $params,
            $this->getContext(),
        );
        self::assertSame(413, $res413Header->getStatusCode());
        self::assertSame('close', $res413Header->getHeader('Connection'));

        $res413Body = $action->handle(
            $this->getRequest('POST', [], [], ['Content-Type' => 'application/json'], null, new StringStream($oversized)),
            $params,
            $this->getContext(),
        );
        self::assertSame(413, $res413Body->getStatusCode());
        self::assertSame('close', $res413Body->getHeader('Connection'));

        // 415 on non-JSON Content-Type
        $res415 = $action->handle(
            $this->getRequest('POST', [], [], ['Content-Type' => 'text/plain'], null, new StringStream('{}')),
            $params,
            $this->getContext(),
        );
        self::assertSame(415, $res415->getStatusCode());
        self::assertSame('close', $res415->getHeader('Connection'));

        // 403 sandbox webhook on live connection BEFORE ReplayStore (never persisted!)
        $sandboxBody = json_encode([
            'event_id'    => 'evt_wrong_env',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => $now,
            'data'        => [
                'invoice_id' => 'inv_env_1',
                'status'     => 'paid',
                'is_final'   => true,
                'is_test'    => true,
            ],
        ], JSON_THROW_ON_ERROR);
        $res403 = $action->handle(
            $this->getRequest(
                'POST',
                [],
                [],
                [
                    'Content-Type'        => 'application/json',
                    'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($sandboxBody, $this->whPrimary, $now),
                ],
                null,
                new StringStream($sandboxBody),
            ),
            $params,
            $this->getContext(),
        );
        self::assertSame(403, $res403->getStatusCode());
        self::assertSame(0, $store->count(), '403 environment mismatch MUST NOT persist event into ReplayStore');

        // 200 valid delivery signed with PREVIOUS webhook secret (rotation) + monotonic reconciliation
        $confirmingBody = json_encode([
            'event_id'    => 'evt_live_1',
            'event_type'  => 'invoice.confirming',
            'version'     => 1,
            'occurred_at' => $now,
            'data'        => [
                'invoice_id' => 'inv_rot_1',
                'status'     => 'confirming',
                'is_final'   => false,
                'is_test'    => false,
                'payment'    => ['network' => 'TRC20', 'chain_id' => 728126428, 'currency' => 'USDT'],
            ],
        ], JSON_THROW_ON_ERROR);

        $res200 = $action->handle(
            $this->getRequest(
                'POST',
                [],
                [],
                [
                    'Content-Type'        => 'application/json',
                    'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($confirmingBody, $this->whPrevious, $now),
                ],
                null,
                new StringStream($confirmingBody),
            ),
            $params,
            $this->getContext(),
        );
        self::assertSame(200, $res200->getStatusCode());
        self::assertFalse($res200->getBody()['duplicate']);
        self::assertSame('confirming', $action->getReconciledInvoiceState(false, 'inv_rot_1')['status']);
        self::assertCount(1, $handledEvents);

        // Duplicate delivery returns 200 with duplicate=true without re-invoking callback
        $resDup = $action->handle(
            $this->getRequest(
                'POST',
                [],
                [],
                [
                    'Content-Type'        => 'application/json',
                    'X-Webhook-Signature' => PaymosWebhookVerifier::signPayload($confirmingBody, $this->whPrevious, $now),
                ],
                null,
                new StringStream($confirmingBody),
            ),
            $params,
            $this->getContext(),
        );
        self::assertSame(200, $resDup->getStatusCode());
        self::assertTrue($resDup->getBody()['duplicate']);
        self::assertCount(1, $handledEvents);

        // Throwing callback (including validation/state exceptions) -> scrubbed 503 + Retry-After: 5 + lease released!
        $shouldFail = true;
        $throwingAction = (new VerifyWebhookAction($runtime))
            ->withReplayStore($store)
            ->withClock(static fn(): int => $now)
            ->withEventHandler(function () use (&$shouldFail): void {
                if ($shouldFail) {
                    throw new PaymosStateException('Sensitive DB string with ' . $this->skLive);
                }
            });

        $retryBody = json_encode([
            'event_id'    => 'evt_retry_503',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => $now,
            'data'        => [
                'invoice_id' => 'inv_retry_1',
                'status'     => 'paid',
                'is_final'   => true,
                'is_test'    => false,
            ],
        ], JSON_THROW_ON_ERROR);
        $sigRetry = PaymosWebhookVerifier::signPayload($retryBody, $this->whPrimary, $now);

        $res503 = $throwingAction->handle(
            $this->getRequest(
                'POST',
                [],
                [],
                ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sigRetry],
                null,
                new StringStream($retryBody),
            ),
            new Parameters(['connection' => 'paymos']),
            $this->getContext(),
        );
        self::assertSame(503, $res503->getStatusCode());
        self::assertSame('5', $res503->getHeader('Retry-After'));
        self::assertSame('application/problem+json; charset=utf-8', $res503->getHeader('Content-Type'));
        $json503 = json_encode($res503->getBody(), JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('Sensitive DB', $json503);
        self::assertStringNotContainsString($this->skLive, $json503);

        // Retry now succeeds because lease was released!
        $shouldFail = false;
        $resRecovered = $throwingAction->handle(
            $this->getRequest(
                'POST',
                [],
                [],
                ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sigRetry],
                null,
                new StringStream($retryBody),
            ),
            new Parameters(['connection' => 'paymos']),
            $this->getContext(),
        );
        self::assertSame(200, $resRecovered->getStatusCode());
        self::assertFalse($resRecovered->getBody()['duplicate']);
    }

    public function testVerifyWebhookActionWithFileReplayStore(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'paymos_fusio_replay_' . bin2hex(random_bytes(6));
        try {
            $now = 1750000200;
            $transport = new MockTransport();
            $client = $this->makeClient($transport);
            $runtime = $this->makeRuntime($client);

            $action = (new VerifyWebhookAction($runtime))
                ->withClock(static fn(): int => $now);

            $payload = json_encode([
                'event_id'    => 'evt_file_store_1',
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => $now,
                'data'        => [
                    'invoice_id' => 'inv_file_1',
                    'status'     => 'paid',
                    'is_final'   => true,
                    'is_test'    => false,
                ],
            ], JSON_THROW_ON_ERROR);
            $sig = PaymosWebhookVerifier::signPayload($payload, $this->whPrimary, $now);
            $params = new Parameters(['connection' => 'paymos', 'replay_store_path' => $tmpDir]);

            $r1 = $action->handle(
                $this->getRequest('POST', [], [], ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sig], null, new StringStream($payload)),
                $params,
                $this->getContext(),
            );
            self::assertSame(200, $r1->getStatusCode());
            self::assertFalse($r1->getBody()['duplicate']);

            $r2 = $action->handle(
                $this->getRequest('POST', [], [], ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sig], null, new StringStream($payload)),
                $params,
                $this->getContext(),
            );
            self::assertSame(200, $r2->getStatusCode());
            self::assertTrue($r2->getBody()['duplicate']);
        } finally {
            if (is_dir($tmpDir)) {
                foreach (glob($tmpDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
                    @unlink($f);
                }
                @rmdir($tmpDir);
            }
        }
    }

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

    private function makeClient(MockTransport $transport): PaymosClient
    {
        return new PaymosClient(
            new PaymosConfig(
                apiKey: $this->pkLive,
                apiSecret: $this->skLive,
                payoutApiKey: $this->rkLive,
                projectId: 'prj_fusio_1',
                webhookSecret: $this->whPrimary,
                previousWebhookSecret: $this->whPrevious,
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

        $processor = $this->createStub(ProcessorInterface::class);
        $dispatcher = $this->createStub(DispatcherInterface::class);
        $cache = $this->createStub(CacheInterface::class);

        return new Runtime(
            $connector,
            new ResponseFactory(),
            $processor,
            $dispatcher,
            new NullLogger(),
            $cache,
        );
    }
}
