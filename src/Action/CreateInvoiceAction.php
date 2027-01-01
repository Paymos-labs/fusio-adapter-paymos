<?php

declare(strict_types=1);

namespace Paymos\Fusio\Action;

use Fusio\Engine\ActionAbstract;
use Fusio\Engine\ContextInterface;
use Fusio\Engine\Form\BuilderInterface;
use Fusio\Engine\Form\ElementFactoryInterface;
use Fusio\Engine\Model\UserInterface;
use Fusio\Engine\ParametersInterface;
use Fusio\Engine\Request\HttpRequestContext;
use Fusio\Engine\RequestInterface;
use InvalidArgumentException;
use JsonException;
use Paymos\Fusio\PaymosApiException;
use Paymos\Fusio\PaymosCatalog;
use Paymos\Fusio\PaymosClient;
use Paymos\Fusio\PaymosException;
use Paymos\Fusio\PaymosInvoiceReconciler;
use Paymos\Fusio\PaymosJsonGuard;
use Paymos\Fusio\PaymosProblemDetails;
use Paymos\Fusio\PaymosRedirectException;
use Paymos\Fusio\PaymosRedactor;
use Paymos\Fusio\PaymosStateException;
use Psr\Http\Message\StreamInterface;
use PSX\Http\Environment\HttpResponseInterface;
use PSX\Record\RecordInterface;
use Throwable;

/**
 * Fusio Action that validates and creates Paymos Hosted Checkout invoices via `POST /v1/invoices`.
 *
 * Returns scrubbed JSON on success (HTTP 201) or RFC 9457 Problem Details
 * (`application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`)
 * on validation, upstream, or runtime failure.
 */
final class CreateInvoiceAction extends ActionAbstract
{
    public function getName(): string
    {
        return 'Paymos-Create-Invoice';
    }

    public function configure(BuilderInterface $builder, ElementFactoryInterface $elementFactory): void
    {
        $builder->add($elementFactory->newConnection(
            'connection',
            'Connection',
            'The Paymos connection to use',
        ));
        $builder->add($elementFactory->newInput(
            'project_id',
            'Default Project ID',
            'text',
            'Optional Paymos project_id (prj_*) applied when omitted from request payload',
        ));
    }

    public function handle(
        RequestInterface $request,
        ParametersInterface $configuration,
        ContextInterface $context
    ): HttpResponseInterface {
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

            $rawStream = self::readHttpBodyIfPresent($request);
            if ($rawStream['too_large']) {
                return $this->problemResponse(
                    PaymosProblemDetails::fromError(413, 'payload_too_large', 'Request payload exceeds the 1 MiB maximum allowed size.'),
                    ['Connection' => 'close'],
                );
            }

            $allowUnauthenticated = $configuration->get('allow_unauthenticated') === true;
            $authenticatedUserId = self::resolveAuthenticatedUserId($context->getUser());
            if (!$allowUnauthenticated && $authenticatedUserId === null) {
                return $this->problemResponse(
                    PaymosProblemDetails::fromError(
                        401,
                        'authentication_required',
                        'An authenticated Fusio user is required to create a Paymos invoice.',
                    )
                );
            }

            $payload = self::extractPayload($request, $rawStream['body']);
            if ($payload === null) {
                return $this->problemResponse(
                    PaymosProblemDetails::fromError(400, 'invalid_payload', 'Request body must be a valid JSON object.')
                );
            }

            $configuredProjectId = null;
            $configProjectId = $configuration->get('project_id');
            if (is_string($configProjectId) && trim($configProjectId) !== '') {
                $configuredProjectId = trim($configProjectId);
            } elseif ($client->config()->projectId !== null && trim($client->config()->projectId) !== '') {
                $configuredProjectId = trim($client->config()->projectId);
            }

            $allowProjectIdOverride = $configuration->get('allow_project_id_override') === true;
            if (!$allowProjectIdOverride) {
                if (array_key_exists('project_id', $payload) && $payload['project_id'] !== null) {
                    if (!is_string($payload['project_id'])) {
                        return $this->problemResponse(
                            PaymosProblemDetails::fromError(
                                403,
                                'forbidden_project_id',
                                'Overriding project_id is not permitted by this action configuration.',
                            )
                        );
                    }
                    $providedProjectId = trim($payload['project_id']);
                    if ($providedProjectId !== '' && ($configuredProjectId === null || $providedProjectId !== $configuredProjectId)) {
                        return $this->problemResponse(
                            PaymosProblemDetails::fromError(
                                403,
                                'forbidden_project_id',
                                'Overriding project_id is not permitted by this action configuration.',
                            )
                        );
                    }
                }
                if ($configuredProjectId !== null) {
                    $payload['project_id'] = $configuredProjectId;
                }
            } elseif (
                (!isset($payload['project_id']) || $payload['project_id'] === null || $payload['project_id'] === '')
                && $configuredProjectId !== null
            ) {
                $payload['project_id'] = $configuredProjectId;
            }

            $resolvedConfiguredFee = self::resolveConfiguredFeePercent($configuration->get('customer_fee_percent'));
            $allowCustomerFeeOverride = $configuration->get('allow_customer_fee_override') === true;
            if (!$allowCustomerFeeOverride) {
                if (array_key_exists('customer_fee_percent', $payload) && $payload['customer_fee_percent'] !== null) {
                    $callerFee = $payload['customer_fee_percent'];
                    $matchesConfigured = $resolvedConfiguredFee !== null
                        && is_int($callerFee)
                        && $callerFee === $resolvedConfiguredFee;
                    if (!$matchesConfigured) {
                        return $this->problemResponse(
                            PaymosProblemDetails::fromError(
                                403,
                                'forbidden_customer_fee_percent',
                                'Overriding customer_fee_percent is not permitted by this action configuration.',
                            )
                        );
                    }
                }
                if ($resolvedConfiguredFee !== null) {
                    $payload['customer_fee_percent'] = $resolvedConfiguredFee;
                }
            } elseif (
                (!array_key_exists('customer_fee_percent', $payload) || $payload['customer_fee_percent'] === null)
                && $resolvedConfiguredFee !== null
            ) {
                $payload['customer_fee_percent'] = $resolvedConfiguredFee;
            }

            $allowClientIdOverride = $configuration->get('allow_client_id_override') === true;
            if ($authenticatedUserId !== null && !$allowClientIdOverride) {
                if (array_key_exists('client_id', $payload) && $payload['client_id'] !== null) {
                    if (
                        !is_string($payload['client_id'])
                        || (trim($payload['client_id']) !== '' && trim($payload['client_id']) !== $authenticatedUserId)
                    ) {
                        return $this->problemResponse(
                            PaymosProblemDetails::fromError(
                                403,
                                'forbidden_client_id',
                                'client_id must match the authenticated Fusio user.',
                            )
                        );
                    }
                }
                $payload['client_id'] = $authenticatedUserId;
            }

            $allowExternalOrderIdOverride = $configuration->get('allow_external_order_id_override') === true;
            if (
                $authenticatedUserId !== null
                && !$allowExternalOrderIdOverride
                && array_key_exists('external_order_id', $payload)
                && is_string($payload['external_order_id'])
            ) {
                $validatedOrderId = PaymosInvoiceReconciler::validateExternalOrderId(
                    $payload['external_order_id'],
                    PaymosInvoiceReconciler::MAX_ID_LENGTH,
                    true,
                );
                $prefix = 'u' . $authenticatedUserId . '_';
                if (!str_starts_with($validatedOrderId, $prefix)) {
                    $scoped = $prefix . $validatedOrderId;
                    if (mb_strlen($scoped, 'UTF-8') > PaymosInvoiceReconciler::MAX_ID_LENGTH) {
                        $scoped = rtrim(mb_substr($scoped, 0, PaymosInvoiceReconciler::MAX_ID_LENGTH, 'UTF-8'));
                    }
                    $payload['external_order_id'] = $scoped;
                } else {
                    $payload['external_order_id'] = $validatedOrderId;
                }
            }

            $invoice = $client->createInvoice($payload);
            $scrubbed = PaymosRedactor::redactObject($invoice, $client->config()->secretValues());

            return $this->response->build(
                201,
                [
                    'Content-Type'           => 'application/json; charset=utf-8',
                    'X-Content-Type-Options' => 'nosniff',
                    'Cache-Control'          => 'no-store',
                ],
                $scrubbed,
            );
        } catch (InvalidArgumentException) {
            return $this->problemResponse(
                PaymosProblemDetails::fromError(
                    400,
                    'validation_error',
                    'Invalid invoice parameters. Check project_id, amount, currency, network, external_order_id, and products.',
                )
            );
        } catch (PaymosApiException $e) {
            $extra = [];
            if ($e->retryAfterSeconds !== null) {
                $extra['Retry-After'] = (string) $e->retryAfterSeconds;
            }

            return $this->problemResponse($e->problem, $extra);
        } catch (PaymosRedirectException) {
            return $this->problemResponse(
                PaymosProblemDetails::fromError(502, 'upstream_redirect', 'Paymos API returned an unexpected redirect response.')
            );
        } catch (PaymosStateException) {
            return $this->problemResponse(
                PaymosProblemDetails::fromError(502, 'invalid_upstream_response', 'Paymos API returned an invalid invoice payload.')
            );
        } catch (PaymosException) {
            return $this->problemResponse(
                PaymosProblemDetails::fromError(502, 'upstream_transport_error', 'Failed to communicate with Paymos Merchant API.')
            );
        } catch (Throwable) {
            return $this->problemResponse(
                PaymosProblemDetails::fromError(500, 'internal_error', 'Unexpected error while creating Paymos invoice.')
            );
        }
    }

    /**
     * @return array{body: ?string, too_large: bool}
     */
    private static function readHttpBodyIfPresent(RequestInterface $request): array
    {
        $ctx = $request->getContext();
        if (!$ctx instanceof HttpRequestContext) {
            return ['body' => null, 'too_large' => false];
        }

        $streamResult = self::readBoundedPsrStream($ctx->getRequest()->getBody());
        if ($streamResult['too_large']) {
            return ['body' => null, 'too_large' => true];
        }

        return ['body' => $streamResult['body'], 'too_large' => false];
    }

    private static function resolveAuthenticatedUserId(mixed $user): ?string
    {
        if (!$user instanceof UserInterface || $user->isAnonymous()) {
            return null;
        }
        $id = $user->getId();
        if ($id <= 0) {
            return null;
        }
        $trimmed = trim((string) $id);

        return $trimmed !== '' ? $trimmed : null;
    }

    private static function resolveConfiguredFeePercent(mixed $raw): ?int
    {
        if (is_int($raw)) {
            return ($raw >= 0 && $raw <= 100) ? $raw : null;
        }
        if (is_string($raw) && preg_match('/\A(?:0|[1-9][0-9]*)\z/', trim($raw)) === 1) {
            $parsed = (int) trim($raw);

            return ($parsed >= 0 && $parsed <= 100) ? $parsed : null;
        }

        return null;
    }

    /**
     * @return array<string, mixed>|null
     */
    private static function extractPayload(RequestInterface $request, ?string $streamBody): ?array
    {
        // When an HTTP raw body stream is present, enforce strict UTF-8 / duplicate-key /
        // nesting-depth checks BEFORE relying on any pre-parsed Record.
        $rawHttpBody = null;
        if ($streamBody !== null && trim($streamBody) !== '') {
            $rawHttpBody = $streamBody;
            if (preg_match('//u', $rawHttpBody) !== 1 || PaymosRedactor::containsRawLoneJsonSurrogate($rawHttpBody)) {
                throw new InvalidArgumentException('Request body must be valid UTF-8 JSON without lone surrogates.');
            }
            PaymosJsonGuard::assertNoDuplicateKeys($rawHttpBody, 16);
        }

        $payload = $request->getPayload();
        if ($payload instanceof RecordInterface) {
            $arr = $payload->getAll();
            if ($arr !== []) {
                return self::normalizeDecodedObject($arr);
            }
        } elseif (is_array($payload) && $payload !== []) {
            if (array_is_list($payload)) {
                return null;
            }

            return self::normalizeDecodedObject($payload);
        } elseif (is_object($payload)) {
            $vars = get_object_vars($payload);
            if ($vars !== []) {
                return self::normalizeDecodedObject($vars);
            }
        }

        // Fallback: parse exact raw HTTP JSON body when Fusio did not pre-parse into Record
        if ($rawHttpBody !== null) {
            try {
                $decoded = json_decode($rawHttpBody, true, 18, JSON_THROW_ON_ERROR);
            } catch (JsonException) {
                return null;
            }
            if (is_array($decoded) && !array_is_list($decoded)) {
                return self::normalizeDecodedObject($decoded);
            }
        }

        return null;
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
     * Recursively convert PSX RecordInterface / stdClass values to associative arrays while preserving strict scalar types.
     * Fails closed on excessive nesting depth (> 16).
     *
     * @param array<mixed> $input
     * @return array<mixed>
     */
    private static function normalizeDecodedObject(array $input, int $depth = 0): array
    {
        if ($depth > 16) {
            throw new InvalidArgumentException('Request payload exceeded maximum nesting depth.');
        }
        $out = [];
        foreach ($input as $k => $v) {
            if ($v instanceof RecordInterface) {
                $out[$k] = self::normalizeDecodedObject($v->getAll(), $depth + 1);
            } elseif (is_array($v)) {
                $out[$k] = self::normalizeDecodedObject($v, $depth + 1);
            } elseif ($v instanceof \stdClass) {
                $out[$k] = self::normalizeDecodedObject(get_object_vars($v), $depth + 1);
            } else {
                $out[$k] = $v;
            }
        }

        return $out;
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
