<?php

declare(strict_types=1);

namespace Paymos\Fusio\Action;

use Fusio\Engine\ActionAbstract;
use Fusio\Engine\ContextInterface;
use Fusio\Engine\Form\BuilderInterface;
use Fusio\Engine\Form\ElementFactoryInterface;
use Fusio\Engine\ParametersInterface;
use Fusio\Engine\Request\HttpRequestContext;
use Fusio\Engine\RequestInterface;
use InvalidArgumentException;
use JsonException;
use Paymos\Fusio\PaymosApiException;
use Paymos\Fusio\PaymosCatalog;
use Paymos\Fusio\PaymosClient;
use Paymos\Fusio\PaymosException;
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

            $extracted = self::extractPayload($request);
            if ($extracted['too_large']) {
                return $this->problemResponse(
                    PaymosProblemDetails::fromError(413, 'payload_too_large', 'Request payload exceeds the 1 MiB maximum allowed size.'),
                    ['Connection' => 'close'],
                );
            }
            $payload = $extracted['payload'];
            if ($payload === null) {
                return $this->problemResponse(
                    PaymosProblemDetails::fromError(400, 'invalid_payload', 'Request body must be a valid JSON object.')
                );
            }

            $configProjectId = $configuration->get('project_id');
            if (
                (!isset($payload['project_id']) || $payload['project_id'] === null || $payload['project_id'] === '')
                && is_string($configProjectId)
                && trim($configProjectId) !== ''
            ) {
                $payload['project_id'] = trim($configProjectId);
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
     * @return array{payload: array<string, mixed>|null, too_large: bool}
     */
    private static function extractPayload(RequestInterface $request): array
    {
        // When an HTTP raw body stream is present, enforce bounded streaming read (<= 1 MiB)
        // and strict duplicate-key / nesting-depth checks BEFORE relying on any pre-parsed Record.
        $ctx = $request->getContext();
        $rawHttpBody = null;
        if ($ctx instanceof HttpRequestContext) {
            $streamResult = self::readBoundedPsrStream($ctx->getRequest()->getBody());
            if ($streamResult['too_large']) {
                return ['payload' => null, 'too_large' => true];
            }
            if (trim($streamResult['body']) !== '') {
                $rawHttpBody = $streamResult['body'];
                if (preg_match('//u', $rawHttpBody) !== 1 || PaymosRedactor::containsRawLoneJsonSurrogate($rawHttpBody)) {
                    throw new InvalidArgumentException('Request body must be valid UTF-8 JSON without lone surrogates.');
                }
                PaymosJsonGuard::assertNoDuplicateKeys($rawHttpBody, 16);
            }
        }

        $payload = $request->getPayload();
        if ($payload instanceof RecordInterface) {
            $arr = $payload->getAll();
            if ($arr !== []) {
                return ['payload' => self::normalizeDecodedObject($arr), 'too_large' => false];
            }
        } elseif (is_array($payload) && $payload !== []) {
            if (array_is_list($payload)) {
                return ['payload' => null, 'too_large' => false];
            }

            return ['payload' => self::normalizeDecodedObject($payload), 'too_large' => false];
        } elseif (is_object($payload)) {
            $vars = get_object_vars($payload);
            if ($vars !== []) {
                return ['payload' => self::normalizeDecodedObject($vars), 'too_large' => false];
            }
        }

        // Fallback: parse exact raw HTTP JSON body when Fusio did not pre-parse into Record
        if ($rawHttpBody !== null) {
            try {
                $decoded = json_decode($rawHttpBody, true, 18, JSON_THROW_ON_ERROR);
            } catch (JsonException) {
                return ['payload' => null, 'too_large' => false];
            }
            if (is_array($decoded) && !array_is_list($decoded)) {
                return ['payload' => self::normalizeDecodedObject($decoded), 'too_large' => false];
            }
        }

        return ['payload' => null, 'too_large' => false];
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
