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
use Paymos\Fusio\PaymosApiException;
use Paymos\Fusio\PaymosClient;
use Paymos\Fusio\PaymosException;
use Paymos\Fusio\PaymosProblemDetails;
use Paymos\Fusio\PaymosRedirectException;
use Paymos\Fusio\PaymosRedactor;
use Paymos\Fusio\PaymosStateException;
use PSX\Http\Environment\HttpResponseInterface;
use Throwable;

/**
 * Fusio Action that retrieves and normalizes a Paymos invoice via `GET /v1/invoices/{id}`
 * with fail-closed Hosted Checkout URL verification (`checkout.paymos.io` / `pay.paymos.io`
 * bound strictly to `invoice_id`) and coupled `(network, chain_id)` validation.
 */
final class GetInvoiceAction extends ActionAbstract
{
    public function getName(): string
    {
        return 'Paymos-Get-Invoice';
    }

    public function configure(BuilderInterface $builder, ElementFactoryInterface $elementFactory): void
    {
        $builder->add($elementFactory->newConnection(
            'connection',
            'Connection',
            'The Paymos connection to use',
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

            $allowUnauthenticated = $configuration->get('allow_unauthenticated') === true;
            $authenticatedUserId = self::resolveAuthenticatedUserId($context->getUser());
            if (!$allowUnauthenticated && $authenticatedUserId === null) {
                return $this->problemResponse(
                    PaymosProblemDetails::fromError(
                        401,
                        'authentication_required',
                        'An authenticated Fusio user is required to fetch a Paymos invoice.',
                    )
                );
            }

            $invoiceId = self::extractInvoiceId($request);
            if ($invoiceId === null) {
                return $this->problemResponse(
                    PaymosProblemDetails::fromError(400, 'missing_invoice_id', 'A valid Paymos invoice identifier (inv_*) is required.')
                );
            }

            $invoice = $client->getInvoice($invoiceId);

            $allowCrossUser = $configuration->get('allow_cross_user_invoice_access') === true;
            if (!$allowCrossUser) {
                $ownerClientId = null;
                if (
                    isset($invoice['order'])
                    && is_array($invoice['order'])
                    && isset($invoice['order']['client_id'])
                    && is_string($invoice['order']['client_id'])
                ) {
                    $trimmedOwner = trim($invoice['order']['client_id']);
                    if ($trimmedOwner !== '') {
                        $ownerClientId = $trimmedOwner;
                    }
                }

                if (
                    $authenticatedUserId === null
                    || $ownerClientId === null
                    || !hash_equals($authenticatedUserId, $ownerClientId)
                ) {
                    return $this->problemResponse(
                        PaymosProblemDetails::fromError(
                            403,
                            'forbidden_invoice_access',
                            'You do not have permission to access this Paymos invoice.',
                        )
                    );
                }
            }

            $scrubbed = PaymosRedactor::redactObject($invoice, $client->config()->secretValues());

            return $this->response->build(
                200,
                [
                    'Content-Type'           => 'application/json; charset=utf-8',
                    'X-Content-Type-Options' => 'nosniff',
                    'Cache-Control'          => 'no-store',
                ],
                $scrubbed,
            );
        } catch (InvalidArgumentException) {
            return $this->problemResponse(
                PaymosProblemDetails::fromError(400, 'invalid_invoice_id', 'Invalid Paymos invoice identifier.')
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
                PaymosProblemDetails::fromError(
                    502,
                    'invalid_upstream_response',
                    'Paymos API returned an invoice failing checkout URL, status, or chain_id verification.',
                )
            );
        } catch (PaymosException) {
            return $this->problemResponse(
                PaymosProblemDetails::fromError(502, 'upstream_transport_error', 'Failed to communicate with Paymos Merchant API.')
            );
        } catch (Throwable) {
            return $this->problemResponse(
                PaymosProblemDetails::fromError(500, 'internal_error', 'Unexpected error while fetching Paymos invoice.')
            );
        }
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

    private static function extractInvoiceId(RequestInterface $request): ?string
    {
        foreach (['id', 'invoice_id'] as $param) {
            $val = $request->get($param);
            if (is_string($val)) {
                if (PaymosRedactor::containsControlChar($val)) {
                    throw new InvalidArgumentException('Invoice identifier must not contain control characters.');
                }
                $trimmed = trim($val);
                if ($trimmed !== '') {
                    return $trimmed;
                }
            }
        }
        $ctx = $request->getContext();
        if ($ctx instanceof HttpRequestContext) {
            foreach (['id', 'invoice_id'] as $param) {
                $val = $ctx->getParameter($param);
                if (is_string($val)) {
                    if (PaymosRedactor::containsControlChar($val)) {
                        throw new InvalidArgumentException('Invoice identifier must not contain control characters.');
                    }
                    $trimmed = trim($val);
                    if ($trimmed !== '') {
                        return $trimmed;
                    }
                }
            }
        }

        return null;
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
