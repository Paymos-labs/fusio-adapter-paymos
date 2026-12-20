<?php

declare(strict_types=1);

namespace Paymos\Fusio\Http;

use Paymos\Fusio\PaymosException;

/**
 * Minimal HTTP transport abstraction for PaymosClient (enables deterministic unit testing
 * alongside the hardened CurlPaymosTransport).
 */
interface PaymosTransportInterface
{
    /**
     * @param array<string, string> $headers
     * @throws PaymosException
     */
    public function send(
        string $method,
        string $url,
        array $headers,
        string $body,
        int $timeoutSeconds,
        bool $allowLoopbackHttp = false
    ): HttpResponse;
}
