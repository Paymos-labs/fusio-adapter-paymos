<?php

declare(strict_types=1);

namespace Paymos\Fusio\Tests;

use Closure;
use Paymos\Fusio\Http\HttpResponse;
use Paymos\Fusio\Http\PaymosTransportInterface;
use Paymos\Fusio\PaymosException;

/**
 * Deterministic mock HTTP transport for unit and Fusio E2E tests.
 */
final class MockTransport implements PaymosTransportInterface
{
    /** @var list<array{method: string, url: string, headers: array<string, string>, body: string, timeout: int, allow_loopback: bool}> */
    public array $requests = [];

    /** @var list<HttpResponse|PaymosException|Closure> */
    private array $queue = [];

    public function enqueue(HttpResponse|PaymosException|Closure $item): void
    {
        $this->queue[] = $item;
    }

    public function send(
        string $method,
        string $url,
        array $headers,
        string $body,
        int $timeoutSeconds,
        bool $allowLoopbackHttp = false
    ): HttpResponse {
        $record = [
            'method'         => $method,
            'url'            => $url,
            'headers'        => $headers,
            'body'           => $body,
            'timeout'        => $timeoutSeconds,
            'allow_loopback' => $allowLoopbackHttp,
        ];
        $this->requests[] = $record;

        if ($this->queue === []) {
            throw new PaymosException('MockTransport queue exhausted.');
        }

        $next = array_shift($this->queue);
        if ($next instanceof PaymosException) {
            throw $next;
        }
        if ($next instanceof Closure) {
            $result = $next($record);
            if ($result instanceof PaymosException) {
                throw $result;
            }
            if (!$result instanceof HttpResponse) {
                throw new PaymosException('MockTransport closure must return HttpResponse.');
            }

            return $result;
        }

        return $next;
    }
}
