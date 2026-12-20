<?php

declare(strict_types=1);

namespace Paymos\Fusio\Http;

/**
 * Immutable HTTP response returned by a PaymosTransportInterface implementation.
 */
final class HttpResponse
{
    public readonly int $statusCode;

    /** @var array<string, list<string>> Lowercased header name -> header values */
    public readonly array $headers;

    public readonly string $body;

    /**
     * @param array<string, string|list<string>> $headers
     */
    public function __construct(int $statusCode, array $headers, string $body)
    {
        $this->statusCode = $statusCode;
        $normalized = [];
        foreach ($headers as $name => $value) {
            $lower = strtolower(trim((string) $name));
            if ($lower === '') {
                continue;
            }
            if (is_array($value)) {
                foreach ($value as $v) {
                    $normalized[$lower][] = trim((string) $v);
                }
            } else {
                $normalized[$lower][] = trim((string) $value);
            }
        }
        $this->headers = $normalized;
        $this->body = $body;
    }

    public function header(string $name): ?string
    {
        $lower = strtolower(trim($name));
        if (!isset($this->headers[$lower]) || $this->headers[$lower] === []) {
            return null;
        }

        return $this->headers[$lower][0];
    }

    /**
     * @return list<string>
     */
    public function headerValues(string $name): array
    {
        $lower = strtolower(trim($name));

        return $this->headers[$lower] ?? [];
    }
}
