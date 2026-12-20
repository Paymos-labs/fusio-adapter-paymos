<?php

declare(strict_types=1);

namespace Paymos\Fusio;

use Throwable;

/**
 * Thrown when the Paymos Merchant API returns a non-2xx HTTP response.
 */
final class PaymosApiException extends PaymosException
{
    public readonly int $statusCode;
    public readonly PaymosProblemDetails $problem;
    public readonly ?string $requestId;
    public readonly ?int $retryAfterSeconds;
    public readonly bool $retryable;

    public function __construct(
        int $statusCode,
        PaymosProblemDetails $problem,
        ?string $requestId = null,
        ?int $retryAfterSeconds = null,
        bool $retryable = false,
        ?Throwable $previous = null
    ) {
        $this->statusCode = $statusCode;
        $this->problem = $problem;
        $this->requestId = $requestId !== null ? PaymosRedactor::sanitizeForDisplay($requestId) : null;
        $this->retryAfterSeconds = $retryAfterSeconds;
        $this->retryable = $retryable;

        $summary = $problem->detail ?? $problem->title;
        parent::__construct("Paymos API HTTP {$statusCode}: {$summary}", $statusCode, $previous);
    }

    /**
     * @return array<string, mixed>
     */
    public function toProblemArray(): array
    {
        return $this->problem->toArray();
    }
}
