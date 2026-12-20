<?php

declare(strict_types=1);

namespace Paymos\Fusio;

use Throwable;

/**
 * Thrown when incoming Paymos webhook framing, signature, environment, or payload validation fails.
 */
final class WebhookVerificationException extends PaymosException
{
    public readonly int $statusCode;
    public readonly string $errorCode;
    public readonly PaymosProblemDetails $problem;

    /** @var array<string, string> */
    public readonly array $headers;

    /**
     * @param array<string, string> $headers
     */
    public function __construct(
        int $statusCode,
        string $errorCode,
        string $detail,
        array $headers = [],
        ?Throwable $previous = null
    ) {
        $this->statusCode = $statusCode;
        $this->errorCode = $errorCode;
        $this->problem = PaymosProblemDetails::fromError($statusCode, $errorCode, $detail);
        $this->headers = $headers;

        parent::__construct($this->problem->detail ?? $this->problem->title, $statusCode, $previous);
    }
}
