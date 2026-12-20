<?php

declare(strict_types=1);

namespace Paymos\Fusio;

use Throwable;

/**
 * Thrown when the upstream Paymos endpoint returns an unexpected HTTP 3xx redirect.
 * Redirects are unconditionally disabled to prevent SSRF and HMAC header leakage.
 */
final class PaymosRedirectException extends PaymosException
{
    public readonly int $statusCode;

    public function __construct(int $statusCode, string $message = '', ?Throwable $previous = null)
    {
        $this->statusCode = $statusCode;
        $msg = $message !== ''
            ? $message
            : "Paymos API transport refused HTTP {$statusCode} redirect response.";
        parent::__construct($msg, $statusCode, $previous);
    }
}
