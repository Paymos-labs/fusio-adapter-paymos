<?php

declare(strict_types=1);

namespace Paymos\Fusio;

use RuntimeException;
use Throwable;

/**
 * Base exception for all Paymos Fusio adapter failures.
 *
 * Always scrubs secrets and ANSI/control sequences from the exception message.
 */
class PaymosException extends RuntimeException
{
    public function __construct(string $message = '', int $code = 0, ?Throwable $previous = null)
    {
        $safe = PaymosRedactor::sanitizeForDisplay($message);
        parent::__construct($safe !== '' ? $safe : 'Paymos operation failed.', $code, $previous);
    }
}
