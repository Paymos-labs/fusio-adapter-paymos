<?php

declare(strict_types=1);

namespace Paymos\Fusio;

/**
 * Thrown when invoice state sanitization or monotonic reconciliation encounters
 * a corrupt, contradictory, or immutable-field-violating payload.
 */
class PaymosStateException extends PaymosException
{
}
