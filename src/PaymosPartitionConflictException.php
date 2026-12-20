<?php

declare(strict_types=1);

namespace Paymos\Fusio;

/**
 * Thrown when an incoming invoice state or webhook attempts to cross live/sandbox
 * (`is_test`) environment partitions for the same `invoice_id`.
 */
final class PaymosPartitionConflictException extends PaymosStateException
{
    public readonly string $invoiceId;
    public readonly bool $existingIsTest;
    public readonly bool $incomingIsTest;

    public function __construct(string $invoiceId, bool $existingIsTest, bool $incomingIsTest)
    {
        $this->invoiceId = $invoiceId;
        $this->existingIsTest = $existingIsTest;
        $this->incomingIsTest = $incomingIsTest;

        $existingEnv = $existingIsTest ? 'test' : 'live';
        $incomingEnv = $incomingIsTest ? 'test' : 'live';
        parent::__construct(
            "Partition conflict for invoice {$invoiceId}: existing is {$existingEnv}, incoming is {$incomingEnv}.",
            403,
        );
    }
}
