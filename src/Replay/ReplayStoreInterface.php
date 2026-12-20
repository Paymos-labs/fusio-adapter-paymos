<?php

declare(strict_types=1);

namespace Paymos\Fusio\Replay;

/**
 * Two-stage idempotent webhook replay store contract (`begin -> complete | release`).
 *
 * Prevents duplicate side effects under concurrent webhook retries while releasing leases
 * cleanly when downstream business handlers fail (returning 503 + Retry-After).
 */
interface ReplayStoreInterface
{
    /**
     * Attempt to acquire an exclusive processing lease for $eventId at $nowSeconds.
     *
     * @return array{status: 'acquired'|'in_flight'|'processed', lease_token?: string}
     */
    public function begin(string $eventId, ?int $nowSeconds = null): array;

    /**
     * Mark $eventId as durably processed if $leaseToken matches the active lease.
     */
    public function complete(string $eventId, string $leaseToken, ?int $nowSeconds = null): bool;

    /**
     * Release an active in-flight lease on transient handler error so Paymos may retry cleanly.
     */
    public function release(string $eventId, string $leaseToken): bool;
}
