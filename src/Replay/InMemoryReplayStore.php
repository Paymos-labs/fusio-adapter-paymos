<?php

declare(strict_types=1);

namespace Paymos\Fusio\Replay;

use InvalidArgumentException;
use SplPriorityQueue;

/**
 * Process-local two-stage webhook replay store with binary min-heap TTL eviction
 * supporting out-of-order `nowSeconds`, bounded memory (`maxEntries`), and 128-bit lease tokens.
 */
final class InMemoryReplayStore implements ReplayStoreInterface
{
    private readonly int $maxEntries;
    private readonly int $leaseTtlSeconds;
    private readonly int $ttlSeconds;

    /**
     * @var array<string, array{
     *     state: 'in_flight'|'processed',
     *     expires_at: int,
     *     lease_token: string,
     *     version: int
     * }>
     */
    private array $entries = [];

    /**
     * Min-heap keyed by negative expiry priority (lazy deletion via version number).
     *
     * @var SplPriorityQueue<int, array{id: string, expires_at: int, version: int}>
     */
    private SplPriorityQueue $expiryHeap;

    private int $versionCounter = 0;

    public function __construct(
        int $maxEntries = 10000,
        int $leaseTtlSeconds = 300,
        int $ttlSeconds = 86400
    ) {
        if ($maxEntries < 1 || $maxEntries > 1000000) {
            throw new InvalidArgumentException('maxEntries must be between 1 and 1000000.');
        }
        if ($leaseTtlSeconds < 1 || $leaseTtlSeconds > 86400) {
            throw new InvalidArgumentException('leaseTtlSeconds must be between 1 and 86400.');
        }
        if ($ttlSeconds < 1 || $ttlSeconds > 2592000) {
            throw new InvalidArgumentException('ttlSeconds must be between 1 and 2592000.');
        }

        $this->maxEntries = $maxEntries;
        $this->leaseTtlSeconds = $leaseTtlSeconds;
        $this->ttlSeconds = $ttlSeconds;
        $this->expiryHeap = new SplPriorityQueue();
        $this->expiryHeap->setExtractFlags(SplPriorityQueue::EXTR_DATA);
    }

    public function begin(string $eventId, ?int $nowSeconds = null): array
    {
        $now = $nowSeconds ?? time();
        $this->evictExpired($now);

        if (isset($this->entries[$eventId])) {
            $entry = $this->entries[$eventId];
            if ($entry['expires_at'] <= $now) {
                unset($this->entries[$eventId]);
            } else {
                return ['status' => $entry['state']];
            }
        }

        // Enforce maxEntries cap by evicting earliest-expiring live entry if needed
        while (count($this->entries) >= $this->maxEntries && !$this->expiryHeap->isEmpty()) {
            $top = $this->expiryHeap->extract();
            $id = $top['id'];
            if (isset($this->entries[$id]) && $this->entries[$id]['version'] === $top['version']) {
                unset($this->entries[$id]);
            }
        }

        $leaseToken = bin2hex(random_bytes(16));
        $expiresAt = $now + $this->leaseTtlSeconds;
        $version = ++$this->versionCounter;

        $this->entries[$eventId] = [
            'state'       => 'in_flight',
            'expires_at'  => $expiresAt,
            'lease_token' => $leaseToken,
            'version'     => $version,
        ];
        $this->expiryHeap->insert(
            ['id' => $eventId, 'expires_at' => $expiresAt, 'version' => $version],
            -$expiresAt,
        );

        return [
            'status'      => 'acquired',
            'lease_token' => $leaseToken,
        ];
    }

    public function complete(string $eventId, string $leaseToken, ?int $nowSeconds = null): bool
    {
        $now = $nowSeconds ?? time();
        if (!isset($this->entries[$eventId])) {
            return false;
        }
        $entry = $this->entries[$eventId];
        if ($entry['state'] !== 'in_flight' || !hash_equals($entry['lease_token'], $leaseToken)) {
            return false;
        }

        $expiresAt = $now + $this->ttlSeconds;
        $version = ++$this->versionCounter;
        $this->entries[$eventId] = [
            'state'       => 'processed',
            'expires_at'  => $expiresAt,
            'lease_token' => '',
            'version'     => $version,
        ];
        $this->expiryHeap->insert(
            ['id' => $eventId, 'expires_at' => $expiresAt, 'version' => $version],
            -$expiresAt,
        );

        return true;
    }

    public function release(string $eventId, string $leaseToken): bool
    {
        if (!isset($this->entries[$eventId])) {
            return false;
        }
        $entry = $this->entries[$eventId];
        if ($entry['state'] !== 'in_flight' || !hash_equals($entry['lease_token'], $leaseToken)) {
            return false;
        }
        unset($this->entries[$eventId]);

        return true;
    }

    public function count(): int
    {
        return count($this->entries);
    }

    private function evictExpired(int $now): void
    {
        while (!$this->expiryHeap->isEmpty()) {
            $top = $this->expiryHeap->top();
            $id = $top['id'];
            if (!isset($this->entries[$id]) || $this->entries[$id]['version'] !== $top['version']) {
                $this->expiryHeap->extract();
                continue;
            }
            if ($top['expires_at'] <= $now) {
                $this->expiryHeap->extract();
                unset($this->entries[$id]);
                continue;
            }
            break;
        }
    }
}
