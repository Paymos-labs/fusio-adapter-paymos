<?php

declare(strict_types=1);

namespace Paymos\Fusio\Replay;

use InvalidArgumentException;
use Paymos\Fusio\PaymosException;
use Paymos\Fusio\PaymosRedactor;

/**
 * Symlink-, ancestor-symlink-, hardlink-, inode-, permission-, tampering-, and
 * capacity-hardened file-backed two-stage webhook replay store.
 *
 * Security invariants:
 * - Walks EVERY ancestor directory prefix from root down to `$directory` before `mkdir`/`realpath`
 *   and on every operation, throwing fail-closed if ANY ancestor or leaf is a symlink.
 * - Uses `umask(0077)` around directory and entry file creation so files are born `0600` atomically
 *   (NEVER calling `chmod($path)` before `lstat`/`fstat` verification).
 * - Uses exclusive `flock(LOCK_EX)` plus post-open `fstat`/`lstat` regular-file, inode, device,
 *   `nlink === 1`, POSIX UID, and `($mode & 0077) === 0` verification.
 * - Fails CLOSED (`PaymosException`) on corrupt/tampered entries or symlink entries in `complete()`/`release()`.
 * - Re-verifies inode identity under `LOCK_EX` immediately before `unlink()` in `release()`.
 * - Enforces bounded `maxEntries` capacity with expired-entry pruning sweep and fail-closed overflow.
 */
final class FileReplayStore implements ReplayStoreInterface
{
    private const MAX_RECORD_BYTES = 4096;

    private readonly string $directory;
    private readonly int $leaseTtlSeconds;
    private readonly int $ttlSeconds;
    private readonly int $maxEntries;

    /**
     * @throws InvalidArgumentException|PaymosException
     */
    public function __construct(
        string $directory,
        int $leaseTtlSeconds = 300,
        int $ttlSeconds = 86400,
        int $maxEntries = 10000
    ) {
        $trimmed = rtrim(trim($directory), "/\\");
        if ($trimmed === '' || PaymosRedactor::containsControlChar($trimmed) || str_contains($trimmed, "\0")) {
            throw new InvalidArgumentException('Replay store directory path is invalid.');
        }
        if ($leaseTtlSeconds < 1 || $leaseTtlSeconds > 86400) {
            throw new InvalidArgumentException('leaseTtlSeconds must be between 1 and 86400.');
        }
        if ($ttlSeconds < 1 || $ttlSeconds > 2592000) {
            throw new InvalidArgumentException('ttlSeconds must be between 1 and 2592000.');
        }
        if ($maxEntries < 1 || $maxEntries > 1000000) {
            throw new InvalidArgumentException('maxEntries must be between 1 and 1000000.');
        }

        // [H5] Walk EVERY ancestor prefix before mkdir / realpath and reject any symlink
        self::assertNoSymlinkAncestors($trimmed);

        if (!is_dir($trimmed)) {
            $oldUmask = umask(0077);
            try {
                if (!@mkdir($trimmed, 0700, true) && !is_dir($trimmed)) {
                    throw new PaymosException('Failed to create replay store directory.');
                }
            } finally {
                umask($oldUmask);
            }
        }

        self::assertNoSymlinkAncestors($trimmed);

        $real = realpath($trimmed);
        if ($real === false || !is_dir($real)) {
            throw new PaymosException('Failed to resolve replay store directory.');
        }
        self::assertNoSymlinkAncestors($real);

        if (DIRECTORY_SEPARATOR === '/') {
            $dirStat = @lstat($real);
            if ($dirStat === false || (($dirStat['mode'] & 0170000) !== 0040000)) {
                throw new PaymosException('Replay store path is not a regular directory.');
            }
            if (function_exists('posix_geteuid') && (int) $dirStat['uid'] !== posix_geteuid()) {
                throw new PaymosException('Replay store directory ownership mismatch.');
            }
        }

        $this->directory = $real;
        $this->leaseTtlSeconds = $leaseTtlSeconds;
        $this->ttlSeconds = $ttlSeconds;
        $this->maxEntries = $maxEntries;
    }

    public function begin(string $eventId, ?int $nowSeconds = null): array
    {
        $now = $nowSeconds ?? time();
        self::assertNoSymlinkAncestors($this->directory);
        $path = $this->entryPath($eventId);

        if (is_link($path)) {
            throw new PaymosException('Replay store entry is a symbolic link.');
        }

        // [H7] Enforce bounded maxEntries capacity with expired-file pruning sweep for new entries
        if (!file_exists($path)) {
            $entries = $this->listEntryFiles();
            if (count($entries) >= $this->maxEntries) {
                $this->pruneExpiredEntries($entries, $now);
                $remaining = $this->listEntryFiles();
                if (count($remaining) >= $this->maxEntries) {
                    throw new PaymosException('Replay store capacity exhausted.');
                }
            }
        }

        $fh = $this->openLockedHardenedFile($path);

        try {
            $existing = $this->readRecord($fh);
            if ($existing !== null && $existing['expires_at'] > $now) {
                return ['status' => $existing['state']];
            }

            $leaseToken = bin2hex(random_bytes(16));
            $this->writeRecord($fh, [
                'state'       => 'in_flight',
                'expires_at'  => $now + $this->leaseTtlSeconds,
                'lease_token' => $leaseToken,
            ]);

            return [
                'status'      => 'acquired',
                'lease_token' => $leaseToken,
            ];
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }

    public function complete(string $eventId, string $leaseToken, ?int $nowSeconds = null): bool
    {
        $now = $nowSeconds ?? time();
        self::assertNoSymlinkAncestors($this->directory);
        $path = $this->entryPath($eventId);

        // [H8] Throw fail-closed on symlink entries instead of silently returning false
        if (is_link($path)) {
            throw new PaymosException('Replay store entry is a symbolic link.');
        }
        if (!file_exists($path)) {
            return false;
        }
        $fh = $this->openLockedHardenedFile($path);

        try {
            $existing = $this->readRecord($fh);
            if (
                $existing === null
                || $existing['state'] !== 'in_flight'
                || !hash_equals($existing['lease_token'], $leaseToken)
            ) {
                return false;
            }

            $this->writeRecord($fh, [
                'state'       => 'processed',
                'expires_at'  => $now + $this->ttlSeconds,
                'lease_token' => '',
            ]);

            return true;
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }

    public function release(string $eventId, string $leaseToken): bool
    {
        self::assertNoSymlinkAncestors($this->directory);
        $path = $this->entryPath($eventId);

        // [H8] Throw fail-closed on symlink entries instead of silently returning false
        if (is_link($path)) {
            throw new PaymosException('Replay store entry is a symbolic link.');
        }
        if (!file_exists($path)) {
            return false;
        }
        $fh = $this->openLockedHardenedFile($path);

        try {
            $existing = $this->readRecord($fh);
            if (
                $existing === null
                || $existing['state'] !== 'in_flight'
                || !hash_equals($existing['lease_token'], $leaseToken)
            ) {
                return false;
            }

            // [H8] Re-verify inode identity under LOCK_EX immediately before unlink
            $this->assertSameInodeLocked($path, $fh);
            ftruncate($fh, 0);
            fflush($fh);
            @unlink($path);

            return true;
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }

    /**
     * Walk every ancestor component of $rawPath and throw fail-closed if ANY existing component is a symlink.
     *
     * @throws PaymosException
     */
    private static function assertNoSymlinkAncestors(string $rawPath): void
    {
        $normalized = str_replace('\\', '/', $rawPath);
        $isAbsolutePosix = str_starts_with($normalized, '/');
        $drivePrefix = '';

        if (preg_match('/\A([A-Za-z]:)\/(.*)\z/', $normalized, $m) === 1) {
            $drivePrefix = $m[1];
            $remainder = $m[2];
        } else {
            $remainder = ltrim($normalized, '/');
        }

        $segments = $remainder === '' ? [] : explode('/', $remainder);
        $current = $drivePrefix !== '' ? $drivePrefix : ($isAbsolutePosix ? '' : '.');

        foreach ($segments as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                throw new PaymosException('Replay store path must not contain parent-directory traversal.');
            }
            $current = ($current === '' || $current === '.')
                ? ($isAbsolutePosix ? '/' . $seg : $seg)
                : $current . '/' . $seg;

            clearstatcache(true, $current);
            if (is_link($current)) {
                throw new PaymosException('Replay store path contains a symbolic link component.');
            }
        }
    }

    private function entryPath(string $eventId): string
    {
        $hash = hash('sha256', $eventId);

        return $this->directory . DIRECTORY_SEPARATOR . $hash . '.replay.json';
    }

    /**
     * @return list<string>
     */
    private function listEntryFiles(): array
    {
        $files = @glob($this->directory . DIRECTORY_SEPARATOR . '*.replay.json');

        return is_array($files) ? array_values($files) : [];
    }

    /**
     * Sweep and safely unlink expired `.replay.json` files.
     *
     * @param list<string> $entryFiles
     */
    private function pruneExpiredEntries(array $entryFiles, int $now): void
    {
        foreach ($entryFiles as $path) {
            if (is_link($path)) {
                continue;
            }
            try {
                $fh = $this->openLockedHardenedFile($path);
            } catch (PaymosException) {
                continue;
            }
            try {
                $rec = $this->readRecord($fh);
                if ($rec !== null && $rec['expires_at'] <= $now) {
                    $this->assertSameInodeLocked($path, $fh);
                    ftruncate($fh, 0);
                    fflush($fh);
                    @unlink($path);
                }
            } catch (PaymosException) {
                // Leave corrupt entries intact (fail-closed)
            } finally {
                flock($fh, LOCK_UN);
                fclose($fh);
            }
        }
    }

    /**
     * Open $path with `umask(0077)` and exclusive `flock(LOCK_EX)`, verifying directory and file
     * are non-symlinks, regular files (`S_IFREG`), single hardlink (`nlink <= 1`), matching inode/dev,
     * matching POSIX UID, and strict `0600` mode (`($mode & 0077) === 0`).
     *
     * @return resource
     * @throws PaymosException
     */
    private function openLockedHardenedFile(string $path)
    {
        self::assertNoSymlinkAncestors($this->directory);
        clearstatcache(true, $path);
        if (is_link($path)) {
            throw new PaymosException('Replay store entry is a symbolic link.');
        }

        // [H8] Create with umask(0077) so new files are born 0600 atomically (never chmod before lstat/fstat!)
        $oldUmask = umask(0077);
        try {
            $fh = @fopen($path, 'c+b');
        } finally {
            umask($oldUmask);
        }

        if ($fh === false) {
            throw new PaymosException('Failed to open replay store entry.');
        }

        if (!flock($fh, LOCK_EX)) {
            fclose($fh);
            throw new PaymosException('Failed to lock replay store entry.');
        }

        try {
            $fstat = $this->assertSameInodeLocked($path, $fh);

            // Reject hardlinks (nlink must be <= 1)
            if ((int) $fstat['nlink'] > 1) {
                throw new PaymosException('Replay store entry has unexpected hardlink count.');
            }

            // Verify POSIX ownership and restrictive file mode (no group/other permission bits)
            if (DIRECTORY_SEPARATOR === '/') {
                if (function_exists('posix_geteuid') && (int) $fstat['uid'] !== posix_geteuid()) {
                    throw new PaymosException('Replay store entry ownership mismatch.');
                }
                if (((int) $fstat['mode'] & 0077) !== 0) {
                    throw new PaymosException('Replay store entry has overly permissive file mode.');
                }
            }
        } catch (PaymosException $e) {
            flock($fh, LOCK_UN);
            fclose($fh);
            throw $e;
        }

        return $fh;
    }

    /**
     * Verify under LOCK_EX that $path is still a non-symlink regular file whose inode/device match $fh.
     *
     * @param resource $fh
     * @return array<int|string, int>
     * @throws PaymosException
     */
    private function assertSameInodeLocked(string $path, $fh): array
    {
        clearstatcache(true, $path);
        if (is_link($path)) {
            throw new PaymosException('Replay store entry became a symbolic link.');
        }
        $lstat = @lstat($path);
        $fstat = fstat($fh);
        if ($lstat === false || $fstat === false) {
            throw new PaymosException('Failed to verify replay store file metadata.');
        }
        if (($fstat['mode'] & 0170000) !== 0100000 || ($lstat['mode'] & 0170000) !== 0100000) {
            throw new PaymosException('Replay store entry is not a regular file.');
        }
        if ($lstat['ino'] !== $fstat['ino'] || $lstat['dev'] !== $fstat['dev']) {
            throw new PaymosException('Replay store entry failed inode identity check.');
        }

        return $fstat;
    }

    /**
     * Read and strictly validate an entry record; fails CLOSED on any non-empty corrupt/tampered file!
     *
     * @param resource $fh
     * @return array{state: 'in_flight'|'processed', expires_at: int, lease_token: string}|null
     * @throws PaymosException
     */
    private function readRecord($fh): ?array
    {
        rewind($fh);
        $raw = stream_get_contents($fh, self::MAX_RECORD_BYTES + 1);
        if (!is_string($raw)) {
            throw new PaymosException('Failed to read replay store entry.');
        }
        if ($raw === '') {
            return null;
        }
        if (strlen($raw) > self::MAX_RECORD_BYTES) {
            throw new PaymosException('Replay store entry exceeds maximum allowed size.');
        }

        $decoded = json_decode($raw, true);
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new PaymosException('Replay store entry contains corrupt JSON.');
        }

        $state = $decoded['state'] ?? null;
        $expiresAt = $decoded['expires_at'] ?? null;
        $leaseToken = $decoded['lease_token'] ?? null;
        if (
            ($state !== 'in_flight' && $state !== 'processed')
            || !is_int($expiresAt)
            || !is_string($leaseToken)
            || ($state === 'in_flight' && $leaseToken === '')
        ) {
            throw new PaymosException('Replay store entry failed schema validation.');
        }

        return [
            'state'       => $state,
            'expires_at'  => $expiresAt,
            'lease_token' => $leaseToken,
        ];
    }

    /**
     * @param resource $fh
     * @param array{state: 'in_flight'|'processed', expires_at: int, lease_token: string} $record
     * @throws PaymosException
     */
    private function writeRecord($fh, array $record): void
    {
        $json = json_encode($record, JSON_THROW_ON_ERROR);
        rewind($fh);
        ftruncate($fh, 0);
        $written = fwrite($fh, $json);
        fflush($fh);
        if ($written !== strlen($json)) {
            throw new PaymosException('Failed to persist replay store record.');
        }
    }
}
