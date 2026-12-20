<?php

declare(strict_types=1);

namespace Paymos\Fusio\Http;

use Paymos\Fusio\PaymosException;

/**
 * Fail-closed IPv4 CIDR denylist, allowlist-first IPv6 (2000::/3 minus all 9 special-purpose
 * subranges), `%` zone ID and bracketed-IPv4 rejection, and DNS-pinning host resolver.
 *
 * Blocks:
 * - IPv4 non-public ranges: 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
 *   172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15,
 *   198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4.
 * - IPv6: EVERYTHING outside Global Unicast 2000::/3 (loopback, unspecified, ULA, link-local,
 *   site-local, IPv4-mapped/compatible/translated, NAT64, discard, multicast, unallocated) PLUS
 *   all 9 special-purpose subranges inside 2000::/3:
 *   2001::/32 (Teredo), 2001:2::/48 (Benchmarking), 2001:3::/32 (AMT), 2001:10::/28 (ORCHID),
 *   2001:20::/28 (ORCHIDv2), 2001:30::/28 (DRIP), 2001:db8::/32 (Docs), 2002::/16 (6to4),
 *   3fff::/20 (Docs RFC 9637).
 */
final class PaymosSsrfGuard
{
    /** @var list<array{0: string, 1: int}> */
    private const IPV4_DENY_CIDRS = [
        ['0.0.0.0', 8],
        ['10.0.0.0', 8],
        ['100.64.0.0', 10],
        ['127.0.0.0', 8],
        ['169.254.0.0', 16],
        ['172.16.0.0', 12],
        ['192.0.0.0', 24],
        ['192.0.2.0', 24],
        ['192.88.99.0', 24],
        ['192.168.0.0', 16],
        ['198.18.0.0', 15],
        ['198.51.100.0', 24],
        ['203.0.113.0', 24],
        ['224.0.0.0', 4],
        ['240.0.0.0', 4],
    ];

    /** @var list<array{0: string, 1: int}> */
    private const IPV6_SPECIAL_DENY_CIDRS = [
        ['2001::', 32],     // Teredo (RFC 4380)
        ['2001:2::', 48],   // Benchmarking (RFC 5180)
        ['2001:3::', 32],   // AMT (RFC 7450)
        ['2001:10::', 28],  // ORCHID (RFC 4843)
        ['2001:20::', 28],  // ORCHIDv2 (RFC 7343)
        ['2001:30::', 28],  // DRIP (RFC 9374)
        ['2001:db8::', 32], // Documentation (RFC 3849)
        ['2002::', 16],     // 6to4 (RFC 3056)
        ['3fff::', 20],     // Documentation (RFC 9637)
    ];

    /**
     * Returns true ONLY for canonical loopback literals: `127.0.0.1`, `::1`, or `[::1]`
     * (never `[127.0.0.1]` and never `%` zone identifiers).
     */
    public static function isCanonicalLoopbackIp(string $address): bool
    {
        $trimmed = strtolower(trim($address));
        if ($trimmed === '' || str_contains($trimmed, '%')) {
            return false;
        }

        return $trimmed === '127.0.0.1' || $trimmed === '::1' || $trimmed === '[::1]';
    }

    /**
     * Fail-closed SSRF IP classifier.
     * Returns true for ANY non-public IPv4/IPv6 address, `%` zone ID, bracketed IPv4 (`[1.1.1.1]`),
     * non-canonical leading-zero IPv4, or unparseable input.
     */
    public static function isPrivateOrDisallowedIp(string $address): bool
    {
        $trimmed = strtolower(trim($address));
        if ($trimmed === '' || strlen($trimmed) > 64 || str_contains($trimmed, '%')) {
            return true;
        }

        $clean = $trimmed;
        $bracketed = false;
        if (str_starts_with($clean, '[') && str_ends_with($clean, ']')) {
            $bracketed = true;
            $clean = substr($clean, 1, -1);
        }
        if ($clean === '' || str_contains($clean, '[') || str_contains($clean, ']')) {
            return true;
        }

        // Strict dotted-quad IPv4 check (no octal/hex/leading zeros, no bracketed IPv4)
        if (filter_var($clean, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            if ($bracketed) {
                return true;
            }
            if (preg_match('/\A(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}\z/', $clean) !== 1) {
                return true;
            }
            $packed = inet_pton($clean);
            if ($packed === false || strlen($packed) !== 4) {
                return true;
            }
            foreach (self::IPV4_DENY_CIDRS as [$cidrBase, $prefix]) {
                if (self::matchesCidrBinary($packed, $cidrBase, $prefix, 4)) {
                    return true;
                }
            }

            return false;
        }

        // Strict IPv6 check: allowlist-first 2000::/3 minus 9 special subranges
        if (filter_var($clean, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $packed = inet_pton($clean);
            if ($packed === false || strlen($packed) !== 16) {
                return true;
            }
            if (!self::matchesCidrBinary($packed, '2000::', 3, 16)) {
                return true;
            }
            foreach (self::IPV6_SPECIAL_DENY_CIDRS as [$cidrBase, $prefix]) {
                if (self::matchesCidrBinary($packed, $cidrBase, $prefix, 16)) {
                    return true;
                }
            }

            return false;
        }

        return true;
    }

    /**
     * Assert that a single resolved IP address is allowed under the current loopback policy.
     *
     * @throws PaymosException
     */
    public static function assertResolvedIpAllowed(string $address, bool $allowLoopbackHttp): void
    {
        if ($allowLoopbackHttp) {
            if (!self::isCanonicalLoopbackIp($address)) {
                throw new PaymosException('SSRF guard blocked non-loopback IP address in loopback test mode.');
            }

            return;
        }
        if (self::isPrivateOrDisallowedIp($address)) {
            throw new PaymosException('SSRF guard blocked connection to non-public IP address.');
        }
    }

    /**
     * Resolve $hostname, validate EVERY returned IP address against the SSRF guard, and return
     * a single pinned IP for `CURLOPT_RESOLVE` so curl never performs a second DNS lookup.
     *
     * @param (callable(string): list<string>)|null $dnsResolver
     * @return array{host: string, address: string, family: int}
     * @throws PaymosException
     */
    public static function resolveAndPinHost(
        string $hostname,
        bool $allowLoopbackHttp = false,
        ?callable $dnsResolver = null
    ): array {
        $trimmed = trim($hostname);
        if ($trimmed === '' || str_contains($trimmed, '%')) {
            throw new PaymosException('SSRF guard blocked empty host or IPv6 zone identifier.');
        }

        $cleanHost = $trimmed;
        $bracketed = false;
        if (str_starts_with($cleanHost, '[') && str_ends_with($cleanHost, ']')) {
            $bracketed = true;
            $cleanHost = substr($cleanHost, 1, -1);
        }
        if ($cleanHost === '' || str_contains($cleanHost, '[') || str_contains($cleanHost, ']')) {
            throw new PaymosException('SSRF guard blocked malformed bracketed hostname.');
        }

        $isV4 = filter_var($cleanHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
        $isV6 = !$isV4 && filter_var($cleanHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;

        if ($bracketed && !$isV6) {
            throw new PaymosException('SSRF guard blocked bracketed non-IPv6 literal.');
        }
        if ($isV4 || $isV6) {
            self::assertResolvedIpAllowed($cleanHost, $allowLoopbackHttp);

            return [
                'host'    => $cleanHost,
                'address' => $cleanHost,
                'family'  => $isV4 ? 4 : 6,
            ];
        }

        $resolvedIps = $dnsResolver !== null
            ? $dnsResolver($cleanHost)
            : self::systemDnsLookup($cleanHost);

        if (!is_array($resolvedIps) || $resolvedIps === []) {
            throw new PaymosException('SSRF guard blocked empty DNS resolution result.');
        }

        $selectedAddress = null;
        $selectedFamily = 0;

        foreach ($resolvedIps as $ip) {
            if (!is_string($ip) || $ip === '' || str_contains($ip, '%')) {
                throw new PaymosException('SSRF guard blocked malformed DNS record.');
            }
            $trimmedIp = trim($ip);
            $recV4 = filter_var($trimmedIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
            $recV6 = !$recV4 && filter_var($trimmedIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
            if (!$recV4 && !$recV6) {
                throw new PaymosException('SSRF guard blocked unparseable DNS IP address.');
            }
            self::assertResolvedIpAllowed($trimmedIp, $allowLoopbackHttp);
            if ($selectedAddress === null) {
                $selectedAddress = $trimmedIp;
                $selectedFamily = $recV4 ? 4 : 6;
            }
        }

        if ($selectedAddress === null) {
            throw new PaymosException('SSRF guard blocked empty DNS resolution result.');
        }

        return [
            'host'    => $cleanHost,
            'address' => $selectedAddress,
            'family'  => $selectedFamily,
        ];
    }

    /**
     * Format a `CURLOPT_RESOLVE` entry (`host:port:ip`, bracketing IPv6 addresses when needed).
     */
    public static function formatCurlResolveEntry(string $host, int $port, string $pinnedIp): string
    {
        $cleanHost = (str_starts_with($host, '[') && str_ends_with($host, ']'))
            ? substr($host, 1, -1)
            : $host;
        $formattedIp = (str_contains($pinnedIp, ':') && !str_starts_with($pinnedIp, '['))
            ? '[' . $pinnedIp . ']'
            : $pinnedIp;

        return "{$cleanHost}:{$port}:{$formattedIp}";
    }

    /**
     * @return list<string>
     */
    private static function systemDnsLookup(string $host): array
    {
        $ips = [];
        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        if (is_array($records)) {
            foreach ($records as $record) {
                if (isset($record['ip']) && is_string($record['ip'])) {
                    $ips[] = $record['ip'];
                } elseif (isset($record['ipv6']) && is_string($record['ipv6'])) {
                    $ips[] = $record['ipv6'];
                }
            }
        }
        if ($ips === []) {
            $v4 = @gethostbynamel($host);
            if (is_array($v4)) {
                foreach ($v4 as $addr) {
                    if (is_string($addr)) {
                        $ips[] = $addr;
                    }
                }
            }
        }

        return array_values(array_unique($ips));
    }

    private static function matchesCidrBinary(string $packedIp, string $cidrBase, int $prefix, int $byteLen): bool
    {
        $packedBase = inet_pton($cidrBase);
        if ($packedBase === false || strlen($packedBase) !== $byteLen) {
            return false;
        }
        $fullBytes = intdiv($prefix, 8);
        $remBits = $prefix % 8;

        for ($i = 0; $i < $fullBytes; $i++) {
            if ($packedIp[$i] !== $packedBase[$i]) {
                return false;
            }
        }
        if ($remBits > 0) {
            $mask = (0xFF << (8 - $remBits)) & 0xFF;
            if ((ord($packedIp[$fullBytes]) & $mask) !== (ord($packedBase[$fullBytes]) & $mask)) {
                return false;
            }
        }

        return true;
    }
}
