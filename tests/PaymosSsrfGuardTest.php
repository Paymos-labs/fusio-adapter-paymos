<?php

declare(strict_types=1);

namespace Paymos\Fusio\Tests;

use Paymos\Fusio\Http\CurlPaymosTransport;
use Paymos\Fusio\Http\PaymosSsrfGuard;
use Paymos\Fusio\PaymosException;
use PHPUnit\Framework\TestCase;

/**
 * Verifies IPv4 CIDR denylist, IPv6 allowlist-first 2000::/3 minus all 9 special subranges,
 * `%` zone ID and bracketed IPv4 rejection, and DNS-pinning host resolution.
 */
final class PaymosSsrfGuardTest extends TestCase
{
    public function testIpv4DenylistAndPublicAllow(): void
    {
        $blocked = [
            '0.0.0.0',
            '10.0.0.1',
            '100.64.0.1',
            '127.0.0.1',
            '169.254.169.254',
            '172.16.0.1',
            '192.0.0.1',
            '192.0.2.1',
            '192.88.99.1',
            '192.168.1.1',
            '198.18.0.1',
            '198.51.100.1',
            '203.0.113.1',
            '224.0.0.1',
            '240.0.0.1',
            '255.255.255.255',
            // Bracketed IPv4 & zone IDs MUST fail closed
            '[1.1.1.1]',
            '[127.0.0.1]',
            '1.1.1.1%eth0',
        ];

        foreach ($blocked as $ip) {
            self::assertTrue(PaymosSsrfGuard::isPrivateOrDisallowedIp($ip), "Expected IPv4 {$ip} blocked");
        }

        self::assertFalse(PaymosSsrfGuard::isPrivateOrDisallowedIp('1.1.1.1'));
        self::assertFalse(PaymosSsrfGuard::isPrivateOrDisallowedIp('8.8.8.8'));
        self::assertFalse(PaymosSsrfGuard::isPrivateOrDisallowedIp('104.18.10.20'));
    }

    public function testIpv6AllowlistFirstAndAllNineSpecialSubranges(): void
    {
        $blocked = [
            // Outside 2000::/3
            '::',
            '::1',
            '[::1]',
            'fc00::1',
            'fd12:3456::1',
            'fe80::1',
            'fec0::1',
            'ff02::1',
            '::ffff:1.1.1.1',
            '::ffff:127.0.0.1',
            '64:ff9b::1.1.1.1',
            '100::1',
            '1000::1',
            '4000::1',
            // All 9 special subranges inside 2000::/3
            '2001::1',           // Teredo 2001::/32
            '2001:2::1',         // Benchmarking 2001:2::/48
            '2001:3::1',         // AMT 2001:3::/32
            '2001:10::1',        // ORCHID 2001:10::/28
            '2001:20::1',        // ORCHIDv2 2001:20::/28
            '2001:30::1',        // DRIP 2001:30::/28
            '2001:db8::1',       // Docs 2001:db8::/32
            '2002::1',           // 6to4 2002::/16
            '3fff::1',           // Docs RFC 9637 3fff::/20
            // Zone IDs
            'fe80::1%eth0',
            '2606:4700:4700::1111%lo0',
        ];

        foreach ($blocked as $ip) {
            self::assertTrue(PaymosSsrfGuard::isPrivateOrDisallowedIp($ip), "Expected IPv6 {$ip} blocked");
        }

        self::assertFalse(PaymosSsrfGuard::isPrivateOrDisallowedIp('2606:4700:4700::1111'));
        self::assertFalse(PaymosSsrfGuard::isPrivateOrDisallowedIp('[2606:4700:4700::1111]'));
        self::assertFalse(PaymosSsrfGuard::isPrivateOrDisallowedIp('2001:4860:4860::8888'));
    }

    public function testResolveAndPinHostValidatesEveryRecordAndPinsCurlEntry(): void
    {
        $pinned = PaymosSsrfGuard::resolveAndPinHost(
            'api.paymos.io',
            false,
            static fn(string $host): array => ['104.18.10.20', '2606:4700:4700::1111'],
        );
        self::assertSame('104.18.10.20', $pinned['address']);
        self::assertSame(4, $pinned['family']);
        self::assertSame('api.paymos.io:443:104.18.10.20', PaymosSsrfGuard::formatCurlResolveEntry('api.paymos.io', 443, '104.18.10.20'));
        self::assertSame(
            'api.paymos.io:443:[2606:4700:4700::1111]',
            PaymosSsrfGuard::formatCurlResolveEntry('api.paymos.io', 443, '2606:4700:4700::1111'),
        );

        // Mixed DNS response with one private IP MUST be rejected
        try {
            PaymosSsrfGuard::resolveAndPinHost(
                'rebind.example.com',
                false,
                static fn(string $host): array => ['1.1.1.1', '169.254.169.254'],
            );
            self::fail('Expected mixed DNS response to throw');
        } catch (PaymosException) {
            self::assertTrue(true);
        }

        // Loopback test mode accepts 127.0.0.1 and [::1], rejects [127.0.0.1] and public IPs
        self::assertSame('127.0.0.1', PaymosSsrfGuard::resolveAndPinHost('127.0.0.1', true)['address']);
        self::assertSame('::1', PaymosSsrfGuard::resolveAndPinHost('[::1]', true)['address']);
        self::assertFalse(PaymosSsrfGuard::isCanonicalLoopbackIp('[127.0.0.1]'));
        self::assertFalse(PaymosSsrfGuard::isCanonicalLoopbackIp('::1%lo0'));

        $this->expectException(PaymosException::class);
        PaymosSsrfGuard::resolveAndPinHost('[127.0.0.1]', true);
    }

    public function testCurlTransportBlocksDnsRebindingToPrivateIpBeforeConnecting(): void
    {
        $transport = new CurlPaymosTransport(
            static fn(string $host): array => ['1.1.1.1', '127.0.0.1'],
        );

        $this->expectException(PaymosException::class);
        $transport->send('GET', 'https://api.paymos.io/v1/time', [], '', 5, false);
    }
}
