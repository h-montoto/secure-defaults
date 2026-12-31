<?php

declare(strict_types=1);

namespace SecureDefaults\Tests\Unit;

use SecureDefaults\LoginLimit\Cloudflare;
use SecureDefaults\LoginLimit\IpRange;
use SecureDefaults\LoginLimit\ProxyResolver;
use SecureDefaults\LoginLimit\Settings;
use SecureDefaults\Tests\TestCase;

final class ProxyTest extends TestCase
{
    private const VISITOR = '203.0.113.9';
    private const CLOUDFLARE = '172.68.1.1';
    private const PROXY = '10.0.0.5';

    /**
     * @dataProvider visits
     * @param array<string, string> $headers
     * @param list<string> $trusted
     */
    public function testResolvesTheVisitor(string $expected, string $connection, array $headers, array $trusted = []): void
    {
        self::assertSame($expected, ProxyResolver::resolve($connection, $headers, $trusted));
    }

    public function visits(): array
    {
        $cf = 'HTTP_CF_CONNECTING_IP';
        $xff = 'HTTP_X_FORWARDED_FOR';

        return [
            'no proxy' => [self::VISITOR, self::VISITOR, []],
            'forged headers without proxy' => [self::VISITOR, self::VISITOR, [$cf => '1.1.1.1', $xff => '1.1.1.1']],
            'Cloudflare' => [self::VISITOR, self::CLOUDFLARE, [$cf => self::VISITOR, $xff => '1.1.1.1, ' . self::VISITOR]],
            'Cloudflare over IPv6' => ['2001:db8::1', '2606:4700::1', [$cf => '2001:DB8::1']],
            'Cloudflare with only X-Forwarded-For' => [self::VISITOR, self::CLOUDFLARE, [$xff => '1.1.1.1, ' . self::VISITOR]],
            'unknown proxy' => [self::PROXY, self::PROXY, [$xff => self::VISITOR]],
            'trusted proxy' => [self::VISITOR, self::PROXY, [$xff => self::VISITOR], [self::PROXY]],
            'trusted range' => [self::VISITOR, self::PROXY, [$xff => self::VISITOR], ['10.0.0.0/8']],
            'forged entry before a trusted proxy' => [self::VISITOR, self::PROXY, [$xff => '1.1.1.1, ' . self::VISITOR], [self::PROXY]],
            'forged CF header through a trusted proxy' => [self::VISITOR, self::PROXY, [$cf => '1.1.1.1', $xff => self::VISITOR], [self::PROXY]],
            'Cloudflare and a trusted proxy' => [
                self::VISITOR,
                self::PROXY,
                [$cf => self::VISITOR, $xff => '1.1.1.1, ' . self::VISITOR . ', ' . self::CLOUDFLARE],
                [self::PROXY],
            ],
            'several trusted proxies' => [self::VISITOR, self::PROXY, [$xff => self::VISITOR . ',10.0.0.6'], ['10.0.0.0/8']],
            'ports' => [self::VISITOR, self::PROXY, [$xff => self::VISITOR . ':4711'], [self::PROXY]],
            'IPv6 with port' => ['2001:db8::1', self::PROXY, [$xff => '[2001:db8::1]:443'], [self::PROXY]],
            'garbage' => [self::PROXY, self::PROXY, [$xff => 'unknown'], [self::PROXY]],
            'trusted proxy without header' => [self::PROXY, self::PROXY, [], [self::PROXY]],
        ];
    }

    public function testWarnsOnlyWhenVisitorsCannotBeToldApart(): void
    {
        $forwarded = ['HTTP_X_FORWARDED_FOR' => self::VISITOR];

        self::assertTrue(ProxyResolver::looksUnresolved(self::PROXY, self::PROXY, $forwarded));
        self::assertTrue(ProxyResolver::looksUnresolved(self::PROXY, self::PROXY, ['HTTP_X_REAL_IP' => self::VISITOR]));
        self::assertFalse(ProxyResolver::looksUnresolved(self::PROXY, self::VISITOR, $forwarded), 'resolved');
        self::assertFalse(ProxyResolver::looksUnresolved(self::VISITOR, self::VISITOR, $forwarded), 'restored by the web server');
        self::assertFalse(ProxyResolver::looksUnresolved(self::VISITOR, self::VISITOR, []), 'no proxy');
    }

    public function testRangeLimits(): void
    {
        self::assertTrue(IpRange::contains(['172.64.0.0/13'], '172.71.255.255'));
        self::assertFalse(IpRange::contains(['172.64.0.0/13'], '172.72.0.0'));
        self::assertTrue(IpRange::contains(['2a06:98c0::/29'], '2a06:98c7:ffff::1'));
        self::assertFalse(IpRange::contains(['2a06:98c0::/29'], '2a06:98c8::1'));
        self::assertTrue(IpRange::contains(['192.0.2.1'], '192.0.2.1'));
        self::assertFalse(IpRange::contains(['192.0.2.1'], '192.0.2.2'));
        self::assertFalse(IpRange::contains(['10.0.0.0/8'], '2001:db8::1'));
    }

    public function testCloudflareRangesAreWellFormed(): void
    {
        foreach (Cloudflare::RANGES as $range) {
            self::assertSame($range, IpRange::canonicalRange($range));
        }
    }

    public function testTrustedProxiesAreSanitised(): void
    {
        $input = "10.0.0.5\r\n 10.1.0.0/16, ::FFFF:192.0.2.1\nnope\n0.0.0.0/0\n::/0\n10.0.0.0/33\n10.0.0.0/x\n10.0.0.5";

        self::assertSame(
            ['10.0.0.5', '10.1.0.0/16', '192.0.2.1'],
            Settings::normalise(['trusted_proxies' => $input])['trusted_proxies']
        );
        self::assertSame([], Settings::normalise(['trusted_proxies' => [['x'], 5]])['trusted_proxies']);
    }
}
