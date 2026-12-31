<?php

declare(strict_types=1);

namespace SecureDefaults\LoginLimit;

defined('ABSPATH') || exit;

/**
 * Finds the visitor's address when the site is behind a proxy.
 *
 * Anyone can send proxy headers, so they are only read when the connection itself, which
 * cannot be forged, comes from Cloudflare or from a proxy the administrator trusts.
 */
final class ProxyResolver
{
    private const PROXY_HEADERS = [
        'HTTP_CF_CONNECTING_IP',
        'HTTP_X_FORWARDED_FOR',
        'HTTP_X_REAL_IP',
        'HTTP_TRUE_CLIENT_IP',
        'HTTP_FORWARDED',
    ];

    /**
     * @param string               $connection     Canonical address of the connection.
     * @param array<string, mixed> $server         Usually $_SERVER.
     * @param list<string>         $trustedProxies Canonical addresses or ranges.
     */
    public static function resolve(string $connection, array $server, array $trustedProxies): string
    {
        // Unlike X-Forwarded-For, Cloudflare always overwrites this header
        if (IpRange::contains(Cloudflare::RANGES, $connection)) {
            $visitor = IpRange::canonicalIp(trim(self::header($server, 'HTTP_CF_CONNECTING_IP')));

            if (null !== $visitor) {
                return $visitor;
            }
        }

        $trusted = array_merge(Cloudflare::RANGES, $trustedProxies);
        $address = $connection;

        // Each proxy appends the address it received the request from. Read backwards and stop
        // at the first one that is not a known proxy: the visitor may have forged the rest.
        foreach (array_reverse(explode(',', self::header($server, 'HTTP_X_FORWARDED_FOR'))) as $hop) {
            if (!IpRange::contains($trusted, $address)) {
                break;
            }

            $hop = IpRange::canonicalIp(self::withoutPort(trim($hop)));

            if (null === $hop) {
                break;
            }

            $address = $hop;
        }

        return $address;
    }

    /**
     * Whether the visit seems to come through a proxy whose visitors cannot be told apart.
     *
     * @param string               $resolved Address finally used for the visitor.
     * @param array<string, mixed> $server
     */
    public static function looksUnresolved(string $connection, string $resolved, array $server): bool
    {
        if ($resolved !== $connection) {
            return false;
        }

        $headers = array_filter(array_map(
            static fn (string $name): string => self::header($server, $name),
            self::PROXY_HEADERS
        ));

        foreach ($headers as $value) {
            foreach (explode(',', $value) as $address) {
                // The web server has already replaced the proxy's address with the visitor's
                if (IpRange::canonicalIp(self::withoutPort(trim($address))) === $connection) {
                    return false;
                }
            }
        }

        return [] !== $headers;
    }

    /** Some proxies add the port: 192.0.2.1:1234 or [2001:db8::1]:1234 */
    private static function withoutPort(string $address): string
    {
        return (string) preg_replace('/^(?:\[([^\]]+)\]|(\d+(?:\.\d+){3}))(?::\d+)?$/', '$1$2', $address);
    }

    /** @param array<string, mixed> $server */
    private static function header(array $server, string $name): string
    {
        return is_string($server[$name] ?? null) ? $server[$name] : '';
    }
}
