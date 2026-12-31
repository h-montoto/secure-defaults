<?php

declare(strict_types=1);

namespace SecureDefaults\LoginLimit;

defined('ABSPATH') || exit;

/**
 * Identifies where a login comes from.
 */
final class ClientIp
{
    /** Key to count failures by, or null if there is no address (e.g. on the command line). */
    public static function current(): ?string
    {
        $visitor = self::visitor();

        return null === $visitor ? null : self::group($visitor);
    }

    /** Address of the machine connected to the server: the visitor or a proxy. */
    public static function connection(): ?string
    {
        return IpRange::canonicalIp(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'] ?? '')));
    }

    public static function visitor(): ?string
    {
        $connection = self::connection();
        $resolved = null === $connection
            ? null
            : ProxyResolver::resolve($connection, wp_unslash($_SERVER), Settings::current()['trusted_proxies']);

        // Invalid values from the filter are ignored
        return IpRange::canonicalIp((string) apply_filters('secure_defaults_client_ip', (string) $resolved)) ?? $resolved;
    }

    public static function isBehindUnresolvedProxy(): bool
    {
        $connection = self::connection();

        return null !== $connection
            && ProxyResolver::looksUnresolved($connection, (string) self::visitor(), wp_unslash($_SERVER));
    }

    /**
     * IPv6 addresses are grouped by /64, the smallest block a single customer usually
     * gets: otherwise one attacker would have an unlimited supply of addresses.
     */
    public static function group(string $ip): string
    {
        $bytes = (string) inet_pton($ip);

        return 4 === strlen($bytes) ? $ip : inet_ntop(substr($bytes, 0, 8) . str_repeat("\0", 8)) . '/64';
    }
}
