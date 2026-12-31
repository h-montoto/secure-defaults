<?php

declare(strict_types=1);

namespace SecureDefaults\LoginLimit;

defined('ABSPATH') || exit;

/**
 * Identifies where a login comes from.
 */
final class ClientIp
{
    /**
     * Only the connection address is trusted, because visitors can forge headers such as
     * X-Forwarded-For. Sites behind a proxy can provide the right one with the filter.
     */
    public static function current(): ?string
    {
        $connection = sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'] ?? ''));

        return self::normalise((string) apply_filters('secure_defaults_client_ip', $connection))
            ?? self::normalise($connection);
    }

    /**
     * IPv6 addresses are grouped by /64, the smallest block a single customer usually
     * gets: otherwise one attacker would have an unlimited supply of addresses.
     */
    public static function normalise(string $ip): ?string
    {
        if (false === filter_var($ip, FILTER_VALIDATE_IP)) {
            return null;
        }

        $bytes = (string) inet_pton($ip);

        if (4 === strlen($bytes)) {
            return $ip;
        }

        // IPv4 written as IPv6 (::ffff:192.0.2.1): grouping by /64 would merge all of IPv4
        if (str_starts_with($bytes, str_repeat("\0", 10) . "\xff\xff")) {
            return (string) inet_ntop(substr($bytes, 12));
        }

        return inet_ntop(substr($bytes, 0, 8) . str_repeat("\0", 8)) . '/64';
    }
}
