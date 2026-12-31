<?php

declare(strict_types=1);

namespace SecureDefaults\LoginLimit;

defined('ABSPATH') || exit;

/**
 * IP address and CIDR range helpers for IPv4 and IPv6.
 */
final class IpRange
{
    /** Wider ranges are surely a mistake, and would let visitors choose their own address. */
    private const MIN_PREFIX_IPV4 = 8;
    private const MIN_PREFIX_IPV6 = 16;

    /** Canonical form of an address, or null if it is not valid. */
    public static function canonicalIp(string $ip): ?string
    {
        if (false === filter_var($ip, FILTER_VALIDATE_IP)) {
            return null;
        }

        $bytes = (string) inet_pton($ip);

        // IPv4 written as IPv6 (::ffff:192.0.2.1)
        if (16 === strlen($bytes) && str_starts_with($bytes, str_repeat("\0", 10) . "\xff\xff")) {
            $bytes = substr($bytes, 12);
        }

        return (string) inet_ntop($bytes);
    }

    /** Canonical form of an address or CIDR range, or null if it is not valid or too wide. */
    public static function canonicalRange(string $range): ?string
    {
        [$address, $prefix] = array_pad(explode('/', trim($range), 2), 2, null);
        $ip = self::canonicalIp($address);

        if (null === $ip || null === $prefix) {
            return $ip;
        }

        $isIpv6 = str_contains($ip, ':');
        // The prefix of an IPv4 address written as IPv6 would refer to the longer form
        $isAmbiguous = !$isIpv6 && str_contains($address, ':');

        if (
            $isAmbiguous
            || !ctype_digit($prefix)
            || (int) $prefix > ($isIpv6 ? 128 : 32)
            || (int) $prefix < ($isIpv6 ? self::MIN_PREFIX_IPV6 : self::MIN_PREFIX_IPV4)
        ) {
            return null;
        }

        return $ip . '/' . (int) $prefix;
    }

    /** @param list<string> $ranges Canonical addresses or CIDR ranges. */
    public static function contains(array $ranges, string $ip): bool
    {
        $bytes = (string) inet_pton($ip);

        foreach ($ranges as $range) {
            [$address, $prefix] = array_pad(explode('/', $range, 2), 2, null);
            $network = (string) inet_pton($address);

            if (strlen($network) !== strlen($bytes)) {
                continue;
            }

            $mask = self::mask(null === $prefix ? 8 * strlen($bytes) : (int) $prefix, strlen($bytes));

            if (($bytes & $mask) === ($network & $mask)) {
                return true;
            }
        }

        return false;
    }

    private static function mask(int $prefix, int $length): string
    {
        $mask = str_repeat("\xff", intdiv($prefix, 8));

        if (0 !== $prefix % 8) {
            $mask .= chr(0xFF << (8 - $prefix % 8) & 0xFF);
        }

        return str_pad($mask, $length, "\0");
    }
}
