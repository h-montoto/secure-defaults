<?php

declare(strict_types=1);

namespace SecureDefaults\LoginLimit;

defined('ABSPATH') || exit;

/**
 * Limits saved in the settings page, which code can override with a filter.
 */
final class Settings
{
    public const OPTION = 'secure_defaults_login_limit';

    public const DEFAULTS = [
        'enabled'         => true,
        'max_per_user'    => 5,
        'max_per_ip'      => 20,
        'lockout_minutes' => 15,
        'trusted_proxies' => [],
    ];

    private const MAX_ATTEMPTS = 1000;
    private const MAX_MINUTES = 1440;

    /** @return array{enabled: bool, max_per_user: int, max_per_ip: int, lockout_minutes: int, trusted_proxies: list<string>} */
    public static function saved(): array
    {
        return self::normalise(get_option(self::OPTION, []));
    }

    /** @return array{enabled: bool, max_per_user: int, max_per_ip: int, lockout_minutes: int, trusted_proxies: list<string>} */
    public static function current(): array
    {
        return self::normalise(apply_filters('secure_defaults_login_attempt_limit_settings', self::saved()));
    }

    /**
     * Missing or invalid values fall back to the defaults.
     *
     * @param mixed $settings
     * @return array{enabled: bool, max_per_user: int, max_per_ip: int, lockout_minutes: int, trusted_proxies: list<string>}
     */
    public static function normalise($settings): array
    {
        $settings = is_array($settings) ? $settings : [];

        return [
            'enabled'         => (bool) ($settings['enabled'] ?? self::DEFAULTS['enabled']),
            'max_per_user'    => self::integer($settings, 'max_per_user', self::MAX_ATTEMPTS),
            'max_per_ip'      => self::integer($settings, 'max_per_ip', self::MAX_ATTEMPTS),
            'lockout_minutes' => self::integer($settings, 'lockout_minutes', self::MAX_MINUTES),
            'trusted_proxies' => array_values(array_unique(array_filter(array_map(
                [IpRange::class, 'canonicalRange'],
                self::proxyList($settings['trusted_proxies'] ?? [])
            )))),
        ];
    }

    /**
     * Proxies as written, valid or not. The settings form sends them as text.
     *
     * @param mixed $proxies
     * @return list<string>
     */
    public static function proxyList($proxies): array
    {
        $proxies = is_string($proxies) ? preg_split('/[\s,]+/', $proxies) : $proxies;

        return array_values(array_filter((array) $proxies, static fn ($proxy): bool => is_string($proxy) && '' !== $proxy));
    }

    /** @param array<string, mixed> $settings */
    private static function integer(array $settings, string $key, int $max): int
    {
        $value = $settings[$key] ?? null;

        return is_numeric($value) ? max(1, min($max, (int) $value)) : self::DEFAULTS[$key];
    }
}
