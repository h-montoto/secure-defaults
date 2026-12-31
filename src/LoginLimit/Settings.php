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
    ];

    private const MAX_ATTEMPTS = 1000;
    private const MAX_MINUTES = 1440;

    /** @return array{enabled: bool, max_per_user: int, max_per_ip: int, lockout_minutes: int} */
    public static function saved(): array
    {
        return self::normalise(get_option(self::OPTION, []));
    }

    /** @return array{enabled: bool, max_per_user: int, max_per_ip: int, lockout_minutes: int} */
    public static function current(): array
    {
        return self::normalise(apply_filters('secure_defaults_login_attempt_limit_settings', self::saved()));
    }

    /**
     * Missing or invalid values fall back to the defaults.
     *
     * @param mixed $settings
     * @return array{enabled: bool, max_per_user: int, max_per_ip: int, lockout_minutes: int}
     */
    public static function normalise($settings): array
    {
        $settings = is_array($settings) ? $settings : [];

        return [
            'enabled'         => (bool) ($settings['enabled'] ?? self::DEFAULTS['enabled']),
            'max_per_user'    => self::integer($settings, 'max_per_user', self::MAX_ATTEMPTS),
            'max_per_ip'      => self::integer($settings, 'max_per_ip', self::MAX_ATTEMPTS),
            'lockout_minutes' => self::integer($settings, 'lockout_minutes', self::MAX_MINUTES),
        ];
    }

    /** @param array<string, mixed> $settings */
    private static function integer(array $settings, string $key, int $max): int
    {
        $value = $settings[$key] ?? null;

        return is_numeric($value) ? max(1, min($max, (int) $value)) : self::DEFAULTS[$key];
    }
}
