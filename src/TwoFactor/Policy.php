<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

/**
 * Decides who must use 2FA and from when.
 *
 * Values come from the settings page and can be overridden by code with the
 * secure_defaults_2fa_* filters.
 */
final class Policy
{
    public const OPTION = 'secure_defaults_2fa';
    public const OPTION_ENFORCED_SINCE = 'secure_defaults_2fa_enforced_since';

    public const DEFAULTS = [
        'required_roles' => ['administrator', 'editor'],
        'grace_days'     => 7,
    ];

    /** @return array{required_roles: list<string>, grace_days: int} */
    public static function savedSettings(): array
    {
        $saved = get_option(self::OPTION, []);

        return array_merge(self::DEFAULTS, is_array($saved) ? $saved : []);
    }

    /** @return list<string> */
    public static function requiredRoles(): array
    {
        return array_values((array) apply_filters('secure_defaults_2fa_required_roles', self::savedSettings()['required_roles']));
    }

    public static function graceDays(): int
    {
        return max(0, (int) apply_filters('secure_defaults_2fa_grace_days', self::savedSettings()['grace_days']));
    }

    public static function isRequired(\WP_User $user): bool
    {
        $roles = self::requiredRoles();

        // Network administrators may have no role at all on the current site
        return [] !== array_intersect($user->roles, $roles)
            || (is_multisite() && in_array('administrator', $roles, true) && is_super_admin($user->ID));
    }

    /**
     * End of the grace period. It does not depend on when the user logs in, so a dormant
     * account with a leaked password does not get a fresh grace period.
     */
    public static function deadline(\WP_User $user): int
    {
        $start = max(
            (int) get_option(self::OPTION_ENFORCED_SINCE, time()),
            (int) strtotime($user->user_registered . ' UTC')
        );

        return $start + self::graceDays() * DAY_IN_SECONDS;
    }

    public static function isOverdue(\WP_User $user): bool
    {
        return self::isRequired($user) && time() >= self::deadline($user);
    }

    /** Start the clock the first time the feature runs, also after a plugin update. */
    public static function startEnforcement(): void
    {
        if (false === get_option(self::OPTION_ENFORCED_SINCE)) {
            add_option(self::OPTION_ENFORCED_SINCE, time());
        }
    }

    /**
     * Give newly required roles their own grace period.
     *
     * @param mixed $old
     * @param mixed $new
     */
    public static function restartOnNewRoles($old, $new): void
    {
        $before = $old['required_roles'] ?? self::DEFAULTS['required_roles'];
        $after = $new['required_roles'] ?? self::DEFAULTS['required_roles'];

        if ([] !== array_diff($after, $before)) {
            update_option(self::OPTION_ENFORCED_SINCE, time());
        }
    }
}
