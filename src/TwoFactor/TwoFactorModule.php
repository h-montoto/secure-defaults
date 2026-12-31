<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

use SecureDefaults\Core\Module;

/**
 * Two-factor authentication with any TOTP app (Google Authenticator, Authy, 1Password...).
 */
final class TwoFactorModule implements Module
{
    public function register(): void
    {
        // Available even with the emergency switch on, to fix the account that needed it
        if (defined('WP_CLI') && WP_CLI) {
            \WP_CLI::add_command('secure-defaults 2fa', CliCommand::class);
        }

        if (self::isSwitchedOff()) {
            return;
        }

        $twoFactor = new UserTwoFactor();
        (new LoginChallenge($twoFactor))->register();
        (new UserPage($twoFactor))->register();
        (new UserReset($twoFactor))->register();

        add_action('init', [Policy::class, 'startEnforcement']);
        add_filter('wp_is_application_passwords_available_for_user', [$this, 'restrictApplicationPasswords'], 10, 2);
    }

    /** Emergency switch for wp-config.php when nobody can log in. */
    public static function isSwitchedOff(): bool
    {
        return defined('SECURE_DEFAULTS_DISABLE_2FA') && (bool) constant('SECURE_DEFAULTS_DISABLE_2FA');
    }

    /**
     * Application passwords skip the second factor, so they are off where 2FA is mandatory.
     *
     * @param mixed $available
     * @param mixed $user
     */
    public function restrictApplicationPasswords($available, $user): bool
    {
        if (!$available || !$user instanceof \WP_User || !Policy::isRequired($user)) {
            return (bool) $available;
        }

        return (bool) apply_filters('secure_defaults_2fa_allow_application_passwords', false, $user);
    }
}
