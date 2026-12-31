<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

/**
 * Manages two-factor authentication from the command line.
 */
final class CliCommand
{
    /**
     * Shows the two-factor status of a user.
     *
     * ## OPTIONS
     *
     * <user>
     * : User ID, login or email.
     *
     * @param list<string> $args
     */
    public function status(array $args): void
    {
        $user = $this->user($args);

        \WP_CLI::log('enabled: ' . ((new UserTwoFactor())->isEnabled($user->ID) ? 'yes' : 'no'));
        \WP_CLI::log('required: ' . (Policy::isRequired($user) ? 'yes' : 'no'));
    }

    /**
     * Resets two-factor authentication for a user who lost access to their app.
     *
     * ## OPTIONS
     *
     * <user>
     * : User ID, login or email.
     *
     * @param list<string> $args
     */
    public function reset(array $args): void
    {
        $user = $this->user($args);
        (new UserTwoFactor())->disable($user->ID);

        \WP_CLI::success("Two-factor authentication reset for {$user->user_login}.");
    }

    /** @param list<string> $args */
    private function user(array $args): \WP_User
    {
        return (new \WP_CLI\Fetchers\User())->get_check($args[0]);
    }
}
