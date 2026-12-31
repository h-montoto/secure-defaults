<?php

declare(strict_types=1);

namespace SecureDefaults\Security;

defined('ABSPATH') || exit;

use SecureDefaults\Core\Module;

/**
 * Prevents anonymous visitors from discovering usernames.
 *
 * Covers:
 * - ?author=N requests, in any form WordPress accepts (1 | 1, | 1x | -1 ...)
 * - The users sitemap (/wp-sitemap-users-1.xml)
 * - Login and lost password errors that reveal whether an account exists
 *
 * The REST API is covered by RestUsersHardener.
 */
final class UserEnumerationProtection implements Module
{
    private const REVEALING_LOGIN_ERRORS = ['invalid_username', 'invalid_email', 'incorrect_password'];

    /** Except for the first two, they only happen when the account exists, so they reveal it too. */
    private const REVEALING_LOST_PASSWORD_ERRORS = [
        'invalid_email',
        'invalidcombo',
        'no_password_reset',
        'could_not_save',
        'retrieve_password_email_failure',
    ];

    public function register(): void
    {
        // Priority 1: must run before redirect_canonical (10), which would expose the author slug
        add_action('template_redirect', [$this, 'redirectAuthorQueries'], 1);
        add_filter('wp_sitemaps_add_provider', [$this, 'removeUsersSitemap'], 10, 2);

        // Priority 100: after every core authentication handler (20-99)
        add_filter('authenticate', [$this, 'hideAccountExistence'], 100);

        // Fires after every possible failure and before the form is printed
        add_action('lost_password', [$this, 'hideAccountExistenceOnLostPassword']);
    }

    /**
     * Redirect author ID queries to the home page.
     *
     * Reads the query var parsed by WordPress instead of $_GET, so there is no gap
     * between what is checked here and what WP_Query accepts. Pretty author
     * permalinks use the author_name query var and are not affected.
     */
    public function redirectAuthorQueries(): void
    {
        global $wp;

        if (is_user_logged_in() || empty($wp->query_vars['author'])) {
            return;
        }

        wp_safe_redirect(home_url('/'), 301);
        exit;
    }

    /**
     * @param mixed $provider
     * @return mixed
     */
    public function removeUsersSitemap($provider, string $name)
    {
        return 'users' === $name ? false : $provider;
    }

    /**
     * Replace the errors that tell an unknown account from a wrong password.
     *
     * The error code must match too: wp-login.php behaves differently for each one.
     *
     * @param mixed $user
     * @return mixed
     */
    public function hideAccountExistence($user)
    {
        if (!is_wp_error($user) || !in_array($user->get_error_code(), self::REVEALING_LOGIN_ERRORS, true)) {
            return $user;
        }

        return new \WP_Error(
            'incorrect_password',
            __('<strong>Error:</strong> The username or password is incorrect.', 'secure-defaults')
        );
    }

    /**
     * Respond as if the email had been sent, whether or not the account exists.
     *
     * Unrelated errors (an empty field, a captcha...) are still shown, without the
     * revealing ones that may come along with them.
     *
     * @param mixed $errors
     */
    public function hideAccountExistenceOnLostPassword($errors): void
    {
        if (!is_wp_error($errors) || [] === array_intersect($errors->get_error_codes(), self::REVEALING_LOST_PASSWORD_ERRORS)) {
            return;
        }

        foreach (self::REVEALING_LOST_PASSWORD_ERRORS as $code) {
            $errors->remove($code);
        }

        if ($errors->has_errors()) {
            return;
        }

        // Must match the redirect wp-login.php does on success
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the core form has no nonce
        $requested = $_REQUEST['redirect_to'] ?? '';
        $requested = is_string($requested) ? sanitize_url(wp_unslash($requested)) : '';

        wp_safe_redirect('' !== $requested ? $requested : 'wp-login.php?checkemail=confirm');
        exit;
    }
}
