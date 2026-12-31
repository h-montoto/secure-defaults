<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

/**
 * A login that passed the password check and is waiting for the second factor.
 *
 * The browser only holds a random token in an HttpOnly cookie. The server stores the
 * state under the token's hash. No WordPress session exists at this stage.
 */
final class PendingLogin
{
    private const LIFETIME = 10 * MINUTE_IN_SECONDS;

    public static function start(int $userId, bool $remember, string $redirectTo): void
    {
        $token = bin2hex(random_bytes(32));

        set_transient(self::key($token), [
            'user_id'     => $userId,
            'remember'    => $remember,
            'redirect_to' => $redirectTo,
            // Tied to this login: a secret seen by someone else is never offered to the real user
            'secret'      => SecretCipher::encrypt(Totp::generateSecret()),
        ], self::LIFETIME);

        self::setCookie($token, time() + self::LIFETIME);
    }

    /** @return array{user_id: int, remember: bool, redirect_to: string, secret: string}|null */
    public static function current(): ?array
    {
        $token = self::token();
        $pending = '' === $token ? false : get_transient(self::key($token));

        return is_array($pending) ? $pending : null;
    }

    public static function finish(): void
    {
        delete_transient(self::key(self::token()));
        self::setCookie('', time() - YEAR_IN_SECONDS);
    }

    private static function token(): string
    {
        $token = $_COOKIE[self::cookieName()] ?? '';

        return is_string($token) ? sanitize_key(wp_unslash($token)) : '';
    }

    private static function key(string $token): string
    {
        return 'secure_defaults_2fa_' . hash('sha256', $token);
    }

    private static function cookieName(): string
    {
        return 'secure_defaults_2fa_' . COOKIEHASH;
    }

    private static function setCookie(string $value, int $expires): void
    {
        // WordPress may live in a subdirectory: cover the login form and the public site
        foreach (array_unique([COOKIEPATH, SITECOOKIEPATH]) as $path) {
            setcookie(self::cookieName(), $value, [
                'expires'  => $expires,
                'path'     => $path,
                'domain'   => (string) COOKIE_DOMAIN,
                'secure'   => is_ssl(),
                'httponly' => true,
                'samesite' => 'Lax',
            ]);
        }
    }
}
