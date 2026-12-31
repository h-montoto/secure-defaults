<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

/**
 * Two-factor state of each user, stored as user meta.
 */
final class UserTwoFactor
{
    public const META_SECRET = '_secure_defaults_2fa_secret';
    public const META_LAST_STEP = '_secure_defaults_2fa_last_step';
    public const META_RECOVERY_CODE = '_secure_defaults_2fa_recovery_code';

    public const RESULT_VALID = 'valid';
    public const RESULT_INVALID = 'invalid';
    public const RESULT_LOCKED = 'locked';

    private AttemptLimiter $limiter;

    public function __construct(?AttemptLimiter $limiter = null)
    {
        $this->limiter = $limiter ?? new AttemptLimiter();
    }

    public function isEnabled(int $userId): bool
    {
        // Deliberately does not decrypt: an unreadable secret must not turn protection off
        return '' !== (string) get_user_meta($userId, self::META_SECRET, true);
    }

    /**
     * Enable 2FA once the user proves the app is set up.
     *
     * @return list<string>|null Recovery codes to show once, or null if the code is wrong.
     */
    public function enable(int $userId, string $secret, string $code): ?array
    {
        $step = Totp::matchStep($secret, self::normaliseCode($code), time());

        // $unique = true makes add_user_meta refuse to replace an existing secret
        if (null === $step || !add_user_meta($userId, self::META_SECRET, SecretCipher::encrypt($secret), true)) {
            return null;
        }

        update_user_meta($userId, self::META_LAST_STEP, (string) $step);
        $this->limiter->clear($userId);

        return $this->regenerateRecoveryCodes($userId);
    }

    public function disable(int $userId): void
    {
        delete_user_meta($userId, self::META_SECRET);
        delete_user_meta($userId, self::META_LAST_STEP);
        delete_user_meta($userId, self::META_RECOVERY_CODE);
        $this->limiter->clear($userId);
    }

    /** @return list<string> */
    public function regenerateRecoveryCodes(int $userId): array
    {
        delete_user_meta($userId, self::META_RECOVERY_CODE);
        $codes = RecoveryCodes::generate();

        foreach ($codes as $code) {
            add_user_meta($userId, self::META_RECOVERY_CODE, RecoveryCodes::hash($code));
        }

        return $codes;
    }

    public function remainingRecoveryCodes(int $userId): int
    {
        return count(get_user_meta($userId, self::META_RECOVERY_CODE));
    }

    /**
     * Check an app code or a recovery code, consuming it if valid.
     *
     * @return self::RESULT_*
     */
    public function verify(int $userId, string $code): string
    {
        if (!$this->limiter->consume($userId)) {
            return self::RESULT_LOCKED;
        }

        if ($this->consumeAppCode($userId, $code) || $this->consumeRecoveryCode($userId, $code)) {
            $this->limiter->clear($userId);

            return self::RESULT_VALID;
        }

        if ($this->limiter->isExhausted($userId)) {
            $this->notifyLockout($userId);

            return self::RESULT_LOCKED;
        }

        return self::RESULT_INVALID;
    }

    private function consumeAppCode(int $userId, string $code): bool
    {
        $secret = SecretCipher::decrypt((string) get_user_meta($userId, self::META_SECRET, true));

        if (null === $secret) {
            return false;
        }

        $lastStep = (string) get_user_meta($userId, self::META_LAST_STEP, true);
        $step = Totp::matchStep($secret, self::normaliseCode($code), time(), (int) $lastStep);

        // Passing the previous value makes the update atomic: of two simultaneous
        // requests with the same code, only one succeeds
        return null !== $step
            && false !== update_user_meta($userId, self::META_LAST_STEP, (string) $step, $lastStep);
    }

    private function consumeRecoveryCode(int $userId, string $code): bool
    {
        $hash = RecoveryCodes::hash($code);

        // Deleting the row is what consumes the code, so it cannot be used twice in parallel
        return in_array($hash, get_user_meta($userId, self::META_RECOVERY_CODE), true)
            && delete_user_meta($userId, self::META_RECOVERY_CODE, $hash);
    }

    private function notifyLockout(int $userId): void
    {
        $user = get_userdata($userId);

        if (!$user) {
            return;
        }

        wp_mail(
            $user->user_email,
            sprintf(
                /* translators: %s: site name */
                __('[%s] Failed two-factor attempts on your account', 'secure-defaults'),
                self::siteName()
            ),
            sprintf(
                /* translators: 1: username, 2: site URL */
                __(
                    "Several wrong two-factor codes were entered for the account \"%1\$s\" at %2\$s.\n\nWhoever tried it already knows your password. If it was not you, change it now.",
                    'secure-defaults'
                ),
                $user->user_login,
                home_url()
            )
        );
    }

    public static function siteName(): string
    {
        return wp_specialchars_decode((string) get_option('blogname'), ENT_QUOTES);
    }

    private static function normaliseCode(string $code): string
    {
        return (string) preg_replace('/\s+/', '', $code);
    }
}
