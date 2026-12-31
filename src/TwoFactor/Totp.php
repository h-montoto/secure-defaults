<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

/**
 * RFC 6238 time-based one-time passwords (SHA-1, 6 digits, 30 seconds):
 * the only parameters Google Authenticator reliably supports.
 */
final class Totp
{
    public const PERIOD = 30;

    private const DIGITS = 6;
    private const SECRET_BYTES = 20;

    /** Steps accepted before and after the current one, to tolerate clock drift. */
    private const WINDOW = 1;

    public static function generateSecret(): string
    {
        return random_bytes(self::SECRET_BYTES);
    }

    public static function codeAt(string $secret, int $step): string
    {
        $hash = hash_hmac('sha1', pack('J', $step), $secret, true);
        $offset = ord($hash[19]) & 0x0F;
        $number = unpack('N', substr($hash, $offset, 4))[1] & 0x7FFFFFFF;

        return str_pad((string) ($number % 10 ** self::DIGITS), self::DIGITS, '0', STR_PAD_LEFT);
    }

    /**
     * Return the time step a code belongs to, or null if it is not valid.
     *
     * @param int $lastUsedStep Steps up to this one are rejected, so a code works only once.
     */
    public static function matchStep(string $secret, string $code, int $now, int $lastUsedStep = 0): ?int
    {
        $current = intdiv($now, self::PERIOD);

        for ($step = $current - self::WINDOW; $step <= $current + self::WINDOW; $step++) {
            if ($step > $lastUsedStep && hash_equals(self::codeAt($secret, $step), $code)) {
                return $step;
            }
        }

        return null;
    }

    public static function provisioningUri(string $secret, string $issuer, string $account): string
    {
        // A colon separates issuer and account in the label, so it cannot be part of either
        $issuer = str_replace(':', ' ', $issuer);
        $account = str_replace(':', ' ', $account);

        return sprintf(
            'otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d',
            rawurlencode($issuer),
            rawurlencode($account),
            Base32::encode($secret),
            rawurlencode($issuer),
            self::DIGITS,
            self::PERIOD
        );
    }
}
