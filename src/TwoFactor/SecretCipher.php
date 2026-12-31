<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

/**
 * Encrypts TOTP secrets at rest with a key derived from the WordPress salts,
 * so a leaked database alone is not enough to generate codes.
 *
 * Sodium is always available: WordPress bundles sodium_compat.
 */
final class SecretCipher
{
    public static function encrypt(string $plaintext): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- binary data stored as text
        return base64_encode($nonce . sodium_crypto_secretbox($plaintext, $nonce, self::key()));
    }

    /** Returns null if the value was tampered with or the WordPress salts have changed. */
    public static function decrypt(string $encrypted): ?string
    {
        // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- binary data stored as text
        $payload = base64_decode($encrypted, true);

        if (false === $payload || strlen($payload) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
            return null;
        }

        $plaintext = sodium_crypto_secretbox_open(
            substr($payload, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            substr($payload, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            self::key()
        );

        return false === $plaintext ? null : $plaintext;
    }

    private static function key(): string
    {
        return sodium_crypto_generichash('secure-defaults-2fa|' . wp_salt('auth'), '', SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
    }
}
