<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

/**
 * Single-use recovery codes (80 random bits, shown as xxxx-xxxx-xxxx-xxxx).
 */
final class RecoveryCodes
{
    public const COUNT = 10;

    /** @return list<string> */
    public static function generate(): array
    {
        return array_map(
            static fn (): string => strtolower(implode('-', str_split(Base32::encode(random_bytes(10)), 4))),
            range(1, self::COUNT)
        );
    }

    /**
     * A fast hash is safe here because codes are random, not chosen by people. It does not
     * depend on the WordPress salts, so codes still work after the salts are rotated.
     */
    public static function hash(string $code): string
    {
        return hash('sha256', (string) preg_replace('/[^a-z2-7]/', '', strtolower($code)));
    }
}
