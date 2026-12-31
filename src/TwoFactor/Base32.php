<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

/**
 * RFC 4648 Base32 without padding, as used by authenticator apps.
 */
final class Base32
{
    private const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public static function encode(string $bytes): string
    {
        $encoded = '';
        $buffer = 0;
        $bits = 0;

        foreach (str_split($bytes) as $byte) {
            // Keep only the pending bits so the buffer never overflows
            $buffer = (($buffer & 0xFF) << 8) | ord($byte);
            $bits += 8;

            while ($bits >= 5) {
                $bits -= 5;
                $encoded .= self::ALPHABET[($buffer >> $bits) & 31];
            }
        }

        return $bits > 0 ? $encoded . self::ALPHABET[($buffer << (5 - $bits)) & 31] : $encoded;
    }
}
