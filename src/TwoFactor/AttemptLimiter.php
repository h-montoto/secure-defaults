<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

/**
 * Limits failed codes per user.
 *
 * Each attempt is its own meta row, inserted before the code is checked and counted
 * afterwards. Parallel requests therefore cannot slip past the limit, as they could
 * with a counter that is read, incremented and written back.
 */
final class AttemptLimiter
{
    public const MAX_ATTEMPTS = 5;
    public const WINDOW = 15 * MINUTE_IN_SECONDS;
    public const META_KEY = '_secure_defaults_2fa_attempt';

    /** Record an attempt. Returns false if the user has no attempts left. */
    public function consume(int $userId): bool
    {
        if (count($this->recentAttempts($userId)) >= self::MAX_ATTEMPTS) {
            return false;
        }

        add_user_meta($userId, self::META_KEY, (string) time());

        return count($this->recentAttempts($userId)) <= self::MAX_ATTEMPTS;
    }

    public function isExhausted(int $userId): bool
    {
        return count($this->recentAttempts($userId)) >= self::MAX_ATTEMPTS;
    }

    public function clear(int $userId): void
    {
        delete_user_meta($userId, self::META_KEY);
    }

    /** @return list<int> */
    private function recentAttempts(int $userId): array
    {
        $recent = [];

        foreach (get_user_meta($userId, self::META_KEY) as $timestamp) {
            if ((int) $timestamp > time() - self::WINDOW) {
                $recent[] = (int) $timestamp;
            } else {
                delete_user_meta($userId, self::META_KEY, $timestamp);
            }
        }

        return $recent;
    }
}
