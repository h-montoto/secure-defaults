<?php

declare(strict_types=1);

namespace SecureDefaults\LoginLimit;

defined('ABSPATH') || exit;

/**
 * Decides from the time of previous failures whether logins are locked.
 */
final class LockRule
{
    /**
     * Locked when the last $max failures happened within one window. The lock lasts a full
     * window from the last failure; blocked attempts are not recorded, so they do not extend it.
     *
     * @param list<int> $failures Most recent first.
     * @return int|null When the lock ends, or null if it is not locked.
     */
    public static function lockedUntil(array $failures, int $max, int $window, int $now): ?int
    {
        if (count($failures) < $max) {
            return null;
        }

        $latest = $failures[0];
        $end = $latest + $window;

        return $end > $now && $latest - $failures[$max - 1] < $window ? $end : null;
    }
}
