<?php

declare(strict_types=1);

namespace SecureDefaults\Security;

defined('ABSPATH') || exit;

use SecureDefaults\Core\Module;

/**
 * Hides the /wp/v2/users REST endpoints from anonymous visitors.
 *
 * Logged-in users keep them: the block editor needs /users/me and the author
 * selector, and the profile screen uses them to manage Application Passwords.
 */
final class RestUsersHardener implements Module
{
    public function register(): void
    {
        add_filter('rest_endpoints', [$this, 'removeUserEndpoints']);
    }

    /**
     * @param array<string, mixed> $endpoints
     * @return array<string, mixed>
     */
    public function removeUserEndpoints(array $endpoints): array
    {
        if (is_user_logged_in()) {
            return $endpoints;
        }

        return array_filter(
            $endpoints,
            static fn (string $route): bool => !str_starts_with($route, '/wp/v2/users'),
            ARRAY_FILTER_USE_KEY
        );
    }
}
