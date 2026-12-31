<?php

declare(strict_types=1);

namespace SecureDefaults\Security;

defined('ABSPATH') || exit;

use SecureDefaults\Core\Module;

/**
 * Restricts REST API access to authenticated users, except for a list of public routes.
 *
 * Safety guarantees:
 * - Logged-in users (including the Gutenberg block editor) are never blocked.
 * - Explicit authentication from other plugins (Application Passwords, OAuth, etc.)
 *   is preserved by checking for an existing non-null, non-error $result.
 * - Public routes only skip this restriction: their own permission checks still apply.
 * - Runs at priority 99 so other auth plugins have had a chance to authenticate first.
 */
final class RestApiHardener implements Module
{
    /**
     * Routes that plugins need to serve anonymous visitors. A trailing "*" matches
     * anything below that path.
     */
    private const PUBLIC_ROUTES = [
        // Complianz: cookie banner, consent and privacy requests
        '/complianz/v1/banner',
        '/complianz/v1/cookie_data',
        '/complianz/v1/manage_consent_html',
        '/complianz/v1/track',
        '/complianz/v1/consent-area/*',
        '/complianz/v1/datarequests',
        // Complianz: website scan results, sent by its servers
        '/complianz/v1/wsc-scan',
        '/complianz/v1/wsc-checks',
    ];

    public function register(): void
    {
        // Restrict unauthenticated REST API access (priority 99 = late, after other auth plugins)
        add_filter('rest_authentication_errors', [$this, 'restrictRestApi'], 99);
    }

    /**
     * Block unauthenticated REST requests.
     *
     * The filter value follows WordPress convention:
     * - null  → no authentication decision yet
     * - true  → explicitly authenticated by another plugin
     * - WP_Error → already rejected by another plugin
     *
     * @param \WP_Error|true|null $result
     * @return \WP_Error|true|null
     */
    public function restrictRestApi(\WP_Error|bool|null $result): \WP_Error|bool|null
    {
        // Respect a previous plugin's rejection
        if (is_wp_error($result)) {
            return $result;
        }

        // Respect a previous plugin's explicit authentication
        if (true === $result) {
            return $result;
        }

        // Allow logged-in users (covers cookie auth used by Gutenberg and wp-admin)
        if (is_user_logged_in()) {
            return $result;
        }

        if ($this->isPublicRoute($this->requestedRoute())) {
            return $result;
        }

        return new \WP_Error(
            'rest_not_authorized',
            __('REST API access is restricted to authenticated users.', 'secure-defaults'),
            ['status' => 401]
        );
    }

    /** Reads the same value WordPress dispatches, so both always agree on the route. */
    private function requestedRoute(): string
    {
        $route = $GLOBALS['wp']->query_vars['rest_route'] ?? '';

        return is_string($route) ? rtrim($route, '/') : '';
    }

    private function isPublicRoute(string $requested): bool
    {
        if ('' === $requested) {
            return false;
        }

        $publicRoutes = apply_filters('secure_defaults_public_rest_routes', self::PUBLIC_ROUTES);

        if (!is_array($publicRoutes)) {
            return false;
        }

        foreach ($publicRoutes as $publicRoute) {
            if (is_string($publicRoute) && $this->matches($publicRoute, $requested)) {
                return true;
            }
        }

        return false;
    }

    private function matches(string $publicRoute, string $requested): bool
    {
        $publicRoute = '/' . trim($publicRoute, '/');

        if (str_ends_with($publicRoute, '/*')) {
            return str_starts_with($requested, substr($publicRoute, 0, -1));
        }

        return $publicRoute === $requested;
    }
}
