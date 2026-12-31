<?php

declare(strict_types=1);

namespace SecureDefaults\Security;

defined('ABSPATH') || exit;

use SecureDefaults\Utils\TextList;

/**
 * REST API routes open to anonymous visitors: saved in the settings page, and
 * overridable by code with a filter.
 *
 * A trailing "*" matches anything below that path.
 */
final class RestApiSettings
{
    public const OPTION = 'secure_defaults_rest_api';

    public const DEFAULTS = [
        'allow_complianz' => true,
        'routes'          => [],
    ];

    public const COMPLIANZ_ROUTES = [
        // Cookie banner, consent and privacy requests
        '/complianz/v1/banner',
        '/complianz/v1/cookie_data',
        '/complianz/v1/manage_consent_html',
        '/complianz/v1/track',
        '/complianz/v1/consent-area/*',
        '/complianz/v1/datarequests',
        // Website scan results, sent by its servers
        '/complianz/v1/wsc-scan',
        '/complianz/v1/wsc-checks',
    ];

    /** @return array{allow_complianz: bool, routes: list<string>} */
    public static function saved(): array
    {
        return self::normalise(get_option(self::OPTION, []));
    }

    /** @return list<string> */
    public static function savedPublicRoutes(): array
    {
        $settings = self::saved();

        return array_values(array_unique(array_merge(
            $settings['allow_complianz'] ? self::COMPLIANZ_ROUTES : [],
            $settings['routes']
        )));
    }

    /**
     * Code is trusted to open any route, so its values are not validated like the form's.
     *
     * @return list<string>
     */
    public static function publicRoutes(): array
    {
        $routes = apply_filters('secure_defaults_public_rest_routes', self::savedPublicRoutes());

        return is_array($routes) ? array_values(array_filter($routes, 'is_string')) : [];
    }

    /**
     * Missing values fall back to the defaults and invalid routes are dropped.
     *
     * @param mixed $settings
     * @return array{allow_complianz: bool, routes: list<string>}
     */
    public static function normalise($settings): array
    {
        $settings = is_array($settings) ? $settings : [];

        return [
            'allow_complianz' => (bool) ($settings['allow_complianz'] ?? self::DEFAULTS['allow_complianz']),
            'routes'          => array_values(array_unique(array_filter(array_map(
                [self::class, 'canonicalRoute'],
                TextList::parse($settings['routes'] ?? self::DEFAULTS['routes'])
            )))),
        ];
    }

    /**
     * Accepts a route or its full /wp-json/ address. Returns null when it is not valid
     * or would open the whole API.
     */
    public static function canonicalRoute(string $route): ?string
    {
        $route = (string) preg_replace('#^(https?://[^/]+)?(/[^*]*)?/?wp-json/#i', '', $route);
        $route = '/' . trim($route, '/');

        if (1 !== preg_match('#^(/[\w.~@:-]+)+(/\*)?$#D', $route)) {
            return null;
        }

        // A batch runs other routes without checking this restriction again
        return 1 === preg_match('#^/batch(/|$)#i', $route) ? null : $route;
    }
}
