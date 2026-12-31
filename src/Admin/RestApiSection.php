<?php

declare(strict_types=1);

namespace SecureDefaults\Admin;

defined('ABSPATH') || exit;

use SecureDefaults\Security\RestApiSettings;
use SecureDefaults\Utils\Config;
use SecureDefaults\Utils\TextList;

final class RestApiSection implements SettingsSection
{
    private const GROUP = 'secure_defaults_rest_api';

    public function register(): void
    {
        register_setting(self::GROUP, RestApiSettings::OPTION, [
            'type'              => 'array',
            'sanitize_callback' => [$this, 'sanitize'],
        ]);
    }

    /**
     * @param mixed $input
     * @return array{allow_complianz: bool, routes: list<string>}
     */
    public function sanitize($input): array
    {
        $routes = TextList::parse(is_array($input) ? $input['routes'] ?? [] : []);
        $rejected = array_filter($routes, static fn (string $route): bool => null === RestApiSettings::canonicalRoute($route));

        if ([] !== $rejected) {
            add_settings_error(
                RestApiSettings::OPTION,
                'invalid_routes',
                esc_html(sprintf(
                    /* translators: %s: list of REST API routes */
                    __('These REST API routes were ignored because they are not valid or would open the whole API: %s', 'secure-defaults'),
                    implode(', ', $rejected)
                ))
            );
        }

        return RestApiSettings::normalise($input);
    }

    public function render(): void
    {
        echo '<h2>' . esc_html__('REST API', 'secure-defaults') . '</h2>';

        if (!Config::isEnabled('restrict_rest_api')) {
            printf(
                '<div class="notice notice-warning inline"><p>%s</p></div>',
                esc_html__('The REST API restriction has been disabled by code: every route is open.', 'secure-defaults')
            );
            return;
        }

        if (RestApiSettings::publicRoutes() !== RestApiSettings::savedPublicRoutes()) {
            printf(
                '<div class="notice notice-warning inline"><p>%s</p></div>',
                esc_html__('A filter in your code overrides some of these settings.', 'secure-defaults')
            );
        }

        $settings = RestApiSettings::saved();
        ?>
        <p><?php esc_html_e('Only logged-in users can use the REST API, except for the routes allowed here. Each route still applies its own permission checks.', 'secure-defaults'); ?></p>
        <form method="post" action="options.php">
            <?php settings_fields(self::GROUP); ?>
            <table class="form-table" role="presentation">
                <tr>
                    <th scope="row"><?php esc_html_e('Complianz', 'secure-defaults'); ?></th>
                    <td>
                        <?php // Unchecked boxes are not submitted: without this, "off" would read as "not set" ?>
                        <input type="hidden" name="<?php echo esc_attr(RestApiSettings::OPTION); ?>[allow_complianz]" value="0">
                        <label>
                            <input type="checkbox" name="<?php echo esc_attr(RestApiSettings::OPTION); ?>[allow_complianz]" value="1"
                                <?php checked($settings['allow_complianz']); ?>>
                            <?php esc_html_e('Allow the routes Complianz needs for visitors', 'secure-defaults'); ?>
                        </label>
                        <details>
                            <summary><?php esc_html_e('Show routes', 'secure-defaults'); ?></summary>
                            <?php foreach (RestApiSettings::COMPLIANZ_ROUTES as $route) : ?>
                                <code><?php echo esc_html($route); ?></code><br>
                            <?php endforeach; ?>
                        </details>
                    </td>
                </tr>
                <tr>
                    <th scope="row"><label for="secure-defaults-public-routes"><?php esc_html_e('Other public routes', 'secure-defaults'); ?></label></th>
                    <td>
                        <textarea class="large-text code" rows="5" id="secure-defaults-public-routes"
                                  placeholder="/my-forms/v1/submit"
                                  name="<?php echo esc_attr(RestApiSettings::OPTION); ?>[routes]"><?php echo esc_textarea(implode("\n", $settings['routes'])); ?></textarea>
                        <p class="description"><?php esc_html_e('One per line, without the domain or /wp-json. End it with /* to allow everything below that path, for example /my-forms/v1/*', 'secure-defaults'); ?></p>
                    </td>
                </tr>
            </table>
            <?php submit_button(); ?>
        </form>
        <?php
    }
}
