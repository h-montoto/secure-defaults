<?php

declare(strict_types=1);

namespace SecureDefaults\Admin;

defined('ABSPATH') || exit;

use SecureDefaults\Core\Module;
use SecureDefaults\TwoFactor\Policy;
use SecureDefaults\TwoFactor\TwoFactorModule;
use SecureDefaults\TwoFactor\UserPage;
use SecureDefaults\Utils\Config;

/**
 * The plugin's own top-level entry in the admin menu.
 */
final class SettingsPage implements Module
{
    private const SLUG = 'secure-defaults';
    private const GROUP = 'secure_defaults';
    private const MAX_GRACE_DAYS = 90;

    public function register(): void
    {
        add_action('admin_menu', [$this, 'addMenu']);
        add_action('admin_init', [$this, 'registerSettings']);

        add_action('update_option_' . Policy::OPTION, [Policy::class, 'restartOnNewRoles'], 10, 2);
        // The first save adds the option instead of updating it
        add_action('add_option_' . Policy::OPTION, static function ($option, $value): void {
            Policy::restartOnNewRoles(Policy::DEFAULTS, $value);
        }, 10, 2);
    }

    public function addMenu(): void
    {
        add_menu_page(
            'Secure Defaults',
            'Secure Defaults',
            'manage_options',
            self::SLUG,
            [$this, 'render'],
            'dashicons-shield',
            80
        );
    }

    public function registerSettings(): void
    {
        register_setting(self::GROUP, Policy::OPTION, [
            'type'              => 'array',
            'sanitize_callback' => [$this, 'sanitize'],
        ]);
    }

    /**
     * @param mixed $input
     * @return array{required_roles: list<string>, grace_days: int}
     */
    public function sanitize($input): array
    {
        $input = is_array($input) ? $input : [];
        $roles = array_filter((array) ($input['required_roles'] ?? []), 'is_string');
        $graceDays = $input['grace_days'] ?? null;

        return [
            'required_roles' => array_values(array_intersect(array_keys(wp_roles()->get_names()), $roles)),
            'grace_days'     => is_numeric($graceDays)
                ? max(0, min(self::MAX_GRACE_DAYS, (int) $graceDays))
                : Policy::DEFAULTS['grace_days'],
        ];
    }

    public function render(): void
    {
        echo '<div class="wrap"><h1>Secure Defaults</h1>';
        settings_errors();
        echo '<h2>' . esc_html__('Two-factor authentication', 'secure-defaults') . '</h2>';

        if (!Config::isEnabled('two_factor_auth') || TwoFactorModule::isSwitchedOff()) {
            printf(
                '<div class="notice notice-warning inline"><p>%s</p></div></div>',
                esc_html__('Two-factor authentication has been disabled by code.', 'secure-defaults')
            );
            return;
        }

        $this->renderForm();
        echo '</div>';
    }

    private function renderForm(): void
    {
        $settings = Policy::savedSettings();

        if (Policy::requiredRoles() !== $settings['required_roles'] || Policy::graceDays() !== $settings['grace_days']) {
            printf(
                '<div class="notice notice-warning inline"><p>%s</p></div>',
                esc_html__('A filter in your code overrides some of these settings.', 'secure-defaults')
            );
        }
        ?>
        <p>
            <?php esc_html_e('Every user can enable it with Google Authenticator or a similar app.', 'secure-defaults'); ?>
            <a href="<?php echo esc_url(UserPage::url()); ?>"><?php esc_html_e('Manage yours', 'secure-defaults'); ?></a>
        </p>
        <form method="post" action="options.php">
            <?php settings_fields(self::GROUP); ?>
            <table class="form-table" role="presentation">
                <tr>
                    <th scope="row"><?php esc_html_e('Required for', 'secure-defaults'); ?></th>
                    <td>
                        <fieldset>
                            <legend class="screen-reader-text"><?php esc_html_e('Required for', 'secure-defaults'); ?></legend>
                            <?php foreach (wp_roles()->get_names() as $role => $name) : ?>
                                <label>
                                    <input type="checkbox" name="<?php echo esc_attr(Policy::OPTION); ?>[required_roles][]"
                                           value="<?php echo esc_attr($role); ?>"
                                        <?php checked(in_array($role, $settings['required_roles'], true)); ?>>
                                    <?php echo esc_html(translate_user_role($name)); ?>
                                </label><br>
                            <?php endforeach; ?>
                        </fieldset>
                        <p class="description"><?php esc_html_e('Application passwords are turned off for these roles, because they skip two-factor authentication.', 'secure-defaults'); ?></p>
                    </td>
                </tr>
                <tr>
                    <th scope="row"><label for="secure-defaults-grace-days"><?php esc_html_e('Days to set it up', 'secure-defaults'); ?></label></th>
                    <td>
                        <input type="number" class="small-text" id="secure-defaults-grace-days" min="0"
                               max="<?php echo esc_attr((string) self::MAX_GRACE_DAYS); ?>"
                               name="<?php echo esc_attr(Policy::OPTION); ?>[grace_days]"
                               value="<?php echo esc_attr((string) $settings['grace_days']); ?>">
                        <p class="description"><?php esc_html_e('After that, users must set it up before they can continue. The period starts again when you add a role.', 'secure-defaults'); ?></p>
                    </td>
                </tr>
            </table>
            <?php submit_button(); ?>
        </form>
        <?php
    }
}
