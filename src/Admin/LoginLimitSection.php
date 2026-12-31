<?php

declare(strict_types=1);

namespace SecureDefaults\Admin;

defined('ABSPATH') || exit;

use SecureDefaults\LoginLimit\Settings;
use SecureDefaults\Utils\Config;

final class LoginLimitSection implements SettingsSection
{
    private const GROUP = 'secure_defaults_login_limit';

    public function register(): void
    {
        register_setting(self::GROUP, Settings::OPTION, [
            'type'              => 'array',
            'sanitize_callback' => [Settings::class, 'normalise'],
        ]);
    }

    public function render(): void
    {
        echo '<h2>' . esc_html__('Login attempt limit', 'secure-defaults') . '</h2>';

        if (!Config::isEnabled('login_attempt_limit')) {
            printf(
                '<div class="notice notice-warning inline"><p>%s</p></div>',
                esc_html__('The login attempt limit has been disabled by code.', 'secure-defaults')
            );
            return;
        }

        $settings = Settings::saved();

        if (Settings::current() !== $settings) {
            printf(
                '<div class="notice notice-warning inline"><p>%s</p></div>',
                esc_html__('A filter in your code overrides some of these settings.', 'secure-defaults')
            );
        }

        echo '<form method="post" action="options.php">';
        settings_fields(self::GROUP);
        ?>
        <table class="form-table" role="presentation">
            <tr>
                <th scope="row"><?php esc_html_e('Status', 'secure-defaults'); ?></th>
                <td>
                    <?php // Unchecked boxes are not submitted: without this, "off" would read as "not set" ?>
                    <input type="hidden" name="<?php echo esc_attr(Settings::OPTION); ?>[enabled]" value="0">
                    <label>
                        <input type="checkbox" name="<?php echo esc_attr(Settings::OPTION); ?>[enabled]" value="1"
                            <?php checked($settings['enabled']); ?>>
                        <?php esc_html_e('Limit failed logins', 'secure-defaults'); ?>
                    </label>
                </td>
            </tr>
            <?php
            $this->renderNumber(
                'max_per_user',
                $settings['max_per_user'],
                __('Failures per user', 'secure-defaults'),
                __('From the same IP address. Other addresses can still log in, so nobody can lock you out of your account.', 'secure-defaults')
            );
            $this->renderNumber(
                'max_per_ip',
                $settings['max_per_ip'],
                __('Failures per IP address', 'secure-defaults'),
                __('Adding up all usernames. Raise it if many people share a connection, such as an office.', 'secure-defaults')
            );
            $this->renderNumber(
                'lockout_minutes',
                $settings['lockout_minutes'],
                __('Minutes locked', 'secure-defaults'),
                __('Failures are also counted over this period.', 'secure-defaults')
            );
            ?>
        </table>
        <?php
        submit_button();
        echo '</form>';
    }

    private function renderNumber(string $key, int $value, string $label, string $description): void
    {
        $id = 'secure-defaults-' . str_replace('_', '-', $key);
        ?>
        <tr>
            <th scope="row"><label for="<?php echo esc_attr($id); ?>"><?php echo esc_html($label); ?></label></th>
            <td>
                <input type="number" class="small-text" min="1" id="<?php echo esc_attr($id); ?>"
                       name="<?php echo esc_attr(Settings::OPTION . '[' . $key . ']'); ?>"
                       value="<?php echo esc_attr((string) $value); ?>">
                <p class="description"><?php echo esc_html($description); ?></p>
            </td>
        </tr>
        <?php
    }
}
