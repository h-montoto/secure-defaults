<?php

declare(strict_types=1);

namespace SecureDefaults\Admin;

defined('ABSPATH') || exit;

use SecureDefaults\LoginLimit\ClientIp;
use SecureDefaults\LoginLimit\IpRange;
use SecureDefaults\LoginLimit\Settings;
use SecureDefaults\Utils\Config;
use SecureDefaults\Utils\TextList;

final class LoginLimitSection implements SettingsSection
{
    private const GROUP = 'secure_defaults_login_limit';

    public function register(): void
    {
        register_setting(self::GROUP, Settings::OPTION, [
            'type'              => 'array',
            'sanitize_callback' => [$this, 'sanitize'],
        ]);
    }

    /**
     * @param mixed $input
     * @return array<string, mixed>
     */
    public function sanitize($input): array
    {
        $proxies = TextList::parse(is_array($input) ? $input['trusted_proxies'] ?? [] : []);
        $rejected = array_filter($proxies, static fn (string $proxy): bool => null === IpRange::canonicalRange($proxy));

        if ([] !== $rejected) {
            add_settings_error(
                Settings::OPTION,
                'invalid_proxies',
                esc_html(sprintf(
                    /* translators: %s: list of addresses */
                    __('These trusted proxies were ignored because they are not valid or cover too many addresses: %s', 'secure-defaults'),
                    implode(', ', $rejected)
                ))
            );
        }

        return Settings::normalise($input);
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

        $this->renderDetectedAddress();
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
            <tr>
                <th scope="row"><label for="secure-defaults-trusted-proxies"><?php esc_html_e('Trusted proxies', 'secure-defaults'); ?></label></th>
                <td>
                    <textarea class="code" rows="3" cols="40" id="secure-defaults-trusted-proxies"
                              name="<?php echo esc_attr(Settings::OPTION); ?>[trusted_proxies]"><?php echo esc_textarea(implode("\n", $settings['trusted_proxies'])); ?></textarea>
                    <p class="description"><?php esc_html_e('One IP address or CIDR range per line. Leave it empty if you have no proxy or only use Cloudflare, which is recognised automatically.', 'secure-defaults'); ?></p>
                </td>
            </tr>
        </table>
        <?php
        submit_button();
        echo '</form>';
    }

    private function renderDetectedAddress(): void
    {
        printf(
            '<p>%s <code>%s</code></p>',
            esc_html__('Your detected IP address:', 'secure-defaults'),
            esc_html((string) ClientIp::visitor())
        );

        if (!ClientIp::isBehindUnresolvedProxy()) {
            return;
        }

        printf(
            '<div class="notice notice-warning inline"><p>%s</p></div>',
            esc_html(sprintf(
                /* translators: %s: IP address */
                __('This site seems to be behind a proxy, so its visitors share the address %s and could lock each other out. If it is the address of your proxy and not your own, add it to the trusted proxies. If it is already there, the proxy must send the X-Forwarded-For header.', 'secure-defaults'),
                (string) ClientIp::connection()
            ))
        );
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
