<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

/**
 * Markup shared by the login screen and the user's 2FA page.
 */
final class SetupView
{
    public static function enqueueAssets(): void
    {
        $base = plugins_url('assets/', SECURE_DEFAULTS_FILE);

        wp_enqueue_style('secure-defaults-2fa', $base . 'css/two-factor.css', [], SECURE_DEFAULTS_VERSION);
        wp_enqueue_script('secure-defaults-qrcode', $base . 'js/qrcode-generator.js', [], '2.0.4', true);
        wp_enqueue_script('secure-defaults-2fa', $base . 'js/two-factor.js', ['secure-defaults-qrcode'], SECURE_DEFAULTS_VERSION, true);
    }

    public static function renderSetup(string $secret, \WP_User $user): void
    {
        $uri = Totp::provisioningUri($secret, UserTwoFactor::siteName(), $user->user_login);
        ?>
        <ol class="secure-defaults-2fa-steps">
            <li>
                <?php esc_html_e('Scan this QR code with Google Authenticator or another authenticator app.', 'secure-defaults'); ?>
                <div class="secure-defaults-2fa-qr" role="img" data-uri="<?php echo esc_attr($uri); ?>"
                     aria-label="<?php esc_attr_e('QR code to set up your authenticator app', 'secure-defaults'); ?>"></div>
                <p>
                    <?php esc_html_e('Cannot scan it? Enter this key in the app:', 'secure-defaults'); ?><br>
                    <code class="secure-defaults-2fa-key"><?php echo esc_html(implode(' ', str_split(Base32::encode($secret), 4))); ?></code>
                </p>
            </li>
            <li><?php esc_html_e('Enter the 6-digit code shown in the app to confirm.', 'secure-defaults'); ?></li>
        </ol>
        <?php
    }

    public static function renderCodeField(string $label): void
    {
        ?>
        <p>
            <label for="secure-defaults-2fa-code"><?php echo esc_html($label); ?></label>
            <input type="text" name="secure_defaults_2fa_code" id="secure-defaults-2fa-code" class="input regular-text"
                   autocomplete="one-time-code" autocapitalize="off" spellcheck="false" required>
        </p>
        <?php
    }

    /** @param list<string> $codes */
    public static function renderRecoveryCodes(array $codes): void
    {
        ?>
        <p><strong><?php esc_html_e('Save these recovery codes now. They will not be shown again.', 'secure-defaults'); ?></strong></p>
        <p><?php esc_html_e('Each one lets you log in once if you lose your phone.', 'secure-defaults'); ?></p>
        <pre class="secure-defaults-2fa-codes"><?php echo esc_html(implode("\n", $codes)); ?></pre>
        <?php
    }

    public static function submittedCode(): string
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- callers verify the nonce first
        $code = $_POST['secure_defaults_2fa_code'] ?? '';

        return is_string($code) ? sanitize_text_field(wp_unslash($code)) : '';
    }

    public static function errorMessage(string $result): string
    {
        return UserTwoFactor::RESULT_LOCKED === $result
            ? sprintf(
                /* translators: %d: number of minutes */
                __('Too many wrong codes. Try again in %d minutes.', 'secure-defaults'),
                intdiv(AttemptLimiter::WINDOW, MINUTE_IN_SECONDS)
            )
            : __('That code is not valid. If you have already used it, wait for the next one.', 'secure-defaults');
    }
}
