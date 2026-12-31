<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

/**
 * Lets whoever can edit a user reset that user's 2FA when they lose their phone.
 */
final class UserReset
{
    private const ACTION = 'secure_defaults_2fa_reset';

    private UserTwoFactor $twoFactor;

    public function __construct(UserTwoFactor $twoFactor)
    {
        $this->twoFactor = $twoFactor;
    }

    public function register(): void
    {
        // Only fires when editing someone else's profile
        add_action('edit_user_profile', [$this, 'renderSection']);
        add_action('admin_post_' . self::ACTION, [$this, 'handleReset']);
    }

    public function renderSection(\WP_User $user): void
    {
        echo '<h2>' . esc_html__('Two-factor authentication', 'secure-defaults') . '</h2>';

        if (!$this->twoFactor->isEnabled($user->ID)) {
            echo '<p>' . esc_html__('Not enabled.', 'secure-defaults') . '</p>';
            return;
        }

        $url = wp_nonce_url(
            add_query_arg(['action' => self::ACTION, 'user_id' => $user->ID], admin_url('admin-post.php')),
            self::ACTION . $user->ID
        );

        printf(
            '<p>%s <a class="button" href="%s">%s</a></p>',
            esc_html__('Enabled.', 'secure-defaults'),
            esc_url($url),
            esc_html__('Reset two-factor authentication', 'secure-defaults')
        );
    }

    public function handleReset(): void
    {
        $userId = absint($_GET['user_id'] ?? 0);
        check_admin_referer(self::ACTION . $userId);

        // Not your own: that requires a code, or a hijacked session could remove the protection
        if (get_current_user_id() === $userId || !current_user_can('edit_user', $userId)) {
            wp_die(esc_html__('You are not allowed to do this.', 'secure-defaults'), '', ['response' => 403]);
        }

        $user = get_userdata($userId);

        if ($user && $this->twoFactor->isEnabled($userId)) {
            $this->twoFactor->disable($userId);
            wp_mail(
                $user->user_email,
                /* translators: %s: site name */
                sprintf(__('[%s] Two-factor authentication reset', 'secure-defaults'), UserTwoFactor::siteName()),
                sprintf(
                    /* translators: %s: site URL */
                    __('An administrator has reset two-factor authentication for your account at %s. If you did not ask for it, contact them.', 'secure-defaults'),
                    home_url()
                )
            );
        }

        wp_safe_redirect(get_edit_user_link($userId));
        exit;
    }
}
