<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

/**
 * "Two-factor authentication" page where each user manages their own 2FA.
 *
 * WordPress places it under Profile, or under Users for those who can edit them.
 */
final class UserPage
{
    private const SLUG = 'secure-defaults-2fa';
    private const ACTION = 'secure_defaults_2fa_user';

    private UserTwoFactor $twoFactor;

    /** @var list<string> */
    private array $newCodes = [];

    /** @var array{type: string, message: string}|null */
    private ?array $notice = null;

    public function __construct(UserTwoFactor $twoFactor)
    {
        $this->twoFactor = $twoFactor;
    }

    public function register(): void
    {
        add_action('admin_menu', [$this, 'addPage']);
        add_action('admin_init', [$this, 'redirectOverdueUsers']);
        add_action('admin_notices', [$this, 'renderGraceNotice']);
        add_action('show_user_profile', [$this, 'renderProfileLink']);
    }

    public static function url(): string
    {
        return add_query_arg('page', self::SLUG, admin_url(current_user_can('edit_users') ? 'users.php' : 'profile.php'));
    }

    public function addPage(): void
    {
        $title = __('Two-factor authentication', 'secure-defaults');
        $hook = add_users_page($title, $title, 'read', self::SLUG, [$this, 'render']);

        if ($hook) {
            add_action('load-' . $hook, [$this, 'handleSubmit']);
            add_action('load-' . $hook, static function (): void {
                add_action('admin_enqueue_scripts', [SetupView::class, 'enqueueAssets']);
            });
        }
    }

    /** Sessions opened before the deadline: the login screen only covers new ones. */
    public function redirectOverdueUsers(): void
    {
        // WP-CLI fires admin_init as an administrator for some commands (e.g. "wp plugin list")
        if (defined('WP_CLI') && WP_CLI) {
            return;
        }

        // GET only, so nobody loses a form they were submitting
        if (wp_doing_ajax() || 'GET' !== ($_SERVER['REQUEST_METHOD'] ?? '') || $this->isCurrentPage()) {
            return;
        }

        $user = wp_get_current_user();

        if ($user->exists() && !$this->twoFactor->isEnabled($user->ID) && Policy::isOverdue($user)) {
            wp_safe_redirect(self::url());
            exit;
        }
    }

    public function renderGraceNotice(): void
    {
        $user = wp_get_current_user();

        if ($this->isCurrentPage() || $this->twoFactor->isEnabled($user->ID) || !Policy::isRequired($user)) {
            return;
        }

        printf(
            '<div class="notice notice-warning"><p>%s <a href="%s">%s</a></p></div>',
            esc_html(sprintf(
                /* translators: %s: date */
                __('Your account must use two-factor authentication from %s.', 'secure-defaults'),
                wp_date((string) get_option('date_format'), Policy::deadline($user))
            )),
            esc_url(self::url()),
            esc_html__('Set it up now', 'secure-defaults')
        );
    }

    public function renderProfileLink(\WP_User $user): void
    {
        printf(
            '<h2>%s</h2><p>%s <a href="%s">%s</a></p>',
            esc_html__('Two-factor authentication', 'secure-defaults'),
            $this->twoFactor->isEnabled($user->ID)
                ? esc_html__('Enabled.', 'secure-defaults')
                : esc_html__('Not enabled.', 'secure-defaults'),
            esc_url(self::url()),
            esc_html__('Manage', 'secure-defaults')
        );
    }

    public function handleSubmit(): void
    {
        if ('POST' !== ($_SERVER['REQUEST_METHOD'] ?? '')) {
            return;
        }

        check_admin_referer(self::ACTION);
        $userId = get_current_user_id();
        $operation = sanitize_key(wp_unslash($_POST['operation'] ?? ''));

        if ('enable' === $operation) {
            $this->enable($userId);
            return;
        }

        if (!in_array($operation, ['disable', 'regenerate'], true) || !$this->twoFactor->isEnabled($userId)) {
            return;
        }

        // Ask for a code again: a hijacked session must not be able to turn 2FA off
        $result = $this->twoFactor->verify($userId, SetupView::submittedCode());

        if (UserTwoFactor::RESULT_VALID !== $result) {
            $this->notice = ['type' => 'error', 'message' => SetupView::errorMessage($result)];
            return;
        }

        if ('disable' === $operation) {
            $this->twoFactor->disable($userId);
            $this->notice = ['type' => 'success', 'message' => __('Two-factor authentication disabled.', 'secure-defaults')];
            return;
        }

        $this->newCodes = $this->twoFactor->regenerateRecoveryCodes($userId);
        $this->notice = ['type' => 'success', 'message' => __('Previous recovery codes no longer work.', 'secure-defaults')];
    }

    private function enable(int $userId): void
    {
        $secret = $this->pendingSecret();
        $codes = null === $secret ? null : $this->twoFactor->enable($userId, $secret, SetupView::submittedCode());

        if (null === $codes) {
            $this->notice = ['type' => 'error', 'message' => SetupView::errorMessage(UserTwoFactor::RESULT_INVALID)];
            return;
        }

        delete_transient($this->pendingSecretKey());
        $this->newCodes = $codes;
        $this->notice = ['type' => 'success', 'message' => __('Two-factor authentication enabled.', 'secure-defaults')];
    }

    public function render(): void
    {
        $user = wp_get_current_user();
        echo '<div class="wrap"><h1>' . esc_html__('Two-factor authentication', 'secure-defaults') . '</h1>';

        if (null !== $this->notice) {
            printf(
                '<div class="notice notice-%s"><p>%s</p></div>',
                esc_attr($this->notice['type']),
                esc_html($this->notice['message'])
            );
        }

        if ([] !== $this->newCodes) {
            SetupView::renderRecoveryCodes($this->newCodes);
        }

        $this->twoFactor->isEnabled($user->ID) ? $this->renderEnabled($user) : $this->renderDisabled($user);
        echo '</div>';
    }

    private function renderEnabled(\WP_User $user): void
    {
        printf(
            '<p>%s</p>',
            esc_html(sprintf(
                /* translators: %d: number of codes */
                __('Two-factor authentication is active. Recovery codes left: %d.', 'secure-defaults'),
                $this->twoFactor->remainingRecoveryCodes($user->ID)
            ))
        );

        if (Policy::isRequired($user)) {
            printf(
                '<p>%s</p>',
                esc_html__('Your role requires it. To change your phone, disable it and set it up again.', 'secure-defaults')
            );
        }

        $this->openForm();
        SetupView::renderCodeField(__('Enter a current code to make changes', 'secure-defaults'));
        printf(
            '<p><button class="button" name="operation" value="regenerate">%s</button> <button class="button" name="operation" value="disable">%s</button></p></form>',
            esc_html__('Generate new recovery codes', 'secure-defaults'),
            esc_html__('Disable', 'secure-defaults')
        );
    }

    private function renderDisabled(\WP_User $user): void
    {
        $secret = $this->pendingSecret();

        if (null === $secret) {
            $secret = Totp::generateSecret();
            set_transient($this->pendingSecretKey(), SecretCipher::encrypt($secret), HOUR_IN_SECONDS);
        }

        $this->openForm();
        SetupView::renderSetup($secret, $user);
        SetupView::renderCodeField(__('6-digit code', 'secure-defaults'));
        printf(
            '<p><button class="button button-primary" name="operation" value="enable">%s</button></p></form>',
            esc_html__('Enable', 'secure-defaults')
        );
    }

    private function openForm(): void
    {
        printf('<form method="post" action="%s">', esc_url(self::url()));
        wp_nonce_field(self::ACTION);
    }

    private function pendingSecret(): ?string
    {
        $encrypted = get_transient($this->pendingSecretKey());

        return is_string($encrypted) ? SecretCipher::decrypt($encrypted) : null;
    }

    /** Tied to the session, so a secret seen from another session is never reused. */
    private function pendingSecretKey(): string
    {
        return 'secure_defaults_2fa_setup_' . hash('sha256', get_current_user_id() . '|' . wp_get_session_token());
    }

    private function isCurrentPage(): bool
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only identifies the current screen
        return self::SLUG === ($_GET['page'] ?? '');
    }
}
