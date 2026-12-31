<?php

declare(strict_types=1);

namespace SecureDefaults\TwoFactor;

defined('ABSPATH') || exit;

/**
 * Adds the second step to the login.
 *
 * It intercepts the authentication before WordPress creates a session, stores a
 * PendingLogin and sends the browser to its own screen in wp-login.php.
 */
final class LoginChallenge
{
    private const ACTION = 'secure_defaults_2fa';

    /** Value of "Remember me" while wp_signon() is running, null otherwise. */
    private ?bool $signonRemember = null;

    private ?int $applicationPasswordUserId = null;

    private UserTwoFactor $twoFactor;

    public function __construct(UserTwoFactor $twoFactor)
    {
        $this->twoFactor = $twoFactor;
    }

    public function register(): void
    {
        add_filter('secure_signon_cookie', [$this, 'rememberSignon'], 10, 2);
        add_action('application_password_did_authenticate', [$this, 'rememberApplicationPassword']);

        // Last: the second factor is only requested once everything else has accepted the login
        add_filter('authenticate', [$this, 'intercept'], PHP_INT_MAX, 3);
        add_action('login_form_' . self::ACTION, [$this, 'handleScreen']);
    }

    /**
     * wp_signon() applies this filter right before authenticating. It is the only way to
     * tell an interactive login from other code that calls wp_authenticate().
     *
     * @param mixed $secureCookie
     * @param mixed $credentials
     * @return mixed
     */
    public function rememberSignon($secureCookie, $credentials)
    {
        $this->signonRemember = !empty($credentials['remember']);

        return $secureCookie;
    }

    public function rememberApplicationPassword(\WP_User $user): void
    {
        $this->applicationPasswordUserId = $user->ID;
    }

    /**
     * @param mixed $user
     * @param mixed $username
     * @param mixed $password
     * @return mixed
     */
    public function intercept($user, $username, $password)
    {
        $remember = $this->signonRemember;
        $this->signonRemember = null;

        if (!$user instanceof \WP_User || !$this->needsSecondStep($user, (string) $password)) {
            return $user;
        }

        if (null === $remember || $this->isApiRequest() || headers_sent()) {
            return new \WP_Error(
                'secure_defaults_2fa_required',
                __('This account uses two-factor authentication. Log in from the WordPress login screen.', 'secure-defaults')
            );
        }

        PendingLogin::start($user->ID, $remember, $this->requestedRedirect());
        wp_safe_redirect($this->screenUrl());
        exit;
    }

    private function needsSecondStep(\WP_User $user, string $password): bool
    {
        if ($this->applicationPasswordUserId === $user->ID) {
            return false;
        }

        // wp-login.php also "logs in" visitors who already have a valid session
        if ('' === $password && (int) wp_validate_auth_cookie() === $user->ID) {
            return false;
        }

        return $this->twoFactor->isEnabled($user->ID) || Policy::isOverdue($user);
    }

    private function isApiRequest(): bool
    {
        return wp_doing_ajax()
            || (defined('REST_REQUEST') && REST_REQUEST)
            || (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST);
    }

    public function handleScreen(): void
    {
        $pending = PendingLogin::current();
        $user = $pending ? get_userdata($pending['user_id']) : false;

        if (!$pending || !$user) {
            wp_safe_redirect(wp_login_url());
            exit;
        }

        $isSetup = !$this->twoFactor->isEnabled($user->ID);
        $error = null;

        if ('POST' === ($_SERVER['REQUEST_METHOD'] ?? '')) {
            check_admin_referer(self::ACTION);
            $error = $isSetup
                ? $this->confirmSetup($user, $pending)
                : $this->confirmCode($user, $pending);
        }

        $isSetup ? $this->renderSetup($user, $pending, $error) : $this->renderCodeForm($error);
        exit;
    }

    /**
     * Only returns if the code is wrong.
     *
     * @param array{user_id: int, remember: bool, redirect_to: string, secret: string} $pending
     */
    private function confirmCode(\WP_User $user, array $pending): \WP_Error
    {
        $result = $this->twoFactor->verify($user->ID, SetupView::submittedCode());

        if (UserTwoFactor::RESULT_VALID !== $result) {
            return new \WP_Error('secure_defaults_2fa_' . $result, esc_html(SetupView::errorMessage($result)));
        }

        $this->startSession($user, $pending['remember']);

        if ($this->isInterimLogin()) {
            $this->renderInterimSuccess();
            exit;
        }

        wp_safe_redirect($this->destination($user, $pending['redirect_to']));
        exit;
    }

    /**
     * Only returns if the code is wrong.
     *
     * @param array{user_id: int, remember: bool, redirect_to: string, secret: string} $pending
     */
    private function confirmSetup(\WP_User $user, array $pending): \WP_Error
    {
        $secret = SecretCipher::decrypt($pending['secret']);
        $codes = null === $secret ? null : $this->twoFactor->enable($user->ID, $secret, SetupView::submittedCode());

        if (null === $codes) {
            return new \WP_Error(
                'secure_defaults_2fa_invalid',
                esc_html(SetupView::errorMessage(UserTwoFactor::RESULT_INVALID))
            );
        }

        $this->startSession($user, $pending['remember']);
        $this->renderNewRecoveryCodes($codes, $this->destination($user, $pending['redirect_to']));
        exit;
    }

    /** Mirrors what wp_signon() does after a successful authentication. */
    private function startSession(\WP_User $user, bool $remember): void
    {
        PendingLogin::finish();
        wp_set_current_user($user->ID);
        wp_set_auth_cookie($user->ID, $remember);

        /** This action is documented in wp-includes/user.php */
        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WP core hook
        do_action('wp_login', $user->user_login, $user);
    }

    /** Mirrors the redirect logic of wp-login.php. */
    private function destination(\WP_User $user, string $requested): string
    {
        /** This filter is documented in wp-login.php */
        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WP core hook
        $url = (string) apply_filters('login_redirect', '' === $requested ? admin_url() : $requested, $requested, $user);

        if (in_array($url, ['', 'wp-admin/', admin_url()], true) && !$user->has_cap('edit_posts')) {
            $url = $user->has_cap('read') ? admin_url('profile.php') : home_url();
        }

        return wp_validate_redirect(wp_sanitize_redirect($url), admin_url());
    }

    private function requestedRedirect(): string
    {
        // phpcs:disable WordPress.Security.NonceVerification -- login forms have no nonce; validated before redirecting
        $requested = $_REQUEST['redirect_to'] ?? $_POST['redirect'] ?? null;
        // phpcs:enable

        if (is_string($requested)) {
            return sanitize_url(wp_unslash($requested));
        }

        // Front-end login forms (e.g. a shop account page) usually return to the same page
        return 'wp-login.php' === ($GLOBALS['pagenow'] ?? '') ? '' : (string) wp_get_referer();
    }

    /** The login shown in a dialog over wp-admin when the session expires. */
    private function isInterimLogin(): bool
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only affects presentation
        return isset($_REQUEST['interim-login']);
    }

    private function screenUrl(): string
    {
        $args = ['action' => self::ACTION];

        if ($this->isInterimLogin()) {
            $args['interim-login'] = '1';
        }

        return add_query_arg($args, site_url('wp-login.php', 'login'));
    }

    private function renderCodeForm(?\WP_Error $error): void
    {
        login_header(__('Two-factor authentication', 'secure-defaults'), '', $error);
        $this->openForm();
        SetupView::renderCodeField(__('Code from your authenticator app, or a recovery code', 'secure-defaults'));
        $this->closeForm(__('Log In', 'secure-defaults'));
        login_footer('secure-defaults-2fa-code');
    }

    /** @param array{user_id: int, remember: bool, redirect_to: string, secret: string} $pending */
    private function renderSetup(\WP_User $user, array $pending, ?\WP_Error $error): void
    {
        add_action('login_enqueue_scripts', [SetupView::class, 'enqueueAssets']);
        login_header(
            __('Set up two-factor authentication', 'secure-defaults'),
            sprintf(
                '<p class="message">%s</p>',
                esc_html__('Your account must use two-factor authentication. Set it up to continue.', 'secure-defaults')
            ),
            $error
        );
        $this->openForm();
        SetupView::renderSetup((string) SecretCipher::decrypt($pending['secret']), $user);
        SetupView::renderCodeField(__('6-digit code', 'secure-defaults'));
        $this->closeForm(__('Enable and log in', 'secure-defaults'));
        login_footer('secure-defaults-2fa-code');
    }

    /** @param list<string> $codes */
    private function renderNewRecoveryCodes(array $codes, string $destination): void
    {
        // With a valid session, wp-login.php shows the screen that closes the dialog
        $url = $this->isInterimLogin()
            ? add_query_arg('interim-login', '1', site_url('wp-login.php', 'login'))
            : $destination;

        add_action('login_enqueue_scripts', [SetupView::class, 'enqueueAssets']);
        login_header(__('Recovery codes', 'secure-defaults'));
        echo '<div class="message">';
        SetupView::renderRecoveryCodes($codes);
        printf(
            '<p><a class="button button-primary" href="%s">%s</a></p></div>',
            esc_url($url),
            esc_html__('I have saved them, continue', 'secure-defaults')
        );
        login_footer();
    }

    private function renderInterimSuccess(): void
    {
        // Core reads this global to add the body class that closes the dialog
        // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited
        $GLOBALS['interim_login'] = 'success';
        login_header('', '<p class="message">' . esc_html__('You have logged in successfully.', 'secure-defaults') . '</p>');
        login_footer();
    }

    private function openForm(): void
    {
        printf('<form method="post" action="%s">', esc_url($this->screenUrl()));
        wp_nonce_field(self::ACTION);
    }

    private function closeForm(string $buttonText): void
    {
        printf(
            '<p class="submit"><button type="submit" class="button button-primary button-large">%s</button></p></form>',
            esc_html($buttonText)
        );
    }
}
