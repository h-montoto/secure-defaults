<?php

declare(strict_types=1);

namespace SecureDefaults\LoginLimit;

defined('ABSPATH') || exit;

use SecureDefaults\Core\Module;

/**
 * Limits failed password logins per IP and username, and per IP.
 *
 * Accounts are never locked as a whole: anyone could then keep their owner out.
 */
final class LoginAttemptLimiter implements Module
{
    private AttemptStore $store;

    /** ID of the attempt in progress. */
    private int $attemptId = 0;

    private ?string $ip = null;
    private ?int $lockedUntil = null;

    public function __construct(?AttemptStore $store = null)
    {
        $this->store = $store ?? new AttemptStore();
    }

    public function register(): void
    {
        // Available even when the limit is off
        if (defined('WP_CLI') && WP_CLI) {
            \WP_CLI::add_command('secure-defaults login', CliCommand::class);
        }

        if (!Settings::current()['enabled']) {
            return;
        }

        add_action('init', [AttemptStore::class, 'install'], 1);

        // Before the password is checked (20)...
        add_filter('authenticate', [$this, 'start'], 1, 3);
        // ...and once every other plugin has decided, but before the second factor (PHP_INT_MAX)
        add_filter('authenticate', [$this, 'finish'], PHP_INT_MAX - 1, 3);
    }

    /**
     * Register the attempt before knowing its result and look only at the ones that came
     * earlier. Each parallel request thus sees the others, and none slips past the limit.
     *
     * @param mixed $user
     * @param mixed $username
     * @param mixed $password
     * @return mixed
     */
    public function start($user, $username, $password)
    {
        $this->attemptId = 0;
        $this->lockedUntil = null;
        $this->ip = ClientIp::current();

        // Without credentials it is not a login attempt, just a visit to the form
        if (null === $this->ip || '' === (string) $username || '' === (string) $password) {
            return $user;
        }

        $settings = Settings::current();
        $window = $settings['lockout_minutes'] * MINUTE_IN_SECONDS;
        $now = time();

        $this->store->purge($now - 2 * $window);
        $this->attemptId = $this->store->add($this->ip, (string) $username);

        // If it cannot be stored, let the login go on: a database problem must not lock everyone out
        if (0 === $this->attemptId) {
            return $user;
        }

        $locks = [];

        foreach ([[(string) $username, $settings['max_per_user']], [null, $settings['max_per_ip']]] as [$name, $max]) {
            $failures = $this->store->before($this->attemptId, $this->ip, $name, $max, $now - 2 * $window);
            $locks[] = (int) LockRule::lockedUntil($failures, $max, $window, $now);
        }

        if (max($locks) > 0) {
            $this->lockedUntil = max($locks);
            $this->store->remove($this->attemptId);
        }

        // Core ignores an error returned here and checks the password anyway: finish() rejects it
        return $user;
    }

    /**
     * @param mixed $user
     * @param mixed $username
     * @param mixed $password
     * @return mixed
     */
    public function finish($user, $username, $password)
    {
        if (null !== $this->lockedUntil) {
            // Same answer for right and wrong passwords, and for accounts that do not exist
            return new \WP_Error('secure_defaults_too_many_attempts', $this->lockedMessage($this->lockedUntil));
        }

        if ($user instanceof \WP_User && 0 !== $this->attemptId) {
            // Failures with other usernames still count for the IP
            $this->store->clear($this->ip, (string) $username);
        }

        return $user;
    }

    private function lockedMessage(int $lockedUntil): string
    {
        $minutes = max(1, (int) ceil(($lockedUntil - time()) / MINUTE_IN_SECONDS));

        return sprintf(
            /* translators: %d: number of minutes */
            _n(
                '<strong>Error:</strong> Too many failed attempts. Try again in %d minute.',
                '<strong>Error:</strong> Too many failed attempts. Try again in %d minutes.',
                $minutes,
                'secure-defaults'
            ),
            $minutes
        );
    }
}
