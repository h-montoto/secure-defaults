<?php

declare(strict_types=1);

namespace SecureDefaults\LoginLimit;

defined('ABSPATH') || exit;

/**
 * Manages the login attempt limit from the command line.
 */
final class CliCommand
{
    /**
     * Unlocks logins that were blocked after too many failures.
     *
     * ## OPTIONS
     *
     * [--ip=<ip>]
     * : Unlock this IP address.
     *
     * [--username=<username>]
     * : Unlock this username, exactly as typed in the login form. If the whole IP is locked, use --ip.
     *
     * [--all]
     * : Unlock everything.
     *
     * @param list<string> $args
     * @param array<string, mixed> $options
     */
    public function unlock(array $args, array $options): void
    {
        $ip = $options['ip'] ?? null;
        $user = $options['username'] ?? null;

        if (null === $ip && null === $user && empty($options['all'])) {
            \WP_CLI::error('Use --ip=<ip>, --username=<username> or --all.');
        }

        if (null !== $ip) {
            $ip = IpRange::canonicalIp((string) $ip);

            if (null === $ip) {
                \WP_CLI::error('Invalid IP address.');
            }

            $ip = ClientIp::group($ip);
        }

        AttemptStore::install();
        $removed = (new AttemptStore())->clear($ip, null === $user ? null : (string) $user);
        \WP_CLI::success("Unlocked. Failed attempts removed: {$removed}.");
    }
}
