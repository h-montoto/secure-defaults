<?php

declare(strict_types=1);

/**
 * Removes everything the plugin stores: two-factor data, failed logins and settings.
 */

defined('WP_UNINSTALL_PLUGIN') || exit;

foreach (['secret', 'last_step', 'recovery_code', 'attempt'] as $secure_defaults_key) {
    delete_metadata('user', 0, '_secure_defaults_2fa_' . $secure_defaults_key, '', true);
}

$secure_defaults_sites = is_multisite() ? get_sites(['fields' => 'ids', 'number' => 0]) : [0];

foreach ($secure_defaults_sites as $secure_defaults_site) {
    if (is_multisite()) {
        switch_to_blog($secure_defaults_site);
    }

    delete_option('secure_defaults_2fa');
    delete_option('secure_defaults_2fa_enforced_since');
    delete_option('secure_defaults_login_limit');
    delete_option('secure_defaults_rest_api');

    if (is_multisite()) {
        restore_current_blog();
    }
}

global $wpdb;
// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- removes the plugin's own table
$wpdb->query("DROP TABLE IF EXISTS {$wpdb->base_prefix}secure_defaults_login_attempts");
delete_site_option('secure_defaults_login_schema');
