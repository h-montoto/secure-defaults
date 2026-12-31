<?php

declare(strict_types=1);

namespace SecureDefaults\LoginLimit;

defined('ABSPATH') || exit;

/**
 * Failed logins, in a table shared by the whole network (as WordPress sessions are).
 *
 * IPs and usernames are stored as keyed hashes: the table holds no personal data in clear.
 */
class AttemptStore
{
    public const TABLE = 'secure_defaults_login_attempts';
    public const OPTION_SCHEMA = 'secure_defaults_login_schema';

    private const SCHEMA_VERSION = 1;

    // phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- own table; its name is not user input and cached counts would defeat the limit

    /** Runs on init rather than on activation, so it also covers plugin updates. */
    public static function install(): void
    {
        if (self::SCHEMA_VERSION === (int) get_site_option(self::OPTION_SCHEMA)) {
            return;
        }

        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';

        dbDelta('CREATE TABLE ' . self::table() . " (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            ip_key char(64) NOT NULL,
            user_key char(64) NOT NULL,
            created int(10) unsigned NOT NULL,
            PRIMARY KEY  (id),
            KEY ip_key (ip_key,user_key),
            KEY user_key (user_key),
            KEY created (created)
        ) {$wpdb->get_charset_collate()};");

        if ('' === $wpdb->last_error) {
            update_site_option(self::OPTION_SCHEMA, self::SCHEMA_VERSION);
        }
    }

    /** @return int Attempt ID, or 0 if it could not be stored. */
    public function add(string $ip, string $username): int
    {
        global $wpdb;

        $stored = $wpdb->insert(
            self::table(),
            ['ip_key' => self::key($ip), 'user_key' => self::userKey($username), 'created' => time()],
            ['%s', '%s', '%d']
        );

        return $stored ? (int) $wpdb->insert_id : 0;
    }

    /**
     * Attempts registered before the given one, most recent first.
     *
     * @return list<int> Timestamps
     */
    public function before(int $attemptId, string $ip, ?string $username, int $limit, int $since): array
    {
        global $wpdb;
        $table = self::table();
        $userKey = null === $username ? '' : self::userKey($username);

        return array_map('intval', $wpdb->get_col($wpdb->prepare(
            "SELECT created FROM {$table}
            WHERE ip_key = %s AND (%s = '' OR user_key = %s) AND id < %d AND created > %d
            ORDER BY id DESC LIMIT %d",
            self::key($ip),
            $userKey,
            $userKey,
            $attemptId,
            $since,
            $limit
        )));
    }

    public function remove(int $attemptId): void
    {
        global $wpdb;
        $wpdb->delete(self::table(), ['id' => $attemptId], ['%d']);
    }

    /** @return int Number of attempts removed. */
    public function clear(?string $ip, ?string $username): int
    {
        global $wpdb;
        $table = self::table();
        $where = [];

        if (null !== $ip) {
            $where['ip_key'] = self::key($ip);
        }

        if (null !== $username) {
            $where['user_key'] = self::userKey($username);
        }

        return (int) ([] === $where
            ? $wpdb->query("DELETE FROM {$table}")
            : $wpdb->delete($table, $where, '%s'));
    }

    public function purge(int $olderThan): void
    {
        global $wpdb;
        $table = self::table();
        $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE created < %d", $olderThan));
    }

    // phpcs:enable

    private static function table(): string
    {
        global $wpdb;

        return $wpdb->base_prefix . self::TABLE;
    }

    /**
     * Built only from what was typed. Resolving it to an account would make its login and
     * its email share a counter, which would reveal that they belong together.
     */
    private static function userKey(string $username): string
    {
        return self::key('user|' . strtolower(remove_accents(trim($username))));
    }

    private static function key(string $value): string
    {
        return hash_hmac('sha256', $value, wp_salt('auth'));
    }
}
