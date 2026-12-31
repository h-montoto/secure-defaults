<?php

declare(strict_types=1);

namespace SecureDefaults\Utils;

defined('ABSPATH') || exit;

use SecureDefaults\Cleanup;
use SecureDefaults\Core\Module;
use SecureDefaults\LoginLimit;
use SecureDefaults\Security;
use SecureDefaults\TwoFactor;

/**
 * Central configuration for Secure Defaults.
 *
 * Each feature maps to a WordPress filter that allows developers to override
 * the default behaviour from a theme's functions.php or another plugin:
 *
 *   add_filter('secure_defaults_disable_comments', '__return_false');
 *
 * Unknown features are reported as disabled.
 */
final class Config
{
    private const FILTER_PREFIX = 'secure_defaults_';

    /**
     * Single source of truth: feature key => default state and module class.
     *
     * @var array<string, array{default: bool, module: class-string<Module>}>
     */
    private const FEATURES = [
        'two_factor_auth'          => ['default' => true, 'module' => TwoFactor\TwoFactorModule::class],
        'login_attempt_limit'      => ['default' => true, 'module' => LoginLimit\LoginAttemptLimiter::class],
        'disable_comments'         => ['default' => true, 'module' => Security\CommentsDisabler::class],
        'disable_xmlrpc'           => ['default' => true, 'module' => Security\XmlRpcDisabler::class],
        'restrict_rest_api'        => ['default' => true, 'module' => Security\RestApiHardener::class],
        'restrict_rest_users'      => ['default' => true, 'module' => Security\RestUsersHardener::class],
        'prevent_user_enumeration' => ['default' => true, 'module' => Security\UserEnumerationProtection::class],
        // Off by default: themes commonly link to author archives, which are public content
        'disable_author_archives'  => ['default' => false, 'module' => Security\AuthorArchivesDisabler::class],
        'admin_hardening'          => ['default' => true, 'module' => Security\AdminHardener::class],
        'clean_head'               => ['default' => true, 'module' => Cleanup\HeadCleanup::class],
        'disable_emojis'           => ['default' => true, 'module' => Cleanup\EmojiDisabler::class],
        'disable_embeds'           => ['default' => true, 'module' => Cleanup\EmbedDisabler::class],
    ];

    /** @return array<string, class-string<Module>> */
    public static function modules(): array
    {
        return array_map(static fn (array $definition): string => $definition['module'], self::FEATURES);
    }

    public static function isEnabled(string $feature): bool
    {
        $default = self::FEATURES[$feature]['default'] ?? false;

        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- prefix is always 'secure_defaults_'
        return (bool) apply_filters(self::FILTER_PREFIX . $feature, $default);
    }
}
