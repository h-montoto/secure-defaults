<?php

declare(strict_types=1);

namespace SecureDefaults\Admin;

defined('ABSPATH') || exit;

use SecureDefaults\Core\Module;

/**
 * The plugin's own top-level entry in the admin menu.
 */
final class SettingsPage implements Module
{
    private const SLUG = 'secure-defaults';

    /** @var list<SettingsSection> */
    private array $sections;

    public function __construct()
    {
        $this->sections = [new TwoFactorSection(), new LoginLimitSection(), new RestApiSection()];
    }

    public function register(): void
    {
        add_action('admin_menu', [$this, 'addMenu']);
        add_action('admin_init', [$this, 'registerSections']);
    }

    public function registerSections(): void
    {
        foreach ($this->sections as $section) {
            $section->register();
        }
    }

    public function addMenu(): void
    {
        add_menu_page(
            'Secure Defaults',
            'Secure Defaults',
            'manage_options',
            self::SLUG,
            [$this, 'render'],
            'dashicons-shield',
            80
        );
    }

    public function render(): void
    {
        echo '<div class="wrap"><h1>Secure Defaults</h1>';
        settings_errors();

        foreach ($this->sections as $section) {
            $section->render();
        }

        echo '</div>';
    }
}
