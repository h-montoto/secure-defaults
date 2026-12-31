<?php

declare(strict_types=1);

namespace SecureDefaults\Admin;

defined('ABSPATH') || exit;

/**
 * One feature in the settings page, with its own option and form.
 *
 * Forms are independent on purpose: options.php overwrites every option of a submitted
 * group, so a section hidden because it is disabled by code would lose its settings.
 */
interface SettingsSection
{
    public function register(): void;

    public function render(): void;
}
