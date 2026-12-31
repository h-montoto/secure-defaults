<?php

declare(strict_types=1);

namespace SecureDefaults\Core;

defined('ABSPATH') || exit;

use SecureDefaults\Admin\SettingsPage;
use SecureDefaults\Utils\Config;

/**
 * Main plugin orchestrator: registers the module of every enabled feature.
 */
final class Plugin
{
    public function run(): void
    {
        (new SettingsPage())->register();

        foreach (Config::modules() as $feature => $className) {
            if (Config::isEnabled($feature)) {
                (new $className())->register();
            }
        }
    }
}
