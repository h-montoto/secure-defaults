<?php

declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';

define('ABSPATH', __DIR__ . '/');
define('SECURE_DEFAULTS_DIR', dirname(__DIR__) . '/');
define('MINUTE_IN_SECONDS', 60);
define('HOUR_IN_SECONDS', 3600);
define('DAY_IN_SECONDS', 86400);

// Exercise the autoloader that ships with the plugin
require_once SECURE_DEFAULTS_DIR . 'src/Core/Autoloader.php';
\SecureDefaults\Core\Autoloader::register();

require_once __DIR__ . '/Stubs/WP_Error.php';
require_once __DIR__ . '/Stubs/WP_User.php';
