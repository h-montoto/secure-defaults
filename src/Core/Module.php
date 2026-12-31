<?php

declare(strict_types=1);

namespace SecureDefaults\Core;

defined('ABSPATH') || exit;

/**
 * A self-contained feature that attaches its own WordPress hooks.
 */
interface Module
{
    public function register(): void;
}
