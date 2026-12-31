<?php

declare(strict_types=1);

namespace SecureDefaults\Tests;

/** Thrown by the wp_safe_redirect stub so tests stop where production code calls exit. */
final class RedirectException extends \RuntimeException
{
}
