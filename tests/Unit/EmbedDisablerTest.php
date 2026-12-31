<?php

declare(strict_types=1);

namespace SecureDefaults\Tests\Unit;

use Brain\Monkey\Functions;
use SecureDefaults\Cleanup\EmbedDisabler;
use SecureDefaults\Tests\TestCase;

final class EmbedDisablerTest extends TestCase
{
    public function testUntrustedOembedHtmlIsStillSanitised(): void
    {
        $removed = [];
        $spy = static function (string $hook, string $callback) use (&$removed): bool {
            $removed[] = $callback;
            return true;
        };
        Functions\when('remove_action')->alias($spy);
        Functions\when('remove_filter')->alias($spy);

        (new EmbedDisabler())->removeEmbedHooks();

        self::assertNotEmpty($removed);
        self::assertNotContains('wp_filter_oembed_result', $removed);
    }
}
