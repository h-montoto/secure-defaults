<?php

declare(strict_types=1);

namespace SecureDefaults\Tests\Unit;

use Brain\Monkey\Filters;
use SecureDefaults\Core\Module;
use SecureDefaults\Tests\TestCase;
use SecureDefaults\Utils\Config;

final class ConfigTest extends TestCase
{
    public function testEveryFeatureMapsToAModule(): void
    {
        self::assertNotEmpty(Config::modules());

        foreach (Config::modules() as $className) {
            self::assertTrue(is_subclass_of($className, Module::class), $className);
        }
    }

    public function testOnlyAuthorArchivesAreLeftAloneByDefault(): void
    {
        $disabled = array_filter(
            array_keys(Config::modules()),
            static fn (string $feature): bool => !Config::isEnabled($feature)
        );

        self::assertSame(['disable_author_archives'], array_values($disabled));
    }

    public function testFilterOverridesDefault(): void
    {
        Filters\expectApplied('secure_defaults_disable_comments')->once()->with(true)->andReturn(false);

        self::assertFalse(Config::isEnabled('disable_comments'));
    }

    public function testUnknownFeatureIsDisabled(): void
    {
        self::assertFalse(Config::isEnabled('does_not_exist'));
    }
}
