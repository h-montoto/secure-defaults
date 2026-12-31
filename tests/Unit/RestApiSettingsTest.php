<?php

declare(strict_types=1);

namespace SecureDefaults\Tests\Unit;

use Brain\Monkey\Filters;
use Brain\Monkey\Functions;
use SecureDefaults\Admin\RestApiSection;
use SecureDefaults\Security\RestApiSettings;
use SecureDefaults\Tests\TestCase;

final class RestApiSettingsTest extends TestCase
{
    /** @dataProvider routes */
    public function testRoutesAreValidated(?string $expected, string $route): void
    {
        self::assertSame($expected, RestApiSettings::canonicalRoute($route));
    }

    public function routes(): array
    {
        return [
            'exact' => ['/forms/v1/send', '/forms/v1/send'],
            'without slashes' => ['/forms/v1/send', 'forms/v1/send/'],
            'wildcard' => ['/forms/v1/*', '/forms/v1/*'],
            'with the REST prefix' => ['/forms/v1/send', '/wp-json/forms/v1/send'],
            'full address' => ['/forms/v1/send', 'https://example.test/wp-json/forms/v1/send'],
            'address in a subfolder' => ['/forms/v1/*', 'https://example.test/blog/wp-json/forms/v1/*'],
            'whole API' => [null, '*'],
            'whole API with slash' => [null, '/*'],
            'whole API by address' => [null, 'https://example.test/wp-json/*'],
            'index' => [null, '/'],
            'index by address' => [null, 'https://example.test/wp-json/'],
            'batch' => [null, '/batch/v1'],
            'batch in capitals' => [null, '/Batch/v1'],
            'batch wildcard' => [null, '/batch/*'],
            'partial wildcard' => [null, '/forms/v1/send*'],
            'wildcard in the middle' => [null, '/forms/*/send'],
            'several wildcards' => [null, '/forms/*/*'],
            'regular expression' => [null, '/forms/v1/(?P<id>\d+)'],
            'query string' => [null, '/forms/v1/send?id=1'],
            'other address' => [null, 'https://example.test/forms'],
            'empty segment' => [null, '/forms//send'],
        ];
    }

    public function testInvalidSettingsFallBackToTheDefaults(): void
    {
        self::assertSame(RestApiSettings::DEFAULTS, RestApiSettings::normalise('garbage'));
        self::assertSame(RestApiSettings::DEFAULTS, RestApiSettings::normalise(['routes' => [['x'], 5]]));
    }

    public function testFormIsSanitisedAndReportsRejectedRoutes(): void
    {
        Functions\expect('add_settings_error')->once()->with(
            RestApiSettings::OPTION,
            'invalid_routes',
            \Mockery::on(static fn (string $message): bool => str_ends_with($message, ': *, /batch/v1'))
        );

        $saved = (new RestApiSection())->sanitize([
            'allow_complianz' => '0',
            'routes' => "/forms/v1/send\r\nforms/v1/send\n*\n/batch/v1\n/shop/v1/*\n",
        ]);

        self::assertSame(['allow_complianz' => false, 'routes' => ['/forms/v1/send', '/shop/v1/*']], $saved);
    }

    /** WordPress sanitises twice the first time an option is saved. */
    public function testSanitisingTwiceChangesNothing(): void
    {
        Functions\expect('add_settings_error')->never();
        $section = new RestApiSection();
        $saved = $section->sanitize(['allow_complianz' => '1', 'routes' => '/forms/v1/*']);

        self::assertSame($saved, $section->sanitize($saved));
    }

    public function testFilterReceivesTheSavedRoutesAndHasTheLastWord(): void
    {
        Functions\when('get_option')->justReturn(['allow_complianz' => false, 'routes' => ['/forms/v1/send']]);
        Filters\expectApplied('secure_defaults_public_rest_routes')
            ->once()
            ->with(['/forms/v1/send'])
            ->andReturn(['/shop/v1/cart']);

        self::assertSame(['/shop/v1/cart'], RestApiSettings::publicRoutes());
    }
}
