<?php

declare(strict_types=1);

namespace SecureDefaults\Tests\Unit;

use Brain\Monkey\Filters;
use Brain\Monkey\Functions;
use SecureDefaults\Security\RestApiHardener;
use SecureDefaults\Tests\TestCase;

final class RestApiHardenerTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Functions\when('is_user_logged_in')->justReturn(false);
        Functions\when('get_option')->alias(static fn (string $name, $default = false) => $default);
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['wp']);
        parent::tearDown();
    }

    /** @param mixed $route */
    private function requestRoute($route): void
    {
        $GLOBALS['wp'] = (object) ['query_vars' => ['rest_route' => $route]];
    }

    private function assertBlocked(): void
    {
        $result = (new RestApiHardener())->restrictRestApi(null);

        self::assertInstanceOf(\WP_Error::class, $result);
        self::assertSame('rest_not_authorized', $result->get_error_code());
    }

    private function assertAllowed(): void
    {
        self::assertNull((new RestApiHardener())->restrictRestApi(null));
    }

    /**
     * @dataProvider blockedRoutes
     * @param mixed $route
     */
    public function testAnonymousRequestsAreBlocked($route): void
    {
        $this->requestRoute($route);
        $this->assertBlocked();
    }

    public function blockedRoutes(): array
    {
        return [
            'index' => ['/'],
            'empty' => [''],
            'not a string' => [['/complianz/v1/banner']],
            'core' => ['/wp/v2/posts'],
            'batch' => ['/batch/v1'],
            'Complianz index' => ['/complianz/v1'],
            'Complianz settings' => ['/complianz/v1/fields/get'],
            'Complianz editor documents' => ['/complianz/v1/documents'],
            'public route as a prefix' => ['/complianz/v1/banner-other'],
            'below an exact public route' => ['/complianz/v1/banner/other'],
            'public route inside another' => ['/wp/v2/posts/complianz/v1/banner'],
            'trailing line break' => ["/complianz/v1/banner\n"],
            'wildcard without a value' => ['/complianz/v1/consent-area/'],
        ];
    }

    public function testRequestsWithoutARouteAreBlocked(): void
    {
        $this->assertBlocked();
    }

    /** @dataProvider complianzPublicRoutes */
    public function testComplianzVisitorRoutesAreAllowed(string $route): void
    {
        $this->requestRoute($route);
        $this->assertAllowed();
    }

    public function complianzPublicRoutes(): array
    {
        return [
            ['/complianz/v1/banner'],
            ['/complianz/v1/banner/'],
            ['/complianz/v1/cookie_data'],
            ['/complianz/v1/manage_consent_html'],
            ['/complianz/v1/track'],
            ['/complianz/v1/consent-area/12/default'],
            ['/complianz/v1/datarequests'],
            ['/complianz/v1/datarequests/'],
            ['/complianz/v1/wsc-scan'],
            ['/complianz/v1/wsc-checks'],
        ];
    }

    /** @dataProvider customRoutes */
    public function testRoutesCanBeAddedWithTheFilter(string $publicRoute, string $requested): void
    {
        Filters\expectApplied('secure_defaults_public_rest_routes')->andReturn([$publicRoute]);
        $this->requestRoute($requested);
        $this->assertAllowed();
    }

    public function customRoutes(): array
    {
        return [
            'exact' => ['/forms/v1/send', '/forms/v1/send'],
            'without slashes' => ['forms/v1/send/', '/forms/v1/send'],
            'wildcard' => ['/forms/v1/*', '/forms/v1/12/send'],
        ];
    }

    /**
     * @dataProvider invalidFilterValues
     * @param mixed $routes
     */
    public function testInvalidFilterValuesNeverOpenTheApi($routes): void
    {
        Filters\expectApplied('secure_defaults_public_rest_routes')->andReturn($routes);
        $this->requestRoute('/wp/v2/posts');
        $this->assertBlocked();
    }

    public function invalidFilterValues(): array
    {
        return [
            'null' => [null],
            'boolean' => [true],
            'empty list' => [[]],
            'invalid items' => [['', null, true, ['/wp/v2/posts']]],
        ];
    }

    public function testPublicRoutesCanBeRemovedWithTheFilter(): void
    {
        Filters\expectApplied('secure_defaults_public_rest_routes')->andReturn([]);
        $this->requestRoute('/complianz/v1/banner');
        $this->assertBlocked();
    }

    public function testSavedRoutesAreAllowed(): void
    {
        Functions\when('get_option')->justReturn(['routes' => ['/forms/v1/*']]);
        $this->requestRoute('/forms/v1/send');
        $this->assertAllowed();
        $this->requestRoute('/wp/v2/posts');
        $this->assertBlocked();
    }

    public function testComplianzRoutesCanBeTurnedOff(): void
    {
        Functions\when('get_option')->justReturn(['allow_complianz' => false]);
        $this->requestRoute('/complianz/v1/banner');
        $this->assertBlocked();
    }

    public function testLoggedInUsersAreAllowed(): void
    {
        Functions\when('is_user_logged_in')->justReturn(true);
        $this->requestRoute('/wp/v2/posts');
        $this->assertAllowed();
    }

    public function testPreviousDecisionsAreRespected(): void
    {
        $this->requestRoute('/complianz/v1/banner');
        $error = new \WP_Error('other_plugin', 'Rejected');
        $module = new RestApiHardener();

        self::assertSame($error, $module->restrictRestApi($error));
        self::assertTrue($module->restrictRestApi(true));
    }
}
