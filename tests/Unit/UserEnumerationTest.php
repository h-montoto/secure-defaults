<?php

declare(strict_types=1);

namespace SecureDefaults\Tests\Unit;

use Brain\Monkey\Functions;
use SecureDefaults\Security\AuthorArchivesDisabler;
use SecureDefaults\Security\RestUsersHardener;
use SecureDefaults\Security\UserEnumerationProtection;
use SecureDefaults\Tests\RedirectException;
use SecureDefaults\Tests\TestCase;

final class UserEnumerationTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Functions\when('home_url')->justReturn('https://example.test/');
        Functions\when('wp_safe_redirect')->alias(static function (string $url): void {
            throw new RedirectException($url);
        });
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['wp']);
        parent::tearDown();
    }

    /**
     * @dataProvider authorQueries
     * @param mixed $author
     */
    public function testAnonymousAuthorQueriesAreRedirected($author): void
    {
        Functions\when('is_user_logged_in')->justReturn(false);
        $GLOBALS['wp'] = (object) ['query_vars' => ['author' => $author]];

        $this->expectException(RedirectException::class);
        (new UserEnumerationProtection())->redirectAuthorQueries();
    }

    public function authorQueries(): array
    {
        return ['numeric' => ['1'], 'trailing comma' => ['1,'], 'list' => ['1,2'], 'letters' => ['1x'], 'array' => [['1']]];
    }

    public function testLoggedInAuthorQueriesAreAllowed(): void
    {
        Functions\when('is_user_logged_in')->justReturn(true);
        $GLOBALS['wp'] = (object) ['query_vars' => ['author' => '1']];

        (new UserEnumerationProtection())->redirectAuthorQueries();
        $this->addToAssertionCount(1);
    }

    public function testPrettyAuthorPermalinksAreAllowed(): void
    {
        Functions\when('is_user_logged_in')->justReturn(false);
        $GLOBALS['wp'] = (object) ['query_vars' => ['author_name' => 'hugo']];

        (new UserEnumerationProtection())->redirectAuthorQueries();
        $this->addToAssertionCount(1);
    }

    public function testOnlyTheUsersSitemapIsRemoved(): void
    {
        $module = new UserEnumerationProtection();

        self::assertFalse($module->removeUsersSitemap(new \stdClass(), 'users'));
        self::assertInstanceOf(\stdClass::class, $module->removeUsersSitemap(new \stdClass(), 'posts'));
    }

    public function testAccountErrorsAreIndistinguishable(): void
    {
        $module = new UserEnumerationProtection();
        $results = array_map(
            static fn (string $code) => $module->hideAccountExistence(new \WP_Error($code, "Details: $code")),
            ['invalid_username', 'invalid_email', 'incorrect_password']
        );

        self::assertEquals($results[0], $results[1]);
        self::assertEquals($results[0], $results[2]);
    }

    public function testOtherAuthenticationResultsAreUntouched(): void
    {
        $module = new UserEnumerationProtection();
        $error = new \WP_Error('empty_username', 'Empty');
        $user = new \stdClass();

        self::assertSame($error, $module->hideAccountExistence($error));
        self::assertSame($user, $module->hideAccountExistence($user));
        self::assertNull($module->hideAccountExistence(null));
    }

    public function testRestUserEndpointsAreHiddenOnlyFromAnonymousVisitors(): void
    {
        $endpoints = ['/wp/v2/users' => [], '/wp/v2/users/me' => [], '/wp/v2/posts' => []];
        $module = new RestUsersHardener();

        Functions\when('is_user_logged_in')->justReturn(false);
        self::assertSame(['/wp/v2/posts' => []], $module->removeUserEndpoints($endpoints));

        Functions\when('is_user_logged_in')->justReturn(true);
        self::assertSame($endpoints, $module->removeUserEndpoints($endpoints));
    }

    public function testAuthorArchivesRedirectEvenForUnknownAuthors(): void
    {
        Functions\when('is_user_logged_in')->justReturn(false);
        Functions\when('is_author')->justReturn(false);
        Functions\when('get_query_var')->justReturn('nobody');

        $this->expectException(RedirectException::class);
        (new AuthorArchivesDisabler())->redirectAuthorArchives();
    }
}
