<?php

declare(strict_types=1);

namespace SecureDefaults\Tests\Unit;

use Brain\Monkey\Filters;
use Brain\Monkey\Functions;
use SecureDefaults\Admin\TwoFactorSection;
use SecureDefaults\Tests\TestCase;
use SecureDefaults\TwoFactor\Policy;
use SecureDefaults\TwoFactor\TwoFactorModule;

final class PolicyTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $options = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->options = [Policy::OPTION_ENFORCED_SINCE => time()];
        Functions\when('is_multisite')->justReturn(false);
        Functions\when('get_option')->alias(fn (string $name, $default = false) => $this->options[$name] ?? $default);
        Functions\when('update_option')->alias(function (string $name, $value): bool {
            $this->options[$name] = $value;
            return true;
        });
    }

    public function testDefaultsRequireAdministratorsAndEditors(): void
    {
        self::assertTrue(Policy::isRequired(new \WP_User(1, ['administrator'])));
        self::assertTrue(Policy::isRequired(new \WP_User(1, ['subscriber', 'editor'])));
        self::assertFalse(Policy::isRequired(new \WP_User(1, ['subscriber'])));
        self::assertFalse(Policy::isRequired(new \WP_User(1, [])));
    }

    public function testSavedSettingsAndFilterPrecedence(): void
    {
        $this->options[Policy::OPTION] = ['required_roles' => [], 'grace_days' => 3];
        self::assertSame([], Policy::requiredRoles());
        self::assertSame(3, Policy::graceDays());

        Filters\expectApplied('secure_defaults_2fa_required_roles')->once()->andReturn(['author']);
        self::assertSame(['author'], Policy::requiredRoles());
    }

    public function testGracePeriod(): void
    {
        $user = new \WP_User(1, ['administrator']);
        self::assertFalse(Policy::isOverdue($user));

        $this->options[Policy::OPTION_ENFORCED_SINCE] = time() - 8 * DAY_IN_SECONDS;
        self::assertTrue(Policy::isOverdue($user));
        self::assertFalse(Policy::isOverdue(new \WP_User(1, ['subscriber'])));

        $newUser = new \WP_User(2, ['administrator'], gmdate('Y-m-d H:i:s', time() - DAY_IN_SECONDS));
        self::assertFalse(Policy::isOverdue($newUser));
    }

    public function testOnlyAddingRolesRestartsTheGracePeriod(): void
    {
        $this->options[Policy::OPTION_ENFORCED_SINCE] = 1;
        $old = ['required_roles' => ['administrator', 'editor']];

        Policy::restartOnNewRoles($old, ['required_roles' => ['administrator']]);
        self::assertSame(1, $this->options[Policy::OPTION_ENFORCED_SINCE]);

        Policy::restartOnNewRoles($old, ['required_roles' => ['administrator', 'author']]);
        self::assertGreaterThan(1, $this->options[Policy::OPTION_ENFORCED_SINCE]);
    }

    public function testApplicationPasswordsAreOffOnlyWhereRequired(): void
    {
        $module = new TwoFactorModule();

        self::assertFalse($module->restrictApplicationPasswords(true, new \WP_User(1, ['administrator'])));
        self::assertTrue($module->restrictApplicationPasswords(true, new \WP_User(1, ['subscriber'])));
        self::assertFalse($module->restrictApplicationPasswords(false, new \WP_User(1, ['subscriber'])));

        Filters\expectApplied('secure_defaults_2fa_allow_application_passwords')->once()->andReturn(true);
        self::assertTrue($module->restrictApplicationPasswords(true, new \WP_User(1, ['administrator'])));
    }

    public function testSettingsAreSanitised(): void
    {
        Functions\when('wp_roles')->justReturn(new class {
            public function get_names(): array
            {
                return ['administrator' => 'Administrator', 'editor' => 'Editor'];
            }
        });
        $page = new TwoFactorSection();

        self::assertSame(
            ['required_roles' => ['editor'], 'grace_days' => 90],
            $page->sanitize(['required_roles' => ['editor', 'fake', ['x']], 'grace_days' => '500'])
        );
        self::assertSame(['required_roles' => [], 'grace_days' => 7], $page->sanitize('garbage'));
        self::assertSame(0, $page->sanitize(['grace_days' => '-4'])['grace_days']);
    }
}
