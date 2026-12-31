<?php

declare(strict_types=1);

namespace SecureDefaults\Tests\Unit;

use Brain\Monkey\Filters;
use Brain\Monkey\Functions;
use SecureDefaults\LoginLimit\AttemptStore;
use SecureDefaults\LoginLimit\ClientIp;
use SecureDefaults\LoginLimit\IpRange;
use SecureDefaults\LoginLimit\LockRule;
use SecureDefaults\LoginLimit\LoginAttemptLimiter;
use SecureDefaults\LoginLimit\Settings;
use SecureDefaults\Tests\TestCase;

final class LoginLimitTest extends TestCase
{
    private AttemptStore $store;
    private LoginAttemptLimiter $limiter;

    protected function setUp(): void
    {
        parent::setUp();
        Functions\when('get_option')->alias(static fn (string $name, $default = false) => $default);
        Functions\when('sanitize_text_field')->returnArg();
        Functions\when('wp_unslash')->returnArg();
        Functions\when('_n')->alias(static fn (string $one, string $many, int $n): string => 1 === $n ? $one : $many);
        $_SERVER['REMOTE_ADDR'] = '192.0.2.1';

        $this->store = new class extends AttemptStore {
            /** @var array<int, array{string, string, int}> */
            public array $rows = [];
            public bool $broken = false;
            private int $nextId = 1;

            public function add(string $ip, string $username): int
            {
                if ($this->broken) {
                    return 0;
                }
                $this->rows[$this->nextId] = [$ip, $username, time()];
                return $this->nextId++;
            }

            public function before(int $attemptId, string $ip, ?string $username, int $limit, int $since): array
            {
                $times = [];
                foreach (array_reverse($this->rows, true) as $id => [$rowIp, $rowUser, $time]) {
                    if ($id < $attemptId && $rowIp === $ip && in_array($username, [null, $rowUser], true) && $time > $since) {
                        $times[] = $time;
                    }
                }
                return array_slice($times, 0, $limit);
            }

            public function remove(int $attemptId): void
            {
                unset($this->rows[$attemptId]);
            }

            public function clear(?string $ip, ?string $username): int
            {
                $this->rows = array_filter($this->rows, static fn (array $row): bool => $row[0] !== $ip || $row[1] !== $username);
                return 0;
            }

            public function purge(int $olderThan): void
            {
            }
        };
        $this->limiter = new LoginAttemptLimiter($this->store);
    }

    public function testLockRule(): void
    {
        $now = 10_000;

        self::assertNull(LockRule::lockedUntil([], 3, 900, $now));
        self::assertNull(LockRule::lockedUntil([$now, $now], 3, 900, $now));
        self::assertSame($now + 890, LockRule::lockedUntil([$now - 10, $now - 20, $now - 30], 3, 900, $now));
        self::assertSame($now + 1, LockRule::lockedUntil([$now - 899, $now - 900, $now - 901], 3, 900, $now));
        self::assertNull(LockRule::lockedUntil([$now - 900, $now - 900, $now - 900], 3, 900, $now), 'expired');
        self::assertNull(LockRule::lockedUntil([$now, $now - 10, $now - 900], 3, 900, $now), 'spread over more than a window');
    }

    /** @dataProvider addresses */
    public function testAddressNormalisation(string $ip, ?string $expected): void
    {
        $canonical = IpRange::canonicalIp($ip);
        self::assertSame($expected, null === $canonical ? null : ClientIp::group($canonical));
    }

    public function addresses(): array
    {
        return [
            ['192.0.2.1', '192.0.2.1'],
            ['::ffff:192.0.2.1', '192.0.2.1'],
            ['2001:db8:1:2:3:4:5:6', '2001:db8:1:2::/64'],
            ['2001:db8:1:2:ffff::1', '2001:db8:1:2::/64'],
            ['1.2.3.4, 5.6.7.8', null],
            ['', null],
        ];
    }

    public function testFilterProvidesTheAddressAndInvalidValuesAreIgnored(): void
    {
        Filters\expectApplied('secure_defaults_client_ip')->twice()->andReturn('198.51.100.7', 'garbage');

        self::assertSame('198.51.100.7', ClientIp::current());
        self::assertSame('192.0.2.1', ClientIp::current());
    }

    public function testLocksUserFromOneAddressOnly(): void
    {
        for ($attempt = 1; $attempt <= 5; $attempt++) {
            self::assertSame('incorrect_password', $this->failAs('ana'), "attempt $attempt");
        }

        self::assertSame('secure_defaults_too_many_attempts', $this->failAs('ana'));
        self::assertInstanceOf(\WP_Error::class, $this->attempt('ana', new \WP_User(1)), 'right password while locked');
        self::assertCount(5, $this->store->rows, 'blocked attempts are not recorded');

        self::assertSame('incorrect_password', $this->failAs('luis'));
        $_SERVER['REMOTE_ADDR'] = '192.0.2.2';
        self::assertInstanceOf(\WP_User::class, $this->attempt('ana', new \WP_User(1)));
    }

    public function testLocksAddressTryingManyUsers(): void
    {
        for ($attempt = 1; $attempt <= 20; $attempt++) {
            self::assertSame('incorrect_password', $this->failAs("user$attempt"));
        }

        self::assertSame('secure_defaults_too_many_attempts', $this->failAs('another'));
    }

    public function testSuccessOnlyForgivesThatUser(): void
    {
        $this->failAs('ana');
        $this->failAs('ana');
        $this->failAs('victim');
        $this->attempt('ana', new \WP_User(1));

        self::assertSame(['victim'], array_values(array_column($this->store->rows, 1)));
    }

    public function testVisitsWithoutCredentialsAreNotAttempts(): void
    {
        $user = new \WP_User(1);
        $this->limiter->start(null, '', '');

        self::assertSame($user, $this->limiter->finish($user, '', ''));
        self::assertSame([], $this->store->rows);
    }

    public function testDatabaseFailureDoesNotLockAnyoneOut(): void
    {
        $this->store->broken = true;

        self::assertInstanceOf(\WP_User::class, $this->attempt('ana', new \WP_User(1)));
    }

    public function testSettingsAreNormalised(): void
    {
        self::assertSame(Settings::DEFAULTS, Settings::normalise('garbage'));
        self::assertSame(
            ['enabled' => false, 'max_per_user' => 1, 'max_per_ip' => 1000, 'lockout_minutes' => 15, 'trusted_proxies' => []],
            Settings::normalise(['enabled' => '0', 'max_per_user' => '0', 'max_per_ip' => '99999', 'lockout_minutes' => ['x']])
        );
    }

    private function failAs(string $username): string
    {
        return $this->attempt($username, new \WP_Error('incorrect_password', ''))->get_error_code();
    }

    /** @return \WP_User|\WP_Error */
    private function attempt(string $username, object $result): object
    {
        $this->limiter->start(null, $username, 'password');

        return $this->limiter->finish($result, $username, 'password');
    }
}
