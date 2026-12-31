<?php

declare(strict_types=1);

namespace SecureDefaults\Tests\Unit;

use Brain\Monkey\Functions;
use SecureDefaults\Tests\TestCase;
use SecureDefaults\TwoFactor\AttemptLimiter;
use SecureDefaults\TwoFactor\Base32;
use SecureDefaults\TwoFactor\RecoveryCodes;
use SecureDefaults\TwoFactor\SecretCipher;
use SecureDefaults\TwoFactor\Totp;
use SecureDefaults\TwoFactor\UserTwoFactor;

final class TwoFactorTest extends TestCase
{
    private const RFC_SECRET = '12345678901234567890';
    private const USER = 7;

    /** @var array<string, list<string>> In-memory user meta */
    private array $meta = [];

    private int $mails = 0;
    private string $salt = 'salt';

    protected function setUp(): void
    {
        parent::setUp();
        Functions\when('wp_salt')->alias(fn (): string => $this->salt);
        Functions\when('get_userdata')->justReturn((object) ['user_email' => 'a@example.test', 'user_login' => 'a']);
        Functions\when('get_option')->justReturn('Site');
        Functions\when('home_url')->justReturn('https://example.test');
        Functions\when('wp_specialchars_decode')->returnArg();
        Functions\when('wp_mail')->alias(function (): bool {
            $this->mails++;
            return true;
        });
        Functions\when('get_user_meta')->alias(
            fn (int $id, string $key, bool $single = false) => $single ? ($this->meta[$key][0] ?? '') : ($this->meta[$key] ?? [])
        );
        Functions\when('add_user_meta')->alias(function (int $id, string $key, string $value, bool $unique = false) {
            if ($unique && !empty($this->meta[$key])) {
                return false;
            }
            $this->meta[$key][] = $value;
            return 1;
        });
        Functions\when('update_user_meta')->alias(function (int $id, string $key, string $value, string $previous = '') {
            if ('' !== $previous && ($this->meta[$key][0] ?? '') !== $previous) {
                return false;
            }
            $this->meta[$key] = [$value];
            return true;
        });
        Functions\when('delete_user_meta')->alias(function (int $id, string $key, $value = '') {
            $before = $this->meta[$key] ?? [];
            $this->meta[$key] = '' === $value ? [] : array_values(array_diff($before, [$value]));
            return count($before) !== count($this->meta[$key]);
        });
    }

    /** @dataProvider rfc6238Vectors */
    public function testMatchesRfc6238Vectors(int $time, string $eightDigits): void
    {
        // The RFC lists 8 digits; apps show the last 6
        self::assertSame(substr($eightDigits, -6), Totp::codeAt(self::RFC_SECRET, intdiv($time, 30)));
    }

    public function rfc6238Vectors(): array
    {
        return [
            [59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'],
            [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130'],
        ];
    }

    /** @dataProvider rfc4648Vectors */
    public function testMatchesRfc4648Vectors(string $bytes, string $expected): void
    {
        self::assertSame($expected, Base32::encode($bytes));
    }

    public function rfc4648Vectors(): array
    {
        return [['f', 'MY'], ['fo', 'MZXQ'], ['foo', 'MZXW6'], ['foob', 'MZXW6YQ'], ['fooba', 'MZXW6YTB'], ['foobar', 'MZXW6YTBOI']];
    }

    public function testAcceptsOnlyOneStepOfClockDrift(): void
    {
        $now = 1_700_000_000;
        $step = intdiv($now, 30);

        foreach ([-2 => null, -1 => $step - 1, 0 => $step, 1 => $step + 1, 2 => null] as $drift => $expected) {
            self::assertSame($expected, Totp::matchStep(self::RFC_SECRET, Totp::codeAt(self::RFC_SECRET, $step + $drift), $now));
        }
    }

    public function testRejectsMalformedCodes(): void
    {
        foreach (['', '12345', '1234567', 'abcdef'] as $code) {
            self::assertNull(Totp::matchStep(self::RFC_SECRET, $code, 59));
        }
    }

    public function testProvisioningUriEscapesLabels(): void
    {
        $uri = Totp::provisioningUri(self::RFC_SECRET, 'Mi: Sitio & Co', 'hugo');

        self::assertStringStartsWith('otpauth://totp/Mi%20%20Sitio%20%26%20Co:hugo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&', $uri);
    }

    public function testCipherRoundTripAndFailures(): void
    {
        $encrypted = SecretCipher::encrypt('secret');

        self::assertNotSame($encrypted, SecretCipher::encrypt('secret'));
        self::assertSame('secret', SecretCipher::decrypt($encrypted));
        self::assertNull(SecretCipher::decrypt('not base64!'));
        self::assertNull(SecretCipher::decrypt(''));

        $this->salt = 'rotated';
        self::assertNull(SecretCipher::decrypt($encrypted));
    }

    public function testRecoveryCodesAreUniqueAndForgivingToType(): void
    {
        $codes = RecoveryCodes::generate();

        self::assertCount(RecoveryCodes::COUNT, array_unique($codes));
        self::assertMatchesRegularExpression('/^([a-z2-7]{4}-){3}[a-z2-7]{4}$/', $codes[0]);
        self::assertSame(RecoveryCodes::hash($codes[0]), RecoveryCodes::hash(' ' . strtoupper(str_replace('-', ' ', $codes[0]))));
    }

    public function testEnableRequiresAValidCodeAndNeverReplacesASecret(): void
    {
        $twoFactor = new UserTwoFactor();

        self::assertNull($twoFactor->enable(self::USER, self::RFC_SECRET, 'nope'));
        self::assertFalse($twoFactor->isEnabled(self::USER));

        self::assertCount(RecoveryCodes::COUNT, $this->enable($twoFactor));
        self::assertTrue($twoFactor->isEnabled(self::USER));
        self::assertNull($twoFactor->enable(self::USER, self::RFC_SECRET, $this->currentCode()));
    }

    public function testSecretsAndRecoveryCodesAreNotStoredInPlainText(): void
    {
        $codes = $this->enable(new UserTwoFactor());
        $stored = serialize($this->meta);

        self::assertStringNotContainsString(self::RFC_SECRET, $stored);
        self::assertStringNotContainsString(Base32::encode(self::RFC_SECRET), $stored);
        self::assertStringNotContainsString($codes[0], $stored);
    }

    public function testCodeUsedToEnableCannotBeReplayed(): void
    {
        $twoFactor = new UserTwoFactor();
        $this->enable($twoFactor);

        self::assertSame(UserTwoFactor::RESULT_INVALID, $twoFactor->verify(self::USER, $this->currentCode()));

        // As if the last login had been a while ago
        $this->meta[UserTwoFactor::META_LAST_STEP] = ['1'];
        self::assertSame(UserTwoFactor::RESULT_VALID, $twoFactor->verify(self::USER, $this->currentCode()));
        self::assertSame(UserTwoFactor::RESULT_INVALID, $twoFactor->verify(self::USER, $this->currentCode()));
    }

    public function testRecoveryCodeWorksOnceEvenAfterSaltRotation(): void
    {
        $twoFactor = new UserTwoFactor();
        $codes = $this->enable($twoFactor);
        $this->salt = 'rotated';

        self::assertTrue($twoFactor->isEnabled(self::USER));
        self::assertSame(UserTwoFactor::RESULT_VALID, $twoFactor->verify(self::USER, $codes[0]));
        self::assertSame(UserTwoFactor::RESULT_INVALID, $twoFactor->verify(self::USER, $codes[0]));
        self::assertSame(RecoveryCodes::COUNT - 1, $twoFactor->remainingRecoveryCodes(self::USER));
    }

    public function testLocksAfterTooManyFailuresAndNotifiesOnce(): void
    {
        $twoFactor = new UserTwoFactor();
        $codes = $this->enable($twoFactor);

        for ($attempt = 1; $attempt < AttemptLimiter::MAX_ATTEMPTS; $attempt++) {
            self::assertSame(UserTwoFactor::RESULT_INVALID, $twoFactor->verify(self::USER, 'bad'));
        }

        self::assertSame(UserTwoFactor::RESULT_LOCKED, $twoFactor->verify(self::USER, 'bad'));
        self::assertSame(UserTwoFactor::RESULT_LOCKED, $twoFactor->verify(self::USER, $codes[0]));
        self::assertSame(1, $this->mails);

        // Once the window has passed, the attempts no longer count
        $this->meta[AttemptLimiter::META_KEY] = array_fill(0, 5, (string) (time() - AttemptLimiter::WINDOW - 1));
        self::assertSame(UserTwoFactor::RESULT_VALID, $twoFactor->verify(self::USER, $codes[0]));
    }

    public function testDisableRemovesEverything(): void
    {
        $twoFactor = new UserTwoFactor();
        $this->enable($twoFactor);
        $twoFactor->disable(self::USER);

        self::assertFalse($twoFactor->isEnabled(self::USER));
        self::assertSame([], array_filter($this->meta));
    }

    /** @return list<string> */
    private function enable(UserTwoFactor $twoFactor): array
    {
        return (array) $twoFactor->enable(self::USER, self::RFC_SECRET, $this->currentCode());
    }

    private function currentCode(): string
    {
        return Totp::codeAt(self::RFC_SECRET, intdiv(time(), Totp::PERIOD));
    }
}
