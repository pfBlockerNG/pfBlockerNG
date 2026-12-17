<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4767 -- the captcha settings of CrowdSec's Settings page (docs/specs/crowdsec-integration.md, amendment of 2026-12-17):
 * the provider and site key are policy, the secret a local credential that is never echoed and that an empty field keeps.
 */
#[CoversFunction('pfb_crowdsec_validate')]
final class CrowdsecCaptchaSettingsTest extends TestCase
{
	private const SECRET = 'stored-SECRET_0123456789';

	private mixed $savedConfig;

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->savedConfig;
	}

	private static function validate(array $over, string $storedSecret = self::SECRET, string $storedProvider = 'turnstile'): array
	{
		return pfb_crowdsec_validate(array_replace(['lapi_url' => 'http://10.0.0.5:8080', 'log_level' => 'info', 'rules_all_interfaces' => 'on'], $over),
		    '', ['wan'], $storedSecret, $storedProvider);
	}

	public function testTheCaptchaSettingsAreRegisteredWithTheirSyncClass(): void
	{
		$registry = pfb_cfg_registry();
		foreach (['crowdsec/captcha_provider' => 'policy', 'crowdsec/captcha_site_key' => 'policy', 'crowdsec/captcha_secret' => 'local'] as $key => $sync) {
			$this->assertSame('', $registry[$key]['default'] ?? NULL, "{$key} defaults to none");
			$this->assertSame($sync, $registry[$key]['sync'] ?? NULL, $key);
		}
	}

	public function testAProviderWithItsKeysIsStoredAndAnEmptySecretKeepsTheStoredOne(): void
	{
		$out = self::validate(['captcha_provider' => 'turnstile', 'captcha_site_key' => '0x4AAAAAAA-site', 'captcha_secret' => '']);
		$this->assertSame([], $out['errors']);
		$this->assertSame(['turnstile', '0x4AAAAAAA-site', self::SECRET],
		    [$out['values']['captcha_provider'], $out['values']['captcha_site_key'], $out['values']['captcha_secret']]);

		$out = self::validate(['captcha_provider' => 'recaptcha', 'captcha_site_key' => 'k', 'captcha_secret' => 'new-secret']);
		$this->assertSame([], $out['errors']);
		$this->assertSame('new-secret', $out['values']['captcha_secret']);
	}

	public function testAnotherProviderNeedsItsOwnSecretAndNeverGetsTheStoredOne(): void
	{
		$out = self::validate(['captcha_provider' => 'hcaptcha', 'captcha_site_key' => 'k', 'captcha_secret' => '']);
		$this->assertCount(1, $out['errors'], 'the stored secret is Turnstile\'s: hCaptcha needs its own');
		$this->assertSame('', $out['values']['captcha_secret']);

		$out = self::validate(['captcha_provider' => '', 'captcha_site_key' => '', 'captcha_secret' => '']);
		$this->assertSame([], $out['errors']);
		$this->assertSame('', $out['values']['captcha_secret'], 'clearing the provider drops its secret');
	}

	public function testNoProviderNeedsNoKeys(): void
	{
		$out = self::validate([], '');
		$this->assertSame([], $out['errors']);
		$this->assertSame(['', '', ''], [$out['values']['captcha_provider'], $out['values']['captcha_site_key'], $out['values']['captcha_secret']]);
	}

	public function testAProviderNeedsASiteKeyAndASecret(): void
	{
		$this->assertCount(1, self::validate(['captcha_provider' => 'hcaptcha', 'captcha_site_key' => ''])['errors']);
		$this->assertCount(1, self::validate(['captcha_provider' => 'hcaptcha', 'captcha_site_key' => 'k', 'captcha_secret' => ''], '')['errors']);
	}

	/** @return iterable<string, array{array<string, mixed>, string}> */
	public static function refused(): iterable
	{
		yield 'unknown provider'      => [['captcha_provider' => 'geetest', 'captcha_site_key' => 'k'], 'captcha provider'];
		yield 'provider as an array'  => [['captcha_provider' => ['turnstile'], 'captcha_site_key' => 'k'], 'captcha provider'];
		yield 'site key with a space' => [['captcha_provider' => 'turnstile', 'captcha_site_key' => 'a b'], 'site key'];
		yield 'site key that ends the page\'s attribute' => [['captcha_provider' => 'turnstile', 'captcha_site_key' => '"><img/src=x>'], 'site key'];
		yield 'secret with a space'   => [['captcha_provider' => 'turnstile', 'captcha_site_key' => 'k', 'captcha_secret' => 'top secret'], 'secret'];
		yield 'secret with a newline' => [['captcha_provider' => 'turnstile', 'captcha_site_key' => 'k', 'captcha_secret' => "top\nsecret"], 'secret'];
	}

	#[DataProvider('refused')]
	public function testARefusedValueIsNamedAndTheSecretNeverEchoed(array $over, string $named): void
	{
		$out = self::validate($over);
		$this->assertCount(1, $out['errors'], implode(' | ', $out['errors']));
		$this->assertStringContainsStringIgnoringCase($named, $out['errors'][0]);
		$this->assertStringNotContainsString('top', $out['errors'][0], 'the message never carries the posted secret');
		$this->assertStringNotContainsString(self::SECRET, $out['errors'][0], 'nor the stored one');
		$this->assertSame(self::SECRET, $out['values']['captcha_secret'], 'a refused secret leaves the stored one');
	}
}
