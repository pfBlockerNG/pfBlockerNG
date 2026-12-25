<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4303 slice C, review round 1: what PHP tells Core about the bouncer.
 *   - The filter reload's call to FilterReloaded waits 2 s at most: the reload's PHP process waits for it before it ends.
 *   - The bouncer should run only with a key Core can use: one the Settings would refuse reads as no key, as Core's crowdsec
 *     projection reads it, so the rules never go in for a bouncer Core does not run.
 */
#[CoversFunction('pfb_crowdsec_filter_reloaded')]
#[CoversFunction('pfb_crowdsec_off_reason')]
final class CrowdsecCoreCallsTest extends TestCase
{
	private const SECTION = 'installedpackages/pfblockerngcrowdsec/config/0';

	private mixed $savedConfig;
	private mixed $savedPfb;

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['enable'] = PfbToggle::On;
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->savedConfig;
		$GLOBALS['pfb'] = $this->savedPfb;
	}

	public function testFilterReloadedWaitsTwoSecondsAtMost(): void
	{
		$calls = [];
		$call = static function (mixed ...$args) use (&$calls): array {
			$calls[] = $args;
			return ['status' => 200, 'body' => [], 'error' => NULL];
		};
		pfb_crowdsec_filter_reloaded($call);
		$this->assertSame([['FilterReloaded', [], NULL, 2]], $calls);

		// issue #5744: the alias of exempt destinations may have a new name, so Core reads the settings first
		$calls = [];
		PfbConfig::writeSystem('dns/pfb_zta_exempt', 'VPN_nets');
		pfb_crowdsec_filter_reloaded($call);
		$this->assertSame([['SettingsChanged', [], NULL, 2], ['FilterReloaded', [], NULL, 2]], $calls);
	}

	public function testAKeyTheSettingsWouldRefuseIsNoKey(): void
	{
		config_set_path(self::SECTION . '/enable', 'on');
		config_set_path(self::SECTION . '/api_key', 'abc1234');
		$this->assertNull(pfb_crowdsec_off_reason(), 'before-state: a usable key runs the bouncer');

		config_set_path(self::SECTION . '/api_key', 'abc 1234');

		$this->assertSame('no bouncer API key is stored on this node', pfb_crowdsec_off_reason());
		$this->assertSame('', pfb_core_crowdsec_settings()['apiKey'], 'Core reads it as no key too');
	}

	/** The IP page sends the captcha snippet only with a provider, its site key and its secret all stored (#4767). */
	public function testTheCaptchaIsConfiguredOnlyWithItsProviderAndBothKeys(): void
	{
		$all = ['captcha_provider' => 'turnstile', 'captcha_site_key' => 'site-key', 'captcha_secret' => 'secret'];
		foreach ($all as $field => $value) {
			config_set_path(self::SECTION . "/{$field}", $value);
		}
		$this->assertTrue(pfb_crowdsec_captcha_configured(), 'before-state: all three stored');

		foreach (array_keys($all) as $missing) {
			config_set_path(self::SECTION . "/{$missing}", '');
			$this->assertFalse(pfb_crowdsec_captcha_configured(), "{$missing} missing");
			config_set_path(self::SECTION . "/{$missing}", $all[$missing]);
		}
	}
}
