<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4071, #4303 -- the "should run" decision (docs/specs/crowdsec-integration.md, D4), with the bouncer in Core's process.
 *
 * Pinned here:
 *   - pfb_crowdsec_apply(), which the Settings save and the other triggers call (CrowdsecTriggersTest): it tells Core the settings
 *     changed (SettingsChanged; Core starts, stops or reconfigures the bouncer itself) and keeps the rules mark present exactly while
 *     the bouncer should run. It answers whether the bouncer's on/off state changed (the caller then reloads the filter, so that the
 *     rules follow);
 *   - pfb_crowdsec_save(): the Settings save stores the section, applies at once, and reloads the filter when the enable or a
 *     rule setting changed, or the bouncer started or stopped, and only then.
 *
 * Core is the pfb_core_call() test seam ($GLOBALS['pfb_test_core_call']): it records each method and answers 200.
 */
#[CoversFunction('pfb_crowdsec_apply')]
#[CoversFunction('pfb_crowdsec_save')]
final class CrowdsecApplyTest extends TestCase
{
	private const SECTION = 'installedpackages/pfblockerngcrowdsec/config/0';
	private const KEY = 'Ab3-the_bouncer.KEY~0123456789';

	private string $dir = '';
	private string $mark = '';
	/** @var list<string> the Core methods called */
	private array $core = [];
	private mixed $savedConfig;
	private mixed $savedPfb;

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_crowdsec_apply_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0755, TRUE));
		$this->mark = "{$this->dir}/crowdsec_rules.on";

		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['enable'] = PfbToggle::On;
		$GLOBALS['pfb']['crowdsec_rules_mark'] = $this->mark;
		$GLOBALS['pfb']['core_settings_failed'] = "{$this->dir}/core_settings_failed";
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params): array {
			$this->core[] = $method;
			return ['status' => 200, 'body' => ['initialized' => TRUE, 'revision' => 1, 'projections' => []], 'error' => NULL];
		};
		$GLOBALS['pfb_test_filter_configure_calls'] = 0;
		$GLOBALS['pfb_test_write_config_calls'] = [];
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
		$GLOBALS['config'] = $this->savedConfig;
		$GLOBALS['pfb'] = $this->savedPfb;
		unset($GLOBALS['pfb_test_core_call'], $GLOBALS['pfb_test_filter_configure_calls'], $GLOBALS['pfb_test_write_config_calls']);
	}

	private static function stored(array $over = []): array
	{
		return array_replace(['enable' => 'on', 'lapi_url' => 'https://lapi.example.net:8080', 'api_key' => self::KEY, 'log_level' => 'info',
			'rules_all_interfaces' => 'on', 'rules_interfaces' => '', 'rules_log' => '', 'rules_tag' => '', 'rule_v4' => 'on', 'rule_v6' => 'on'], $over);
	}

	// ---- D4: should run -------------------------------------------------------------------

	public function testAFirstEnableTellsCoreAndPutsTheRulesMarkInPlace(): void
	{
		config_set_path(self::SECTION, self::stored());
		$this->assertFileDoesNotExist($this->mark, 'before-state: never on');

		$this->assertTrue(pfb_crowdsec_apply(), 'off -> on is a change');

		$this->assertSame(['SettingsChanged'], $this->core, 'Core is told at once, without asking for its revision first');
		$this->assertFileExists($this->mark);
	}

	public function testABouncerThatStaysOnTellsCoreAndIsNoChangeOfState(): void
	{
		config_set_path(self::SECTION, self::stored());
		touch($this->mark);
		config_set_path(self::SECTION . '/log_level', 'debug');

		$this->assertFalse(pfb_crowdsec_apply(), 'on -> on is no change of state');

		$this->assertSame(['SettingsChanged'], $this->core, 'Core reconfigures the running bouncer from its settings');
		$this->assertFileExists($this->mark);
	}

	/** @return iterable<string, array{PfbToggle, array<string,string>}> */
	public static function offReasons(): iterable
	{
		yield 'pfBlockerNG off'     => [PfbToggle::Off, []];
		yield 'CrowdSec off'        => [PfbToggle::On, ['enable' => '']];
		yield 'no key on this node' => [PfbToggle::On, ['api_key' => '']];
	}

	#[DataProvider('offReasons')]
	public function testABouncerThatShouldNotRunTellsCoreAndRemovesTheRulesMark(PfbToggle $master, array $over): void
	{
		touch($this->mark);
		$GLOBALS['pfb']['enable'] = $master;
		config_set_path(self::SECTION, self::stored($over));

		$this->assertTrue(pfb_crowdsec_apply(), 'on -> off is a change');

		$this->assertSame(['SettingsChanged'], $this->core, 'Core stops the bouncer itself');
		$this->assertFileDoesNotExist($this->mark);
	}

	public function testABouncerThatWasNeverOnStaysOffWithoutAMark(): void
	{
		config_set_path(self::SECTION, self::stored(['enable' => '']));

		$this->assertFalse(pfb_crowdsec_apply());

		$this->assertFileDoesNotExist($this->mark);
	}

	public function testTheRulesMarkFollowsTheSettingsWhileCoreDoesNotAnswer(): void
	{
		config_set_path(self::SECTION, self::stored());
		$GLOBALS['pfb_test_core_call'] = static fn (string $method, array $params): array => ['status' => 0, 'body' => NULL, 'error' => 'down'];

		$this->assertTrue(pfb_crowdsec_apply(), 'the rules follow the settings: Core runs the bouncer from them when it starts');

		$this->assertFileExists($this->mark);
	}

	// ---- the Settings save ------------------------------------------------------------------

	/** @return iterable<string, array{array<string,string>, array<string,string>, bool}> before, after, filter reload expected */
	public static function saves(): iterable
	{
		yield 'enable on'                    => [['enable' => ''], [], TRUE];
		yield 'enable off'                   => [[], ['enable' => ''], TRUE];
		yield 'log blocked packets'          => [[], ['rules_log' => 'on'], TRUE];
		yield 'tag'                          => [[], ['rules_tag' => 'cs'], TRUE];
		yield 'IPv4 rules off'               => [[], ['rule_v4' => ''], TRUE];
		yield 'IPv6 rules off'               => [[], ['rule_v6' => ''], TRUE];
		yield 'all interfaces off'           => [[], ['rules_all_interfaces' => '', 'rules_interfaces' => 'lan'], TRUE];
		yield 'another interface'            => [['rules_all_interfaces' => '', 'rules_interfaces' => 'lan'], ['rules_all_interfaces' => '', 'rules_interfaces' => 'lan,opt1'], TRUE];
		yield 'first key: it starts'         => [['api_key' => ''], [], TRUE];
		yield 'LAPI URL only'                => [[], ['lapi_url' => 'http://192.0.2.7:8080'], FALSE];
		yield 'log level only'               => [[], ['log_level' => 'debug'], FALSE];
		yield 'a new key only'               => [[], ['api_key' => 'Another-KEY'], FALSE];
		yield 'nothing'                      => [[], [], FALSE];
	}

	#[DataProvider('saves')]
	public function testTheSaveStoresAppliesAndReloadsTheFilterOnlyWhenTheRulesCanChange(array $before, array $after, bool $reload): void
	{
		config_set_path(self::SECTION, self::stored($before));
		pfb_crowdsec_apply();
		$this->core = [];
		$this->assertSame(0, $GLOBALS['pfb_test_filter_configure_calls'], 'before-state: no reload yet');

		pfb_crowdsec_save(self::stored($after));

		$this->assertSame(self::stored($after), config_get_path(self::SECTION), 'the section holds what was saved');
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		$this->assertSame($reload ? 1 : 0, $GLOBALS['pfb_test_filter_configure_calls']);
		$this->assertSame(['SettingsChanged'], $this->core, 'applied at once: Core is told');
		$this->assertSame(pfb_crowdsec_should_run(), is_file($this->mark), 'the rules mark exists exactly while it should run');
	}

	public function testTheSaveKeepsUnregisteredSiblingsOfTheSection(): void
	{
		config_set_path(self::SECTION, self::stored() + ['future_key' => 'kept']);

		pfb_crowdsec_save(self::stored(['log_level' => 'error']));

		$this->assertSame('kept', config_get_path(self::SECTION . '/future_key'));
	}
}
