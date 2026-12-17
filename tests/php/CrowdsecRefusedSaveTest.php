<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ConfigXmlDiskTrait.php';

/**
 * Issue #4812 -- a CrowdSec settings save that pfSense refuses to write (write_config() answers FALSE for a read-only user, -1 when
 * config.xml could not be written) is an error, never a success: nothing is applied, and the page shows what is stored.
 *
 * The page renders and may exit, so its request handling (from its first settings read to the page title) is cut out of the shipped
 * source and run here. Core answers no StartUpdate, so a save that wrongly asks for one returns instead of redirecting.
 */
#[CoversFunction('pfb_crowdsec_save')]
final class CrowdsecRefusedSaveTest extends TestCase
{
	use ConfigXmlDiskTrait;

	private const SECTION = 'installedpackages/pfblockerngcrowdsec/config/0';
	private const STORED = ['enable' => 'on', 'lapi_url' => 'https://lapi.example.net:8080', 'api_key' => '', 'log_level' => 'info',
		'rules_all_interfaces' => 'on', 'rules_interfaces' => '', 'rules_log' => '', 'rules_tag' => 'stored', 'rule_v4' => 'on', 'rule_v6' => 'on'];
	private const POSTED = ['save' => 'Save', 'lapi_url' => 'http://192.0.2.7:8080', 'api_key' => 'posted-KEY', 'log_level' => 'debug',
		'rules_all_interfaces' => 'on', 'rules_tag' => 'posted', 'rule_v4' => 'on', 'captcha_provider' => 'turnstile',
		'captcha_site_key' => 'posted-site', 'captcha_secret' => 'posted-SECRET'];

	private string $dir = '';
	/** @var list<string> the Core methods called */
	private array $core = [];
	private mixed $savedConfig;
	private mixed $savedPfb;
	private array $savedPost;

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$this->savedPost = $_POST;
		$this->dir = sys_get_temp_dir() . '/pfb_crowdsec_refused_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0755, TRUE));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['enable'] = PfbToggle::On;
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['crowdsec_rules_mark'] = "{$this->dir}/crowdsec_rules.on";
		$GLOBALS['pfb']['core_settings_failed'] = "{$this->dir}/core_settings_failed";
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pfb_pending_changes";
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params): array {
			$this->core[] = $method;
			return $method === 'StartUpdate' ? ['status' => 0, 'body' => NULL, 'error' => 'down']
				: ['status' => 200, 'body' => ['initialized' => TRUE, 'revision' => 1, 'projections' => []], 'error' => NULL];
		};
		$GLOBALS['pfb_test_filter_configure_calls'] = 0;
		$GLOBALS['pfb_test_write_config_calls'] = [];
		config_set_path(self::SECTION, self::STORED);
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
		$GLOBALS['config'] = $this->savedConfig;
		$GLOBALS['pfb'] = $this->savedPfb;
		$_POST = $this->savedPost;
		unset($GLOBALS['pfb_test_core_call'], $GLOBALS['pfb_test_filter_configure_calls'], $GLOBALS['pfb_test_write_config_calls'],
			$GLOBALS['pfb_test_write_config_hook'], $GLOBALS['pfb_test_write_config_result'], $GLOBALS['pfb_test_config_read_hook'],
			$GLOBALS['pfb_test_config_read_calls']);
	}

	/** @return array{pconfig: array, input_errors: list<string>, savemsg: ?string, key_stored: bool, captcha_secret_stored: bool} */
	private static function page(): array
	{
		$source = file_get_contents(__DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_crowdsec.php');
		self::assertSame(1, preg_match('~^\$interfaces = .*?(?=^\$pgtitle = )~ms', (string) $source, $m), "the page's request handling was not found");
		return (static function (string $code): array {
			$savemsg = NULL;
			eval($code);
			return compact('pconfig', 'input_errors', 'savemsg', 'key_stored', 'captcha_secret_stored');
		})($m[0]);
	}

	private function assertNothingApplied(): void
	{
		$this->assertSame(self::STORED, config_get_path(self::SECTION), 'this request reads the stored settings again');
		$this->assertSame(self::STORED, $this->onDisk(self::SECTION), 'config.xml is unchanged');
		$this->assertSame([], $this->core, 'Core is neither told of a change nor asked for an Update');
		$this->assertSame(0, $GLOBALS['pfb_test_filter_configure_calls'], 'no filter reload');
		$this->assertFileDoesNotExist($GLOBALS['pfb']['crowdsec_rules_mark'], 'the bouncer is not turned on');
		$this->assertFileDoesNotExist($GLOBALS['pfb']['pending_marker'], 'no change is pending');
	}

	#[DataProvider('refusedWrites')]
	public function testARefusedSaveReportsItAndAppliesNothing(mixed $answer): void
	{
		$this->configXmlOnDisk($answer);

		// The new key would turn the bouncer on, and the tag reload the filter
		$saved = pfb_crowdsec_save(array_replace(self::STORED, ['api_key' => 'posted-KEY', 'rules_tag' => 'posted']));

		$this->assertFalse($saved);
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'the one refused write, none after it');
		$this->assertNothingApplied();
	}

	#[DataProvider('refusedWrites')]
	public function testThePageShowsTheErrorAndTheStoredSettings(mixed $answer): void
	{
		$_POST = [];
		$stored = self::page();
		$this->assertSame([[], 'stored', FALSE], [$stored['input_errors'], $stored['pconfig']['rules_tag'], $stored['key_stored']], 'before-state');
		$this->configXmlOnDisk($answer);

		$_POST = self::POSTED;
		$page = self::page();

		$this->assertSame(['CrowdSec: the configuration could not be written, so these settings were not saved.'], $page['input_errors']);
		$this->assertNull($page['savemsg'], 'no message says the change is saved');
		$this->assertSame($stored['pconfig'], $page['pconfig'], 'the form shows the stored settings, not the posted ones');
		$this->assertFalse($page['key_stored'], 'the posted key is not shown as stored');
		$this->assertFalse($page['captcha_secret_stored'], 'nor the posted secret');
		$this->assertNothingApplied();
	}

	public function testASaveThatIsWrittenIsAppliedAndAsksForAnUpdate(): void
	{
		$this->configXmlOnDisk();

		$_POST = self::POSTED;
		$page = self::page();

		$this->assertSame([], $page['input_errors']);
		$this->assertStringStartsWith('The change is saved, but', (string) $page['savemsg'], 'Core did not start its Update');
		$this->assertSame('posted', $page['pconfig']['rules_tag']);
		$this->assertTrue($page['key_stored'] && $page['captcha_secret_stored']);
		$this->assertSame('posted-KEY', $this->onDisk(self::SECTION . '/api_key'));
		$this->assertSame(['SettingsChanged', 'StartUpdate'], $this->core);
	}

	public function testASaveWithAnInputErrorShowsWhatWasPosted(): void
	{
		$this->configXmlOnDisk();

		$_POST = ['lapi_url' => 'not a url'] + self::POSTED;
		$page = self::page();

		$this->assertCount(1, $page['input_errors']);
		$this->assertSame('posted', $page['pconfig']['rules_tag'], 'the posted settings stay, for correction');
		$this->assertNothingApplied();
	}
}
