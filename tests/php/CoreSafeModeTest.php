<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4451: Core's crash-loop safe mode on pfSense. The Outpost counts Core's exits in its crash file and, once Core spent its
 * budget, files a notice through the settings adapter's `core_notice` op. The GUI reads safe mode from the crash file
 * (pfb_core_safe_mode()), and a reset (GUI, CLI, package upgrade) removes the file, closes the notice and restarts the service.
 */
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_request_refusal')]
#[CoversFunction('pfb_core_safe_mode')]
#[CoversFunction('pfb_core_safe_mode_reset')]
final class CoreSafeModeTest extends TestCase
{
	private const NOTICE = 'pfBlockerNG Core safe mode';

	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_core_safe_mode_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['core_crash_file'] = "{$this->dir}/pfb_core.crashes";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_service_calls'] = [];
		$GLOBALS['pfb_test_mwexec'] = [];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb']] = $this->saved;
		unset($GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_service_calls'], $GLOBALS['pfb_test_mwexec']);
		rmdir_recursive($this->dir);
	}

	private function notices(): array
	{
		return array_values(array_filter($GLOBALS['pfb_test_file_notices'], static fn(array $n): bool => $n['id'] === self::NOTICE));
	}

	public function testTheOutpostsCoreNoticeIsFiledAsTheSafeModeNoticeAndAnEmptyTextClosesIt(): void
	{
		$this->assertSame([], $this->notices());

		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'core_notice', 'text' => 'Core exited 5 times; its last exit: exit status 3.'],
			"{$this->dir}/node_exporter", static fn(): array => []);

		$this->assertSame(['version' => 1], $reply);
		$this->assertCount(1, $this->notices(), json_encode($GLOBALS['pfb_test_file_notices']));
		$this->assertStringContainsString('exit status 3', $this->notices()[0]['notice']);
		$this->assertSame('/pfblockerng/pfblockerng_general.php', $this->notices()[0]['url']);

		pfb_core_settings_backend(['version' => 1, 'op' => 'core_notice', 'text' => ''], "{$this->dir}/node_exporter", static fn(): array => []);

		$this->assertSame([], $this->notices(), 'an empty text closes the safe-mode notice');
	}

	public function testACoreNoticeWhoseTextIsNoStringIsRefused(): void
	{
		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'core_notice', 'text' => 5], "{$this->dir}/node_exporter", static fn(): array => []);

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertSame([], $this->notices());
	}

	public function testSafeModeIsWhatTheCrashFileSays(): void
	{
		$file = $GLOBALS['pfb']['core_crash_file'];
		$this->assertNull(pfb_core_safe_mode(), 'no crash file: Core runs');

		file_put_contents($file, '{"exits":[1800000000,1800000060],"last":"exit status 3"}');
		$this->assertNull(pfb_core_safe_mode(), 'exits within the budget: Core runs');

		file_put_contents($file, '{"exits":[1,2,3,4,1800000000],"last":"signal: killed","safe":1800000000}');
		$this->assertSame(['since' => 1800000000, 'last' => 'signal: killed', 'suspended' => 0], pfb_core_safe_mode());

		file_put_contents($file, '{"exits":[1],"last":"exit status 3","safe":1800000000,"suspended":1800000900}');
		$this->assertSame(1800000900, pfb_core_safe_mode()['suspended'] ?? NULL, 'issue #5744: Core cannot run in safe mode either');

		file_put_contents($file, '{not json');
		$this->assertNull(pfb_core_safe_mode(), 'a file the Outpost does not read as safe mode either is none');
	}

	public function testAResetRemovesTheCrashFileClosesTheNoticeAndRestartsTheService(): void
	{
		$file = $GLOBALS['pfb']['core_crash_file'];
		file_put_contents($file, '{"exits":[1,2,3,4,5],"last":"exit status 3","safe":5}');
		pfb_core_settings_backend(['version' => 1, 'op' => 'core_notice', 'text' => 'safe mode'], "{$this->dir}/node_exporter", static fn(): array => []);
		$this->assertNotNull(pfb_core_safe_mode());

		pfb_core_safe_mode_reset();

		$this->assertFileDoesNotExist($file);
		$this->assertNull(pfb_core_safe_mode());
		$this->assertSame([], $this->notices(), 'the reset closes the safe-mode notice');
		// pfSense's restart_service() only starts a service whose status check (Core's pid) fails, a no-op while the Outpost lives
		$this->assertSame(['/usr/local/etc/rc.d/pfb_core.sh restart'], $GLOBALS['pfb_test_mwexec'], 'the reset restarts the Outpost, which starts Core again');
		$this->assertSame([], $GLOBALS['pfb_test_service_calls']);
	}

	public function testThePackageUpgradeResetsSafeModeWithoutARestartOfItsOwn(): void
	{
		file_put_contents($GLOBALS['pfb']['core_crash_file'], '{"exits":[1,2,3,4,5],"last":"exit status 3","safe":5}');

		$this->assertTrue(pfb_core_safe_mode_reset(FALSE), 'the reset says safe mode was on');

		$this->assertNull(pfb_core_safe_mode());
		$this->assertSame([], $GLOBALS['pfb_test_service_calls'], 'the install restarts the service itself');
		$this->assertSame([], $GLOBALS['pfb_test_mwexec'], 'the install restarts the service itself');
		$this->assertFalse(pfb_core_safe_mode_reset(FALSE), 'with no safe mode the reset says so');

		$install = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		// restart_service() only starts a service whose Core has no pid, a no-op while the Outpost lives: Core would stay DNS-only
		$this->assertStringContainsString("\$pfb_core_was_safe ? mwexec(PFB_CORE_RCFILE . ' restart') : restart_service('pfb_core');", $install,
			'an install that reset safe mode restarts the Outpost itself');
		$reset = strpos($install, '$pfb_core_was_safe = pfb_core_safe_mode_reset(FALSE);');
		$start = strpos($install, 'update_status("Starting the Core API service...");');
		$this->assertNotFalse($reset, 'the package install must reset safe mode');
		$this->assertNotFalse($start);
		$this->assertLessThan($start, $reset, 'safe mode is reset before the install starts the Core API service again');
	}

	public function testTheCommandLineResetRunsTheReset(): void
	{
		$inc = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');

		$this->assertMatchesRegularExpression("/elseif \\(\\\$argv\\[1\\] == 'core_reset'\\) \\{\\s+pfb_core_safe_mode_reset\\(\\);/", $inc,
			'`php -f pfblockerng.inc core_reset` must reset safe mode');
	}
}
