<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * #3977 (spec section 5, coverage matrix): the package resync starts one `manual` Update through Core instead of running a PHP
 * pass. After an install or upgrade it carries `lifecycle: install` and the package operation, so the hooks fire once in that
 * Update with PFB_POST_INSTALL=1. The installer has just restarted pfb_core, whose start returns before its socket listens, so
 * a Core that is not answering yet, still starting (`unavailable`) or running its own due Update (`conflict`) is asked again on a
 * short tick, a bounded number of times. A Core that never takes it, or refuses it otherwise, is reported and the change is marked
 * pending: no PHP pass runs and no hook fires another way.
 */
#[CoversFunction('pfb_resync_update_start')]
final class PackageResyncUpdateStartTest extends TestCase
{
	private string $marker;
	private string $dbdir;
	private mixed $originalDbdir;
	private mixed $savedOutpostdir = NULL;
	private array $priorConfig = [];

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [];
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', 'on');	// the package on, as the rows before issue #4563 had it
		$this->marker = (string) tempnam(sys_get_temp_dir(), 'pfb_pending_');
		@unlink($this->marker);
		$GLOBALS['pfb']['pending_marker'] = $this->marker;
		// the resync's lifecycle record goes under the database folder: a private one, never the host's
		$this->originalDbdir = $GLOBALS['pfb']['dbdir'] ?? NULL;
		$this->savedOutpostdir = $GLOBALS['pfb']['outpostdir'] ?? NULL;
		$this->dbdir = sys_get_temp_dir() . '/pfb_resync_' . bin2hex(random_bytes(6));
		mkdir($this->dbdir);
		$GLOBALS['pfb']['dbdir'] = $this->dbdir;
		$GLOBALS['pfb']['outpostdir'] = $this->dbdir;
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		unset($GLOBALS['pfb']['pending_marker']);
		@unlink($this->marker);
		$GLOBALS['pfb']['dbdir'] = $this->originalDbdir;
		$GLOBALS['pfb']['outpostdir'] = $this->savedOutpostdir;
		rmdir_recursive($this->dbdir);
	}

	/**
	 * @param list<array{status: int, body: ?array, error: ?string}> $answers one per call, the last repeated
	 * @return array{0: callable, 1: ArrayObject<int, array{string, array}>}
	 */
	private static function core(array $answers): array
	{
		$calls = new ArrayObject();
		return [function (string $method, array $params) use ($answers, $calls): array {
			$calls[] = [$method, $params];
			return $answers[min(count($calls), count($answers)) - 1];
		}, $calls];
	}

	private const DOWN = ['status' => 0, 'body' => NULL, 'error' => 'the Core API is not running'];
	private const OK = ['status' => 200, 'body' => [], 'error' => NULL];

	public function testAnInstallStartsOneManualUpdateWithItsLifecycleAndOperation(): void
	{
		[$call, $calls] = self::core([self::OK]);
		$this->assertNull(pfb_resync_update_start($call, static function (): void {}, 'install', 'upgrade'));
		$this->assertCount(1, $calls);
		$this->assertSame('StartUpdate', $calls[0][0]);
		$params = $calls[0][1];
		unset($params['requestId']);
		$this->assertSame(['trigger' => 'manual', 'scope' => 'both', 'force' => 'none', 'lifecycle' => 'install', 'pkgOp' => 'upgrade'], $params);
		$this->assertFileExists($this->marker, 'marked before Core is asked: the admitted Update\'s apply settles it');
	}

	/**
	 * Issue #4563: Core runs no Update but an `apply` while the master switch is off. An install or upgrade of a switched-off
	 * package therefore asks for that `apply`, with its lifecycle: it settles the change the resync marks pending at once,
	 * where a `manual` Update would be skipped and leave it pending.
	 */
	public function testAnInstallOfASwitchedOffPackageStartsAnApplyWithItsLifecycle(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', '');
		[$call, $calls] = self::core([self::OK]);
		$this->assertNull(pfb_resync_update_start($call, static function (): void {}, 'install', 'upgrade'));
		$this->assertCount(1, $calls);
		$params = $calls[0][1];
		unset($params['requestId']);
		$this->assertSame(['trigger' => 'apply', 'lifecycle' => 'install', 'pkgOp' => 'upgrade'], $params);
		$this->assertFileExists($this->marker, 'marked before Core is asked: the admitted apply settles it');
	}

	/** `manual`, not `apply`: an apply would not run a fetched feed whose list script has just moved (issue #5060). */
	public function testAResyncOutsideAnInstallStartsAManualUpdateWithNoLifecycle(): void
	{
		[$call, $calls] = self::core([self::OK]);
		$this->assertNull(pfb_resync_update_start($call, static function (): void {}, NULL, ''));
		$params = $calls[0][1];
		unset($params['requestId']);
		$this->assertSame(['trigger' => 'manual', 'scope' => 'both', 'force' => 'none'], $params);
	}

	public function testACoreThatIsStillStartingIsAskedAgainOnAShortTick(): void
	{
		$sleeps = 0;
		[$call, $calls] = self::core([self::DOWN, self::DOWN, self::OK]);
		$this->assertNull(pfb_resync_update_start($call, static function () use (&$sleeps): void { $sleeps++; }, 'install', 'install'));
		$this->assertCount(3, $calls);
		$this->assertSame(2, $sleeps);
		$this->assertFileExists($this->marker, 'marked before Core is asked: the admitted Update\'s apply settles it');
	}

	public function testACoreThatNeverAnswersIsReportedAndTheChangeIsPending(): void
	{
		[$call, $calls] = self::core([self::DOWN]);
		$error = pfb_resync_update_start($call, static function (): void {}, 'install', 'install');
		$this->assertStringContainsString('the Core API is not running', (string) $error);
		$this->assertCount(PFB_RESYNC_START_TRIES, $calls, 'bounded');
		$this->assertFileExists($this->marker);
	}

	/**
	 * Scenario: the restarted Core starts its own due Update first, or answers that it is still starting.
	 *   When the resync is answered `conflict` or `unavailable`,
	 *   Then it asks again on the same short tick, within the same bound: giving up at once would lose the install lifecycle
	 *   (the hooks' PFB_POST_INSTALL=1 run), since the Update that runs carries none.
	 *
	 * @return array<string, array{array{status: int, body: ?array, error: ?string}, string}>
	 */
	public static function transientAnswers(): array
	{
		return [
			'an Update already running' => [['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'an Update is running']], 'error' => NULL], 'an Update is running'],
			'a Core still starting' => [['status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => 'Core is starting']], 'error' => NULL], 'Core is starting'],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('transientAnswers')]
	public function testATransientRefusalIsAskedAgainAndTheUpdateStartsOnceItClears(array $answer, string $message): void
	{
		[$call, $calls] = self::core([$answer, $answer, self::OK]);
		$this->assertNull(pfb_resync_update_start($call, static function (): void {}, 'install', 'upgrade'));
		$this->assertCount(3, $calls);
		$this->assertSame('install', $calls[2][1]['lifecycle'], 'the Update that starts carries the install lifecycle');
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('transientAnswers')]
	public function testATransientRefusalThatNeverClearsIsReportedAndTheChangeIsPending(array $answer, string $message): void
	{
		[$call, $calls] = self::core([$answer]);
		$error = pfb_resync_update_start($call, static function (): void {}, 'install', 'upgrade');
		$this->assertStringContainsString($message, (string) $error);
		$this->assertCount(PFB_RESYNC_START_TRIES, $calls, 'bounded');
		$this->assertFileExists($this->marker);
	}

	public function testAnotherRefusalOfCoresOwnIsFinal(): void
	{
		[$call, $calls] = self::core([['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'bad request']], 'error' => NULL]]);
		$this->assertStringContainsString('bad request', (string) pfb_resync_update_start($call, static function (): void {}, 'install', 'upgrade'));
		$this->assertCount(1, $calls, 'an answer that no retry clears is not asked again');
		$this->assertFileExists($this->marker);
	}

	/**
	 * Run the package's resync command as pfSense does, against a Core that answers $answers.
	 *
	 * @return list<string> the API methods Core was asked for, in order
	 */
	private function runResyncCommand(?string $lifecycle, array $answers): array
	{
		$xml = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng.xml');
		$this->assertSame(1, preg_match('~<custom_php_resync_config_command>\s*<!\[CDATA\[(.*?)\]\]>~s', $xml, $m));
		$saved = $GLOBALS['pfb']['hook_lifecycle'] ?? NULL;
		[$call, $calls] = self::core($answers);
		$GLOBALS['pfb_test_core_call'] = $call;
		$GLOBALS['pfb']['hook_lifecycle'] = $lifecycle;
		ob_start();
		try {
			(static function () use ($m): void { eval($m[1]); })();
		} finally {
			ob_end_clean();
			unset($GLOBALS['pfb_test_core_call'], $GLOBALS['pfb']['hook_lifecycle']);
			if ($saved !== NULL) {
				$GLOBALS['pfb']['hook_lifecycle'] = $saved;
			}
		}
		return array_column($calls->getArrayCopy(), 0);
	}

	/**
	 * Run $test while a process with the command line $command runs: `%s` in it is the boot script, a path of this test's own,
	 * so that no other test run on this machine sees a boot. The default is how init starts /etc/rc, which is not executable.
	 */
	private function whileRunning(callable $test, string $command = '/bin/sh -o verify %s autoboot'): void
	{
		$pfb = $GLOBALS['pfb'];
		$GLOBALS['pfb']['boot_script'] = "{$this->dbdir}/rc";
		// what the boot branch needs: its log, the folder of its locks, and settings pfb_global() reads
		$GLOBALS['pfb']['log'] = "{$this->dbdir}/pfb.log";
		$GLOBALS['pfb']['schedule_state_dir'] = $this->dbdir;
		$g = $GLOBALS['g'] ?? [];
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		config_set_path('installedpackages/pfblockerng/config/0/skipfeed', '0');
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		$command = sprintf($command, $GLOBALS['pfb']['boot_script']);
		$process = proc_open(['bash', '-c', 'exec -a "$0" sleep 60', $command], [], $pipes);
		$this->assertIsResource($process);
		try {
			$cmdline = '/proc/' . proc_get_status($process)['pid'] . '/cmdline';
			for ($i = 0; $i < 250 && !str_starts_with((string) @file_get_contents($cmdline), $command); $i++) {
				usleep(20000);	// bash has not become $command yet
			}
			$this->assertStringStartsWith($command, (string) @file_get_contents($cmdline));
			$test();
		} finally {
			proc_terminate($process);
			proc_close($process);
			[$GLOBALS['pfb'], $GLOBALS['g']] = [$pfb, $g];
		}
	}

	/** @return array<string, array{string, bool}> */
	public static function bootScripts(): array
	{
		return [
			'init, the script not executable' => ['/bin/sh -o verify %s autoboot', TRUE],
			'init without verification' => ['sh %s autoboot', TRUE],
			'another script beside it' => ['/bin/sh %s.newwanip', FALSE],
			'a command that names it' => ['vi /bin/sh %s', FALSE],
		];
	}

	/** Issue #5060: pfSense's boot script tells a boot, however init starts it, and nothing else does. */
	#[\PHPUnit\Framework\Attributes\DataProvider('bootScripts')]
	public function testABootIsToldByPfsensesBootScriptAlone(string $command, bool $boot): void
	{
		$this->whileRunning(function () use ($boot): void {
			$this->assertSame($boot, pfb_resync_at_boot());
		}, $command);
	}

	/**
	 * Issue #5060: every boot of the firewall.
	 *   Given pfSense's package start, which runs the resync after it has cleared platform_booting() and while its boot script
	 *   still runs, with Core not started yet or (pfB-DNS on) already serving,
	 *   When a list still names a shell pre-script, so that the resync has something to ask Core,
	 *   Then Core is asked for that once, with no wait (issue #5051: a wait holds the boot open), but for no Update: the boot
	 *   branch runs, and nothing is marked pending, since nobody changed anything.
	 *
	 * @return array<string, array{array{status: int, body: ?array, error: ?string}}>
	 */
	public static function coresAtBoot(): array
	{
		return ['Core not started yet' => [self::DOWN], 'Core started by the Resolver hook' => [self::OK]];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('coresAtBoot')]
	public function testTheResyncOfABootStartsNoUpdateAndMarksNothingPending(array $core): void
	{
		config_set_path('installedpackages/pfblockernglistsv4/config', [['aliasname' => 'aws_eu', 'script_pre' => 'ip_pre_AWS_EU.sh']]);
		$this->whileRunning(function () use ($core): void {
			$this->assertSame(['ListListScripts'], $this->runResyncCommand(NULL, [$core]));
		});
		$this->assertStringContainsString('Sync terminated during boot process.', (string) @file_get_contents("{$this->dbdir}/pfb.log"));
		$this->assertFileDoesNotExist($this->marker);
	}

	/**
	 * The one change a boot's resync can make: lists it points at Core's .star scripts. Their feeds run the new scripts in the
	 * Update it starts, as outside a boot: an apply for a pending mark alone would not run a feed that is already fetched.
	 */
	public function testTheResyncOfABootStartsAnUpdateForTheListsItMoved(): void
	{
		$path = 'installedpackages/pfblockernglistsv4/config';
		config_set_path($path, [['aliasname' => 'aws_eu', 'script_pre' => 'ip_pre_AWS_EU.sh']]);
		$core = ['status' => 200, 'body' => ['scripts' => [['name' => 'ip_pre_pfB_AWS_EU.star', 'builtin' => TRUE]]], 'error' => NULL];
		$this->whileRunning(function () use ($core): void {
			$this->assertSame(['ListListScripts', 'StartUpdate'], $this->runResyncCommand(NULL, [$core, self::OK]));
		});
		$this->assertSame('ip_pre_pfB_AWS_EU.star', config_get_path("{$path}/0/script_pre"));
		$this->assertFileExists($this->marker);
	}

	/**
	 * Outside a boot pfSense runs the resync when a WAN address changes, for one: it starts an Update, and a Core that does not
	 * answer is asked once, with no wait (issue #5051), and leaves the change pending.
	 */
	public function testTheResyncOfARunningFirewallStartsAnUpdateAndAsksOnce(): void
	{
		$this->assertSame(['StartUpdate'], $this->runResyncCommand(NULL, [self::OK]));
		$this->assertSame(['StartUpdate'], $this->runResyncCommand(NULL, [self::DOWN]));
		$this->assertFileExists($this->marker);
	}

	/** An install that runs during a boot (issue #4064) still starts its Update, which carries the lifecycle. */
	public function testAnInstallDuringABootStillStartsItsUpdate(): void
	{
		$this->whileRunning(function (): void {
			$this->assertSame(['StartUpdate'], $this->runResyncCommand('install', [self::OK]));
		});
	}

	/** An install or upgrade has just restarted Core: its resync does wait, for the list scripts and for the Update. */
	public function testTheResyncOfAnInstallWaitsForTheCoreItHasJustRestarted(): void
	{
		config_set_path('installedpackages/pfblockernglistsv4/config', [['aliasname' => 'aws_eu', 'script_pre' => 'ip_pre_AWS_EU.sh']]);

		$this->assertSame(['ListListScripts', 'ListListScripts', 'StartUpdate', 'StartUpdate', 'StartUpdate'],
			$this->runResyncCommand('install', [self::DOWN, self::OK, self::DOWN, self::DOWN, self::OK]));
	}

	/** The resync command: one Update through Core, its lifecycle from the installer; at boot the boot branch alone (no Update). */
	public function testTheResyncCommandStartsTheUpdateAndKeepsTheBootBranchAlone(): void
	{
		$xml = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng.xml');
		$this->assertSame(1, preg_match('~<custom_php_resync_config_command>(.*?)</custom_php_resync_config_command>~s', $xml, $m));
		$resync = $m[1];
		$this->assertStringContainsString("pfb_resync_update_start('pfb_core_call'", $resync);
		$this->assertStringContainsString('pfb_pkg_operation()', $resync);
		$this->assertMatchesRegularExpression('~if \(!\$pfb_install && !\$pfb_lists_moved && pfb_resync_at_boot\(\)\) \{[^}]*pfb_outpost_boot\(\);~s', $resync,
			'the boot branch runs only at boot');
		$this->assertSame(1, substr_count($resync, 'pfb_outpost_boot('), 'the boot branch is the only Outpost work the resync runs itself');
	}

	/**
	 * The install holds the feed-pass lock for its whole process (pfblockerng_install.inc), and the Update's Outpost apply takes
	 * it: the resync lets it go before it asks Core for the Update, or that Update's apply defers on the install's own hold.
	 */
	public function testTheResyncReleasesTheInstallsFeedPassHoldBeforeItStartsTheUpdate(): void
	{
		$xml = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng.xml');
		$this->assertSame(1, preg_match('~<custom_php_resync_config_command>(.*?)</custom_php_resync_config_command>~s', $xml, $m));
		$release = strpos($m[1], 'pfb_feed_pass_release();');
		$start = strpos($m[1], 'pfb_resync_update_start(');
		$this->assertNotFalse($release, 'the resync releases the feed-pass hold');
		$this->assertLessThan($start, $release, 'the hold is released before the Update is asked for');
	}
}
