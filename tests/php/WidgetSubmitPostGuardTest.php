<?php

declare(strict_types=1);

require_once __DIR__ . '/support/ProcessRunner.php';

use PHPUnit\Framework\TestCase;

/** Issue #1064 — exercise the shipped widget submit branch, not its source text. */
final class WidgetSubmitPostGuardTest extends TestCase
{
	private const ROOT = __DIR__ . '/../..';
	private const WIDGET = self::ROOT . '/src/usr/local/www/widgets/widgets/pfblockerng.widget.php';

	/** @var list<string> shim base directories to sweep, recorded before creation */
	private array $bases = [];

	protected function tearDown(): void
	{
		foreach ($this->bases as $base) {
			rmdir_recursive($base);
		}
		$this->bases = [];
		parent::tearDown();
	}

	public function testCraftedPostMissingAllFieldsRaisesNoWarnings(): void
	{
		$result = $this->runWidget(['pfb_submit' => 'save']);
		$this->assertSame(0, $result['status'], $result['stderr']);
		foreach (['pfb_popup', 'pfb_sortmix', 'pfb_show_agg', 'pfb_sortcolumn', 'pfb_sortdir',
			'pfb_clearip', 'pfb_cleardnsbl', 'pfb_maxfails', 'pfb_maxheight'] as $field) {
			$this->assertStringNotContainsString('Undefined array key "' . $field . '"', $result['stderr']);
		}
		$this->assertSame('', $result['state']['widget-popup'] ?? NULL);
		$this->assertSame('', $result['state']['widget-sortmix'] ?? NULL);
		$this->assertSame('', $result['state']['widget-show_agg'] ?? NULL);
	}

	public function testFullPostStillAppliesValues(): void
	{
		$result = $this->runWidget([
			'pfb_submit' => 'save',
			'pfb_popup' => 'on',
			'pfb_sortmix' => 'on',
			'pfb_show_agg' => 'on',
			'pfb_sortcolumn' => 'alias',
			'pfb_sortdir' => 'asc',
			'pfb_clearip' => 'daily',
			'pfb_cleardnsbl' => 'weekly',
			'pfb_maxfails' => '5',
			'pfb_maxheight' => '200',
		]);
		$this->assertSame(0, $result['status'], $result['stderr']);
		$this->assertSame([
			'widget-popup' => 'on',
			'widget-sortmix' => 'on',
			'widget-show_agg' => 'on',
			'widget-sortcolumn' => 'alias',
			'widget-sortdir' => 'asc',
			'widget-clearip' => 'daily',
			'widget-cleardnsbl' => 'weekly',
			'widget-maxfails' => '5',
			'widget-maxheight' => '200',
		], array_intersect_key($result['state'], array_flip([
			'widget-popup', 'widget-sortmix', 'widget-show_agg', 'widget-sortcolumn', 'widget-sortdir',
			'widget-clearip', 'widget-cleardnsbl', 'widget-maxfails', 'widget-maxheight',
		])));
	}

	/** Issue #3996: Core clears the counters at the cadence this save stores, so the save installs no crontab entry. */
	public function testSavingCounterCadencesInstallsNoCronEntry(): void
	{
		$result = $this->runWidget(['pfb_submit' => 'save', 'pfb_clearip' => 'daily', 'pfb_cleardnsbl' => 'weekly']);

		$this->assertSame(0, $result['status'], $result['stderr']);
		$this->assertSame('daily', $result['state']['widget-clearip'] ?? NULL, 'before: the cadence is stored');
		$this->assertSame('weekly', $result['state']['widget-cleardnsbl'] ?? NULL);
		$this->assertStringNotContainsString('CRON-INSTALL', $result['stderr'], 'the save must not install a cron entry');
	}

	/** Issue #3996: Core decides the counters from the cadences the save stores, so the save tells Core once, after write_config(). */
	public function testSavingCounterCadencesTellsCoreOnceAfterTheStore(): void
	{
		$dir = sys_get_temp_dir() . '/pfb_widget_core_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($dir, 0700));
		$this->bases[] = $dir;
		$standIn = pfb_test_start_process([PHP_BINARY, __DIR__ . '/support/CoreSettingsStandIn.php', "{$dir}/api.sock", "{$dir}/requests",
			json_encode(['SettingsChanged' => [200, ['initialized' => TRUE, 'revision' => 4, 'projections' => []]]], JSON_THROW_ON_ERROR)]);
		try {
			$deadline = hrtime(TRUE) + 10_000_000_000;
			for ($out = ''; !str_contains($out, 'ready'); usleep(1000)) {
				$out .= (string) stream_get_contents($standIn[1][1]);
				$this->assertLessThan($deadline, hrtime(TRUE), 'the Core stand-in never listened');
			}

			$result = $this->runWidget(['pfb_submit' => 'save', 'pfb_clearip' => 'daily', 'pfb_cleardnsbl' => 'weekly'], [], "{$dir}/api.sock", "{$dir}/requests");
		} finally {
			proc_terminate($standIn[0]);
			fclose($standIn[1][1]);
			fclose($standIn[1][2]);
			proc_close($standIn[0]);
		}

		$this->assertSame(0, $result['status'], $result['stderr']);
		$methods = array_map(static fn(string $line): string => json_decode($line, TRUE)['method'], file("{$dir}/requests", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []);
		$this->assertSame(['write_config', 'SettingsChanged'], $methods, 'the save is stored, then Core is told, once');
	}

	/** A Core that does not answer never undoes the save: the cadences stay stored and the failure is left for the notice's marker. */
	public function testACoreThatDoesNotAnswerNeverUndoesTheSave(): void
	{
		$dir = sys_get_temp_dir() . '/pfb_widget_core_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($dir, 0700));
		$this->bases[] = $dir;

		$result = $this->runWidget(['pfb_submit' => 'save', 'pfb_clearip' => 'daily', 'pfb_cleardnsbl' => 'weekly'], [], "{$dir}/none.sock", "{$dir}/requests");

		$this->assertSame(0, $result['status'], $result['stderr']);
		$this->assertSame('daily', $result['config']['widget-clearip'] ?? NULL);
		$this->assertSame('weekly', $result['config']['widget-cleardnsbl'] ?? NULL);
		$this->assertFileExists("{$dir}/none.sock.failed", 'the unanswered notice is kept for DNS General to show');
	}

	/** @return array<string,array{bool,bool}> */
	public static function obsoleteQueryCases(): array
	{
		return [
			'fresh normal save' => [FALSE, FALSE],
			'fresh legacy submission' => [FALSE, TRUE],
			'stale normal save' => [TRUE, FALSE],
			'stale legacy submission' => [TRUE, TRUE],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('obsoleteQueryCases')]
	public function testSaveKeepsRealSettingsWithoutObsoleteQueryFrequency(bool $stale, bool $legacyPost): void
	{
		$initial = ['unrelated' => 'preserved', 'widget-maxheight' => '900'];
		if ($stale) {
			$initial['widget-dnsblquery'] = '77';
		}
		$post = [
			'pfb_submit' => 'save', 'pfb_popup' => 'on', 'pfb_sortmix' => 'on', 'pfb_show_agg' => 'on',
			'pfb_sortcolumn' => 'packets', 'pfb_sortdir' => 'des', 'pfb_clearip' => 'never',
			'pfb_cleardnsbl' => 'never', 'pfb_maxfails' => '7', 'pfb_maxheight' => '450',
		];
		if ($legacyPost) {
			$post['pfb_dnsblquery'] = '60';
		}
		$result = $this->runWidget($post, $initial);
		$this->assertSame(0, $result['status'], $result['stderr']);
		$this->assertArrayNotHasKey('widget-dnsblquery', $result['config']);
		$this->assertSame([
			'unrelated' => 'preserved', 'widget-maxheight' => '450', 'widget-popup' => 'on',
			'widget-sortmix' => 'on', 'widget-show_agg' => 'on', 'widget-sortcolumn' => 'packets',
			'widget-sortdir' => 'des', 'widget-clearip' => 'never', 'widget-cleardnsbl' => 'never',
			'widget-maxfails' => '7',
		], $result['config']);
	}

	/** The stored value is the parsed integer, never the (possibly zero-padded) POST string. */
	public function testNumericSettingsStoreTheCanonicalInteger(): void
	{
		$result = $this->runWidget([
			'pfb_submit' => 'save',
			'pfb_maxfails' => '020',
			'pfb_maxheight' => str_repeat('0', 4096) . '2500',
		]);
		$this->assertSame(0, $result['status'], $result['stderr']);
		foreach (['widget-maxfails' => '20', 'widget-maxheight' => '2500'] as $key => $want) {
			$this->assertSame($want, $result['state'][$key] ?? NULL, "{$key} must hold the parsed integer");
			$this->assertSame($want, $result['config'][$key] ?? NULL, "{$key} must be written to config as the parsed integer");
		}
	}

	/** @return array<string, array{string}> every value is below 100, so both settings are exercised */
	public static function nonIntegerForms(): array
	{
		$rows = ['0.0', '.5', '-1', '-0', '+5', '1e1', '15.5', ' 15', "15\n"];
		return array_combine(array_map('json_encode', $rows), array_map(static fn (string $v): array => [$v], $rows));
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('nonIntegerForms')]
	public function testNumericSettingsRejectNonIntegerForms(string $value): void
	{
		$seed = ['widget-maxfails' => '7', 'widget-maxheight' => '450'];
		$result = $this->runWidget(['pfb_submit' => 'save', 'pfb_maxfails' => $value, 'pfb_maxheight' => $value], $seed);
		$this->assertSame(0, $result['status'], $result['stderr']);
		foreach ($seed as $key => $kept) {
			$this->assertSame($kept, $result['state'][$key] ?? NULL, "{$key} must reject " . json_encode($value) . ' and keep its value');
			$this->assertSame($kept, $result['config'][$key] ?? NULL, "{$key} must reject " . json_encode($value) . ' and keep its config value');
		}
	}

	/** CONTROL (green before the change): the accepted range and the array rejection must not move. */
	public function testNumericSettingsKeepTodaysBoundsAndRejectArrays(): void
	{
		$ok = $this->runWidget(['pfb_submit' => 'save', 'pfb_maxfails' => '99', 'pfb_maxheight' => '9999']);
		$this->assertSame(0, $ok['status'], $ok['stderr']);
		$this->assertSame('99', $ok['state']['widget-maxfails'] ?? NULL);
		$this->assertSame('9999', $ok['state']['widget-maxheight'] ?? NULL);

		$low = $this->runWidget(['pfb_submit' => 'save', 'pfb_maxfails' => '1', 'pfb_maxheight' => '1']);
		foreach (['widget-maxfails', 'widget-maxheight'] as $key) {
			$this->assertSame('1', $low['state'][$key] ?? NULL, "{$key} lower bound 1 must be accepted");
		}

		// the floor: zero is a whole number, and still refused; the stored value stays exactly as it was
		$seed = ['widget-maxfails' => '7', 'widget-maxheight' => '450'];
		foreach (['0', '00'] as $zero) {
			$floor = $this->runWidget(['pfb_submit' => 'save', 'pfb_maxfails' => $zero, 'pfb_maxheight' => $zero], $seed);
			$this->assertSame(0, $floor['status'], $floor['stderr']);
			foreach ($seed as $key => $kept) {
				$this->assertSame($kept, $floor['state'][$key] ?? NULL, "{$key} lower bound 1: " . json_encode($zero) . ' must be refused and keep its value');
				$this->assertSame($kept, $floor['config'][$key] ?? NULL, "{$key} lower bound 1: " . json_encode($zero) . ' must be refused and keep its config value');
			}
		}

		// the ceiling is exclusive: refused, and the stored value stays exactly as it was
		$high = $this->runWidget(['pfb_submit' => 'save', 'pfb_maxfails' => '100', 'pfb_maxheight' => '10000'], $seed);
		$this->assertSame(0, $high['status'], $high['stderr']);
		foreach ($seed as $key => $kept) {
			$this->assertSame($kept, $high['state'][$key] ?? NULL, "{$key} upper bound must stay exclusive and keep its value");
			$this->assertSame($kept, $high['config'][$key] ?? NULL, "{$key} upper bound must stay exclusive and keep its config value");
		}

		$arr = $this->runWidget(['pfb_submit' => 'save', 'pfb_maxfails' => ['15'], 'pfb_maxheight' => ['150']]);
		$this->assertSame(0, $arr['status'], $arr['stderr']);
		$this->assertStringNotContainsString('ctype_digit', $arr['stderr']);
		foreach (['widget-maxfails', 'widget-maxheight'] as $key) {
			$this->assertArrayNotHasKey($key, $arr['state'], "{$key} must reject an array");
		}
	}

	/**
	 * Issue #2846 — the shim's shutdown hook is load-bearing only where the page exits.
	 *
	 * pfblockerng.widget.php ends in exit(0) at five points, every one of them inside a
	 * pfb_widget_post_guard() arm. This class is the only one that opens that guard, so it
	 * is the only place the mandated register_shutdown_function differs observably from a
	 * trailing cleanup statement: on an exit path a trailing statement is never reached and
	 * the shim directory survives the run.
	 *
	 * Two things, because the obvious one alone proves nothing. The child reports the path
	 * it used; the test asserts that path was inside the window the parent watches, and
	 * that the window is empty. Dropping the first lets a shim relocated out of the window
	 * pass while leaking -- absence of residue is not evidence of cleanup unless you also
	 * know something was there to clean.
	 */
	public function testWidgetRunLeavesNoShimResidue(): void
	{
		$result = $this->runWidget(['pfb_submit' => 'save']);
		$this->assertSame(0, $result['status'], $result['stderr']);
		// Location first, then absence. An empty residue list is equally satisfied by "the
		// hook ran" and "the shim was never in the window we watched" -- so a shim relocated
		// out of $base with the hook deleted would leave this green while leaking. Assert
		// where it was before asserting the window is empty.
		//
		// There is deliberately no assertDirectoryDoesNotExist($result['shim']) after the
		// location assertion below: runWidget() sweeps $base before it returns, so a path
		// already confirmed inside $base is gone whether or not the widget's hook ran.
		// Placed BEFORE the location assertion it would fire on a relocated shim -- but
		// that is the location assertion's job, and it reports the cause accurately.
		$this->assertStringStartsWith($result['base'] . '/', $result['shim'],
			'the shim must be created inside the observed base, or the residue check watches nothing');
		$this->assertSame([], $result['residue'],
			'the include shim outlived the widget run: ' . implode(', ', $result['residue']));
	}

	/** @return array{status:int,stderr:string,state:array<string,mixed>,config:array<string,mixed>,residue:list<string>,shim:string,base:string} */
	private function runWidget(array $post, array $initial = [], ?string $socket = NULL, ?string $record = NULL): array
	{
		$root = var_export(self::ROOT, TRUE);
		$widget = var_export(self::WIDGET, TRUE);
		$postCode = var_export($post, TRUE);
		$initialCode = var_export($initial, TRUE);
		$socketCode = var_export($socket, TRUE);
		$recordCode = var_export($record, TRUE);
		// The child names its shim under a base directory the PARENT owns. The sibling
		// classes instead glob sys_get_temp_dir() and filter by the child's PID from
		// proc_get_status(); that works, but the glob sees every concurrent class's shims,
		// so it needs a before/after snapshot and is still exposed to PID reuse. A private
		// base needs neither. #2849 now shares only the four full PID-keyed copies; this
		// #2846 exemplar keeps its parent-owned base because its assertions observe cleanup
		// across exit(0). The mkdir guard, the random suffix and the shutdown hook are unchanged.
		//
		// Recorded for the tearDown() sweep before it is created: every assertion between
		// here and the cleanup below aborts the method and skips that cleanup, so a
		// parent-owned directory would leak on exactly the failure paths this class exists
		// to exercise -- a test about residue leaving residue. tearDown() runs regardless.
		$base = sys_get_temp_dir() . '/pfb_widget_shim_base_' . getmypid() . '_' . bin2hex(random_bytes(8));
		$this->bases[] = $base;
		if (!mkdir($base, 0700, TRUE)) {
			throw new RuntimeException("shim base directory creation failed: {$base}");
		}
		$baseCode = var_export($base, TRUE);
		$script = <<<PHP
require {$root} . '/tests/php/bootstrap.php';
\$GLOBALS['config'] = ['installedpackages' => ['pfblockerngglobal' => {$initialCode}]];
\$_GET = [];
\$_POST = {$postCode};
\$_SERVER = ['HTTP_SEC_FETCH_SITE' => 'same-origin'];
\$GLOBALS['pfb_test_install_cron_hook'] = static function (string \$command, bool \$active): void {
	if (\$active) {
		fwrite(STDERR, 'CRON-INSTALL ' . \$command . "\\n");
	}
};
\$widgetname = 'pfblockerng';
\$shim = {$baseCode} . '/pfb_widget_shim_' . getmypid() . '_' . bin2hex(random_bytes(8));
if (!mkdir(\$shim, 0700, TRUE)) {
	fwrite(STDERR, "widget include shim creation failed\\n");
	exit(1);
}
register_shutdown_function(static function () use (\$shim): void {
	@unlink(\$shim . '/guiconfig.inc');
	@rmdir(\$shim);
});
file_put_contents(\$shim . '/guiconfig.inc', "<?php");
set_include_path(\$shim . PATH_SEPARATOR . get_include_path());
set_error_handler(static function (int \$severity, string \$message): bool {
	fwrite(STDERR, \$severity . ': ' . \$message . "\\n");
	return TRUE;
});
register_shutdown_function(static function () use (\$shim): void {
	echo "\\n__PFB_SHIM__" . \$shim;
	echo "\\n__PFB_CONFIG__" . json_encode(\$GLOBALS['config']['installedpackages']['pfblockerngglobal'] ?? []);
	echo "\\n__PFB_STATE__" . json_encode(\$GLOBALS['pfb']['wglobal'] ?? []);
});
if ({$socketCode} !== NULL) {
	// Core stand-in: its socket, and the order of the page's own write_config() among the requests it records
	\$GLOBALS['pfb']['core_socket'] = {$socketCode};
	\$GLOBALS['pfb']['core_settings_failed'] = {$socketCode} . '.failed';
	\$GLOBALS['pfb_test_write_config_hook'] = static function (string \$description): void {
		file_put_contents({$recordCode}, json_encode(['method' => 'write_config', 'body' => NULL]) . "\\n", FILE_APPEND | LOCK_EX);
	};
}
require {$widget};
PHP;
		$descriptors = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
		$process = proc_open([PHP_BINARY, '-r', $script], $descriptors, $pipes);
		$this->assertIsResource($process);
		$stdout = (string) stream_get_contents($pipes[1]);
		$stderr = (string) stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		$status = proc_close($process);
		$marker = strrpos($stdout, '__PFB_STATE__');
		$this->assertIsInt($marker, $stdout);
		$state = json_decode(substr($stdout, $marker + strlen('__PFB_STATE__')), TRUE, 512, JSON_THROW_ON_ERROR);
		$this->assertIsArray($state);
		$configMarker = strrpos($stdout, '__PFB_CONFIG__');
		$this->assertIsInt($configMarker, $stdout);
		$config = json_decode(substr($stdout, $configMarker + strlen('__PFB_CONFIG__'), $marker - $configMarker - strlen('__PFB_CONFIG__')), TRUE, 512, JSON_THROW_ON_ERROR);
		// Captured BEFORE the cleanup below, which is what erases the evidence. Reversing
		// these two makes every residue assertion in this class vacuously true.
		$entries = scandir($base);
		$this->assertIsArray($entries, "shim base directory unreadable: {$base}");
		$residue = array_values(array_diff($entries, ['.', '..']));
		// Recursive: a leftover may be a file, or a shim holding more than guiconfig.inc, and
		// a hand-rolled two-step would leave exactly the residue this method reports on.
		// tearDown() repeats this for the paths that never reach here.
		rmdir_recursive($base);
		$shimMarker = strrpos($stdout, '__PFB_SHIM__');
		$this->assertIsInt($shimMarker, $stdout);
		$shim = trim(substr($stdout, $shimMarker + strlen('__PFB_SHIM__'), $configMarker - $shimMarker - strlen('__PFB_SHIM__')));
		return ['status' => $status, 'stderr' => $stderr, 'state' => $state, 'config' => $config, 'residue' => $residue,
			'shim' => $shim, 'base' => $base];
	}
}
