<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #2879 — the core `unbound-control` IPC lane had no client-side wall deadline.
 *
 * `unbound-control` blocks until the resolver answers, so a control socket that accepts
 * and never replies gave every call site in pfblockerng.inc an unbounded maximum.
 *
 * Control requests use one bounded seam — timeout(1) in its DEFAULT
 * (reaper) mode, SIGTERM then SIGKILL after the package kill grace, because
 * `unbound-control` is a transient request/response helper spawned through chroot(8) whose
 * whole tree must die on expiry.
 *
 * Every behavioural row drives the REAL production function against an `unbound-control`
 * double injected through the existing $pfb['chroot_cmd'] seam, in an isolated PHP process
 * so the row can set the budget constant. Each double self-terminates well inside the
 * salvage cap and records a 'completed …' line when it gets to finish, so a missing
 * deadline reads as a COMPLETED control command in the assertions — a behavioural red,
 * never a hung runner.
 *
 * One platform note for whoever reads a Linux run: FreeBSD's timeout(1) sets 124
 * whenever it timed out, kill-grace SIGKILL included, so the appliance always names an
 * expiry. GNU/uutils timeout reports 137 for that same kill instead, which this seam
 * logs as a non-zero reply. The termproof row therefore asserts the reaping contract
 * rather than the log label — do NOT "fix" the seam to read 137 as an expiry on the
 * strength of a Linux run.
 */
#[CoversFunction('pfb_unbound_control_cmd')]
#[CoversFunction('pfb_unbound_control_exec')]
#[CoversFunction('pfb_reload_unbound')]
#[CoversFunction('pfb_update_unbound')]
#[CoversFunction('pfb_counters_clear_platform')]
final class UnboundControlIpcBoundTest extends TestCase
{
	/** Per-command and whole-batch budget every isolated row runs under. */
	private const BUDGET = 2;

	/** Kill grace every isolated row runs under (shipped default is PFB_HOOK_KILL_GRACE). */
	private const GRACE = 1;

	/** Generous salvage cap: its expiry means "stuck/environment", never behaviour. */
	private const SALVAGE_SECONDS = 90;

	private string $dir = '';

	/** @var list<int> descendant PIDs a double published, reaped in tearDown */
	private array $spawned = [];

	protected function setUp(): void
	{
		$timeout = (string) ($GLOBALS['pfb']['timeout'] ?? '');
		if ($timeout === '' || !is_executable($timeout)) {
			$this->markTestSkipped('no timeout(1) binary available on this host');
		}

		$dir = tempnam(sys_get_temp_dir(), 'pfbctl');
		$this->assertNotFalse($dir);
		$this->assertTrue(unlink($dir) && mkdir("{$dir}/pfb", 0700, TRUE));
		$this->dir = $dir;
	}

	protected function tearDown(): void
	{
		foreach ($this->spawned as $pid) {
			if ($pid > 0 && @posix_kill($pid, 0)) {
				@posix_kill($pid, SIGKILL);
			}
		}
		$this->spawned = [];
		if ($this->dir !== '' && is_dir($this->dir)) {
			rmdir_recursive($this->dir);
		}
		$this->dir = '';
	}

	private function controlLog(): string
	{
		return "{$this->dir}/control.log";
	}

	/**
	 * Write the `unbound-control` double for one scenario and return its path (the
	 * value a row hands to $pfb['chroot_cmd']). argv is the control subcommand and its
	 * arguments; every invocation is recorded, and a scenario that runs to completion
	 * records a second 'completed …' line — the discriminator for "the deadline fired".
	 */
	private function installDouble(string $scenario): string
	{
		$path = "{$this->dir}/unbound-control-double";
		$log = escapeshellarg($this->controlLog());
		$body = match ($scenario) {
			// Healthy resolver: answers immediately.
			'fast' => "\t:\n",
			// Control command that exits non-zero straight away.
			'nonzero' => "\texit 3\n",
			// Control socket that exits successfully and reports a running resolver.
			'running' => "\t[ \"\$1\" = status ] && printf 'unbound (pid 1) is running...\\n'\n",
			// A refused status may still print stale/partial text that resembles success.
			'status_nonzero_running' => "\tcase \"\$1\" in\n"
				. "\tstatus) printf 'unbound (pid 1) is running...\\n'; exit 3 ;;\n"
				. "\tesac\n",
			'status_refused' => "\tcase \"\$1\" in\n"
				. "\tstatus) exit 3 ;;\n"
				. "\tesac\n",
			'status_empty' => "\tcase \"\$1\" in\n"
				. "\tstatus) : ;;\n"
				. "\tesac\n",
			// Control socket that accepts and never replies (self-capped at ~8 s).
			'slow' => "\tsleep 8\n\tprintf 'completed %s\\n' \"\$*\" >> {$log}\n",
			// Answers, but slowly enough that a per-name loop multiplies without a batch bound.
			'crawl' => "\tsleep 0.7\n\tprintf 'completed %s\\n' \"\$*\" >> {$log}\n",
			// Ignores SIGTERM and holds a descendant the expiry must also reap. The wait
			// loop is pure shell (no child to signal), so only SIGKILL ends it, and the
			// descendant's stdio is detached from the inherited capture pipe so its
			// liveness is what the row observes -- not exec()'s wait for pipe EOF.
			'termproof' => "\ttrap '' TERM\n"
				. "\tsleep 30 > /dev/null 2>&1 < /dev/null &\n"
				. "\tprintf 'descendant %s\\n' \"\$!\" >> {$log}\n"
				. "\tend=\$(( \$(date +%s) + 8 ))\n"
				. "\twhile [ \"\$(date +%s)\" -lt \"\$end\" ]; do :; done\n"
				. "\tprintf 'completed %s\\n' \"\$*\" >> {$log}\n",
			// Restart path: the status query never replies.
			'status_slow' => "\tcase \"\$1\" in\n"
				. "\tstatus) sleep 8; printf 'unbound (pid 1) is running...\\n';"
				. " printf 'completed %s\\n' \"\$*\" >> {$log} ;;\n"
				. "\tesac\n",
		};

		$script = "#!/bin/sh\n"
			. "# unbound-control double for issue #2879's bounded IPC rows.\n"
			. "printf '%s\\n' \"\$*\" >> {$log}\n"
			. "run() {\n{$body}}\n"
			. "run \"\$@\"\n";
		$this->assertNotFalse(file_put_contents($path, $script));
		$this->assertTrue(chmod($path, 0755));

		return $path;
	}

	/**
	 * Run production code in a fresh PHP process so the row owns the budget constants.
	 * The outer timeout is salvage only: default (reaper) mode reaps the whole runner
	 * tree if production regresses to an unbounded wait.
	 *
	 * @param array<string, mixed> $pfb $pfb overrides for the row
	 * @param int $budget PFB_UNBOUND_CONTROL_WAIT the runner owns
	 * @param list<string> $ini extra `php -d` flags for the runner
	 * @return array{status: int, output: list<string>, log: string, errlog: string, control: list<string>}
	 */
	private function runIsolated(
		string $body,
		array $pfb,
		int $budget = self::BUDGET,
		array $ini = [],
		string $startCommand = 'true',
		int $startWait = 5,
		?string $phpCli = NULL
	): array
	{
		$runner = "{$this->dir}/runner.php";
		$log = "{$this->dir}/pfblockerng.log";
		$errlog = "{$this->dir}/error.log";
		$timeout = (string) $GLOBALS['pfb']['timeout'];
		$phpCli ??= PHP_BINARY;
		$pfb = array_replace([
			'log'     => $log,
			'errlog'  => $errlog,
			'timeout' => $timeout,
			'php'     => $phpCli,
		], $pfb);

		$source = "<?php\n"
			// The budget seam under test, plus the sibling daemon budgets so the
			// restart rows never pay an appliance wait or start a real resolver.
			. "define('PFB_UNBOUND_CONTROL_WAIT', {$budget});\n"
			. "define('PFB_HOOK_KILL_GRACE', " . self::GRACE . ");\n"
			. "define('PFB_UNBOUND_START_CMD', " . var_export($startCommand, TRUE) . ");\n"
			. "define('PFB_UNBOUND_STOP_WAIT', 1);\n"
			. "define('PFB_UNBOUND_KILL_WAIT', 1);\n"
			. "define('PFB_UNBOUND_START_WAIT', {$startWait});\n"
			. 'require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ";\n"
			. '$GLOBALS[\'pfb\'] = array_replace($GLOBALS[\'pfb\'], '
				. var_export($pfb, TRUE) . ");\n"
			. '$GLOBALS[\'g\'][\'varrun_path\'] = ' . var_export($this->dir, TRUE) . ";\n"
			. "{$body}\n";
		$this->assertNotFalse(file_put_contents($runner, $source));

		$output = [];
		$status = 0;
		$flags = '';
		foreach ($ini as $flag) {
			$flags .= ' -d ' . escapeshellarg($flag);
		}
		exec('TMPDIR=' . escapeshellarg($this->dir) . ' ' . escapeshellarg($timeout) .
			' -s TERM -k 5 ' . self::SALVAGE_SECONDS . ' ' . escapeshellarg(PHP_BINARY) .
			"{$flags} " . escapeshellarg($runner) . ' 2>&1', $output, $status);
		$this->assertNotSame(124, $status,
			'the isolated runner hit the ' . self::SALVAGE_SECONDS . 's salvage cap — stuck run, not a verdict: '
			. implode("\n", $output));

		$control = file_exists($this->controlLog())
			? (file($this->controlLog(), FILE_IGNORE_NEW_LINES) ?: [])
			: [];
		foreach ($control as $line) {
			if (preg_match('/^descendant ([0-9]+)$/D', $line, $m) === 1) {
				$this->spawned[] = (int) $m[1];
			}
		}

		return [
			'status'  => $status,
			'output'  => $output,
			'log'     => (string) @file_get_contents($log),
			'errlog'  => (string) @file_get_contents($errlog),
			'control' => $control,
		];
	}

	/**
	 * $pfb keys a control call needs, wired to this row's double.
	 *
	 * @return array<string, mixed>
	 */
	private function flushPfb(string $scenario): array
	{
		return ['chroot_cmd' => $this->installDouble($scenario)];
	}

	/**
	 * $pfb keys pfb_reload_unbound()'s restart path needs, wired to this row's double.
	 *
	 * @return array<string, mixed>
	 */
	private function reloadPfb(string $scenario): array
	{
		return [
			'chroot_cmd'           => $this->installDouble($scenario),
			'dbdir'                => $this->dir, 'outpostdir' => $this->dir,
			'dnsbldir'             => $this->dir,
			'dnsbl_file'           => "{$this->dir}/pfb_dnsbl",
			'unbound_py_count'     => "{$this->dir}/pfb_py_count",
			'unbound_py_sources'   => "{$this->dir}/pfb_py_sources.json",
			'dnsbl_python_unmount' => FALSE,

		];
	}

	private function startCommand(string $name, string $body): string
	{
		$path = "{$this->dir}/{$name}.sh";
		$log = escapeshellarg("{$this->dir}/start.log");
		$this->assertNotFalse(file_put_contents($path,
			"#!/bin/sh\nprintf '%s\\n' " . escapeshellarg($name) . " >> {$log}\n{$body}\n"));
		$this->assertTrue(chmod($path, 0755));
		return escapeshellarg($path);
	}

	/** @return list<string> */
	private function startAttempts(): array
	{
		$path = "{$this->dir}/start.log";
		return file_exists($path) ? (file($path, FILE_IGNORE_NEW_LINES) ?: []) : [];
	}

	/**
	 * The restart path's is_process_running('unbound') sequence: up before restart,
	 * down while the resolver is stopped, up again for the post-start status.
	 */
	private function reloadBody(): string
	{
		return "\$GLOBALS['config']['unbound'] = ['enable' => '', 'python' => 'on', 'python_script' => 'pfb_unbound'];\n"
			. "\$GLOBALS['pfb_test_process_running']['unbound'] = static function (): bool {\n"
			. "\tforeach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS) as \$frame) {\n"
			. "\t\tif ((\$frame['function'] ?? '') === 'pfb_stop_start_unbound') { return FALSE; }\n"
			. "\t}\n"
			. "\treturn TRUE;\n"
			. "};\n"
			. "pfb_reload_unbound('enabled', FALSE, FALSE, static fn(): bool => TRUE);\n";
	}

	private function unrelatedDaemonAfterStopBody(): string
	{
		return "\$outside = 0;\n"
			. "\$GLOBALS['pfb_test_process_running']['unbound'] = static function () use (&\$outside): bool {\n"
			. "\tforeach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS) as \$frame) {\n"
			. "\t\tif ((\$frame['function'] ?? '') === 'pfb_stop_start_unbound') { return FALSE; }\n"
			. "\t}\n"
			. "\t\$outside++;\n"
			. "\treturn \$outside > 1;\n"
			. "};\n";
	}

	/**
	 * Scenario: the post-restart status never replies.
	 *   Given a double whose status query does not answer
	 *   When pfb_reload_unbound() runs
	 *   Then the status is killed at the deadline and the reload is not confirmed.
	 */
	public function testStatusExpiryIsNotReadAsARunningResolver(): void
	{
		$run = $this->runIsolated($this->reloadBody(), $this->reloadPfb('status_slow'));

		$this->assertContains('status', $run['control'],
			'the restart path must query status through the injected double');
		$this->assertNotContains('completed status', $run['control'],
			'a status query that never replies must be killed at the deadline');
		$this->assertStringContainsString('Not completed', $run['log'],
			'an expired status must be reported as a not-completed reload');
		$this->assertStringContainsString('TIMED OUT', $run['errlog'],
			'the expired status query must be observable in the error log');
	}

	/** @return array<string, array{0: string}> */
	public static function restartModes(): array
	{
		return ['enabled' => ['enabled'], 'disabled' => ['disabled']];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('restartModes')]
	public function testTimedOutStartPreservesConfigAndSkipsRetryInEitherMode(string $mode): void
	{
		$newConfig = "server:\n\tmodule-config: \"python validator iterator\"\n";
		$oldConfig = "server:\n\tmodule-config: \"validator iterator\"\n";
		file_put_contents("{$this->dir}/unbound.conf", $newConfig);
		file_put_contents("{$this->dir}/pfb/unbound.bk", $oldConfig);
		$start = $this->startCommand('timeout', 'exec sleep 20');
		$run = $this->runIsolated(
			"\$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;\n"
				. "pfb_reload_unbound(" . var_export($mode, TRUE)
				. ", FALSE, FALSE, static fn(): bool => TRUE);\n",
			$this->reloadPfb('running'),
			startCommand: $start,
			startWait: 1
		);

		$this->assertSame(['timeout'], $this->startAttempts(),
			"a timed-out {$mode} start must not be retried as though the config were invalid");
		$this->assertSame($newConfig, file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertSame($oldConfig, file_get_contents("{$this->dir}/pfb/unbound.bk"));
		$this->assertFileDoesNotExist("{$this->dir}/unbound.conf.error");
		$this->assertNotContains('status', $run['control'],
			'a timed-out start must not confirm an unrelated resolver');
		$this->assertStringContainsString('config left unchanged', $run['log']);
	}

	public function testCompletedExit124PreservesConfigWithoutRetry(): void
	{
		$newConfig = "server:\n\tmodule-config: \"python validator iterator\"\n";
		$oldConfig = "server:\n\tmodule-config: \"validator iterator\"\n";
		file_put_contents("{$this->dir}/unbound.conf", $newConfig);
		file_put_contents("{$this->dir}/pfb/unbound.bk", $oldConfig);
		$start = $this->startCommand('exit-124', 'exit 124');
		$run = $this->runIsolated(
			"\$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;\n"
				. "pfb_reload_unbound('enabled', FALSE, FALSE, static fn(): bool => TRUE);\n",
			$this->reloadPfb('running'),
			startCommand: $start
		);

		$this->assertSame(['exit-124'], $this->startAttempts(),
			'a completed status 124 is conservatively preserved without a config retry');
		$this->assertSame($newConfig, file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertSame($oldConfig, file_get_contents("{$this->dir}/pfb/unbound.bk"));
		$this->assertFileDoesNotExist("{$this->dir}/unbound.conf.error");
		$this->assertNotContains('status', $run['control']);
	}

	public function testUnstageableStartPreservesConfigAndNeverRunsOrConfirms(): void
	{
		$newConfig = "server:\n\tmodule-config: \"python validator iterator\"\n";
		$oldConfig = "server:\n\tmodule-config: \"validator iterator\"\n";
		file_put_contents("{$this->dir}/unbound.conf", $newConfig);
		file_put_contents("{$this->dir}/pfb/unbound.bk", $oldConfig);
		$start = $this->startCommand('unstageable', 'exit 0');
		$root = dirname(__DIR__, 2);
		$stopChecks = "{$this->dir}/stop-checks";
		$body = "ini_set('open_basedir', implode(PATH_SEPARATOR, array("
			. var_export($root, TRUE) . ', ' . var_export($this->dir, TRUE)
			. ", \$pfb_test_tmp, '/usr', '/bin', '/etc', '/dev', '/proc')));\n"
			. "\$GLOBALS['pfb_test_process_running']['unbound'] = static function (): bool {\n"
			. "\tforeach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS) as \$frame) {\n"
			. "\t\tif ((\$frame['function'] ?? '') === 'pfb_stop_start_unbound') {\n"
			. "\t\t\tfile_put_contents(" . var_export($stopChecks, TRUE) . ", \"stop\\n\", FILE_APPEND);\n"
			. "\t\t\tbreak;\n\t\t}\n\t}\n\treturn FALSE;\n};\n"
			. "pfb_reload_unbound('enabled', FALSE, FALSE, static fn(): bool => TRUE);\n";
		$run = $this->runIsolated(
			$body,
			$this->reloadPfb('running'),
			ini: ['sys_temp_dir=/tmp'],
			startCommand: $start
		);

		$this->assertSame([], $this->startAttempts(),
			'a staging failure must happen before the configured start command');
		$this->assertSame(["stop", "stop"], file($stopChecks, FILE_IGNORE_NEW_LINES),
			'staging failure must not repeat the restart stop phase');
		$this->assertSame($newConfig, file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertSame($oldConfig, file_get_contents("{$this->dir}/pfb/unbound.bk"));
		$this->assertFileDoesNotExist("{$this->dir}/unbound.conf.error");
		$this->assertNotContains('status', $run['control']);
		$this->assertStringContainsString('config left unchanged', $run['log']);
	}

	public function testIncompleteSupervisorCannotCreditAnUnrelatedDaemon(): void
	{
		$newConfig = "server:\n";
		$oldConfig = "server:\n\tverbosity: 1\n";
		file_put_contents("{$this->dir}/unbound.conf", $newConfig);
		file_put_contents("{$this->dir}/pfb/unbound.bk", $oldConfig);
		$start = $this->startCommand('never-ran', 'exit 0');
		$phpCli = $this->startCommand('supervisor-exit-zero', 'exit 0');
		$run = $this->runIsolated(
			"\$GLOBALS['config']['unbound'] = ['enable' => '', 'python' => 'on', 'python_script' => 'pfb_unbound'];\n"
				. $this->unrelatedDaemonAfterStopBody()
				. "pfb_reload_unbound('enabled', FALSE, FALSE, static fn(): bool => TRUE);\n",
			$this->reloadPfb('running'),
			startCommand: $start,
			phpCli: trim($phpCli, "'")
		);

		$this->assertSame(['supervisor-exit-zero'], $this->startAttempts(),
			'the configured start command must not run when its supervisor exits first');
		$this->assertSame($newConfig, file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertSame($oldConfig, file_get_contents("{$this->dir}/pfb/unbound.bk"));
		$this->assertNotContains('status', $run['control'],
			'an incomplete start must not query a daemon another actor started');
	}

	public function testStatusMustSucceedEvenWhenItsOutputSaysRunning(): void
	{
		$run = $this->runIsolated(
			$this->reloadBody(),
			$this->reloadPfb('status_nonzero_running')
		);

		$this->assertContains('status', $run['control']);
		$this->assertStringContainsString('Not completed', $run['log']);
	}

	/** @return array<string, array{0: string}> */
	public static function statusWithoutRunningReply(): array
	{
		return [
			'failed status' => ['status_refused'],
			'successful status without running reply' => ['status_empty'],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('statusWithoutRunningReply')]
	public function testStartOutputCannotMasqueradeAsFreshStatusEvidence(string $scenario): void
	{
		$start = $this->startCommand('start-says-running',
			"printf 'unbound (pid 7) is running...\\n'\nexit 0");
		$run = $this->runIsolated(
			$this->reloadBody(),
			$this->reloadPfb($scenario),
			startCommand: $start
		);

		$this->assertContains('status', $run['control']);
		$this->assertStringContainsString('Not completed', $run['log']);
	}

	public function testSuccessfulRecoveryRetryCanBeConfirmedByFreshStatus(): void
	{
		$newConfig = "server:\n\tmodule-config: \"python validator iterator\"\n";
		$oldConfig = "server:\n\tmodule-config: \"validator iterator\"\n";
		file_put_contents("{$this->dir}/unbound.conf", $newConfig);
		file_put_contents("{$this->dir}/pfb/unbound.bk", $oldConfig);
		$count = escapeshellarg("{$this->dir}/retry-count");
		$start = $this->startCommand('retry-success',
			"n=\$(cat {$count} 2>/dev/null || printf 0)\n"
				. "n=\$((n + 1)); printf '%s\\n' \"\$n\" > {$count}\n"
				. "[ \"\$n\" -eq 1 ] && exit 1\nexit 0");
		$run = $this->runIsolated(
			"\$GLOBALS['config']['unbound'] = ['enable' => '', 'python' => 'on', 'python_script' => 'pfb_unbound'];\n"
				. $this->unrelatedDaemonAfterStopBody()
				. "pfb_reload_unbound('enabled', FALSE, FALSE, static fn(): bool => TRUE);\n",
			$this->reloadPfb('running'),
			startCommand: $start
		);

		$this->assertSame(['retry-success', 'retry-success'], $this->startAttempts());
		$this->assertSame($oldConfig, file_get_contents("{$this->dir}/unbound.conf"),
			'the successful recovery must run against the restored known-good config');
		$this->assertContains('status', $run['control']);
		$this->assertStringContainsString(' completed', $run['log']);
	}

	public function testTimedOutRecoveryRetryCannotCreditAnUnrelatedDaemon(): void
	{
		file_put_contents("{$this->dir}/unbound.conf", "server:\nnew\n");
		file_put_contents("{$this->dir}/pfb/unbound.bk", "server:\nold\n");
		$count = escapeshellarg("{$this->dir}/retry-count");
		$start = $this->startCommand('retry-timeout',
			"n=\$(cat {$count} 2>/dev/null || printf 0)\n"
				. "n=\$((n + 1)); printf '%s\\n' \"\$n\" > {$count}\n"
				. "[ \"\$n\" -eq 1 ] && exit 1\nexec sleep 20");
		$run = $this->runIsolated(
			"\$GLOBALS['config']['unbound'] = ['enable' => '', 'python' => 'on', 'python_script' => 'pfb_unbound'];\n"
				. $this->unrelatedDaemonAfterStopBody()
				. "pfb_reload_unbound('enabled', FALSE, FALSE, static fn(): bool => TRUE);\n",
			$this->reloadPfb('running'),
			startCommand: $start,
			startWait: 1
		);

		$this->assertSame(['retry-timeout', 'retry-timeout'], $this->startAttempts());
		$this->assertNotContains('status', $run['control'],
			'a timed-out recovery retry must not confirm an unrelated daemon');
	}

	public function testIncompleteRecoveryRetryCannotCreditAnUnrelatedDaemon(): void
	{
		file_put_contents("{$this->dir}/unbound.conf", "server:\nnew\n");
		file_put_contents("{$this->dir}/pfb/unbound.bk", "server:\nold\n");
		$start = $this->startCommand('retry-incomplete', 'exit 1');
		$count = escapeshellarg("{$this->dir}/php-count");
		$realPhp = escapeshellarg(PHP_BINARY);
		$phpCli = $this->startCommand('php-wrapper',
			"n=\$(cat {$count} 2>/dev/null || printf 0)\n"
				. "n=\$((n + 1)); printf '%s\\n' \"\$n\" > {$count}\n"
				. "[ \"\$n\" -eq 1 ] && exec {$realPhp} \"\$@\"\nexit 0");
		$run = $this->runIsolated(
			"\$GLOBALS['config']['unbound'] = ['enable' => '', 'python' => 'on', 'python_script' => 'pfb_unbound'];\n"
				. $this->unrelatedDaemonAfterStopBody()
				. "pfb_reload_unbound('enabled', FALSE, FALSE, static fn(): bool => TRUE);\n",
			$this->reloadPfb('running'),
			startCommand: $start,
			phpCli: trim($phpCli, "'")
		);

		$this->assertSame(['php-wrapper', 'retry-incomplete', 'php-wrapper'], $this->startAttempts());
		$this->assertNotContains('status', $run['control'],
			'an incomplete recovery retry must not confirm an unrelated daemon');
	}
	/**
	 * Scenario: counter clearing meets a nonresponsive control socket.
	 *   Given a DNSBL counter clear and a double whose flush_stats never replies
	 *   When the platform half of the clear runs (Core clears the statistics, issue #4449)
	 *   Then the statistics flush ends at the deadline, is named, and the counter work
	 *     still completes.
	 */
	public function testStatsFlushExpiryIsNamedDuringCounterClearing(): void
	{
		$pfb = $this->flushPfb('slow');
		$run = $this->runIsolated(
			"\$GLOBALS['pfb_test_process_running']['unbound'] = TRUE;\n"
			. "pfb_counters_clear_platform(FALSE, TRUE);\n"
			. "file_put_contents(" . var_export("{$this->dir}/returned", TRUE) . ", 'yes');\n",
			$pfb
		);

		$this->assertContains('flush_stats', $run['control'],
			'counter clearing must flush resolver statistics through the injected double');
		$this->assertNotContains('completed flush_stats', $run['control'],
			'a statistics flush that never replies must be killed at the deadline');
		$this->assertStringContainsString('TIMED OUT', $run['errlog'],
			'the expired statistics flush must be observable in the error log');
		$this->assertFileExists("{$this->dir}/returned",
			'an expired statistics flush must not stop the counter-clearing work that follows it');
	}

	/**
	 * The shipped wait contract itself: the operator-facing budget, the kill grace, and
	 * timeout(1)'s DEFAULT reaper mode (never --foreground, which would SIGKILL chroot
	 * alone and orphan a blocked unbound-control holding the capture pipe open).
	 */
	public function testShippedControlBudgetAndReaperModeArePinned(): void
	{
		$this->assertTrue(defined('PFB_UNBOUND_CONTROL_WAIT'),
			'the control-IPC budget must be an overridable constant, not a bare literal');
		$this->assertSame(30, PFB_UNBOUND_CONTROL_WAIT,
			'the shipped control-IPC budget must stay the 30 s the sibling resolver waits use');

		$composed = pfb_unbound_control_cmd('CTL status 2>&1');
		$this->assertSame(
			escapeshellarg((string) $GLOBALS['pfb']['timeout']) . ' -s TERM -k ' .
				PFB_HOOK_KILL_GRACE . ' ' . PFB_UNBOUND_CONTROL_WAIT . ' CTL status 2>&1',
			$composed,
			'the seam must wrap the control command in timeout(1) reaper mode with the package kill grace'
		);
		$this->assertStringNotContainsString('--foreground', $composed,
			'a transient control command must die as a whole tree on expiry');
		$this->assertSame(
			escapeshellarg((string) $GLOBALS['pfb']['timeout']) . ' -s TERM -k ' .
				PFB_HOOK_KILL_GRACE . ' 1 CTL flush x 2>&1',
			pfb_unbound_control_cmd('CTL flush x 2>&1', 0),
			'a clipped batch budget must floor at one second, never disable the bound'
		);
	}

	/**
	 * No control call site anywhere under src/ may bypass the seam: every
	 * $pfb['chroot_cmd'] use is the definition, the pure flush-command builder, a call
	 * or a call into the bounded seam. A new raw exec() of the control command — in this package or in the web UI — turns
	 * this red. The Alerts page's own resolver flush (#2880) is gone with the cutover (#3977).
	 */
	public function testNoControlSiteBypassesTheBoundedSeam(): void
	{
		$root = dirname(__DIR__, 2);
		$sources = [];
		$walk = new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$root}/src",
			FilesystemIterator::SKIP_DOTS));
		foreach ($walk as $entry) {
			if ($entry->isFile() && in_array($entry->getExtension(), ['inc', 'php', 'sh', 'py'], TRUE)) {
				$sources[] = $entry->getPathname();
			}
		}
		sort($sources);
		$this->assertNotSame([], $sources, 'the package sources must be readable');

		$offenders = [];
		foreach ($sources as $file) {
			$relative = substr($file, strlen($root) + 1);
			foreach ((array) file($file, FILE_IGNORE_NEW_LINES) as $index => $line) {
				if (!str_contains((string) $line, "\$pfb['chroot_cmd']") ||
				    str_contains((string) $line, "\$pfb['chroot_cmd'] = ")) {
					continue;
				}
				if (str_contains((string) $line, 'pfb_unbound_control_exec(') ||
				    str_contains((string) $line, 'pfb_unbound_control_cmd(')) {
					continue;
				}
				$where = $relative . ':' . ($index + 1) . ': ' . trim((string) $line);
				$offenders[] = $where;
			}
		}

		$this->assertSame([], $offenders,
			'every unbound-control call site must run through the bounded seam, got: ' .
			implode(' | ', $offenders));
	}
}
