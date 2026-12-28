<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

#[CoversFunction('pfb_pkg_exec')]
#[CoversFunction('pfb_repo_conf_regenerate')]
final class PkgCaHookDelegateTest extends TestCase
{
	private string $root;
	private string $hook;
	private string $log;
	private string $timeout;
	private string $hangBound;
	private bool $hadConfig;
	private mixed $originalConfig;

	protected function setUp(): void
	{
		$this->root = sys_get_temp_dir() . '/pfb-ca-hook-' . bin2hex(random_bytes(6));
		mkdir($this->root, 0o755, TRUE);
		$this->hook = $this->root . '/hook';
		$this->log = $this->root . '/calls.log';
		// issue #2828: rows whose hook exits on its own get the shipped PFB_PKG_TIMEOUT
		// bound, a salvage-only watchdog, so a loaded host cannot turn "ran" into "killed".
		// Only the hanging row uses a bound meant to fire.
		$timeout = escapeshellarg($GLOBALS['pfb_test_timeout']);
		$this->timeout = str_replace('/usr/bin/timeout', $timeout, PFB_PKG_TIMEOUT);
		$this->hangBound = $timeout . ' -s TERM -k 1 1';
		file_put_contents(
			$this->hook,
			"#!/bin/sh\nprintf '%s\\n' \"\$1\" >> " . escapeshellarg($this->log)
				. "\n[ \"\${PFB_HOOK_SLEEP:-0}\" = 1 ] && sleep 3\nexit \${PFB_HOOK_STATUS:-0}\n"
		);
		chmod($this->hook, 0o700);

		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->originalConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		putenv('SSL_CA_CERT_PATH');
	}

	protected function tearDown(): void
	{
		putenv('PFB_HOOK_SLEEP');
		putenv('PFB_HOOK_STATUS');
		putenv('SSL_CA_CERT_PATH');
		@unlink($this->hook);
		@unlink($this->log);
		@rmdir($this->root);
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->originalConfig;
		} else {
			unset($GLOBALS['config']);
		}
	}

	public function testRepoConfRegenerateRunsTheHooksStartVerb(): void
	{
		// issue #2675: an upgrade must correct a conf written before the flip. The
		// hook ships from src/, so once the ports install it (follow-up) POST-INSTALL
		// runs it rather than waiting for the next boot -- the fingerprint and the
		// signed-repo conf land together. Until then this is a no-op on a box whose
		// package predates hook delivery, which is why an absent hook is not an error.
		$this->assertTrue(
			pfb_repo_conf_regenerate($this->hook, $this->timeout),
			'hook onestart must exit 0; calls logged: ' . var_export(@file_get_contents($this->log), TRUE)
				. ' (FALSE with no call logged: hook never started, or the watchdog killed it = STUCK/ENVIRONMENT)'
		);
		$this->assertSame("onestart\n", file_get_contents($this->log));
	}

	public function testRepoConfRegenerateReportsAFailingHook(): void
	{
		putenv('PFB_HOOK_STATUS=3');
		$this->assertFalse(pfb_repo_conf_regenerate($this->hook, $this->timeout));
	}

	public function testRepoConfRegenerateSkipsAnAbsentHook(): void
	{
		// A box whose package predates hook delivery has no hook to run; that is not
		// an install failure.
		$this->assertFalse(pfb_repo_conf_regenerate($this->root . '/missing', $this->timeout));
		$this->assertFileDoesNotExist($this->log);
	}

	public function testRepoConfRegenerateBoundsAHangingHook(): void
	{
		putenv('PFB_HOOK_SLEEP=1');
		$this->assertFalse(pfb_repo_conf_regenerate($this->hook, $this->hangBound));
	}

	public function testARewriteWarningIsNotASuccessfulRegeneration(): void
	{
		// The hook exits 0 when it cannot rewrite the conf, and says so on stderr
		// (issue #4613). That is not a completed refresh.
		file_put_contents(
			$this->hook,
			"#!/bin/sh\nprintf '%s\\n' 'WARNING: could not rewrite /conf' >&2\nexit 0\n"
		);
		chmod($this->hook, 0o700);
		$this->assertFalse(pfb_repo_conf_regenerate($this->hook, $this->timeout));
	}

	public function testLeavingAConfTheHookDidNotWriteIsNotAFailure(): void
	{
		// A url this hook did not write, and a base that changed while the new
		// conf was staged, are left alone on purpose. Both say "unchanged" and
		// neither is a failed refresh (issue #4613).
		$left = array(
			'WARNING: /conf carries a url this hook did not write (expected <base>/stable/<varver>) — leaving it unchanged',
			'WARNING: /conf base changed while it was rewritten — leaving it unchanged',
		);
		foreach ($left as $line) {
			file_put_contents($this->hook, "#!/bin/sh\nprintf '%s\\n' " . escapeshellarg($line) . " >&2\nexit 0\n");
			chmod($this->hook, 0o700);
			$this->assertTrue(
				pfb_repo_conf_regenerate($this->hook, $this->timeout),
				$line
			);
		}
	}

	public function testAFailedVariantOrFingerprintIsNotASuccessfulRegeneration(): void
	{
		// These lines also say "unchanged". They are still a failed refresh.
		$failed = array(
			'WARNING: variant detection failed — leaving /conf unchanged',
			'WARNING: no trusted fingerprint installed — leaving every conf unchanged',
		);
		foreach ($failed as $line) {
			file_put_contents($this->hook, "#!/bin/sh\nprintf '%s\\n' " . escapeshellarg($line) . " >&2\nexit 0\n");
			chmod($this->hook, 0o700);
			$this->assertFalse(
				pfb_repo_conf_regenerate($this->hook, $this->timeout),
				$line
			);
		}
	}

	public function testTheRestoreScriptWarningDoesNotHideARewrittenConf(): void
	{
		// Failing to write the restore copy is not a failed conf rewrite.
		file_put_contents(
			$this->hook,
			"#!/bin/sh\nprintf '%s\\n' 'INFO: regenerated /conf -> url' >&2\n"
				. "printf '%s\\n' 'WARNING: could not write the restore script /copy' >&2\nexit 0\n"
		);
		chmod($this->hook, 0o700);
		$this->assertTrue(pfb_repo_conf_regenerate($this->hook, $this->timeout));
	}

	public function testTheInstallStepReportsFailureWhenTheConfWasNotRewritten(): void
	{
		$source = (string) file_get_contents(
			dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc'
		);
		$this->assertStringContainsString(
			'update_status(pfb_repo_conf_regenerate() ? " done.\n" : " failed.\n");',
			$source
		);
	}

	public function testPkgExecRunsTheCommandDirectlyWithNoSyncGate(): void
	{
		$out = [];
		$ret = -1;
		pfb_pkg_exec('/usr/bin/printf ok', $out, $ret);
		$this->assertSame(['ok'], $out);
		$this->assertSame(0, $ret);
	}

	// Package queries must use a runnable double even on hosts with pkg(8) installed.
	public function testPfbPkgBinIsOverriddenAwayFromTheShippedApplianceBinary(): void
	{
		$this->assertTrue(defined('PFB_PKG_BIN'));
		$this->assertNotSame('/usr/local/sbin/pkg', PFB_PKG_BIN,
			'the harness must override the shipped default with a harmless recorder, exactly '
			. 'like the daemon-start and mount-include boundaries');
		$this->assertTrue(is_executable(PFB_PKG_BIN),
			'the override must actually be runnable so pfb_pkg_*() consumers keep working');
	}

	/**
	 * Scenario: a real public pkg consumer must run through the overridden binary, never
	 * the real one, and its query-parsing behaviour must be unaffected by the seam.
	 *   Given PFB_PKG_BIN overridden (in an isolated process -- it is a constant) to a
	 *     double that answers the '%n' glob query with a real-shaped package name,
	 *   When pfb_pkg_installed_name() runs,
	 *   Then it returns that name (query parsing preserved) and the double -- never
	 *     /usr/local/sbin/pkg -- is what recorded receiving the query.
	 */
	public function testPkgInstalledNameParsesTheOverriddenBinaryOutputNotTheRealPkg(): void
	{
		$runner = "{$this->root}/pkg_bin_runner.php";
		$log = "{$this->root}/pkg-bin.log";
		$double = "{$this->root}/pkg-bin-double";
		file_put_contents($double, "#!/bin/sh\n"
			. 'printf \'%s\n\' "$*" >> ' . escapeshellarg($log) . "\n"
			. "printf 'pfSense-pkg-pfBlockerNG-devel\\n'\n"
			. "exit 0\n");
		chmod($double, 0o755);
		file_put_contents($runner, "<?php\n"
			. "define('PFB_PKG_BIN', " . var_export($double, TRUE) . ");\n"
			. "set_error_handler(static function (int \$severity, string \$message): bool {\n"
			. "\tif (str_starts_with(\$message, 'Constant PFB_') && str_ends_with(\$message, 'already defined')) {\n"
			. "\t\tthrow new ErrorException(\$message, 0, \$severity);\n"
			. "\t}\n"
			. "\treturn FALSE;\n"
			. "});\n"
			. 'require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ";\n"
			. "restore_error_handler();\n"
			. "echo pfb_pkg_installed_name(), \"\\n\";\n");

		$output = [];
		$status = 0;
		exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($runner) . ' 2>&1', $output, $status);

		try {
			$this->assertSame(0, $status,
				'the isolated runner must exit cleanly: ' . implode("\n", $output));
			$this->assertSame('pfSense-pkg-pfBlockerNG-devel', trim((string) end($output)),
				'the consumer must still parse a real-shaped query answer correctly through the override');
			$this->assertStringContainsString(
				'query -g %n pfSense-pkg-pfBlockerNG*',
				(string) @file_get_contents($log),
				'the overridden double, never the real /usr/local/sbin/pkg, must receive the query'
			);
		} finally {
			@unlink($runner);
			@unlink($log);
			@unlink($double);
		}
	}
}
