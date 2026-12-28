<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

/**
 * Regression guard: the "Move dnsbl_*.sqlite -> /var/unbound" migration block in
 * pfblockerng_install.inc must reset its Unbound-restart guard ($ufound) before the
 * block, so a TRUE left by an EARLIER migration block (e.g. the pfBlockerNGSuppress
 * alias upgrade) cannot leak through and trigger a spurious pfb_stop_start_unbound()
 * on a plain pkg upgrade.
 *
 * The bug: the reset was misspelled `$u_found = FALSE;` (an orphan that is assigned
 * but never read), so `$ufound` was NOT reset and carried the prior block's value
 * into the `if ($ufound) { pfb_stop_start_unbound('') }` guard.
 *
	 * install.inc is a procedural migration script (host-absolute requires, sqlite,
	 * exec, real Unbound control) and is not loadable by the unit harness. The pin therefore
	 * scans executable tokens only; comments/docblocks cannot satisfy it.
 */
final class InstallDnsblMoveRestartGuardTest extends TestCase
{
	private static function installSource(): string
	{
		$path = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc';
		$src = @php_strip_whitespace($path);
		self::assertNotSame('', $src, "could not read {$path}");
		return $src;
	}

	/**
	 * Given the dnsbl-sqlite-move block, the restart guard it tests ($ufound) is reset
	 * to FALSE before the move attempts — so the restart fires iff THIS block moved a file.
	 */
	public function testDnsblMoveBlockResetsRestartGuardBeforeUse(): void
	{
		$src = self::installSource();

		$start = strpos($src, "\$ufound = FALSE; if (file_exists('/var/db/pfblockerng/dnsbl_levent.sqlite')");
		$this->assertNotFalse($start, 'the dnsbl-move migration guard reset is missing');
		$guard = strpos($src, 'pfb_stop_start_unbound', $start);
		$this->assertNotFalse($guard, 'the dnsbl-move block no longer guards a restart call');

		$section = substr($src, $start, $guard - $start);

		$reset = strpos($section, '$ufound = FALSE;');
		$this->assertNotFalse($reset, 'the dnsbl-move block does not reset $ufound before its restart guard');
		$firstSet = strpos($section, '$ufound = TRUE;');
		$this->assertNotFalse($firstSet, 'expected the dnsbl-move block to set $ufound = TRUE on a move');
		$this->assertLessThan(
			$firstSet,
			$reset,
			'$ufound must be reset to FALSE BEFORE the move flags set it TRUE'
		);
	}

	/**
	 * Staging can leave unbound.conf for pfSense to write. The pass of an installation ends before it reaches the Resolver, so the
	 * installer asks for the configuration itself, before anything reads it or restarts Unbound.
	 */
	public function testTheInstallerHasTheConfigurationWrittenRightAfterStaging(): void
	{
		$src = self::installSource();

		$stage = strpos($src, 'pfblockerng.sh dnsbl_cache stage');
		$this->assertNotFalse($stage);
		$ensure = strpos($src, 'pfb_unbound_conf_ensure()', $stage);
		$this->assertNotFalse($ensure, 'the configuration is not asked for');
		foreach (['pfb_dns_proxy_ready()', 'pfb_dns_proxy_restart()', "pfb_stop_start_unbound('')"] as $reader) {
			$this->assertGreaterThan($ensure, strpos($src, $reader, $stage), $reader);
		}
	}

	/**
	 * No orphaned `$u_found` (a typo of `$ufound`) anywhere in install.inc: such a
	 * variable is assigned but never read and silently breaks the restart-guard reset.
	 */
	public function testNoOrphanUfoundTypo(): void
	{
		$this->assertStringNotContainsString(
			'$u_found',
			self::installSource(),
			'install.inc assigns $u_found — a typo of $ufound that leaves the Unbound-restart guard unreset'
		);
	}

	/** Issue #6113: the restart reads config.xml again, and the settings the upgrade changed are written only at its end. */
	#[RunInSeparateProcess]
	public function testTheRestartKeepsTheSettingsTheUpgradeHasNotWrittenYet(): void
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$to = strpos($source, '// Upgrade EasyList to new Format');
		$from = strrpos(substr($source, 0, (int) $to), "if (\$ufound) {\n");
		$this->assertIsInt($from);
		$this->assertIsInt($to);

		// A Resolver that names our script and is switched off: the restart mounts, which reads the settings again, and starts nothing.
		$disk = ['unbound' => ['python' => '', 'python_script' => 'pfb_unbound'], 'installedpackages' => ['pfblockerng' => ['config' => [['setting' => 'old']]]]];
		$GLOBALS['config'] = $disk;
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$reads = 0;
		$GLOBALS['pfb_test_config_read_hook'] = static function () use ($disk, &$reads): void {
			$GLOBALS['config'] = $disk;
			$reads++;
		};
		file_put_contents(PFB_UNBOUND_INCLUDE_FILE, '<?php config_read_file(FALSE, TRUE);');
		config_set_path('installedpackages/pfblockerng/config/0/setting', 'new');
		config_set_path('installedpackages/pfblockerngipsettings/config/0/added', 'yes');
		$changed = $GLOBALS['config'];

		ob_start();
		(static function (string $code): void {
			global $pfb;
			$ufound = TRUE;
			eval($code);
		})(substr($source, $from, $to - $from));
		ob_end_clean();

		$this->assertSame(1, $reads, 'given: the restart read config.xml again');
		$this->assertSame($changed, $GLOBALS['config']);
	}
}
