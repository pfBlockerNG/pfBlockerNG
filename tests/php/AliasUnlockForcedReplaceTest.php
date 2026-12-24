<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The pass that consumes an Alerts IP unlock replaces every alias table it reloads, whether or not the alias's content also
 * changed this pass.
 *
 * The unlock took the host out of the live table only; the mirror still lists it. A delta computed from the mirror's last
 * set to its new one never adds the host back, so an alias whose feed also changed in that pass kept the host unblocked.
 *
 * The reload loop runs extracted from the real source of sync_package_pfblockerng(), against a recording pfctl.
 */
final class AliasUnlockForcedReplaceTest extends TestCase
{
	private const ALIAS = 'pfB_Probe_v4';

	private static string $region = '';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		self::assertIsString($src);
		$start = strpos($src, "\$pfb_ip_open = pfb_ip_apply_open(\$pfb['dbdir']);");
		$end = strpos($src, 'unset($pfb_delta_mode, $pfb_delta_batch', $start === FALSE ? 0 : $start);
		self::assertNotFalse($start, 'reload loop start not found');
		self::assertNotFalse($end, 'reload loop end not found');
		self::$region = substr($src, $start, $end - $start);
	}

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_unlock_rpl_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($this->tmp, 0777, TRUE));
		foreach (['pfctl', 'aliasdir', 'dbdir', 'runlog', 'runlog_active'] as $k) {
			$this->savedPfb[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		@mkdir($GLOBALS['pfb']['logdir'], 0777, TRUE);
		$pfctl = "{$this->tmp}/pfctl.sh";
		file_put_contents($pfctl, "#!/bin/sh\nwhile [ \"\$#\" -gt 0 ]; do case \"\$1\" in -T) echo \"\$2\" >> '{$this->tmp}/ops'; shift 2 ;; *) shift ;; esac; done\nexit 0\n");
		$this->assertTrue(chmod($pfctl, 0755));
		$GLOBALS['pfb']['pfctl'] = $pfctl;
		$GLOBALS['pfb']['aliasdir'] = $this->tmp;
		$GLOBALS['pfb']['dbdir'] = $this->tmp;
		// The alias's feed changed this pass: the mirror gained one entry over the last set.
		file_put_contents("{$this->tmp}/" . self::ALIAS . '.txt', "192.0.2.1\n192.0.2.2\n192.0.2.3\n");
	}

	protected function tearDown(): void
	{
		foreach ($this->savedPfb as $k => $prev) {
			if ($prev === FALSE) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		foreach (glob("{$this->tmp}/{,.}*", GLOB_BRACE) ?: [] as $f) {
			if (is_file($f)) {
				unlink($f);
			}
		}
		rmdir($this->tmp);
	}

	/** @return list<string> the pfctl table ops the loop ran */
	private function reload(bool $unlockForced, bool $contentChanged): array
	{
		$run = static function (bool $pfb_ip_unlock_forced, array $pfb_alias_prev_sets): void {
			global $pfb;
			$final_alias = [self::ALIAS];
			$pfb_dedup_families = [];
			$pfb_delta_mode = 'auto';
			$pfb_delta_batch = 512;
			$pfb_alias_last_sets = array();		// set before the region, as sync_package_pfblockerng() does
			eval(self::$region);
		};
		// A hundred entries last pass and one more now: a small churn that auto mode applies as a delta.
		$last = array_map(static fn (int $i): string => "192.0.2.{$i}", range(1, 100));
		file_put_contents("{$this->tmp}/" . self::ALIAS . '.txt', implode("\n", [...$last, '198.51.100.1']) . "\n");
		$run($unlockForced, $contentChanged ? [self::ALIAS => $last] : []);
		return is_file("{$this->tmp}/ops") ? file("{$this->tmp}/ops", FILE_IGNORE_NEW_LINES) : [];
	}

	/** @return array<string, array{bool, bool, list<string>}> */
	public static function reloadProvider(): array
	{
		return [
			'unlock pass, content changed'   => [TRUE, TRUE, ['replace']],
			'unlock pass, content unchanged' => [TRUE, FALSE, ['replace']],
			'no unlock, content changed'     => [FALSE, TRUE, ['add']],
		];
	}

	/** @param list<string> $expected */
	#[DataProvider('reloadProvider')]
	public function testTheUnlockPassReplacesTheTable(bool $unlockForced, bool $contentChanged, array $expected): void
	{
		$this->assertSame($expected, $this->reload($unlockForced, $contentChanged));
	}
}
