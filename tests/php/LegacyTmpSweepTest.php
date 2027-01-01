<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Earlier versions kept root's work files under fixed names in /tmp, a shared folder where a name may already exist.
 * The upgrade removes what they left. It must never follow a link at one of those names out of /tmp.
 */
final class LegacyTmpSweepTest extends TestCase
{
	private const FILES = ['dnsbl_unlock', 'dnsbl_unlock.data', 'pfb_debug', 'pfb_continent', 'pfb_states', 'Error_EasyList_2026-10-01.orig', 'Error_My_Feed_Oct_1.orig'];

	private string $tmp;
	private string $outside;

	protected function setUp(): void
	{
		$base = sys_get_temp_dir() . '/pfb_legacy_tmp_' . bin2hex(random_bytes(8));
		$this->tmp = "{$base}/tmp";
		$this->outside = "{$base}/outside";
		mkdir($this->tmp, 0700, TRUE);
		mkdir($this->outside, 0700);
		file_put_contents("{$this->outside}/target", "root's file\n");
		file_put_contents("{$this->outside}/target_dir_file", "root's file\n");
	}

	protected function tearDown(): void
	{
		rmdir_recursive(dirname($this->tmp));
	}

	private function assertTargetIntact(): void
	{
		$this->assertSame("root's file\n", file_get_contents("{$this->outside}/target"), 'the sweep wrote through or removed a link target');
		$this->assertSame("root's file\n", file_get_contents("{$this->outside}/target_dir_file"), 'the sweep emptied the directory a link points at');
	}

	public function testRemovesTheFilesOldVersionsLeftInTmpAndNothingElse(): void
	{
		foreach (self::FILES as $name) {
			file_put_contents("{$this->tmp}/{$name}", "left behind\n");
		}
		file_put_contents("{$this->tmp}/ip_unlock_other", "keep\n");
		file_put_contents("{$this->tmp}/pfb_debug.log", "keep\n");
		file_put_contents("{$this->tmp}/Error_report.orig", "keep\n");

		pfb_sweep_legacy_tmp($this->tmp);

		foreach (self::FILES as $name) {
			$this->assertFileDoesNotExist("{$this->tmp}/{$name}", "{$name} was left in /tmp");
		}
		$this->assertFileExists("{$this->tmp}/ip_unlock_other", 'a file that is not one of ours was removed');
		$this->assertFileExists("{$this->tmp}/pfb_debug.log", 'a file that is not one of ours was removed');
		$this->assertFileExists("{$this->tmp}/Error_report.orig", 'a file that is not one of ours was removed');
	}

	public function testRemovesALinkAtEachNameWithoutFollowingIt(): void
	{
		foreach (self::FILES as $name) {
			symlink("{$this->outside}/target", "{$this->tmp}/{$name}");
		}
		symlink($this->outside, "{$this->tmp}/geoip_cc");

		pfb_sweep_legacy_tmp($this->tmp);

		foreach (array_merge(self::FILES, ['geoip_cc']) as $name) {
			$this->assertFalse(is_link("{$this->tmp}/{$name}") || file_exists("{$this->tmp}/{$name}"), "the link at {$name} was left in /tmp");
		}
		$this->assertTargetIntact();
		$this->assertDirectoryExists($this->outside);
	}

	public function testRemovesALinkAtTheOldCountryDirectoryThatNamesNothing(): void
	{
		symlink("{$this->outside}/gone", "{$this->tmp}/geoip_cc");

		pfb_sweep_legacy_tmp($this->tmp);

		$this->assertFalse(is_link("{$this->tmp}/geoip_cc"), 'a link at geoip_cc that names nothing was left in /tmp');
	}

	public function testRemovesTheOldCountryDirectoryAndItsContents(): void
	{
		mkdir("{$this->tmp}/geoip_cc/sub", 0755, TRUE);
		file_put_contents("{$this->tmp}/geoip_cc/sub/US.txt", "1.2.3.4\n");
		symlink("{$this->outside}/target", "{$this->tmp}/geoip_cc/sub/stray");
		symlink($this->outside, "{$this->tmp}/geoip_cc/stray_dir");

		pfb_sweep_legacy_tmp($this->tmp);

		$this->assertDirectoryDoesNotExist("{$this->tmp}/geoip_cc");
		$this->assertTargetIntact();
	}

	/** @return array<string,array{int}> */
	public static function writableByOthers(): array
	{
		return ['group and others' => [0777], 'group only' => [0775], 'others only' => [0757]];
	}

	// A directory others can write to could change while it is emptied, so it is left alone.
	#[DataProvider('writableByOthers')]
	public function testLeavesAnOldCountryDirectoryThatOthersCanWrite(int $mode): void
	{
		mkdir("{$this->tmp}/geoip_cc", 0755);
		file_put_contents("{$this->tmp}/geoip_cc/US.txt", "1.2.3.4\n");
		chmod("{$this->tmp}/geoip_cc", $mode);

		pfb_sweep_legacy_tmp($this->tmp);

		$this->assertFileExists("{$this->tmp}/geoip_cc/US.txt");
	}

	// A directory at the old name not owned by root is not this package's to empty.
	public function testLeavesAnOldCountryDirectoryOfAnotherAccount(): void
	{
		mkdir("{$this->tmp}/geoip_cc", 0755);
		file_put_contents("{$this->tmp}/geoip_cc/US.txt", "1.2.3.4\n");

		pfb_sweep_legacy_tmp($this->tmp, posix_geteuid() + 1);

		$this->assertFileExists("{$this->tmp}/geoip_cc/US.txt");
	}

	public function testNothingToRemoveIsNotAnError(): void
	{
		pfb_sweep_legacy_tmp($this->tmp);
		pfb_sweep_legacy_tmp("{$this->tmp}/missing");

		$this->assertSame([], array_values(array_diff(scandir($this->tmp), ['.', '..'])));
	}

	public function testInstallRunsTheSweepOnUpgrade(): void
	{
		$install = file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');

		$this->assertSame(1, preg_match('/^pfb_sweep_legacy_tmp\(\);$/m', (string) $install), 'the install block no longer sweeps the old /tmp work files');
	}
}
