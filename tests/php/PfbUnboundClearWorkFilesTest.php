<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * pfb_unbound_clear_work_files() runs on every DNSBL update pass (pfb_update_unbound()). It deletes the driver's work
 * files and nothing in Core's DNSBL folder, which root does not write (issue #4450).
 */
#[CoversFunction('pfb_unbound_clear_work_files')]
final class PfbUnboundClearWorkFilesTest extends TestCase
{
	private string $workdir = '';

	/** @var array<string,mixed> saved $pfb keys (sentinel FALSE = was unset) */
	private array $saved = [];

	protected function setUp(): void
	{
		$workdir = tempnam(sys_get_temp_dir(), 'pfbclearwork');
		$this->assertNotFalse($workdir);
		$this->assertTrue(unlink($workdir) && mkdir($workdir, 0700));
		$this->workdir = $workdir;

		foreach (['dnsbl_cache', 'dnsbldir', 'dnsbl_file', 'dnsdir'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : false;
		}
		mkdir("{$workdir}/dnsbldir", 0700);
		mkdir("{$workdir}/dnsdir", 0700);
		$GLOBALS['pfb']['dnsbl_cache']     = "{$workdir}/pfb_py_cache.sqlite";
		$GLOBALS['pfb']['dnsbldir']        = "{$workdir}/dnsbldir";
		$GLOBALS['pfb']['dnsbl_file']      = "{$workdir}/dnsbl_file";
		$GLOBALS['pfb']['dnsdir']          = "{$workdir}/dnsdir";
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $k => $prev) {
			if ($prev === false) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		rmdir_recursive($this->workdir);
	}

	/** issue #4450: Core's DNSBL folder is Core's; 4.0 already swept the 3.x DNSBL_TLD.txt, so the driver deletes nothing there. */
	public function testNothingInCoresDnsblFolderIsDeleted(): void
	{
		$core = ['DNSBL_TLD.txt', 'DNSBL_Ads.txt', 'DNSBL_Ads.parsed.ndjson', 'manifest'];
		foreach ($core as $name) {
			file_put_contents("{$this->workdir}/dnsdir/{$name}", "Core's\n");
		}

		pfb_unbound_clear_work_files();

		$left = array_values(array_diff(scandir("{$this->workdir}/dnsdir"), ['.', '..']));
		sort($core);
		$this->assertSame($core, $left, "the driver deleted a file in Core's DNSBL folder");
	}

	/** @return iterable<string,array{0:list<string>}> */
	public static function legacyReportsCacheFamilyProvider(): iterable
	{
		yield 'base only' => [['']];
		yield 'WAL only' => [['-wal']];
		yield 'SHM only' => [['-shm']];
		yield 'complete family' => [['', '-wal', '-shm']];
		yield 'no family members' => [[]];
	}

	/** ADR-65 follow-up: remove the retired reports DB and its exact SQLite sidecars. */
	#[DataProvider('legacyReportsCacheFamilyProvider')]
	public function testLegacyReportsCacheFamilyIsSweptWithoutPrefixWildcards(array $presentSuffixes): void
	{
		$base = $GLOBALS['pfb']['dnsbl_cache'];
		$unrelated = "{$base}.backup";
		file_put_contents($unrelated, "keep\n");

		foreach ($presentSuffixes as $suffix) {
			file_put_contents("{$base}{$suffix}", "stale\n");
		}

		pfb_unbound_clear_work_files();

		foreach (['', '-wal', '-shm'] as $suffix) {
			$this->assertFileDoesNotExist("{$base}{$suffix}");
		}
		$this->assertFileExists($unrelated, 'similarly prefixed unrelated files must survive');
	}

}
