<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * One size budget per archive, sparse members counted at their logical size.
 *
 * The extraction ceiling (`ulimit -f`, issue #2658) bounds each file, never the archive's
 * total. An archive of several members, each under the ceiling, could therefore write
 * many times the ceiling; sparse members make that nearly free on the wire -- a 300-byte
 * .tar.gz declares gigabytes, and libarchive writes every hole. Every disk-writing
 * extraction now refuses, before extracting, an archive whose regular members declare
 * more than the budget in total, so neither the disk nor the publication ever sees it.
 */
#[CoversFunction('pfb_geoip_extract_tar_to_share')]
final class ArchiveBudgetTest extends TestCase
{
	private const INC = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc';

	/** Logical size of each sparse member: under the per-file ceiling, over it in total. */
	private const MEMBER_BYTES = 1610612736;

	private array $originalPfb = [];
	private string $dir = '';
	private string $share = '';

	protected function setUp(): void
	{
		$this->originalPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_archive_budget_' . getmypid() . '_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0755, TRUE));
		$this->share = "{$this->dir}/GeoIP";
		$this->assertTrue(mkdir("{$this->share}/cc", 0755, TRUE));
		$GLOBALS['pfb']['geoipshare'] = $this->share;
		$GLOBALS['pfb']['ccdir'] = "{$this->share}/cc";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->originalPfb;
		if ($this->dir !== '' && is_dir($this->dir)) {
			rmdir_recursive($this->dir);
		}
	}

	/**
	 * A GeoIP-shaped .tar.gz whose two members are sparse files of $bytes each, built with
	 * the suite's libarchive tar, which stores the holes rather than the zeros.
	 */
	private function sparseArchive(int $bytes): string
	{
		$root = "{$this->dir}/build/GeoLite2-Country_20261210";
		$this->assertTrue(mkdir($root, 0755, TRUE));
		foreach (array('GeoLite2-Country.mmdb', 'COPYRIGHT.txt') as $name) {
			$fd = fopen("{$root}/{$name}", 'wb');
			$this->assertNotFalse($fd);
			$this->assertTrue(ftruncate($fd, $bytes), 'the sparse fixture member must be creatable');
			fclose($fd);
		}
		$archive = "{$this->dir}/feed.tar.gz";
		$output = array();
		$retval = 1;
		exec('cd ' . escapeshellarg("{$this->dir}/build") . ' && ' . escapeshellarg(pfb_test_tar()) . ' -czf '
			. escapeshellarg($archive) . ' GeoLite2-Country_20261210', $output, $retval);
		$this->assertSame(0, $retval, 'the sparse fixture archive must build');
		$this->assertLessThan(65536, (int) filesize($archive),
			'the fixture must be sparse on the wire, or it does not reproduce the finding');
		return $archive;
	}

	/**
	 * Scenario: an archive that declares more than the budget never reaches the disk
	 *
	 * Given  a GeoIP share in service, and a GeoIP archive of a few hundred bytes whose
	 *        two sparse members each stay under the per-file ceiling but together declare
	 *        more than the archive budget
	 * When   it extracts through the GeoIP tar branch
	 * Then   the download is refused before extraction, the share keeps the file it
	 *        served, and the log names the size refusal with both totals.
	 */
	public function test_an_archive_declaring_more_than_the_budget_is_refused_before_extraction(): void
	{
		$this->assertNotFalse(file_put_contents("{$this->share}/GeoLite2-Country.mmdb", "last-good-mmdb\n"));
		$archive = $this->sparseArchive(self::MEMBER_BYTES);
		$retval = pfb_download_initial_retval();

		$result = pfb_geoip_extract_tar_to_share('GeoIP', $archive, escapeshellarg($archive), $retval);

		$this->assertFalse($result->success, 'an archive over the budget must fail the download');
		$this->assertSame("last-good-mmdb\n", file_get_contents("{$this->share}/GeoLite2-Country.mmdb"),
			'the served file must be untouched');
		$this->assertFileDoesNotExist("{$this->share}/COPYRIGHT.txt", 'no member of the refused archive may be published');
		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('stage=size reason=archive_over_budget', $log,
			"the refusal must be logged as a size refusal; log was:\n{$log}");
		$this->assertStringContainsString((string) (2 * self::MEMBER_BYTES), $log,
			'the log must name the declared total');
	}

	/**
	 * Scenario: an archive inside the budget still publishes
	 *
	 * Given  the same sparse shape, small enough that the total stays inside the budget
	 * When   it extracts through the GeoIP tar branch
	 * Then   both members are published at their declared size -- the budget refuses
	 *        nothing legitimate.
	 */
	public function test_an_archive_inside_the_budget_still_publishes(): void
	{
		$archive = $this->sparseArchive(1048576);
		$retval = pfb_download_initial_retval();

		$result = pfb_geoip_extract_tar_to_share('GeoIP', $archive, escapeshellarg($archive), $retval);

		$this->assertTrue($result->success, 'an archive inside the budget must publish');
		$this->assertSame(1048576, filesize("{$this->share}/GeoLite2-Country.mmdb"));
		$this->assertSame(1048576, filesize("{$this->share}/COPYRIGHT.txt"));
	}

	/**
	 * Scenario: every disk-writing extraction checks the budget
	 *
	 * Given  every place pfblockerng.inc vets member names before a disk-writing
	 *        extraction (pfb_archive_unsafe_member() or pfb_blacklist_unsafe_member())
	 * When   the source is read
	 * Then   the same site also checks the archive budget, so a new disk-writing
	 *        extraction that copies the name check without the budget fails here.
	 */
	public function test_every_disk_writing_extraction_checks_the_budget(): void
	{
		$source = (string) file_get_contents(self::INC);
		$sites = preg_match_all('/\$unsafe_member = pfb_(?:archive|blacklist)_unsafe_member\(/', $source, $m, PREG_OFFSET_CAPTURE);
		$this->assertGreaterThanOrEqual(6, $sites, 'the six disk-writing extraction sites must still vet member names');
		foreach ($m[0] as [, $offset]) {
			$window = substr($source, $offset, 1200);
			$line = substr_count(substr($source, 0, $offset), "\n") + 1;
			$this->assertStringContainsString('pfb_archive_budget_gate(', $window,
				"the extraction vetted at pfblockerng.inc:{$line} must also check the archive budget");
		}
	}
}
