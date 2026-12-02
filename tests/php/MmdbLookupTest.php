<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * #4322: the filterlog daemon's GeoIP and ASN columns come from this machine's `pfb-core --mmdb-lookup`, not mmdblookup. The
 * helper passes the lookup to the one-shot and returns its answer line as printed, leading spaces of the ASN blob included;
 * with no database or no pfb-core it answers '' without running anything, which the daemon reports as Unk or Unknown.
 * go/pfb_core tests what the real one prints.
 */
#[CoversFunction('pfb_mmdb_lookup')]
#[CoversFunction('pfb_asn_lookup')]
final class MmdbLookupTest extends TestCase
{
	private string $dir;
	/** @var array<string, mixed> */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_mmdb_' . bin2hex(random_bytes(6));
		mkdir("{$this->dir}/core/bin/freebsd-amd64", 0o755, TRUE);
		touch("{$this->dir}/asn.mmdb");
		$bin = "{$this->dir}/core/bin/freebsd-amd64/pfb-core";
		file_put_contents($bin, "#!/bin/sh\nprintf '%s\\n' \"\$@\" > {$this->dir}/args\n" .
			"echo 'pfb-core: noise' >&2\nprintf '  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |\\n'\n");
		chmod($bin, 0o755);
		$this->savedPfb = $GLOBALS['pfb'];
		$GLOBALS['pfb']['geoipshare'] = $this->dir;
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	public function testItReturnsTheOneShotsAnswerLineForTheLookupItWasGiven(): void
	{
		$answer = pfb_mmdb_lookup('asn', "{$this->dir}/asn.mmdb", '192.0.2.7', "{$this->dir}/core", 'amd64');
		$this->assertSame('  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |', $answer, 'stdout only, as printed');
		$this->assertSame(['--mmdb-lookup', 'asn', "{$this->dir}/asn.mmdb", '192.0.2.7'], file("{$this->dir}/args", FILE_IGNORE_NEW_LINES));
	}

	public function testWithoutTheDatabaseNothingRunsAndTheAnswerIsEmpty(): void
	{
		$this->assertSame('', pfb_mmdb_lookup('country', "{$this->dir}/absent.mmdb", '192.0.2.7', "{$this->dir}/core", 'amd64'));
		$this->assertFileDoesNotExist("{$this->dir}/args");
	}

	public function testWithoutAPfbCoreForThisMachineTheAnswerIsEmpty(): void
	{
		$this->assertSame('', pfb_mmdb_lookup('asn', "{$this->dir}/asn.mmdb", '192.0.2.7', "{$this->dir}/core", 'arm64'));
		$this->assertFileDoesNotExist("{$this->dir}/args");
	}

	/** The daemon's ASN lookup reads asn.mmdb in the GeoIP share and logs nothing while it is there. */
	public function testTheAsnLookupReadsAsnMmdbInTheGeoipShare(): void
	{
		$this->assertSame('  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |', pfb_asn_lookup('192.0.2.7', "{$this->dir}/core", 'amd64'));
		$this->assertSame(['--mmdb-lookup', 'asn', "{$this->dir}/asn.mmdb", '192.0.2.7'], file("{$this->dir}/args", FILE_IGNORE_NEW_LINES));
		$this->assertFileDoesNotExist("{$this->dir}/error.log");
	}

	/** Without asn.mmdb (no IPinfo token) each lookup says so in error.log, as `pfblockerng.sh iptoasn` did, and answers ''. */
	public function testWithoutAsnMmdbTheLookupSaysSoInTheErrorLog(): void
	{
		unlink("{$this->dir}/asn.mmdb");
		$this->assertSame('', pfb_asn_lookup('192.0.2.7', "{$this->dir}/core", 'amd64'));
		$this->assertSame("Database ASN [ asn.mmdb ] not found: Core downloads it on the next Update when an IPinfo token is set.\n",
			file_get_contents("{$this->dir}/error.log"));
	}
}
