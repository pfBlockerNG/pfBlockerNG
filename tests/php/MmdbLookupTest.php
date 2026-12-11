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
		mkdir("{$this->dir}/core/bin", 0o755, TRUE);
		touch("{$this->dir}/asn.mmdb");
		$bin = "{$this->dir}/core/bin/pfb-core";
		file_put_contents($bin, "#!/bin/sh\nprintf '%s\\n' \"\$@\" > {$this->dir}/args\n" .
			"echo 'pfb-core: noise' >&2\nprintf '  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |\\n'\n");
		chmod($bin, 0o755);
		// issue #4229: chroot(8) drops to Core's account; this one records how it was asked, then runs the command after its "/"
		$chroot = "{$this->dir}/chroot";
		file_put_contents($chroot, "#!/bin/sh\nfor a; do shift; [ \"\$a\" = / ] && break; printf '%s\\n' \"\$a\" >> {$this->dir}/chroot.args; done\nexec \"\$@\"\n");
		chmod($chroot, 0o755);
		$this->savedPfb = $GLOBALS['pfb'];
		$GLOBALS['pfb']['chroot'] = $chroot;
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
		$answer = pfb_mmdb_lookup('asn', "{$this->dir}/asn.mmdb", '192.0.2.7', "{$this->dir}/core");
		$this->assertSame('  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |', $answer, 'stdout only, as printed');
		$this->assertSame(['--mmdb-lookup', 'asn', "{$this->dir}/asn.mmdb", '192.0.2.7'], file("{$this->dir}/args", FILE_IGNORE_NEW_LINES));
	}

	/**
	 * Issue #4229: the database is Core's file, which Core's account may have written, so it is parsed as that account, never as
	 * root: chroot(8) with the account's user, its group and no other group, in / itself.
	 */
	public function testTheLookupRunsAsCoresAccountAlone(): void
	{
		pfb_mmdb_lookup('country', "{$this->dir}/asn.mmdb", '192.0.2.7', "{$this->dir}/core");
		$this->assertSame(['-u', '_pfblockerng', '-g', '_pfblockerng', '-G', '_pfblockerng'], file("{$this->dir}/chroot.args", FILE_IGNORE_NEW_LINES));
		$this->assertSame(['--mmdb-lookup', 'country', "{$this->dir}/asn.mmdb", '192.0.2.7'], file("{$this->dir}/args", FILE_IGNORE_NEW_LINES));
	}

	public function testWithoutTheDatabaseNothingRunsAndTheAnswerIsEmpty(): void
	{
		$this->assertSame('', pfb_mmdb_lookup('country', "{$this->dir}/absent.mmdb", '192.0.2.7', "{$this->dir}/core"));
		$this->assertFileDoesNotExist("{$this->dir}/args");
	}

	public function testWithoutAPfbCoreTheAnswerIsEmpty(): void
	{
		unlink("{$this->dir}/core/bin/pfb-core");
		$this->assertSame('', pfb_mmdb_lookup('asn', "{$this->dir}/asn.mmdb", '192.0.2.7', "{$this->dir}/core"));
		$this->assertFileDoesNotExist("{$this->dir}/args");
	}

	/** The daemon's ASN lookup reads asn.mmdb in the GeoIP share and logs nothing while it is there. */
	public function testTheAsnLookupReadsAsnMmdbInTheGeoipShare(): void
	{
		$this->assertSame('  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |', pfb_asn_lookup('192.0.2.7', "{$this->dir}/core"));
		$this->assertSame(['--mmdb-lookup', 'asn', "{$this->dir}/asn.mmdb", '192.0.2.7'], file("{$this->dir}/args", FILE_IGNORE_NEW_LINES));
		$this->assertFileDoesNotExist("{$this->dir}/error.log");
	}

	/** Without asn.mmdb (no IPinfo token) each lookup says so in error.log, as `pfblockerng.sh iptoasn` did, and answers ''. */
	public function testWithoutAsnMmdbTheLookupSaysSoInTheErrorLog(): void
	{
		unlink("{$this->dir}/asn.mmdb");
		$this->assertSame('', pfb_asn_lookup('192.0.2.7', "{$this->dir}/core"));
		$this->assertSame("Database ASN [ asn.mmdb ] not found: Core downloads it on the next Update when an IPinfo token is set.\n",
			file_get_contents("{$this->dir}/error.log"));
	}
}
