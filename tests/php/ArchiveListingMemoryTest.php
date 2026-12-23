<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Size totals and member-name checks are read from the shell.
 *
 * PHP receives one result however long the archive listing is. A size total is
 * one line of digits: anything else, a failed lister, or a listing that hits
 * the time limit is unreadable. Folders and links declare no size. The GeoIP
 * tar arm checks member names the same way, so a long safe listing stays out of
 * PHP's memory and one unsafe name is refused.
 */
#[CoversFunction('pfb_archive_declared_bytes')]
#[CoversFunction('pfb_geoip_extract_tar_to_share')]
#[CoversFunction('pfb_archive_member_scan')]
final class ArchiveListingMemoryTest extends TestCase
{
	/** Peak growth allowed around one call. A buffered listing of 200,000 lines is far larger. */
	private const PEAK_BYTES = 1048576;

	private const LISTED = 200000;

	private const MEMBER_BYTES = 3;

	/** @var array<string, mixed> */
	private array $savedPfb = [];

	private string $dir = '';

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_listing_' . getmypid() . '_' . bin2hex(random_bytes(4));
		$this->assertTrue(mkdir($this->dir, 0700), "expected to create {$this->dir}, actual mkdir failed");
		$share = "{$this->dir}/GeoIP";
		$this->assertTrue(mkdir("{$share}/cc", 0755, TRUE), "expected to create {$share}/cc, actual mkdir failed");
		$GLOBALS['pfb']['geoipshare'] = $share;
		$GLOBALS['pfb']['ccdir'] = "{$share}/cc";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		if ($this->dir !== '' && is_dir($this->dir)) {
			rmdir_recursive($this->dir);
		}
	}

	/**
	 * Scenario: a long size listing is summed in the shell.
	 *
	 * Given  a tar listing of 200,000 regular members, one folder and one link
	 * When   the declared size is read
	 * Then   the total is the regular members' sizes, and PHP's peak memory
	 *        grows by less than 1 MiB.
	 */
	public function test_a_long_size_listing_is_summed_without_holding_it_in_memory(): void
	{
		$this->requirePipefailShell();
		$GLOBALS['pfb']['tar'] = $this->script('tar', <<<'SH'
awk 'BEGIN {
	for (i = 0; i < 200000; i++)
		print "-rw-r--r--  0 0 0 3 Jan  1  2026 member-" i
	print "drwxr-xr-x  0 0 0 9 Jan  1  2026 folder/"
	print "lrwxrwxrwx  0 0 0 8 Jan  1  2026 link -> target"
}'
SH);
		$expected = self::LISTED * self::MEMBER_BYTES;

		memory_reset_peak_usage();
		$before = memory_get_peak_usage();
		$total = pfb_archive_declared_bytes($this->feed());
		$grown = memory_get_peak_usage() - $before;

		$this->assertSame($expected, $total, 'expected ' . $expected . ', actual ' . var_export($total, TRUE));
		$this->assertLessThan(self::PEAK_BYTES, $grown,
			'expected peak growth under ' . self::PEAK_BYTES . " bytes, actual {$grown}");
	}

	/** A regular member line with a size but fewer than six fields leaves the total unreadable. */
	public function test_a_short_regular_member_line_is_unreadable(): void
	{
		$this->requirePipefailShell();
		$GLOBALS['pfb']['tar'] = $this->script('tar', "printf '%s\\n' '-rw-r--r-- 0 0 0 12'\n");

		$total = pfb_archive_declared_bytes($this->feed());

		$this->assertNull($total, 'expected NULL, actual ' . var_export($total, TRUE));
	}

	/** A blank line in a member listing is not a member. */
	public function test_a_blank_line_in_a_member_listing_is_not_counted(): void
	{
		$GLOBALS['pfb']['tar'] = $this->script('tar', "printf '%s\\n\\n' 'GeoLite2-Country.mmdb'\n");

		$members = pfb_archive_member_scan($this->feed(), 'application/x-tar', 'pfb_archive_unsafe_member');

		$this->assertSame(['count' => 1, 'unsafe' => NULL], $members,
			'expected one member, actual ' . var_export($members, TRUE));
	}

	/** A lister that prints a name and then fails gives the failure answer, not that name. */
	public function test_a_member_listing_that_prints_a_name_and_then_fails_is_unlistable(): void
	{
		$GLOBALS['pfb']['tar'] = $this->script('tar', "printf '%s\\n' '../escape.txt'\nexit 2\n");

		$members = pfb_archive_member_scan($this->feed(), 'application/x-tar', 'pfb_archive_unsafe_member');

		$this->assertSame(['count' => NULL, 'unsafe' => 'unlistable-archive'], $members,
			'expected the failure answer, actual ' . var_export($members, TRUE));
	}

	/** A regular member whose size is not all digits leaves the total unreadable. */
	public function test_a_regular_member_size_that_is_not_digits_is_unreadable(): void
	{
		$this->requirePipefailShell();
		$GLOBALS['pfb']['tar'] = $this->script('tar', "printf '%s\\n' '-rw-r--r--  0 0 0 no Jan  1  2026 member'\n");

		$total = pfb_archive_declared_bytes($this->feed());

		$this->assertNull($total, 'expected NULL, actual ' . var_export($total, TRUE));
	}

	/** A lister that exits non-zero leaves the total unreadable. */
	public function test_a_listing_that_fails_is_unreadable(): void
	{
		$this->requirePipefailShell();
		$GLOBALS['pfb']['tar'] = '/bin/false';

		$total = pfb_archive_declared_bytes($this->feed());

		$this->assertNull($total, 'expected NULL, actual ' . var_export($total, TRUE));
	}

	/** Two members of 3,000,000,000 bytes total 6000000000, past 32 bits. */
	public function test_a_total_past_32_bits_is_exact(): void
	{
		$this->requirePipefailShell();
		$GLOBALS['pfb']['tar'] = $this->script('tar', <<<'SH'
printf '%s\n' '-rw-r--r--  0 0 0 3000000000 Jan  1  2026 a' '-rw-r--r--  0 0 0 3000000000 Jan  1  2026 b'
SH);

		$total = pfb_archive_declared_bytes($this->feed());

		$this->assertSame(6000000000, $total, 'expected 6000000000, actual ' . var_export($total, TRUE));
	}

	/** Folders declare no size, so a listing of folders totals 0. */
	public function test_a_listing_of_folders_only_totals_zero(): void
	{
		$this->requirePipefailShell();
		$GLOBALS['pfb']['tar'] = $this->script('tar', <<<'SH'
printf '%s\n' 'drwxr-xr-x  0 0 0 9 Jan  1  2026 folder/' 'drwxr-xr-x  0 0 0 9 Jan  1  2026 nested/'
SH);

		$total = pfb_archive_declared_bytes($this->feed());

		$this->assertSame(0, $total, 'expected 0, actual ' . var_export($total, TRUE));
	}

	/** Two result lines are not a size total. */
	public function test_two_result_lines_are_not_a_size_total(): void
	{
		$this->installTimeout(<<<'SH'
printf '%s\n' 2 3
exit 0
SH);

		$total = pfb_archive_declared_bytes($this->feed());

		$this->assertNull($total, 'expected NULL, actual ' . var_export($total, TRUE));
	}

	/** A result line that is not all digits is not a size total. */
	public function test_a_non_digit_result_line_is_not_a_size_total(): void
	{
		$this->installTimeout(<<<'SH'
printf '%s\n' abc
exit 0
SH);

		$total = pfb_archive_declared_bytes($this->feed());

		$this->assertNull($total, 'expected NULL, actual ' . var_export($total, TRUE));
	}

	/** A size listing that hits the time limit is unreadable, and the log names it. */
	public function test_a_size_listing_that_hits_the_time_limit_is_unreadable(): void
	{
		$this->installTimeout("exit 124\n");

		$total = pfb_archive_declared_bytes($this->feed());
		$log = $this->log();

		$this->assertNull($total, 'expected NULL, actual ' . var_export($total, TRUE));
		$this->assertStringContainsString('size listing timed out', $log,
			"expected the log to contain \"size listing timed out\", actual log:\n{$log}");
	}

	/**
	 * Scenario: a long member listing is checked without holding it.
	 *
	 * Given  a tar whose name listing has 200,000 safe members, whose size
	 *        listing is one small file, and whose extraction exits 1
	 * When   the GeoIP tar arm runs
	 * Then   the extraction is attempted and fails, and PHP's peak memory
	 *        grows by less than 1 MiB.
	 */
	public function test_a_long_member_listing_is_checked_without_holding_it_in_memory(): void
	{
		$this->requirePipefailShell();
		$this->installGeoipTar(FALSE);
		$archive = $this->feed();
		$retval = 0;

		memory_reset_peak_usage();
		$before = memory_get_peak_usage();
		$result = pfb_geoip_extract_tar_to_share('GeoIP', $archive, escapeshellarg($archive), $retval);
		$grown = memory_get_peak_usage() - $before;
		$log = $this->log();

		$this->assertFalse($result->success, 'expected the extraction to fail, actual success='
			. var_export($result->success, TRUE));
		$this->assertStringContainsString('extraction failed', $log,
			"expected the log to contain \"extraction failed\", actual log:\n{$log}");
		$this->assertLessThan(self::PEAK_BYTES, $grown,
			'expected peak growth under ' . self::PEAK_BYTES . " bytes, actual {$grown}");
	}

	/**
	 * Scenario: one unsafe name in a long listing is refused.
	 *
	 * Given  the same tar, with ../escape as the 150,000th name
	 * When   the GeoIP tar arm runs
	 * Then   the archive is refused and the log names that member.
	 */
	public function test_an_unsafe_name_in_a_long_listing_is_refused(): void
	{
		$this->requirePipefailShell();
		$this->installGeoipTar(TRUE);
		$archive = $this->feed();
		$retval = 0;

		$result = pfb_geoip_extract_tar_to_share('GeoIP', $archive, escapeshellarg($archive), $retval);
		$log = $this->log();

		$this->assertFalse($result->success, 'expected the archive to be refused, actual success='
			. var_export($result->success, TRUE));
		$this->assertStringContainsString('unsafe_member_name', $log,
			"expected the log to contain \"unsafe_member_name\", actual log:\n{$log}");
		$this->assertStringContainsString('../escape', $log,
			"expected the log to contain \"../escape\", actual log:\n{$log}");
	}

	/**
	 * PHP exec() uses /bin/sh, and older dash aborts on the archive pipelines'
	 * `set -o pipefail`. PHPUnit CI supplies a capable shell; FreeBSD sh supports it.
	 */
	private function requirePipefailShell(): void
	{
		$out = [];
		$rc = 1;
		exec('{ set -e; set -o pipefail; /bin/echo pfbpipefail; } 2>/dev/null', $out, $rc);
		if ($rc !== 0 || ($out[0] ?? '') !== 'pfbpipefail') {
			$this->markTestSkipped("/bin/sh cannot 'set -o pipefail' (exit {$rc}); the archive pipeline never runs on this host");
		}
	}

	/** The archive time limit is replaced whole: the stub ignores the bounded command it is given. */
	private function installTimeout(string $body): void
	{
		$GLOBALS['pfb']['timeout'] = $this->script('timeout', $body);
	}

	private function installGeoipTar(bool $unsafe): void
	{
		$names = $unsafe
			? 'if (i == 150000) print "../escape"; else printf "member-%d\\n", i'
			: 'printf "member-%d\\n", i';
		$body = "for arg in \"\$@\"; do\n"
			. "case \"\$arg\" in\n"
			. "-tf)\n"
			. "awk 'BEGIN { for (i = 1; i <= 200000; i++) {$names} }'\n"
			. "exit 0\n"
			. ";;\n"
			. "-tvf)\n"
			. "printf '%s\\n' '-rw-r--r--  0 0 0 12 Jan  1  2026 GeoLite2-Country.mmdb'\n"
			. "exit 0\n"
			. ";;\n"
			. "-xf)\n"
			. "exit 1\n"
			. ";;\n"
			. "esac\n"
			. "done\n"
			. "exit 1\n";
		$GLOBALS['pfb']['tar'] = $this->script('tar', $body);
	}

	private function script(string $name, string $body): string
	{
		$path = "{$this->dir}/{$name}";
		$this->assertNotFalse(file_put_contents($path, "#!/bin/sh\n{$body}"),
			"expected to write {$path}, actual write failed");
		$this->assertTrue(chmod($path, 0755), "expected {$path} mode 0755, actual chmod failed");
		return $path;
	}

	private function feed(): string
	{
		$path = "{$this->dir}/feed.tar";
		if (!is_file($path)) {
			$this->assertNotFalse(file_put_contents($path, ''), "expected to stage {$path}, actual write failed");
		}
		return $path;
	}

	private function log(): string
	{
		$path = (string) $GLOBALS['pfb']['log'];
		return is_file($path) ? (string) file_get_contents($path) : '';
	}
}
