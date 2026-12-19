<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The xlsx check reads only the last member name.
 *
 * pfb_download() decides whether a tar container is a workbook from the last member
 * `tar -tf` lists, as the bare exec() it replaced did. The listing now runs under the
 * archive time limit, but it must still never be held in memory whole: an archive can
 * list a very large number of (empty) members before its last one. The listing is
 * streamed through tail(1), so PHP receives one line, and a listing that fails is not
 * a workbook.
 *
 * The tar binary is a double that lists LISTED names and then a last one, so the rows
 * need no real archive.
 */
#[CoversFunction('pfb_archive_last_member_name')]
final class ArchiveLastMemberNameTest extends TestCase
{
	/** Names the double lists before the last one: far more than PHP could buffer under the bound. */
	private const LISTED = 1000000;

	/** Peak-memory growth allowed for the call: a buffered listing of LISTED names costs far more. */
	private const PEAK_BOUND = 8 * 1024 * 1024;

	private string $dir = '';
	private mixed $savedTar = NULL;

	protected function setUp(): void
	{
		$timeout = (string) ($GLOBALS['pfb']['timeout'] ?? '');
		if ($timeout === '' || !is_executable($timeout)) {
			$this->markTestSkipped('no timeout(1) binary available on this host');
		}
		$dir = tempnam(sys_get_temp_dir(), 'pfblast');
		$this->assertNotFalse($dir);
		$this->assertTrue(unlink($dir) && mkdir($dir, 0700));
		$this->dir = $dir;
		$this->savedTar = $GLOBALS['pfb']['tar'] ?? NULL;
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb']['tar'] = $this->savedTar;
		if ($this->dir !== '' && is_dir($this->dir)) {
			rmdir_recursive($this->dir);
		}
		$this->dir = '';
	}

	/** Point $pfb['tar'] at a double that lists $count names, then $last, and exits $status. */
	private function tarDouble(int $count, string $last, int $status): void
	{
		$script = "{$this->dir}/tar";
		$body = "#!/bin/sh\n"
			. "awk 'BEGIN { for (i = 0; i < {$count}; i++) printf \"member/%07d\\n\", i }'\n"
			. 'printf "%s\n" ' . escapeshellarg($last) . "\n"
			. "exit {$status}\n";
		$this->assertNotFalse(file_put_contents($script, $body));
		$this->assertTrue(chmod($script, 0700));
		$GLOBALS['pfb']['tar'] = $script;
	}

	/**
	 * Scenario: a container listing a million members before its workbook
	 *
	 * Given  a tar container whose listing holds a million names and then book.xlsx
	 * When   pfb_archive_last_member_name() reads it
	 * Then   it returns book.xlsx, and the call's peak memory stays far below what
	 *        buffering the whole listing would take.
	 */
	public function test_the_last_name_is_read_without_holding_the_listing(): void
	{
		$this->tarDouble(self::LISTED, 'book.xlsx', 0);
		file_put_contents("{$this->dir}/feed.tar", '');

		memory_reset_peak_usage();
		$before = memory_get_peak_usage();
		$last = pfb_archive_last_member_name("{$this->dir}/feed.tar");
		$growth = memory_get_peak_usage() - $before;

		$this->assertSame('book.xlsx', $last, 'the last listed member decides, as the bare tar -tf did');
		$this->assertLessThan(self::PEAK_BOUND, $growth,
			'the listing must be streamed, never held whole; peak grew by ' . $growth . ' bytes');
	}

	/**
	 * Scenario: a listing that fails is not a workbook
	 *
	 * Given  a container whose lister prints a .xlsx name and then fails
	 * When   pfb_archive_last_member_name() reads it
	 * Then   it returns '', so the container is not taken for a workbook.
	 */
	public function test_a_listing_that_fails_names_no_member(): void
	{
		$this->tarDouble(3, 'book.xlsx', 1);
		file_put_contents("{$this->dir}/feed.tar", '');

		$this->assertSame('', pfb_archive_last_member_name("{$this->dir}/feed.tar"));
	}

	/**
	 * The xlsx check in pfb_download() uses the streamed reader, not the buffered
	 * member list the other sites vet names with.
	 */
	public function test_the_xlsx_check_reads_only_the_last_name(): void
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$site = strpos($source, "if (strpos(\$xlsxtest, '.xlsx') !== FALSE) {");
		$this->assertNotFalse($site);
		$lead = substr($source, max(0, $site - 600), 600);
		$this->assertStringContainsString('$xlsxtest = pfb_archive_last_member_name($file_download);', $lead);
		$this->assertStringNotContainsString('pfb_archive_member_names(', $lead);
	}
}
