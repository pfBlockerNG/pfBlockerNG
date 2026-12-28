<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * A DNSBL pass that dies between normalizing a feed and staging its parsed
 * list (an out-of-memory kill during the parse) must not leave the feed marked
 * "unchanged after normalization": the recorded source digest advances only
 * once the pass has staged the list, so the next pass parses the new content
 * instead of keeping the old list until a Force Reload.
 */
#[CoversFunction('pfb_feed_normalize')]
#[CoversFunction('pfb_feed_normalize_commit')]
final class PfbFeedNormalizeCommitTest extends TestCase
{
	private const NO_CONVERTER = '/nonexistent/pfb-test-python';

	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_normc_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir($this->dir, 0777, TRUE);
	}

	protected function tearDown(): void
	{
		foreach (glob("{$this->dir}/{,.}*", GLOB_BRACE) ?: [] as $f) {
			if (is_file($f)) {
				@unlink($f);
			}
		}
		@rmdir($this->dir);
	}

	private function orig(string $content): string
	{
		$orig = "{$this->dir}/feed.orig";
		file_put_contents($orig, $content);
		return $orig;
	}

	public function testAnInterruptedPassDoesNotMarkTheNewContentUnchanged(): void
	{
		$orig = $this->orig("old.example.com\n");
		$first = pfb_feed_normalize($orig, self::NO_CONVERTER, TRUE);
		pfb_feed_normalize_commit($first);

		// The feed changes; the pass normalizes it and is killed before staging.
		$this->orig("new.example.com\n");
		$killed = pfb_feed_normalize($orig, self::NO_CONVERTER, TRUE);
		$this->assertTrue($killed['changed']);

		// The next ordinary pass must still see a change and parse again.
		$next = pfb_feed_normalize($orig, self::NO_CONVERTER, TRUE);
		$this->assertTrue($next['changed'], 'an uncommitted normalization must not read as unchanged');
	}

	public function testACommittedPassReadsUnchangedNextTime(): void
	{
		$orig = $this->orig("a.example.com\n");
		$res = pfb_feed_normalize($orig, self::NO_CONVERTER, TRUE);
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm.src.xxhash128", 'a deferred normalization records nothing yet');
		pfb_feed_normalize_commit($res);
		$this->assertFileExists("{$this->dir}/feed.norm.src.xxhash128");
		$next = pfb_feed_normalize($orig, self::NO_CONVERTER, TRUE);
		$this->assertFalse($next['changed']);
	}

	public function testDefaultCallKeepsRecordingImmediately(): void
	{
		$orig = $this->orig("a.example.com\n");
		pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertFileExists("{$this->dir}/feed.norm.src.xxhash128");
	}

	public function testAFeedThatNormalizesAwayRestoresItsRecordForTheNextDownload(): void
	{
		$orig = $this->orig("a.example.com\n");
		pfb_feed_normalize_commit(pfb_feed_normalize($orig, self::NO_CONVERTER, TRUE));
		$this->orig("a.example.com\r\n");
		$churn = pfb_feed_normalize($orig, self::NO_CONVERTER, TRUE);
		$this->assertFalse($churn['changed']);
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm.src.xxhash128");
		pfb_feed_normalize_commit($churn);
		$this->assertFileExists("{$this->dir}/feed.norm.src.xxhash128");
		$this->assertFalse(pfb_feed_normalize($orig, self::NO_CONVERTER, TRUE)['changed'], 'the next download of the same bytes is not parsed again');
	}

	public function testAFailedNormalizationDropsTheOlderRecord(): void
	{
		$orig = $this->orig("a.example.com\n");
		pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertFileExists("{$this->dir}/feed.norm.src.xxhash128");

		// The feed changes, and the normalization cannot land (a directory sits where .norm goes).
		$this->orig("b.example.com\n");
		unlink("{$this->dir}/feed.norm");
		mkdir("{$this->dir}/feed.norm");
		$res = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertFalse($res['normalized']);
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm.src.xxhash128", 'the record of the other version must not outlive a failed pass');
		rmdir("{$this->dir}/feed.norm");
	}

	public function testABuildThatFailedKeepsTheRetryAndForgetsTheDownloadHash(): void
	{
		$orig = $this->orig("a.example.com\n");
		foreach (['xxhash128', 'md5', 'etag', 'lastmod'] as $sfx) {
			file_put_contents("{$orig}.{$sfx}", 'x');
		}
		file_put_contents("{$this->dir}/feed.bk", 'half');
		global $pfb;
		$saved = array($pfb['log'] ?? NULL, $pfb['errlog'] ?? NULL);
		$pfb['log'] = "{$this->dir}/pfblockerng.log";
		$pfb['errlog'] = "{$this->dir}/error.log";
		try {
			pfb_dnsbl_build_failed_retry($this->dir, 'feed', $orig);
		} finally {
			[$pfb['log'], $pfb['errlog']] = $saved;
		}
		$this->assertSame(1, substr_count((string) file_get_contents("{$this->dir}/error.log"), 'could not be written whole'), 'one line in the error log');
		$this->assertFileExists("{$this->dir}/feed.update", 'the next pass must rebuild');
		foreach (['xxhash128', 'md5', 'etag', 'lastmod'] as $sfx) {
			$this->assertFileDoesNotExist("{$orig}.{$sfx}", "a download validator ({$sfx}) would read the same bytes as unchanged");
		}
		$this->assertFileExists($orig, 'the downloaded copy stays: a pass that cannot download again keeps serving from it');
		$this->assertFileDoesNotExist("{$this->dir}/feed.bk");
	}

	public function testAFailedBuildOfAnUnchangedSourceDoesNotReadAsUnchangedNextPass(): void
	{
		$orig = $this->orig("a.example.com\n");
		$first = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertTrue($first['normalized']);
		$this->assertFileExists("{$this->dir}/feed.norm.src.xxhash128", 'the record exists after a good pass');
		file_put_contents("{$this->dir}/feed.bk", 'half');
		global $pfb;
		$saved = array($pfb['log'] ?? NULL, $pfb['errlog'] ?? NULL);
		$pfb['log'] = "{$this->dir}/pfblockerng.log";
		$pfb['errlog'] = "{$this->dir}/error.log";
		try {
			pfb_dnsbl_build_failed_retry($this->dir, 'feed', $orig);
		} finally {
			[$pfb['log'], $pfb['errlog']] = $saved;
		}
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm.src.xxhash128");
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm.src.md5");
		$next = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertTrue($next['changed'], 'the unchanged source must rebuild after a failed build');
	}

	public function testAHeldFeedFailsItsBuildWithoutAskingForADownload(): void
	{
		$orig = $this->orig("a.example.com\n");
		file_put_contents("{$this->dir}/feed.bk", 'half');
		global $pfb;
		$saved = array($pfb['log'] ?? NULL, $pfb['errlog'] ?? NULL);
		$pfb['log'] = "{$this->dir}/pfblockerng.log";
		$pfb['errlog'] = "{$this->dir}/error.log";
		try {
			pfb_dnsbl_build_failed_retry($this->dir, 'feed', $orig, TRUE);
		} finally {
			[$pfb['log'], $pfb['errlog']] = $saved;
		}
		$this->assertFileDoesNotExist("{$this->dir}/feed.update", 'a Hold feed downloads once and never again: no retry marker');
		$this->assertFileDoesNotExist("{$this->dir}/feed.bk");
		$this->assertFileExists($orig);
		$this->assertStringContainsString('could not be written whole', (string) file_get_contents("{$this->dir}/error.log"), 'the failure is still logged');
	}

	public function testFeedIpsAreSavedOnlyAfterAGoodBuild(): void
	{
		$base = "{$this->dir}/feed";
		$old = static function (string $base): void {
			file_put_contents("{$base}_v4.ip", "9.9.9.9\n");
			file_put_contents("{$base}_v6.ip", "2001:db8::9\n");
		};
		$old($base);
		$this->assertFalse(pfb_dnsbl_save_feed_ips(FALSE, $base, ['1.1.1.1'], []), 'a failed build reports failure');
		$this->assertSame("9.9.9.9\n", file_get_contents("{$base}_v4.ip"), 'a failed build keeps the last good files');
		$this->assertSame("2001:db8::9\n", file_get_contents("{$base}_v6.ip"));

		$this->assertTrue(pfb_dnsbl_save_feed_ips(TRUE, $base, ['1.1.1.1', '1.1.1.1', '2.2.2.2'], ['2001:db8::1']));
		$this->assertSame("1.1.1.1\n2.2.2.2\n", file_get_contents("{$base}_v4.ip"));
		$this->assertSame("2001:db8::1\n", file_get_contents("{$base}_v6.ip"));

		$this->assertTrue(pfb_dnsbl_save_feed_ips(TRUE, $base, ['3.3.3.3'], []));
		$this->assertSame("3.3.3.3\n", file_get_contents("{$base}_v4.ip"));
		$this->assertFileDoesNotExist("{$base}_v6.ip", 'a good build without IPv6 rows removes the previous file');
		$this->assertSame([], glob("{$this->dir}/*.new") ?: [], 'no staging file is left behind');
	}

	public function testAShortIpWriteLeavesBothLastGoodFilesAlone(): void
	{
		$base = "{$this->dir}/feed";
		file_put_contents("{$base}_v4.ip", "9.9.9.9\n");
		file_put_contents("{$base}_v6.ip", "2001:db8::9\n");
		// The IPv6 file cannot be staged (a directory holds its name): the build fails and the IPv4 file,
		// which could have been staged, is not replaced either.
		mkdir("{$base}_v6.ip.new");
		$this->assertFalse(pfb_dnsbl_save_feed_ips(TRUE, $base, ['1.1.1.1'], ['2001:db8::1']));
		$this->assertSame("9.9.9.9\n", file_get_contents("{$base}_v4.ip"));
		$this->assertSame("2001:db8::9\n", file_get_contents("{$base}_v6.ip"));
		$this->assertFileDoesNotExist("{$base}_v4.ip.new", 'the staged IPv4 file is removed');
		rmdir("{$base}_v6.ip.new");
	}

	public function testAFailedRenameLeavesTheOtherFamilysFileAlone(): void
	{
		$base = "{$this->dir}/feed";
		file_put_contents("{$base}_v4.ip", "9.9.9.9\n");
		mkdir("{$base}_v6.ip");
		// No IPv4 rows and one IPv6 row whose file cannot be replaced: the old IPv4 file is not removed first.
		$this->assertFalse(pfb_dnsbl_save_feed_ips(TRUE, $base, [], ['2001:db8::1']));
		$this->assertSame("9.9.9.9\n", file_get_contents("{$base}_v4.ip"));
		$this->assertFileDoesNotExist("{$base}_v6.ip.new");
		rmdir("{$base}_v6.ip");
	}

	/** Issue #4928: both files are replaced or neither is. */
	public function testAFailedIpv6RenamePutsTheIpv4FileBack(): void
	{
		$base = "{$this->dir}/feed";
		mkdir("{$base}_v6.ip");		// a file cannot take the place of a directory
		$this->assertFalse(pfb_dnsbl_save_feed_ips(TRUE, $base, ['1.1.1.1'], ['2001:db8::1']));
		$this->assertFileDoesNotExist("{$base}_v4.ip", 'there was no IPv4 file before');

		file_put_contents("{$base}_v4.ip", "9.9.9.9\n");
		$this->assertFalse(pfb_dnsbl_save_feed_ips(TRUE, $base, ['1.1.1.1'], ['2001:db8::1']));
		$this->assertSame("9.9.9.9\n", file_get_contents("{$base}_v4.ip"), 'the previous IPv4 file is back');
		$this->assertSame(["{$base}_v4.ip", "{$base}_v6.ip"], glob("{$base}*"), 'no other file is left behind');

		rmdir("{$base}_v6.ip");
		file_put_contents("{$base}_v6.ip", "2001:db8::9\n");
		$this->assertTrue(pfb_dnsbl_save_feed_ips(TRUE, $base, ['1.1.1.1'], ['2001:db8::1']));
		$this->assertSame("1.1.1.1\n", file_get_contents("{$base}_v4.ip"));
		$this->assertSame("2001:db8::1\n", file_get_contents("{$base}_v6.ip"));
		$this->assertSame(["{$base}_v4.ip", "{$base}_v6.ip"], glob("{$base}*"), 'no other file is left behind');
	}

	public function testANoopSaveStillSucceedsWithNothingToWrite(): void
	{
		$base = "{$this->dir}/feed";
		$this->assertTrue(pfb_dnsbl_save_feed_ips(TRUE, $base, [], []));
		$this->assertFileDoesNotExist("{$base}_v4.ip");
	}

	public function testACommitWithoutANormalizedFileRecordsNothing(): void
	{
		$orig = $this->orig("a.example.com\n");
		$res = pfb_feed_normalize($orig, self::NO_CONVERTER, TRUE);
		$res['normalized'] = FALSE;
		pfb_feed_normalize_commit($res);
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm.src.xxhash128");
	}

	private function apply(): string
	{
		return (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
	}

	public function testTheDnsblLoopDefersTheRecordAndCommitsOnlyTwice(): void
	{
		$code = $this->apply();
		$this->assertSame(1, preg_match(
			'/\$pfb_norm\s*=\s*pfb_feed_normalize\(\s*"\{\$file_dwn\}\.orig",\s*NULL,\s*TRUE\s*\);\s*'
			. 'if\s*\(\s*pfb_dnsbl_norm_reuse_skip\(/',
			$code
		), 'the DNSBL loop must defer the digest record');
		$this->assertSame(4, substr_count($code, 'pfb_feed_normalize_commit($pfb_norm);'), 'the skip path and the staging path of the DNSBL loop and of the IP loop, nothing else');
		$parse = strpos($code, '$pfb_parse_ok = FALSE;');
		$this->assertNotFalse($parse);
		$first = strpos($code, 'pfb_feed_normalize_commit($pfb_norm);');
		$this->assertLessThan($parse, $first, 'the first commit is the skip path, before the parse starts');
		$second = strpos($code, 'pfb_feed_normalize_commit($pfb_norm);', $first + 1);
		$this->assertGreaterThan(strpos($code, '@rename("{$pfbfolder}/{$header}.bk"'), $second, 'the digest is recorded after the parsed list is staged');
	}

	public function testAShortRowWriteIsSeenByTheWriteCheck(): void
	{
		if (!is_writable('/dev/full')) {
			$this->markTestSkipped('/dev/full is not available');
		}
		$full = fopen('/dev/full', 'w');
		$row = "a.example.com\n";
		$this->assertFalse(pfb_dnsbl_concat_write_ok(@fwrite($full, $row), $row));
		fclose($full);
		$ok = fopen("{$this->dir}/ok.bk", 'w');
		$this->assertTrue(pfb_dnsbl_concat_write_ok(@fwrite($ok, $row), $row));
		fclose($ok);
	}

	public function testTheRecordNeedsBothFilesOpenedAndEveryRowWritten(): void
	{
		$code = $this->apply();
		$this->assertSame(1, preg_match('/\$pfb_parse_ok\s*=\s*FALSE;[^\n]*\n\s*if\s*\(\(\$fhandle\s*=\s*@fopen\(\$pfb_parse_path[^\n]*\n\s*if\s*\(\(\$dhandle\s*=\s*@fopen\([^\n]*\n\s*\$pfb_parse_ok\s*=\s*TRUE;/', $code));
		$this->assertSame(3, preg_match_all('/if\s*\(!pfb_dnsbl_concat_write_ok\(@fwrite\(\$dhandle,\s*\$domain_data\),\s*\$domain_data\)\)\s*\{\s*\$pfb_parse_ok\s*=\s*FALSE;\s*break;\s*\}/', $code), 'each of the three row writes is checked, and a failed one ends the read');
		$this->assertStringNotContainsString('pfb_watch_write_failures', $code);
		$this->assertSame(1, preg_match('/\$pfb_parse_ok\s*=\s*pfb_dnsbl_save_feed_ip(?:s|_files)\(\$pfb_parse_ok,/', $code), 'the IP files follow the build result');
	}

	public function testAFailedBuildServesTheLastGoodListAndSkipsTheRest(): void
	{
		$code = $this->apply();
		$this->assertSame(1, preg_match(
			'/else\s*\{[^{}]*pfb_dnsbl_build_failed_retry\([^;]*;\s*if\s*\(\$staging_current_generation\s*&&\s*is_file\([^\n]*\.txt"\)\)\s*\{\s*\$pfb_serve_last_good\(\);\s*\}\s*continue;\s*\}/',
			$code
		), 'a failed build keeps the current-generation list in the manifest and ends the row');
		$this->assertSame(3, preg_match_all('/pfb_dnsbl_build_failed_retry\([^;]*\$row\[.state.\]\s*==\s*.Hold.\);/', $code), 'a Hold row never asks for a download, in the DNSBL loop (two) or in the IP loop');
		$post = strpos($code, 'if ($pfb_row_script_post && is_file(');
		$failed = strpos($code, 'pfb_dnsbl_build_failed_retry(');
		$this->assertNotFalse($post);
		$this->assertLessThan($post, $failed, 'the post-script runs only for a build that is known good');
		$this->assertSame(1, preg_match(
			'/if\s*\(file_exists\("\{\$pfbfolder\}\/\{\$header\}\.bk"\)\s*&&\s*!@rename\([^)]*\)\)\s*\{\s*pfb_dnsbl_build_failed_retry\([^;]*;\s*if\s*\(\$staging_current_generation\s*&&\s*is_file\([^)]*\)\)\s*\{\s*\$pfb_serve_last_good\(\);\s*\}\s*continue;\s*\}/',
			$code
		), 'a rename that fails is a failed build that serves the last good list and ends the row');
		$rename = strpos($code, '!@rename("{$pfbfolder}/{$header}.bk"');
		$publish = strpos($code, '// Save DNSBL feed info for next steps');
		$this->assertNotFalse($rename);
		$this->assertLessThan($publish, $rename, 'nothing of the feed is published before its list is in place');
		$commit = strpos($code, "pfb_feed_normalize_commit(\$pfb_norm);\n\n\t\t\t\t\t\t\t\t// issue #1162");
		$this->assertGreaterThan($rename, $commit, 'the digest is recorded after the rename');
		$inc = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$this->assertSame(1, preg_match('/function pfb_dnsbl_save_feed_ips\(.*?pfb_dnsbl_concat_write_ok\(@file_put_contents\(/s', $inc), 'a short IP write is told by its byte count');
	}
}
