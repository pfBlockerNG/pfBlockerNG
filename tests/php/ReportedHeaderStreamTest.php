<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5697 -- the feed lookup for a logged address reads the prefix grep a line at a time.
 *
 * find_reported_header() and pfb_find_reported_headers() fall back to a grep for every row that
 * starts with the address's first octet (IPv6: first group), plus every wider network. That
 * output is read a line at a time and only each address's answer is kept, so a list with many
 * rows under one /8 does not have to fit in memory; the answer is the one the lookup gave before.
 */
#[CoversFunction('find_reported_header')]
#[CoversFunction('pfb_find_reported_headers')]
final class ReportedHeaderStreamTest extends TestCase
{
	private string $dir = '';

	/** @var mixed */
	private $savedPfb;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_rh_stream_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($this->dir));
		$GLOBALS['pfb'] = ['grep' => '/usr/bin/grep'];
	}

	protected function tearDown(): void
	{
		foreach (glob($this->dir . '/*') ?: [] as $f) {
			@unlink($f);
		}
		@rmdir($this->dir);
		if ($this->savedPfb === NULL) {
			unset($GLOBALS['pfb']);
		} else {
			$GLOBALS['pfb'] = $this->savedPfb;
		}
	}

	/** Peak memory the call adds, in bytes. */
	private function peakGrowth(callable $fn): int
	{
		gc_collect_cycles();
		memory_reset_peak_usage();
		$base = memory_get_usage();
		$fn();
		return memory_get_peak_usage() - $base;
	}

	/**
	 * Write pfB_Big.txt: 300,000 single addresses under 10/8 (none is the looked-up one),
	 * then $tail; and pfB_Other.txt with one unrelated row.
	 */
	private function bigList(string $tail): void
	{
		$fh = fopen("{$this->dir}/pfB_Big.txt", 'w');
		for ($i = 0; $i < 300000; $i++) {
			fwrite($fh, sprintf("10.%d.%d.%d\n", ($i >> 16) & 255, ($i >> 8) & 255, $i & 255));
		}
		fwrite($fh, $tail);
		fclose($fh);
		file_put_contents("{$this->dir}/pfB_Other.txt", "192.0.2.0/24\n");
	}

	/**
	 * Scenario: a list holds 300,000 rows under 10/8 and, last, the /24 that holds the address.
	 * Then the lookup names that list and row, and adds less than 4 MB of memory (holding the
	 * grep output adds about 30 MB).
	 */
	public function testALargeListUnderOneOctetIsLookedUpInBoundedMemory(): void
	{
		$this->bigList("10.250.1.0/24\n");

		$rx = NULL;
		$growth = $this->peakGrowth(function () use (&$rx): void {
			$rx = find_reported_header('10.250.1.9', "{$this->dir}/*");
		});

		$this->assertSame(['pfB_Big', '10.250.1.0/24'], $rx);
		$this->assertLessThan(4 * 1048576, $growth, 'the lookup added ' . round($growth / 1048576, 1) . ' MB');
	}

	/**
	 * Scenario: the batched lookup resolves two addresses in 10/8 against the same list.
	 * Then each gets its row, and the lookup adds less than 4 MB of memory.
	 */
	public function testTheBatchedLookupOfALargeListIsBounded(): void
	{
		$this->bigList("10.250.1.0/24\n10.0.0.0/8\n");

		$out = NULL;
		$growth = $this->peakGrowth(function () use (&$out): void {
			$out = pfb_find_reported_headers(['10.250.1.9', '10.7.7.7'], "{$this->dir}/*");
		});

		$this->assertSame(['pfB_Big', '10.250.1.0/24'], $out['10.250.1.9']);
		$this->assertSame(['pfB_Big', '10.0.0.0/8'], $out['10.7.7.7']);
		$this->assertLessThan(4 * 1048576, $growth, 'the lookup added ' . round($growth / 1048576, 1) . ' MB');
	}

	/**
	 * Scenario: a row under the address's first octet contains it, and a wider network that
	 * also contains it is listed before it.
	 * Then the row under the first octet wins, as before.
	 */
	public function testARowUnderTheFirstOctetStillWinsOverAnEarlierWiderNetwork(): void
	{
		file_put_contents("{$this->dir}/pfB_A_Wide.txt", "8.0.0.0/7\n");
		file_put_contents("{$this->dir}/pfB_B_Near.txt", "9.1.0.0/16\n9.1.2.0/24\n");

		$this->assertSame(['pfB_B_Near', '9.1.0.0/16'], find_reported_header('9.1.2.3', "{$this->dir}/*"));
		$this->assertSame(['pfB_B_Near', '9.1.0.0/16'], pfb_find_reported_headers(['9.1.2.3'], "{$this->dir}/*")['9.1.2.3']);
	}

	/**
	 * Scenario: only a wider network contains the address.
	 * Then the first such network in grep order is named, as before.
	 */
	public function testOnlyAWiderNetworkContainsTheAddress(): void
	{
		file_put_contents("{$this->dir}/pfB_A.txt", "9.9.9.0/24\n8.0.0.0/7\n0.0.0.0/1\n");

		$this->assertSame(['pfB_A', '8.0.0.0/7'], find_reported_header('9.1.2.3', "{$this->dir}/*"));
		$this->assertSame(['pfB_A', '8.0.0.0/7'], pfb_find_reported_headers(['9.1.2.3'], "{$this->dir}/*")['9.1.2.3']);
	}

	/**
	 * Scenario: a list has one 2 MB line starting with the address's first octet and ending in
	 * text that reads like a list row holding the address, then the row that holds the address.
	 * Then the whole long line is skipped, the row is found, and the lookup adds less than 1 MB.
	 */
	public function testAVeryLongLineIsSkippedInBoundedMemory(): void
	{
		file_put_contents("{$this->dir}/pfB_Long.txt", '10.' . str_repeat('1', 2 * 1048576) . " x.txt:10.0.0.0/8\n10.250.1.0/24\n");

		$rx = NULL;
		$growth = $this->peakGrowth(function () use (&$rx): void {
			$rx = find_reported_header('10.250.1.9', "{$this->dir}/*");
		});

		$this->assertSame(['pfB_Long', '10.250.1.0/24'], $rx);
		$this->assertLessThan(1048576, $growth, 'the lookup added ' . round($growth / 1048576, 1) . ' MB');
	}

	/**
	 * Scenario: the row that holds the address ends in a form feed.
	 * Then it is found: trailing white space is taken off as exec() did, form feed included.
	 */
	public function testARowEndingInAFormFeedIsFound(): void
	{
		file_put_contents("{$this->dir}/pfB_Ff.txt", "10.250.1.0/24\f\n");

		$this->assertSame(['pfB_Ff', '10.250.1.0/24'], find_reported_header('10.250.1.9', "{$this->dir}/*"));
		$this->assertSame(['pfB_Ff', '10.250.1.0/24'], pfb_find_reported_headers(['10.250.1.9'], "{$this->dir}/*")['10.250.1.9']);
	}

	/**
	 * Scenario: an IPv6 list holds 200,000 rows under 2001::/16 and, last, the /48 that holds
	 * the address.
	 * Then the lookup names that row and adds less than 4 MB of memory.
	 */
	public function testALargeIpv6ListUnderOneGroupIsLookedUpInBoundedMemory(): void
	{
		$fh = fopen("{$this->dir}/pfB_Big6.txt", 'w');
		for ($i = 0; $i < 200000; $i++) {
			fwrite($fh, sprintf("2001:db8:%x:%x::1\n", $i >> 16, $i & 65535));
		}
		fwrite($fh, "2001:db9:1::/48\n");
		fclose($fh);

		$rx = NULL;
		$growth = $this->peakGrowth(function () use (&$rx): void {
			$rx = find_reported_header('2001:db9:1::5', "{$this->dir}/*");
		});

		$this->assertSame(['pfB_Big6', '2001:db9:1::/48'], $rx);
		$this->assertLessThan(4 * 1048576, $growth, 'the lookup added ' . round($growth / 1048576, 1) . ' MB');
	}

	/**
	 * Scenario: the prefix grep's first row holds the address, and more rows follow than a pipe holds.
	 * Then PHP stops reading there and closes the pipe. This grep stand-in ends on the failed
	 * write, before it writes all of its rows; GNU grep does the same, while FreeBSD's grep may
	 * read on to the end, and the close waits for it.
	 */
	public function testTheLookupStopsReadingOnceTheAddressIsFound(): void
	{
		$done = "{$this->dir}/done";
		$grep = "{$this->dir}/grep";
		file_put_contents($grep, "#!/bin/sh\n"
		    . "[ \"\$2\" = '-e' ] || exit 1\n"
		    . "echo '{$this->dir}/pfB_A.txt:10.0.0.0/8'\n"
		    . "i=0; while [ \$i -lt 200000 ]; do echo '{$this->dir}/pfB_A.txt:10.1.1.1' || exit 0; i=\$((i + 1)); done\n"
		    . "touch '{$done}'\n");
		$this->assertTrue(chmod($grep, 0755));
		$GLOBALS['pfb']['grep'] = $grep;

		$this->assertSame(['pfB_A', '10.0.0.0/8'], find_reported_header('10.7.7.7', "{$this->dir}/*.txt"));
		$this->assertFileDoesNotExist($done, 'the grep wrote all of its rows');
	}
}
