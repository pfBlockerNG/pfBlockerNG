<?php

declare(strict_types=1);

require_once __DIR__ . '/FilterlogDaemonTrait.php';

use PHPUnit\Framework\TestCase;

/**
 * Issue #5623 -- the filter log daemon stores a looked-up answer in its caches (ipcache, asncache) already escaped for
 * the log. A row answered from a cache shows the same text as the row whose lookup filled it, not that text escaped a
 * second time.
 */
final class FilterlogCacheEscapeTest extends TestCase
{
	use FilterlogDaemonTrait;

	private const HOST = '198.51.100.10';

	/** @return list<array<string, string>> two packets of one host on one block rule */
	private function twoPackets(): array
	{
		$packet = ['tracker' => '5623001', 'src' => self::HOST, 'dport' => '80', 'ipver' => '4', 'stamp' => 'Dec 15 12:00:00'];
		return [$this->filterlogLine($packet, 'block'), $this->filterlogLine(['dport' => '81'] + $packet, 'block')];
	}

	/**
	 * Scenario: a feed list named Abuse&Co_v4 holds the host, and two packets of it are logged.
	 * Then both rows name the feed Abuse&amp;Co_v4: the second, answered from the lookup cache, is not escaped again.
	 */
	public function testARowFromTheLookupCacheNamesTheFeedAsTheFirstRowDoes(): void
	{
		$run = $this->runFilterlogLines(
			[['tracker' => '5623001', 'action' => 'block', 'alias' => 'pfB_Abuse_v4']],
			$this->twoPackets(),
			['deny/Abuse&Co_v4.txt' => self::HOST . "\n"]
		);
		$rows = $this->parseIpLog($run['logs']['block']);

		$this->assertSame(['Abuse&amp;Co_v4', 'Abuse&amp;Co_v4'], array_column($rows, 'feed'), $run['logs']['block'] . $run['stderr']);
	}

	/**
	 * Scenario: the ASN lookup names an AS whose name holds &, and two packets of the host are logged.
	 * Then both rows show the same ASN text: the second, answered from the ASN cache, is not escaped again.
	 */
	public function testARowFromTheAsnCacheShowsTheAsnAsTheFirstRowDoes(): void
	{
		$run = $this->runFilterlogLines(
			[['tracker' => '5623001', 'action' => 'block', 'alias' => 'pfB_Abuse_v4']],
			$this->twoPackets(),
			['deny/Abuse_v4.txt' => self::HOST . "\n", 'asn.sh' => "#!/bin/sh\nprintf '%s' ' ASN: 64500 | domain: ab.example | name: A&B Net|'\n"],
			[],
			static function (string $root): void {
				chmod("{$root}/asn.sh", 0755);
			},
			NULL,
			['asn_reporting' => '24hour', 'script' => '{root}/asn.sh']
		);
		$lines = array_values(array_filter(explode("\n", $run['logs']['block'])));

		$this->assertCount(2, $lines, $run['logs']['block'] . $run['stderr']);
		$name = static fn (string $line): string => (string) (str_getcsv($line, ',', '"', '')[21] ?? '');
		$this->assertSame(['A&amp;B Net', 'A&amp;B Net'], [$name($lines[0]), $name($lines[1])], "rows:\n{$lines[0]}\n{$lines[1]}");
	}

	/**
	 * Scenario: a feed list named A<b"c_v4 holds the host, and two packets of it are logged.
	 * Then both rows name the feed A&lt;b&quot;c_v4, escaped exactly once.
	 */
	public function testAFeedNameWithMarkupIsEscapedOnceInBothRows(): void
	{
		$run = $this->runFilterlogLines(
			[['tracker' => '5623001', 'action' => 'block', 'alias' => 'pfB_Abuse_v4']],
			$this->twoPackets(),
			['deny/A<b"c_v4.txt' => self::HOST . "\n"]
		);
		$rows = $this->parseIpLog($run['logs']['block']);

		$this->assertSame(['A&lt;b&quot;c_v4', 'A&lt;b&quot;c_v4'], array_column($rows, 'feed'), $run['logs']['block'] . $run['stderr']);
	}

	/**
	 * Scenario: the ASN lookup names an AS whose name holds < and ", and two packets of the host are logged.
	 * Then both rows show the AS name escaped exactly once.
	 */
	public function testAnAsNameWithMarkupIsEscapedOnceInBothRows(): void
	{
		$run = $this->runFilterlogLines(
			[['tracker' => '5623001', 'action' => 'block', 'alias' => 'pfB_Abuse_v4']],
			$this->twoPackets(),
			['deny/Abuse_v4.txt' => self::HOST . "\n", 'asn.sh' => "#!/bin/sh\nprintf '%s' ' ASN: 64500 | domain: ab.example | name: A<B \"Net\"|'\n"],
			[],
			static function (string $root): void {
				chmod("{$root}/asn.sh", 0755);
			},
			NULL,
			['asn_reporting' => '24hour', 'script' => '{root}/asn.sh']
		);
		$lines = array_values(array_filter(explode("\n", $run['logs']['block'])));

		$this->assertCount(2, $lines, $run['logs']['block'] . $run['stderr']);
		$name = static fn (string $line): string => (string) (str_getcsv($line, ',', '"', '')[21] ?? '');
		$this->assertSame(['A&lt;B &quot;Net&quot;', 'A&lt;B &quot;Net&quot;'], [$name($lines[0]), $name($lines[1])], "rows:\n{$lines[0]}\n{$lines[1]}");
	}

	/**
	 * The cached rows are used as stored, so no row written by an earlier package version may survive an install or
	 * upgrade: the installer's cleanup block, run with its paths in a temp folder, removes both cache databases.
	 */
	public function testTheInstallerRemovesBothCacheDatabases(): void
	{
		$dir = sys_get_temp_dir() . '/pfb_cache_install_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($dir, 0700));
		file_put_contents("{$dir}/asn.sqlite", 'old');
		file_put_contents("{$dir}/ip.sqlite", 'old');

		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$start = strpos($source, '// Remove cache databases');
		$this->assertNotFalse($start, 'the installer has no cache cleanup block');
		$end = strpos($source, 'rmdir_recursive(', $start);
		$this->assertNotFalse($end);
		$script = '<?php function unlink_if_exists($file) { if (file_exists($file)) { unlink($file); } }'
			. ' $pfb = ' . var_export([
				'asn_cache' => "{$dir}/asn.sqlite", 'ip_cache' => "{$dir}/ip.sqlite", 'dnsbl_cache' => "{$dir}/dnsbl.sqlite",
			], TRUE) . '; ' . substr($source, $start, $end - $start);

		try {
			$process = proc_open([PHP_BINARY], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
			$this->assertIsResource($process);
			fwrite($pipes[0], $script);
			fclose($pipes[0]);
			$output = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
			fclose($pipes[1]);
			fclose($pipes[2]);
			$this->assertSame(0, proc_close($process), $output);
			$this->assertFileDoesNotExist("{$dir}/asn.sqlite", 'the ASN cache database was kept');
			$this->assertFileDoesNotExist("{$dir}/ip.sqlite", 'the IP cache database was kept');
		} finally {
			foreach (glob("{$dir}/*") ?: [] as $f) {
				@unlink($f);
			}
			@rmdir($dir);
		}
	}
}
