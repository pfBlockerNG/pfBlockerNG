<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * DNSBL no longer copies a feed that yields no domains into /tmp; an upgrade
 * removes the copies earlier versions left there, and nothing else.
 */
final class DnsblDebugCopySweepTest extends TestCase
{
	public function testUpgradeRemovesLeftoverDnsblDebugCopiesOnly(): void
	{
		$dir = sys_get_temp_dir() . '/pfb-dnsbl-debug-sweep-' . bin2hex(random_bytes(8));
		mkdir($dir, 0700);
		$leftover = $dir . '/Error_Feed_2026-11-01.orig';
		$unrelated = $dir . '/Error_notes.txt';
		file_put_contents($leftover, "feed body\n");
		file_put_contents($unrelated, "keep\n");
		$source = file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$start = strpos($source, '// Former DNSBL debug copies');
		$this->assertIsInt($start, 'install no longer sweeps DNSBL debug copies');
		$end = strpos($source, 'update_status(', $start);
		// Run the real install line with /tmp rebased to an isolated directory.
		$cleanup = str_replace('/tmp/', $dir . '/', substr($source, $start, $end - $start));
		// unlink_if_exists() as pfSense defines it: the argument is a glob pattern.
		$script = '<?php function unlink_if_exists($fn) { $m = glob($fn); if (is_array($m) && $m !== []) { array_map("unlink", $m); } else { @unlink($fn); } } ' . $cleanup;
		try {
			$process = proc_open([PHP_BINARY], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
			$this->assertIsResource($process);
			fwrite($pipes[0], $script);
			fclose($pipes[0]);
			$output = stream_get_contents($pipes[1]);
			$error = stream_get_contents($pipes[2]);
			fclose($pipes[1]);
			fclose($pipes[2]);
			$this->assertSame(0, proc_close($process), $output . $error);
			$this->assertFileDoesNotExist($leftover, 'upgrade left an old DNSBL debug copy in /tmp');
			$this->assertFileExists($unrelated, 'upgrade removed a /tmp file that is not a DNSBL debug copy');
		} finally {
			foreach ([$leftover, $unrelated] as $file) {
				if (file_exists($file)) {
					unlink($file);
				}
			}
			rmdir($dir);
		}
	}
}
