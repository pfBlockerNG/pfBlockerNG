<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * DNS Reply / DNSBL Stats keep their counts in less memory than tables keyed by the logged strings take: a log of
 * distinct names must load wherever it loaded before, with room to spare. The count runs in a child process under a
 * fixed memory_limit. On PHP 8.5 the 200000-name log below peaks near 51 MB as counted now, near 65 MB counted in
 * string-keyed tables, and higher still when every value is kept twice (once as a string, once under its digest), so
 * 58M passes the first and stops the other two.
 */
final class DnsStatsCountMemoryTest extends TestCase
{
	private const NAMES = 200000;

	// Scenario: 200000 distinct names under 1000 second-level domains. Given the domain, TLD2, TLD3 and domain/source
	// tables, when they are counted under a 58M memory_limit, the count finishes and reports every row.
	public function testALogOfDistinctNamesIsCountedInLessMemoryThanAStringKeyedCountNeeds(): void
	{
		$dir = sys_get_temp_dir() . '/dns-count-memory-' . bin2hex(random_bytes(8));
		mkdir($dir, 0700);
		$fixture = $dir . '/events.csv';
		$worker = $dir . '/worker.php';
		try {
			$stream = fopen($fixture, 'xb');
			try {
				for ($i = 0; $i < self::NAMES; $i++) {
					fwrite($stream, sprintf("DNS-reply,2031-02-15 09:00:00,NXDOMAIN,A,A,0,n%07d.d%03d.test,192.0.2.%d,198.51.100.1,US\n",
						$i, $i % 1000, $i % 250));
				}
			} finally {
				fclose($stream);
			}
			$reflection = new ReflectionFunction('pfb_dns_stats');
			$source = file((string) $reflection->getFileName());
			$body = implode('', array_slice($source, $reflection->getStartLine() - 1,
				$reflection->getEndLine() - $reflection->getStartLine() + 1));
			file_put_contents($worker, "<?php\n" . $body . <<<'PHP'

$result = pfb_dns_stats($argv[1], ['replydomain' => 7, 'replytld2' => 7, 'replytld3' => 7, 'replysrcipd' => 7], 'Unknown');
echo json_encode(['count' => $result['count'], 'tld2' => count($result['stats']['replytld2'])], JSON_THROW_ON_ERROR);
PHP
			);
			$process = proc_open([PHP_BINARY, '-d', 'memory_limit=58M', '-d', 'display_errors=stderr', $worker, $fixture],
				[0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
			$this->assertIsResource($process, 'could not start the memory-limited statistics worker');
			fclose($pipes[0]);
			$stdout = stream_get_contents($pipes[1]);
			$stderr = stream_get_contents($pipes[2]);
			fclose($pipes[1]);
			fclose($pipes[2]);
			$status = proc_close($process);
			$this->assertSame(0, $status, "worker stdout: {$stdout}\nworker stderr: {$stderr}");
			$this->assertSame('', $stderr);
			$this->assertSame(['count' => self::NAMES, 'tld2' => 1000], json_decode($stdout, TRUE, 512, JSON_THROW_ON_ERROR));
		} finally {
			foreach ([$worker, $fixture] as $file) {
				if (is_file($file)) {
					unlink($file);
				}
			}
			rmdir($dir);
		}
	}
}
