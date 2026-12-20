<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * A DNS Reply / DNSBL Stats table lists empty values under the Unknown label, added to any value logged as that label.
 * Whether a table is cut must be decided on the merged values: a table of 10003 logged values, two of them the empty
 * value and "Unknown", lists 10002 rows and is not cut.
 */
final class DnsStatsCutUnknownBoundaryTest extends TestCase
{
	private const CEILING = 10002;

	// Scenario: 10001 names, one empty name and one name logged as "Unknown", each once. Given the reply domain table,
	// when it is counted, it is returned whole: every name, Unknown counted twice, and no distinct count.
	public function testATableThatFitsOnceEmptyAndUnknownAreMergedIsNotCut(): void
	{
		$rows = ['', 'Unknown'];
		for ($i = 0; $i < self::CEILING - 1; $i++) {
			$rows[] = sprintf('n%05d.test', $i);
		}

		$result = $this->aggregate($rows);

		$domains = $result['stats']['replydomain'];
		$this->assertCount(self::CEILING, $domains);
		$this->assertSame(2, $domains['Unknown'] ?? NULL);
		$this->assertArrayHasKey('n00000.test', $domains);
		$this->assertArrayNotHasKey('distinct', $result);
	}

	// Scenario: the empty name five times, "Unknown" once, 0.test once and 10000 other names once. Given the reply
	// domain table, when it is counted, 0.test (the value a cut would drop first) is still listed and Unknown counts 6.
	public function testAFrequentEmptyValueDoesNotPushANameOutOfATableThatFits(): void
	{
		$rows = ['', '', '', '', '', 'Unknown', '0.test'];
		for ($i = 0; $i < self::CEILING - 2; $i++) {
			$rows[] = sprintf('n%05d.test', $i);
		}

		$result = $this->aggregate($rows);

		$domains = $result['stats']['replydomain'];
		$this->assertCount(self::CEILING, $domains);
		$this->assertSame(1, $domains['0.test'] ?? NULL);
		$this->assertSame(6, $domains['Unknown'] ?? NULL);
		$this->assertArrayNotHasKey('distinct', $result);
	}

	/**
	 * @param list<string> $domains
	 * @return array<string,mixed>
	 */
	private function aggregate(array $domains): array
	{
		$path = tempnam(sys_get_temp_dir(), 'cut-unknown-boundary-');
		try {
			$stream = fopen($path, 'w');
			foreach ($domains as $domain) {
				fwrite($stream, "DNS-reply,2031-02-15 09:00:00,NXDOMAIN,A,A,0,{$domain},192.0.2.10,198.51.100.1,US\n");
			}
			fclose($stream);
			return pfb_dns_stats($path, ['replydomain' => 7], 'Unknown');
		} finally {
			unlink($path);
		}
	}
}
