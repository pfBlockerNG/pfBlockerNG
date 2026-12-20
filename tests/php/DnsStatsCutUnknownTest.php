<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * A DNS Reply / DNSBL Stats table lists empty values under the Unknown label, added to any value logged as that label.
 * A table cut to its 10002 kept values must rank and count that merged row as the whole table would: an empty value
 * and an "Unknown" value seen once each are one row counted twice, listed after the other values counted twice, and
 * one distinct value of the table.
 */
final class DnsStatsCutUnknownTest extends TestCase
{
	private const CEILING = 10002;

	// Scenario: one empty name, one name logged as "Unknown", three names logged twice and 20000 names logged once.
	// Given the reply domain table, when it is counted, it leads with the three names, then Unknown counted twice, then
	// the highest of the names logged once; it keeps the ceiling's worth of rows and reports 20004 distinct values.
	public function testEmptyAndUnknownValuesAreRankedAndCountedAsOneRowBeforeTheCut(): void
	{
		$rows = ['', 'Unknown', 'a.test', 'b.test', 'c.test', 'a.test', 'b.test', 'c.test'];
		for ($i = 0; $i < 20000; $i++) {
			$rows[] = sprintf('n%05d.test', $i);
		}

		$result = $this->aggregate($rows);

		$domains = $result['stats']['replydomain'];
		$this->assertSame(['c.test' => 2, 'b.test' => 2, 'a.test' => 2, 'Unknown' => 2, 'n19999.test' => 1],
			array_slice($domains, 0, 5, TRUE));
		$this->assertCount(self::CEILING, $domains);
		$this->assertSame(['replydomain' => 20004], $result['distinct'] ?? NULL);
	}

	/**
	 * @param list<string> $domains
	 * @return array<string,mixed>
	 */
	private function aggregate(array $domains): array
	{
		$path = tempnam(sys_get_temp_dir(), 'cut-unknown-');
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
