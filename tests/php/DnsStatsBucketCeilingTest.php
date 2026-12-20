<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * DNS Reply / DNSBL Stats keep at most 10002 values per table: the largest "Max table entries" choice (10,000) shows
 * 10,001 rows and needs one more to show that the table was cut. Every row is still counted, and the kept values are
 * the ones the table would list first.
 */
final class DnsStatsBucketCeilingTest extends TestCase
{
	private const CEILING = 10002;

	// Scenario: more distinct names than the ceiling. Given every name once and a later name three times, the domain
	// table keeps the ceiling's worth of values led by the frequent late name, drops the values that sort last, and the
	// total and the derived TLD table still count every row.
	public function testATableOverTheCeilingKeepsItsLeadingValuesAndEveryRowIsCounted(): void
	{
		$rows = [];
		for ($i = 0; $i <= self::CEILING; $i++) {
			$rows[] = $this->row('2031-02-15 09:00:00', sprintf('n%05d.test', $i));
		}
		for ($i = 0; $i < 3; $i++) {
			$rows[] = $this->row('2031-02-15 09:00:00', 'zz-late.test');
		}

		$result = $this->aggregate($rows, ['replydomain' => 7, 'replytld' => 7, 'replytld2' => 7]);

		$domains = $result['stats']['replydomain'];
		$this->assertCount(self::CEILING, $domains);
		$this->assertSame(['zz-late.test' => 3, sprintf('n%05d.test', self::CEILING) => 1],
			array_slice($domains, 0, 2, TRUE));
		$this->assertSame('n00002.test', array_key_last($domains));
		$this->assertArrayNotHasKey('n00001.test', $domains);
		$this->assertArrayNotHasKey('n00000.test', $domains);
		$this->assertCount(self::CEILING, $result['stats']['replytld2']);
		$this->assertSame(['test' => self::CEILING + 4], $result['stats']['replytld']);
		$this->assertSame(self::CEILING + 4, $result['count']);
	}

	// Scenario: a table exactly at the ceiling is returned whole, in the order the page lists it.
	public function testATableAtTheCeilingIsReturnedWhole(): void
	{
		$rows = [];
		$expected = [];
		for ($i = 0; $i < self::CEILING; $i++) {
			$name = sprintf('n%05d.test', $i);
			$rows[] = $this->row('2031-02-15 09:00:00', $name);
			$rows[] = $this->row('2031-02-15 09:00:00', $name);
			$expected[$name] = 2;
		}
		$rows[] = $this->row('2031-02-15 09:00:00', 'n00007.test');
		$expected = ['n00007.test' => 3] + array_reverse($expected, TRUE);

		$this->assertSame($expected, $this->aggregate($rows, ['replydomain' => 7])['stats']['replydomain']);
	}

	/** @return list<string> */
	private function row(string $date, string $domain): array
	{
		return ['DNS-reply', $date, 'NXDOMAIN', 'A', 'A', '0', $domain, '192.0.2.10', '198.51.100.1', 'US'];
	}

	/**
	 * @param list<list<string>> $rows
	 * @param array<string,int> $map
	 * @return array{stats: array<string,array<int|string,int>>, count: int, chart: array<string,int>}
	 */
	private function aggregate(array $rows, array $map): array
	{
		$path = tempnam(sys_get_temp_dir(), 'ceiling-');
		try {
			$stream = fopen($path, 'w');
			foreach ($rows as $row) {
				fputcsv($stream, $row, ',', '"', '');
			}
			fclose($stream);
			return pfb_dns_stats($path, $map, 'Unknown');
		} finally {
			unlink($path);
		}
	}
}
