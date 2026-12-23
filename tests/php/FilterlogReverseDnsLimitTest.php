<?php

declare(strict_types=1);

require_once __DIR__ . '/FilterlogDaemonTrait.php';

use PHPUnit\Framework\TestCase;

/**
 * issue #5743: slow reverse DNS lookups do not hold up the filter-log daemon.
 *
 * The real daemon runs with a scripted resolver and clock. A lookup is asked to wait 3 s per DNS server with one try, and
 * lookups may use 6 s in any 30 s. Past that a new address is logged at once with the host name Unknown.
 */
final class FilterlogReverseDnsLimitTest extends TestCase
{
	use FilterlogDaemonTrait;

	private const TRACKER = '5544001';

	/** Each lookup asks the resolver for 3 s per DNS server and one try. */
	public function testALookupAsksForThreeSecondsAndOneTry(): void
	{
		$run = $this->runLookups(['203.0.113.1' => ['a.example', 0]], ['203.0.113.1']);

		$this->assertSame(['203.0.113.1 timeout:3 attempts:1'], $run['asked']);
	}

	/** A DNS server that answers in 50 ms: every address is looked up and has its name; one without a name is Unknown. */
	public function testAFastDnsServerNamesEveryAddress(): void
	{
		$script = $expected = [];
		for ($i = 1; $i <= 50; $i++) {
			$script["203.0.113.{$i}"] = ["host{$i}.example", 50];
			$expected["203.0.113.{$i}"] = "host{$i}.example";
		}
		$script['203.0.113.51'] = ['203.0.113.51', 50];
		$expected['203.0.113.51'] = 'Unknown';

		$run = $this->runLookups($script, array_keys($script), tick: 1);

		$this->assertSame($expected, $run['names']);
	}

	/**
	 * Scenario: the DNS server does not answer for a while, then answers.
	 * Given two lookups of 3 s (2 s of waiting and 1 s at the clock) that end at 3 s and 7 s,
	 * When more new addresses follow, one each second from 8 s on,
	 * Then they are logged as Unknown without a lookup until the first of the two is 30 s old, at 33 s;
	 * that lookup and the next one are answered.
	 */
	public function testPastTheLimitAddressesAreLoggedWithoutALookupUntilTheSlowLookupsAreThirtySecondsOld(): void
	{
		$script = [];
		$ips = [];
		for ($i = 1; $i <= 40; $i++) {
			$ip = "203.0.113.{$i}";
			$ips[] = $ip;
			$script[$ip] = $i <= 2 ? [$ip, 2000] : ["host{$i}.example", 0];
		}

		$run = $this->runLookups($script, $ips);

		$asked = array_map(static fn (string $row): string => explode(' ', $row)[0], $run['asked']);
		$this->assertSame(['203.0.113.1', '203.0.113.2'], array_slice($asked, 0, 2), 'the slow lookups are made');
		$this->assertSame('203.0.113.28', $asked[2] ?? '(none)', 'the next lookup is at 33 s: ' . implode(', ', $asked));
		$this->assertCount(40, $run['names'], 'every address has its row');
		$this->assertSame('Unknown', $run['names']['203.0.113.27'], 'an address past the limit is Unknown');
		$this->assertSame('host28.example', $run['names']['203.0.113.28'], 'after the slow spell names are looked up again');
		$this->assertSame('host29.example', $run['names']['203.0.113.29']);
	}

	/** An address logged as Unknown past the limit keeps that answer in the lookup cache, as after a failed lookup. */
	public function testAnAddressPastTheLimitIsNotLookedUpAgain(): void
	{
		$script = ['203.0.113.1' => ['203.0.113.1', 6000], '203.0.113.2' => ['b.example', 0]];
		for ($i = 3; $i <= 31; $i++) {
			$script["203.0.113.{$i}"] = ["host{$i}.example", 0];
		}

		// The repeat comes right after .31, when one second of the six is used: without the cached answer it would be looked up.
		$run = $this->runLookups($script, [...array_keys($script), '203.0.113.2']);

		$this->assertSame('host31.example', $run['names']['203.0.113.31'], 'before-state: lookups are made again by then');
		$this->assertSame('Unknown', $run['names']['203.0.113.2']);
		$this->assertStringNotContainsString('203.0.113.2 ', implode("\n", $run['asked']), 'it was never looked up');
	}

	/**
	 * @param array<string, array{0: string, 1: int}> $script address => the resolver's answer and the ms it takes
	 * @param list<string> $ips the blocked packets' addresses, in order
	 * @param int $tick ms the clock moves on at each reading
	 * @return array{names: array<string, string>, asked: list<string>} the last logged host name of each address, and the lookups made
	 */
	private function runLookups(array $script, array $ips, int $tick = 1000): array
	{
		$lines = [];
		foreach ($ips as $ip) {
			$lines[] = $this->filterlogLine(['tracker' => self::TRACKER, 'src' => $ip, 'dport' => '8000', 'stamp' => $this->bsdPrefix(time() - 60)], 'block');
		}
		$run = $this->runFilterlogLines(
			[['tracker' => self::TRACKER, 'action' => 'block', 'alias' => 'pfB_Threats_v4']],
			$lines,
			['deny/Abuse_v4.txt' => implode("\n", array_keys($script)) . "\n", 'rdns.json' => (string) json_encode(['tick' => $tick, 'hosts' => $script])],
			pfb: ['rdns' => '1'],
		);
		$names = [];
		foreach ($this->parseIpLog($run['logs']['block']) as $row) {
			$fields = str_getcsv($row['line'], ',', '"', '');
			$names[(string) $fields[8]] = (string) $fields[17];
		}
		$log = $run['root'] . '/rdns.log';
		return ['names' => $names, 'asked' => is_file($log) ? file($log, FILE_IGNORE_NEW_LINES) : []];
	}
}
