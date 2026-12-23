<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** An event of the DNSBL web server is a repeat of the last one only when domain and client address are both the same. */
#[CoversFunction('pfb_log_event')]
final class DnsblLogEventRepeatKeyTest extends TestCase
{
	private string $tmp;
	private mixed $savedPfb;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->tmp = sys_get_temp_dir() . '/pfb_logevent_key_' . bin2hex(random_bytes(8));
		// The lock of the query channel is taken: the event is logged without asking the Resolver for its group and feed.
		$this->assertTrue(mkdir("{$this->tmp}/pfb_py_query.lock", 0700, TRUE));
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], [
			'dnsbldir' => $this->tmp,
			'dnsbl_info' => "{$this->tmp}/info.sqlite",
			'dnsbl_resolver' => "{$this->tmp}/resolver.sqlite",
			'dnslog' => "{$this->tmp}/dnsbl.log",
			'log' => "{$this->tmp}/pfblockerng.log",
			'errlog' => "{$this->tmp}/error.log",
			'sqlite_timeout' => 2000,
		]);
		$this->storeLastEvent('other', 'other');
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->tmp);
	}

	/** @return array<string, array{0: list<array{0: string, 1: string}>, 1: list<string>}> domain and client of each event, repeat markers */
	public static function events(): array
	{
		return [
			'IPv4, a digit moves from the client to the domain' => [
				[['ads.example.net', '192.0.2.1'], ['ads.example.net1', '92.0.2.1']], ['+', '+'],
			],
			'IPv6, a digit moves from the client to the domain' => [
				[['ads.example.net', 'fd00::5'], ['ads.example.netf', 'd00::5']], ['+', '+'],
			],
			'another client' => [[['ads.example.net', '192.0.2.1'], ['ads.example.net', '192.0.2.7']], ['+', '+']],
			'another domain' => [[['ads.example.net', '192.0.2.1'], ['ads.example.com', '192.0.2.1']], ['+', '+']],
			'the same event again, IPv4' => [[['ads.example.net', '192.0.2.1'], ['ads.example.net', '192.0.2.1']], ['+', '-']],
			'the same event again, IPv6' => [[['ads.example.net', 'fd00::5'], ['ads.example.net', 'fd00::5']], ['+', '-']],
		];
	}

	/**
	 * @param list<array{0: string, 1: string}> $events
	 * @param list<string> $markers
	 */
	#[DataProvider('events')]
	public function testEachRowNamesItsOwnDomainAndClient(array $events, array $markers): void
	{
		$this->assertRows($events, $markers, 'each event has a row with its own domain and client');
	}

	/** The last event stored by an earlier version has no separator: the event that follows starts a new row, and its repeat is found again. */
	public function testAnEventStoredByAnEarlierVersionCostsOneNewRowAtMost(): void
	{
		$event = ['ads.example.net', '192.0.2.1'];
		$this->storeLastEvent(implode('', $event), 'ads.example.net,192.0.2.1,Unknown,DNSBL,Ads,ads.example.net,AdsFeed');
		$this->assertRows([$event, $event], ['+', '-'], 'the first event after the update is a new one, the next is its repeat');
	}

	/**
	 * @param list<array{0: string, 1: string}> $events
	 * @param list<string> $markers
	 */
	private function assertRows(array $events, array $markers, string $intent): void
	{
		$expect = [];
		foreach ($events as $i => $event) {
			$expect[] = [...$event, $markers[$i]];
			pfb_log_event('DNSBL-HTTPS', $event[0], $event[1], 'Unknown');
		}
		$log = (string) file_get_contents($GLOBALS['pfb']['dnslog']);
		$actual = [];
		foreach (explode("\n", rtrim($log, "\n")) as $line) {
			$f = str_getcsv($line, ',', '"', '');
			$actual[] = [$f[2] ?? '', $f[3] ?? '', (string) end($f)];
		}
		$this->assertSame($expect, $actual, "{$intent}\ndnsbl.log:\n{$log}");
	}

	private function storeLastEvent(string $entry, string $details): void
	{
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_resolver']);
		$db->exec('CREATE TABLE IF NOT EXISTS lastevent (row INTEGER, groupname TEXT, entry TEXT, details TEXT)');
		$db->exec('DELETE FROM lastevent');
		$stmt = $db->prepare("INSERT INTO lastevent VALUES (0, 'Ads', :entry, :details)");
		$stmt->bindValue(':entry', $entry, SQLITE3_TEXT);
		$stmt->bindValue(':details', $details, SQLITE3_TEXT);
		$stmt->execute();
		$db->close();
	}
}
