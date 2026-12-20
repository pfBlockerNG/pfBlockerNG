<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4725: a row of the Alerts page says whether the list it was logged under still holds its address, or which does now, from
 * Core's CheckListed, asked once for all the rows of a page load.
 */
#[CoversFunction('pfb_ip_render_query')]
#[CoversFunction('pfb_ip_render_attribution')]
#[CoversFunction('pfb_ip_prefetch')]
final class AlertsIpAttributionTest extends TestCase
{
	private string $dir;
	private mixed $savedPfb;
	private mixed $savedContinents;
	/** @var list<list<array<string, string>>> the rows of each CheckListed call */
	private array $asked = [];
	/** @var array<string, array<string, mixed>> Core's answer by address; any other is listed */
	private array $answers = [];
	private int $status = 200;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_attribution_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir));
		$this->savedPfb = $GLOBALS['pfb'];
		$this->savedContinents = $GLOBALS['continents'] ?? NULL;
		$GLOBALS['pfb']['aliasdir'] = $this->dir;
		$GLOBALS['pfb']['grep'] = '/usr/bin/grep';
		$GLOBALS['continents'] = ['pfB_Europe' => 0];
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params): array {
			$this->assertSame('CheckListed', $method);
			$this->asked[] = $params['rows'];
			$rows = array_map(fn (array $row): array => $this->answers[$row['address']] ?? ['listed' => TRUE], $params['rows']);
			return ['status' => $this->status, 'body' => $this->status == 200 ? ['rows' => $rows] : NULL, 'error' => $this->status == 200 ? NULL : 'down'];
		};
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
		$memo = &pfb_ip_render_memo();
		$memo = [];
		$GLOBALS['pfb'] = $this->savedPfb;
		$GLOBALS['continents'] = $this->savedContinents;
		rmdir_recursive($this->dir);
	}

	/** A row in convert_ip_log()'s order: the timestamp at [99]. @param array<int, mixed> $over */
	private static function row(array $over = []): array
	{
		return array_replace(['rule1', 'em0', 'WAN', 'block', 4, 'tcp', 'TCP', '192.0.2.11', '198.51.100.1', '12345', '443', 'in', 'US',
			'pfB_Deny_v4', '192.0.2.0/24', 'Feed_v4', 'remote.example', 'local.example', 'Unknown', '', '', 99 => '2026-12-16 10:00:00'], $over);
	}

	/** @return array{string, string, string, string} mask, feed_new, eval_new, alias_new */
	private static function now(array $row): array
	{
		$got = pfb_ip_render_attribution($row);
		return [$got['mask'], $got['feed_new'], $got['eval_new'], $got['alias_new']];
	}

	#[DataProvider('asks')]
	public function testWhatCoreIsAskedAboutARow(array $over, array $ask, string $feed = 'Feed_v4', bool $geoip = FALSE): void
	{
		$got = pfb_ip_render_query(self::row($over));
		$this->assertSame(array_replace(['action' => 'block', 'list' => 'pfB_Deny_v4', 'feed' => 'Feed_v4', 'entry' => '192.0.2.0/24',
			'address' => '192.0.2.11'], $ask), $got['ask']);
		$this->assertSame([$feed, $geoip, $ask['address'] ?? '192.0.2.11'], [$got['field15'], $got['pfb_geoip'], $got['host']]);
		$this->assertSame('remote.example', $got['hostname'][isset($over[11]) ? 'dst' : 'src'], 'the name of the listed side');
	}

	public static function asks(): array
	{
		return [
			'an inbound block asks for the source' => [[], []],
			'an outbound one for the destination' => [[11 => 'out'], ['address' => '198.51.100.1']],
			'a permit' => [[3 => 'pass'], ['action' => 'permit']],
			'a match' => [[3 => 'match'], ['action' => 'match']],
			'a reject is a block' => [[3 => 'reject'], ['action' => 'block']],
			'an ET IQRisk feed, whole; shown without its prefix' => [[15 => 'ET_v4:Spyware'], ['feed' => 'ET_v4:Spyware'], 'Spyware'],
			'a continent\'s list' => [[13 => 'pfB_Europe_v4'], ['list' => 'pfB_Europe_v4'], 'Feed_v4', TRUE],
		];
	}

	public function testARowStillListedShowsItsEntryAsLogged(): void
	{
		$this->assertSame(['/24', '', '', ''], self::now(self::row()));
		$this->assertSame(['/32', '', '', ''], self::now(self::row([14 => '192.0.2.11'])));
		$this->assertSame(['', '', '', ''], self::now(self::row([4 => 6, 7 => '2001:db8::1', 14 => '2001:db8::/32'])), 'an IPv6 entry shows no mask');
	}

	public function testAnAddressNoListHoldsNow(): void
	{
		$this->answers['192.0.2.11'] = ['listed' => FALSE];
		$this->assertSame(['', 'Not listed!', 'Not listed!', ''], self::now(self::row()));
		$this->assertSame('This IP is not currently listed!', pfb_ip_render_attribution(self::row())['pfb_matchtitle']);
	}

	/** The alias table is named only when it is another than the logged one, and only for the exact entry. */
	public function testAnAddressAnotherFeedHoldsNow(): void
	{
		file_put_contents("{$this->dir}/pfB_Decoy_v4.txt", "192.0.2.0/255\n1192.0.2.0/25\n");
		file_put_contents("{$this->dir}/pfB_New_v4.txt", "192.0.2.0/25\n");
		file_put_contents("{$this->dir}/pfB_Deny_v4.txt", "203.0.113.7\n");
		$this->answers = ['192.0.2.11' => ['listed' => FALSE, 'feed' => 'New_Feed_v4', 'entry' => '192.0.2.0/25'],
			'203.0.113.7' => ['listed' => FALSE, 'feed' => 'Other_v4', 'entry' => '203.0.113.7'],
			'203.0.113.8' => ['listed' => FALSE, 'feed' => 'Gone_v4', 'entry' => '203.0.113.8']];

		$this->assertSame(['/25', 'New_Feed_v4', '192.0.2.0/25', 'pfB_New_v4'], self::now(self::row()));
		$this->assertSame(['/32', 'Other_v4', '203.0.113.7', ''], self::now(self::row([7 => '203.0.113.7'])), 'the same table');
		$this->assertSame(['/32', 'Gone_v4', '203.0.113.8', ''], self::now(self::row([7 => '203.0.113.8'])), 'no table holds it yet');
	}

	/** With one alias table only, grep would leave its name out of what it prints. */
	public function testTheOnlyAliasTableIsNamed(): void
	{
		file_put_contents("{$this->dir}/pfB_New_v4.txt", "192.0.2.0/25\n");
		$this->answers['192.0.2.11'] = ['listed' => FALSE, 'feed' => 'New_Feed_v4', 'entry' => '192.0.2.0/25'];
		$this->assertSame('pfB_New_v4', self::now(self::row())[3]);
	}

	/** Several alias tables can hold an entry of a list no group has, as a country's: the last by name is shown, in whatever order a folder has them. */
	public function testOfTheAliasTablesWithTheEntryTheLastByNameIsShown(): void
	{
		foreach (['A', 'M', 'K', 'Z', 'Q', 'B', 'Y', 'C'] as $name) {	// neither the first nor the last made
			file_put_contents("{$this->dir}/pfB_{$name}_v4.txt", "192.0.2.0/25\n");
		}
		$this->answers['192.0.2.11'] = ['listed' => FALSE, 'feed' => 'New_Feed_v4', 'entry' => '192.0.2.0/25'];
		$this->assertSame('pfB_Z_v4', self::now(self::row())[3]);
	}

	/**
	 * The table shown is the one of the group the feed is in, whether the entry is a row of it, inside a network CIDR Aggregation merged
	 * across its feeds (issue #5132), or a row of another group's table too, which may block the opposite direction (issue #5119).
	 */
	#[DataProvider('ownTables')]
	public function testTheTableOfAFeedIsItsOwnGroups(string $feed, string $alias, string $elsewhere, string $logged = 'Feed_v4'): void
	{
		$saved = $GLOBALS['config'] ?? NULL;
		try {
			$GLOBALS['config'] = [];
			config_set_path('installedpackages/pfblockernglistsv4/config', [
				['aliasname' => 'Other', 'action' => 'Deny_Both', 'row' => [['header' => 'Other_Feed']]],
				['aliasname' => 'New', 'action' => 'Deny_Both', 'custom' => 'x', 'row' => [['header' => 'First'], ['header' => 'New_Feed'], ['header' => 'pfB_Own']]],
				['aliasname' => 'Unbuilt', 'action' => 'Deny_Both', 'row' => [['header' => 'Unbuilt_Feed']]],
				['aliasname' => 'Empty'],
			]);
			foreach (['Other', 'New', 'DNSBLIP', 'Europe'] as $name) {
				file_put_contents("{$this->dir}/pfB_{$name}_v4.txt", "192.0.2.0/24\n");
			}
			file_put_contents("{$this->dir}/pfB_Z_v4.txt", $elsewhere);
			$this->answers['192.0.2.11'] = ['listed' => FALSE, 'feed' => $feed, 'entry' => '192.0.2.0/25'];
			$this->assertSame(['/25', $feed, '192.0.2.0/25', $alias], self::now(self::row([15 => $logged])));
		} finally {
			$GLOBALS['config'] = $saved;
		}
	}

	public static function ownTables(): iterable
	{
		foreach (['held by no other table' => "203.0.113.7\n", 'held by a table that sorts last' => "192.0.2.0/25\n"] as $case => $elsewhere) {
			yield "a feed, {$case}" => ['New_Feed_v4', 'pfB_New_v4', $elsewhere];
			yield "a feed named like a continent's list, {$case}" => ['pfB_Own_v4', 'pfB_New_v4', $elsewhere];
			yield "a custom list, {$case}" => ['New_custom_v4', 'pfB_New_v4', $elsewhere];
			yield "DNSBLIP, {$case}" => ['DNSBLIP_v4', 'pfB_DNSBLIP_v4', $elsewhere];
			yield "a continent, {$case}" => ['pfB_Europe_v4', 'pfB_Europe_v4', $elsewhere];
			yield "an ET IQRisk category, {$case}" => ['Spyware', 'pfB_New_v4', $elsewhere, 'New_Feed_v4:Bot'];
			yield "a feed whose table is not built yet, {$case}" => ['Unbuilt_Feed_v4', '', $elsewhere];
		}
		yield 'a list no group has, held by no table' => ['DE_v4', '', "203.0.113.7\n"];
		yield 'a list no group has, held by a table' => ['DE_v4', 'pfB_Z_v4', "192.0.2.0/25\n"];
	}

	/** A group the Updater builds no list from does not hide the feed's own, and neither does a damaged one, nor does it end the page. */
	#[DataProvider('groupsWithoutTheFeed')]
	public function testAGroupThatHoldsNoListOfTheFeedIsPassedOver(mixed $group, string $family = '_v4'): void
	{
		$saved = $GLOBALS['config'] ?? NULL;
		try {
			$GLOBALS['config'] = [];
			config_set_path("installedpackages/pfblockernglists{$family[1]}{$family[2]}/config", [$group,
				['aliasname' => 'New', 'action' => 'Deny_Both', 'row' => [['header' => 'New_Feed', 'state' => 'Enabled']]]]);
			foreach (['Earlier', 'New'] as $name) {
				file_put_contents("{$this->dir}/pfB_{$name}{$family}.txt", "192.0.2.0/24\n2001:db8::/32\n");
			}
			[$address, $entry] = $family === '_v4' ? ['192.0.2.11', '192.0.2.0/25'] : ['2001:db8::11', '2001:db8::/33'];
			$this->answers[$address] = ['listed' => FALSE, 'feed' => "New_Feed{$family}", 'entry' => $entry];
			$this->assertSame("pfB_New{$family}", self::now(self::row([4 => $family === '_v4' ? 4 : 6, 7 => $address]))[3]);
		} finally {
			$GLOBALS['config'] = $saved;
		}
	}

	public static function groupsWithoutTheFeed(): array
	{
		$feed = ['header' => 'New_Feed', 'state' => 'Enabled'];
		return [
			'a group without feeds' => [['aliasname' => 'Earlier', 'action' => 'Deny_Both', 'row' => '']],
			'a group whose feeds are no list' => [['aliasname' => 'Earlier', 'action' => 'Deny_Both', 'row' => 'x']],
			'a group whose feed is no feed' => [['aliasname' => 'Earlier', 'action' => 'Deny_Both', 'row' => ['', 'x']]],
			'a group without a name' => [['action' => 'Deny_Both', 'row' => [$feed]]],
			'an empty group' => [''],
			'a Disabled group' => [['aliasname' => 'Earlier', 'action' => 'Disabled', 'row' => [$feed]]],
			'a group without an action' => [['aliasname' => 'Earlier', 'row' => [$feed]]],
			'a group with the feed Disabled' => [['aliasname' => 'Earlier', 'action' => 'Deny_Both', 'row' => [['state' => 'Disabled'] + $feed]]],
			'another feed\'s, in IPv6' => [['aliasname' => 'Earlier', 'action' => 'Deny_Both', 'row' => [['header' => 'First']]], '_v6'],
		];
	}

	public function testThePagesRowsAreAskedAboutInOneCall(): void
	{
		$rows = [self::row(), self::row(), self::row([7 => '192.0.2.12']), self::row([3 => 'pass'])];
		pfb_ip_prefetch(array_map(static fn (array $row): array => pfb_ip_render_query($row)['ask'], $rows));
		array_map('pfb_ip_render_attribution', $rows);
		$this->assertCount(1, $this->asked, 'one call for the page');
		$this->assertCount(3, $this->asked[0], 'and one row for what is the same');
	}

	public function testAPageOfMoreRowsThanOneRequestHolds(): void
	{
		for ($i = 0; $i < 2001; $i++) {
			$asks[] = pfb_ip_render_query(self::row([7 => long2ip(ip2long('198.18.0.0') + $i)]))['ask'];
		}
		$this->answers['198.18.7.208'] = ['listed' => FALSE];	// the last one
		pfb_ip_prefetch($asks);
		$this->assertSame([2000, 1], array_map('count', $this->asked));
		$this->assertSame('Not listed!', self::now(self::row([7 => '198.18.7.208']))[1]);
	}

	/** "Not listed!" would be a claim nobody checked. */
	public function testWhileCoreDoesNotAnswerARowShowsWhatWasLogged(): void
	{
		$this->status = 0;
		$this->assertSame(['/24', '', '', ''], self::now(self::row()));
		self::now(self::row([7 => '192.0.2.12']));
		$this->assertCount(1, $this->asked, 'and Core is not asked again: each call may wait for its whole timeout');
	}

	/** A damaged row, whose address Core would refuse together with every other row of the request. */
	public function testARowWithoutAnAddressIsNotAskedAbout(): void
	{
		$this->answers['192.0.2.11'] = ['listed' => FALSE];
		$rows = [self::row(), self::row([7 => '']), self::row([7 => '192.0.2'])];
		pfb_ip_prefetch(array_map(static fn (array $row): array => pfb_ip_render_query($row)['ask'], $rows));
		$this->assertSame(['192.0.2.11'], array_column($this->asked[0], 'address'));
		$this->assertSame('Not listed!', self::now($rows[0])[1]);
		$this->assertSame('', self::now($rows[1])[1], 'it shows what was logged');
		$this->assertCount(1, $this->asked);
	}

	public function testACrowdsecDropIsNotLookedUp(): void
	{
		$this->assertSame(['', '', '', ''], self::now(self::row([13 => PFB_CROWDSEC_TABLES['ipv4'], 14 => 'Unknown', 15 => 'CrowdSec'])));
		$this->assertSame([], $this->asked);
	}
}
