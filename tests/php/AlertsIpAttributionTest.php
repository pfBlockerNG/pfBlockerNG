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
	private mixed $savedContinents;
	/** @var list<list<array<string, string>>> the rows of each CheckListed call */
	private array $asked = [];
	/** @var array<string, array<string, mixed>> Core's answer by address; any other is listed */
	private array $answers = [];
	private int $status = 200;

	protected function setUp(): void
	{
		$this->savedContinents = $GLOBALS['continents'] ?? NULL;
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
		$GLOBALS['continents'] = $this->savedContinents;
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

	/** Core names the alias (issue #5132); the page shows it only when it is another than the logged one. */
	public function testAnAddressAnotherFeedHoldsNow(): void
	{
		$now = static fn (string $alias): array => ['listed' => FALSE, 'feed' => 'New_Feed_v4', 'entry' => '192.0.2.0/25', 'alias' => $alias];
		$this->answers = ['192.0.2.11' => $now('pfB_New_v4'), '192.0.2.12' => $now('pfB_Deny_v4'), '192.0.2.13' => $now(''),
			'192.0.2.14' => ['listed' => FALSE, 'feed' => 'Spyware', 'entry' => '192.0.2.14', 'alias' => 'pfB_New_v4']];

		$this->assertSame(['/25', 'New_Feed_v4', '192.0.2.0/25', 'pfB_New_v4'], self::now(self::row()));
		$this->assertSame(['/25', 'New_Feed_v4', '192.0.2.0/25', ''], self::now(self::row([7 => '192.0.2.12'])), 'the same alias');
		$this->assertSame(['/25', 'New_Feed_v4', '192.0.2.0/25', ''], self::now(self::row([7 => '192.0.2.13'])), 'no alias');
		$this->assertSame(['/32', 'Spyware', '192.0.2.14', 'pfB_New_v4'], self::now(self::row([7 => '192.0.2.14', 15 => 'ET_v4:Bot'])), 'an ET IQRisk category');
	}

	/** The icons of a row follow the alias shown: a continent's table takes neither Suppression nor an unlock. */
	public function testAMovedRowIsAGeoipOneWhenItsAliasNowIsAContinent(): void
	{
		$now = static fn (string $alias): array => ['listed' => FALSE, 'feed' => 'New_Feed_v4', 'entry' => '192.0.2.0/25', 'alias' => $alias];
		foreach ([['pfB_Deny_v4', 'pfB_Europe_v4', TRUE], ['pfB_Europe_v4', 'pfB_New_v4', FALSE], ['pfB_Europe_v4', '', TRUE],
			['pfB_Deny_v4', 'pfB_New_v4', FALSE]] as $i => [$logged, $alias, $geoip]) {
			$this->answers["192.0.2.{$i}"] = $now($alias);
			$this->assertSame($geoip, pfb_ip_render_attribution(self::row([7 => "192.0.2.{$i}", 13 => $logged]))['pfb_geoip'], "{$logged}, now {$alias}");
		}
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

	/** Issue #5744: no list holds what pfB-ZTA would deny, so the row shows what was logged and says what it means. */
	public function testAConnectionThatZtaWouldDenyIsNotLookedUp(): void
	{
		$row = self::row([3 => 'match', 11 => 'out', 13 => 'pfb_zta', 14 => 'Unknown', 15 => 'pfB-ZTA']);
		$this->assertSame(['', '', '', ''], self::now($row));
		$this->assertStringContainsString('did not give this client this address', pfb_ip_render_attribution($row)['pfb_matchtitle']);
		$this->assertSame([], $this->asked);
		$this->assertFalse(pfb_ip_row_of_a_list($row));
		$this->assertFalse(pfb_ip_row_of_a_list(self::row([13 => PFB_CROWDSEC_TABLES['ipv6']])));
		$this->assertTrue(pfb_ip_row_of_a_list(self::row()));
	}
}
