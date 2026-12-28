<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/DnsblUpdatePassTrait.php';

/**
 * Scenario: "DNSBL IPs" is on, so the addresses that DNSBL feeds list are blocked through pfB_DNSBLIP_v4 / _v6.
 *
 * The tables hold what the feeds in use list now: an address goes when its feed drops it, is turned off or is removed
 * (issue #4100), and the addresses of a Permit feed are never in them (issue #4109). An Update that changes no address
 * builds nothing and loads nothing.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class DnsblIpTablePassTest extends TestCase
{
	use DnsblUpdatePassTrait;

	private const V4 = '45.33.32.156';

	private const V6 = '2606:4700::1111';

	private const PLACEHOLDERS = ["127.1.7.7\n", "::127.1.7.7\n"];

	/** @return array<string, array{string}> */
	public static function suppression(): array
	{
		return ['Suppression on' => ['on'], 'Suppression off' => ['']];
	}

	/** Two feeds, Ads with a name and Mixed with a name and two addresses, loaded; the tables hold the addresses. */
	private function given(string $suppression = '', string $action = 'Deny_Both'): void
	{
		// The tables of the firewall: "replace" fills one, "show" lists it.
		file_put_contents($GLOBALS['pfb']['pfctl'], "#!/bin/sh\necho \"\$*\" >> {$this->dir}/pfctl.log\ncase \"\$*\" in\n"
			. "'-s '*) ls {$this->dir}/loaded ;;\n*' -T show') cat \"{$this->dir}/loaded/\$2\" 2>/dev/null ;;\n"
			. "*' -T replace '*) cp \"\$6\" \"{$this->dir}/loaded/\$2\" ;;\nesac\nexit 0\n");
		mkdir("{$this->dir}/loaded");
		PfbConfig::write('ip/suppression', $suppression);
		PfbConfig::writeSystem('dnsbl/action', $action);
		PfbConfig::writeSystem('dnsbl/aliaslog', 'enabled');
		$this->source('Ads', "ads.example\n");
		$this->source('Mixed', "mixed.example\n" . self::V4 . "\n" . self::V6 . "\n");
		$this->saveGroups($this->feedGroup('Ads'), $this->feedGroup('Mixed'));
		$this->pass();
		$this->pass();
		$this->assertSame([self::V4 . "\n", self::V6 . "\n"], $this->tables(), 'given: the addresses are in the tables');
	}

	private function source(string $name, string $body): void
	{
		file_put_contents("{$this->dir}/{$name}.source", $body);
		touch("{$GLOBALS['pfb']['dnsdir']}/{$name}.update");	// as the change check leaves it
	}

	private function saveGroups(array ...$groups): void
	{
		config_set_path('installedpackages/pfblockerngdnsbl/config', $groups);
	}

	/** @return array{string, string} what the IPv4 and the IPv6 table of the firewall hold */
	private function tables(): array
	{
		return [
			(string) @file_get_contents("{$this->dir}/loaded/pfB_DNSBLIP_v4"),
			(string) @file_get_contents("{$this->dir}/loaded/pfB_DNSBLIP_v6"),
		];
	}

	private function assertNothingLoaded(string $log): void
	{
		$this->assertMatchesRegularExpression('/\[ DNSBLIP_v4 \]\s+exists/', $log);
		$this->assertMatchesRegularExpression('/\[ DNSBLIP_v6 \]\s+exists/', $log);
		$this->assertStringNotContainsString('-T replace', (string) @file_get_contents("{$this->dir}/pfctl.log"), $log);
		$this->assertStringNotContainsString('applying Filter Reload', $log);
	}

	#[DataProvider('suppression')]
	public function testTheLastAddressThatAFeedDropsLeavesTheTable(string $suppression): void
	{
		$this->given($suppression);
		$this->source('Mixed', "mixed.example\n");

		$log = $this->pass();

		$this->assertSame(self::PLACEHOLDERS, $this->tables(), $log);
		$this->assertNothingLoaded($this->pass());
	}

	/** An address of another feed stays in the table. */
	public function testOneOfTwoFeedsDropsItsAddress(): void
	{
		$this->given('on');
		$this->source('Ads', "ads.example\n93.184.216.34\n");
		$this->pass();
		$this->source('Mixed', "mixed.example\n");

		$log = $this->pass();

		$this->assertSame(["93.184.216.34\n", self::PLACEHOLDERS[1]], $this->tables(), $log);
	}

	#[DataProvider('suppression')]
	public function testTheAddressesOfAFeedTurnedOffLeaveTheTable(string $suppression): void
	{
		$this->given($suppression);
		$this->saveGroups($this->feedGroup('Ads'), $this->feedGroup('Mixed', ['state' => 'Disabled']));

		$log = $this->pass();

		$this->assertSame(self::PLACEHOLDERS, $this->tables(), $log);
	}

	#[DataProvider('suppression')]
	public function testTheAddressesOfARemovedGroupLeaveTheTable(string $suppression): void
	{
		$this->given($suppression);
		$this->saveGroups($this->feedGroup('Ads'));

		$log = $this->pass();

		$this->assertSame(self::PLACEHOLDERS, $this->tables(), $log);
	}

	/** With "Alias Native" the list is kept in another folder. */
	public function testANativeAliasLosesTheAddressToo(): void
	{
		$this->given('on', 'Alias_Native');
		$this->source('Mixed', "mixed.example\n");

		$log = $this->pass();

		$this->assertSame(self::PLACEHOLDERS, $this->tables(), $log);
	}

	public function testAnUpdateWithoutAChangeBuildsAndLoadsNothing(): void
	{
		$this->given('on');
		$union = "{$this->dir}/DNSBLIP_v4.txt";
		touch($union, 1000000000);

		$log = $this->pass();

		$this->assertNothingLoaded($log);
		clearstatcache();
		$this->assertSame(1000000000, filemtime($union), 'the collected addresses are not written again');
	}

	/** A feed that is built again with the same addresses, and every list built again after a removal. */
	public function testListsBuiltAgainWithTheSameAddressesLoadNothing(): void
	{
		$this->given('on');
		$this->source('Mixed', "mixed.example\nother.example\n" . self::V4 . "\n" . self::V6 . "\n");
		$this->assertNothingLoaded($this->pass());

		$this->saveGroups($this->feedGroup('Mixed'));
		$log = $this->pass();
		$this->assertStringContainsString('DNSBL Changes found, Reloading', $log, 'given: every list is built again');
		$this->assertNothingLoaded($log);
	}

	/** DNSBL is off: the rows are not read, and the table stays as it is. */
	public function testAnUpdateThatReadsNoDnsblRowLeavesTheTable(): void
	{
		$this->given('on');
		$this->saveGroups($this->feedGroup('Ads', ['state' => 'Disabled']), $this->feedGroup('Mixed', ['action' => 'Permit']));
		PfbConfig::write('dnsbl/pfb_dnsbl', '');
		$union = (string) file_get_contents("{$this->dir}/DNSBLIP_v4.txt");

		$this->pass();

		$this->assertSame($union, file_get_contents("{$this->dir}/DNSBLIP_v4.txt"));
	}

	/** @return array<string, array{string}> */
	public static function permitAddresses(): array
	{
		return [
			'IPv4' => ["8.8.8.8\n"],
			'an IPv4 network' => ["9.9.9.0/24\n"],
			'IPv6' => ["2001:4860:4860::8888\n"],
			'an adblock rule' => ["[Adblock Plus]\n||permit.example^\n||8.8.8.8^\n"],
		];
	}

	#[DataProvider('permitAddresses')]
	public function testTheAddressesOfAPermitFeedAreNotInTheTables(string $addresses): void
	{
		$this->given('on');
		$this->source('Allow', "{$addresses}allow.example\n");
		$this->saveGroups($this->feedGroup('Ads'), $this->feedGroup('Mixed'), $this->feedGroup('Allow', ['action' => 'Permit']));

		$log = $this->pass();

		$this->assertSame([self::V4 . "\n", self::V6 . "\n"], $this->tables(), $log);
	}

	/** The row's Action is changed and its source is not: the list is not built again, but the table follows at once, both ways. */
	public function testAFeedSwitchedToPermitAndBackTakesItsAddressesOutAndIn(): void
	{
		$this->given('on');

		$this->saveGroups($this->feedGroup('Ads'), $this->feedGroup('Mixed', ['action' => 'Permit']));
		$log = $this->pass();
		$this->assertMatchesRegularExpression('/\[ Mixed \]\s+exists/', $log, 'given: the feed is not read again');
		$this->assertSame(self::PLACEHOLDERS, $this->tables(), $log);
		$this->assertNothingLoaded($this->pass());

		$this->saveGroups($this->feedGroup('Ads'), $this->feedGroup('Mixed', ['action' => 'Deny']));
		$log = $this->pass();
		$this->assertMatchesRegularExpression('/\[ Mixed \]\s+exists/', $log, 'given: the feed is not read again');
		$this->assertSame([self::V4 . "\n", self::V6 . "\n"], $this->tables(), $log);
	}

	/** @return array<string, array{list<string>}> the Action of the row in the first and in the second group */
	public static function sharedHeader(): array
	{
		return ['the Permit row first' => [['Permit', 'Deny']], 'the Deny row first' => [['Deny', 'Permit']]];
	}

	/** Two groups have a row with the same Header, so both rows share one address file: what the Deny row blocks stays blocked. */
	#[DataProvider('sharedHeader')]
	public function testAHeaderThatADenyRowUsesTooKeepsItsAddresses(array $actions): void
	{
		$this->given('on');
		$rows = [];
		foreach ($actions as $action) {
			$rows[] = ['aliasname' => "Group{$action}"] + $this->feedGroup('Mixed', ['action' => $action]);
		}
		$this->saveGroups($this->feedGroup('Ads'), ...$rows);

		$log = $this->pass();

		$this->assertSame([self::V4 . "\n", self::V6 . "\n"], $this->tables(), $log);
	}

	/** The Deny row of that Header is turned off: only the Permit row uses the file. */
	#[DataProvider('sharedHeader')]
	public function testADenyRowTurnedOffDoesNotKeepTheAddressesOfAPermitRow(array $actions): void
	{
		$this->given('on');
		$rows = [];
		foreach ($actions as $action) {
			$rows[] = ['aliasname' => "Group{$action}"]
				+ $this->feedGroup('Mixed', ['action' => $action, 'state' => $action === 'Deny' ? 'Disabled' : 'Enabled']);
		}
		$this->saveGroups($this->feedGroup('Ads'), ...$rows);

		$log = $this->pass();

		$this->assertSame(self::PLACEHOLDERS, $this->tables(), $log);
	}

	/** A scheduled Update in which only the feeds $due are due. */
	private function scheduledPass(string ...$due): string
	{
		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		$GLOBALS['pfb']['scheduled_selected_ids'] = array_fill_keys(array_map(static fn (string $name): string => "dnsbl:{$name}", $due), TRUE);
		return $this->pass('cron');
	}

	#[DataProvider('suppression')]
	public function testAScheduledUpdateTakesOutTheLastAddressThatADueFeedDrops(string $suppression): void
	{
		$this->given($suppression);
		$this->source('Mixed', "mixed.example\n");

		$log = $this->scheduledPass('Mixed');

		$this->assertSame(self::PLACEHOLDERS, $this->tables(), $log);
		$this->assertNothingLoaded($this->scheduledPass());
	}

	/** The Permit feed is not due: its row is still read, so its addresses stay out while another feed changes the tables. */
	public function testAPermitFeedThatIsNotDueStaysOutInAScheduledUpdate(): void
	{
		$this->given('on');
		$this->source('Allow', "allow.example\n8.8.8.8\n2001:4860:4860::8888\n");
		$this->saveGroups($this->feedGroup('Ads'), $this->feedGroup('Mixed'), $this->feedGroup('Allow', ['action' => 'Permit']));
		$this->pass();
		$this->assertNothingLoaded($this->scheduledPass());

		$this->source('Ads', "ads.example\n93.184.216.34\n");
		$log = $this->scheduledPass('Ads');

		$this->assertMatchesRegularExpression('/\[ Allow \]\s+exists/', $log, 'given: the Permit feed is not due');
		$this->assertSame([self::V4 . "\n93.184.216.34\n", self::V6 . "\n"], $this->tables(), $log);
	}

	public function testAScheduledUpdateWithoutAChangeLoadsNothing(): void
	{
		$this->given('on');

		$this->assertNothingLoaded($this->scheduledPass());
	}
}
