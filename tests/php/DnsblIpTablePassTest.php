<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/DnsblAddressPassTrait.php';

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
	use DnsblAddressPassTrait;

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

	/** @return array<string, array{bool, string}> the download is skipped after too many failures; Suppression => */
	public static function unreadable(): array
	{
		return ['the download fails' => [FALSE, 'on'], 'the download fails, Suppression off' => [FALSE, ''],
			'too many failed downloads today' => [TRUE, 'on']];
	}

	/** Mixed can be read from nowhere: no source, no last download, no list. */
	private function mixedIsLost(bool $skipped): string
	{
		@unlink("{$this->dir}/Mixed.source");
		array_map('unlink', glob("{$GLOBALS['pfb']['dnsorigdir']}/Mixed.*") ?: []);
		if (!$skipped) {
			return $this->pass();
		}
		config_set_path('installedpackages/pfblockerng/config/0/skipfeed', '1');
		file_put_contents($GLOBALS['pfb']['errlog'], date('Y-m-d H:i:s') . " [ DNSBL_GroupMixed - Mixed ] Download FAIL\n", FILE_APPEND);
		$log = $this->scheduledPass();
		$this->assertStringContainsString('download failure threshold reached: not fetched', $log);
		unset($GLOBALS['pfb']['scheduled_runtime_cron'], $GLOBALS['pfb']['scheduled_selected_ids']);
		return $log;
	}

	/**
	 * A removed group clears the folder of the lists, and Mixed cannot be read again. Its addresses stay blocked, addresses
	 * of other feeds still come in, and no Update loads the same table twice. The next Update that reads Mixed cleans up.
	 */
	#[DataProvider('unreadable')]
	public function testAFeedThatCannotBeReadKeepsItsAddressesBlocked(bool $skipped, string $suppression): void
	{
		$this->given($suppression);
		$this->saveGroups($this->feedGroup('Mixed'), $this->feedGroup('Late'));
		file_put_contents("{$this->dir}/Late.source", "late.example\n");

		$log = $this->mixedIsLost($skipped);

		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsdir']}/Mixed.txt", 'given: the list of the feed is lost');
		$this->assertSame([self::V4 . "\n", self::V6 . "\n"], $this->tables(), $log);
		$this->assertNothingLoaded($log);

		$this->source('Late', "late.example\n93.184.216.34\n");
		$log = $this->pass();
		$this->assertSame([self::V4 . "\n93.184.216.34\n", self::V6 . "\n"], $this->tables(), $log);
		$this->assertNothingLoaded($this->pass());

		$this->source('Mixed', "mixed.example\n" . self::V6 . "\n");
		$log = $this->pass();
		$this->assertSame(["93.184.216.34\n", self::V6 . "\n"], $this->tables(), $log);
		$this->assertNothingLoaded($this->pass());
	}

	/** After a start with /var on a RAM disk only the alias files are back; the feed cannot be downloaded yet. */
	#[DataProvider('unreadable')]
	public function testAddressesRestoredAtBootStayBlockedUntilTheFeedIsRead(bool $skipped, string $suppression): void
	{
		$this->given($suppression);
		foreach (['dnsdir', 'dnsorigdir', 'denydir', 'origdir', 'snapdir'] as $folder) {
			array_map('unlink', glob("{$GLOBALS['pfb'][$folder]}/*") ?: []);
		}
		array_map('unlink', glob("{$this->dir}/DNSBLIP_v*") ?: []);

		$log = $this->mixedIsLost($skipped);
		$this->assertSame([self::V4 . "\n", self::V6 . "\n"], $this->tables(), $log);
		$this->assertNothingLoaded($this->pass());

		$this->source('Mixed', "mixed.example\n");
		$log = $this->pass();
		$this->assertSame(self::PLACEHOLDERS, $this->tables(), $log);
	}

	/** A feed that never gave a list has no addresses to keep, so it does not keep those of other feeds. */
	public function testAFeedThatWasNeverReadKeepsNothing(): void
	{
		$this->given('on');
		$this->saveGroups($this->feedGroup('Ads'), $this->feedGroup('Mixed'), $this->feedGroup('Dead'));
		$this->assertNothingLoaded($this->pass());
		$this->source('Mixed', "mixed.example\n");

		$log = $this->pass();

		$this->assertSame(self::PLACEHOLDERS, $this->tables(), $log);
	}

	/** An earlier version collected the empty set, but Suppression kept the old list; nothing else asks for a new one. */
	public function testAnOldAddressThatAnEarlierVersionLeftGoesOnce(): void
	{
		$this->given('on');
		$this->source('Mixed', "mixed.example\n" . self::V6 . "\n");
		$this->pass();
		$this->assertSame(self::PLACEHOLDERS[0], $this->tables()[0], 'given: no IPv4 address is listed');
		foreach (["{$GLOBALS['pfb']['denydir']}/DNSBLIP_v4.txt", "{$GLOBALS['pfb']['aliasdir']}/pfB_DNSBLIP_v4.txt", "{$this->dir}/loaded/pfB_DNSBLIP_v4"] as $file) {
			file_put_contents($file, self::V4 . "\n");
		}
		file_put_contents("{$this->dir}/DNSBLIP_v4.txt.fp", pfb_dnsbl_loaded_fingerprint([], TRUE));

		$log = $this->pass();

		$this->assertSame([self::PLACEHOLDERS[0], self::V6 . "\n"], $this->tables(), $log);
		$this->assertNothingLoaded($this->pass());
	}

	/** The first Update after the upgrade of a box whose tables are right. */
	public function testAnUpgradeAloneLoadsNothing(): void
	{
		$this->given('on');
		foreach (['_v4', '_v6'] as $family) {
			$files = glob("{$GLOBALS['pfb']['dnsdir']}/*{$family}.ip") ?: [];
			file_put_contents("{$this->dir}/DNSBLIP{$family}.txt.fp", pfb_dnsbl_loaded_fingerprint($files, TRUE));	// as earlier versions wrote it
		}

		$this->assertNothingLoaded($this->pass());
		$this->assertNothingLoaded($this->pass());
	}

	/** @return array<string, array{bool}> */
	public static function noRowRead(): array
	{
		return ['settings saved' => [TRUE], 'DNSBL has no ports' => [FALSE]];
	}

	/** "DNSBL IPs" was just turned on, and this pass reads no DNSBL row: the addresses of a Permit feed are not collected. */
	#[DataProvider('noRowRead')]
	public function testAPassThatReadsNoRowCollectsNoPermitAddress(bool $save): void
	{
		$this->given('on');
		$this->source('Allow', "allow.example\n8.8.8.8\n2001:4860:4860::8888\n");
		$groups = [$this->feedGroup('Ads'), $this->feedGroup('Mixed'), $this->feedGroup('Allow', ['action' => 'Permit'])];
		$this->saveGroups(...$groups);
		$this->pass();
		$this->assertFileExists("{$GLOBALS['pfb']['dnsdir']}/Allow_v4.ip", 'given: the addresses of the Permit feed are on file');
		PfbConfig::writeSystem('dnsbl/action', 'Disabled');
		$this->pass();
		@unlink("{$GLOBALS['pfb']['aliasdir']}/pfB_DNSBLIP_v4.txt");
		@unlink("{$GLOBALS['pfb']['aliasdir']}/pfB_DNSBLIP_v6.txt");
		PfbConfig::writeSystem('dnsbl/action', 'Deny_Both');

		if ($save) {
			$GLOBALS['pfb']['save'] = TRUE;
			sync_package_pfblockerng();
			$GLOBALS['pfb']['save'] = FALSE;
		} else {
			$groups[0]['logging'] = 'enabled';
			$this->saveGroups(...$groups);
			foreach (['pfb_dnsport', 'pfb_dnsport_ssl'] as $key) {
				config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", '');
			}
			$log = $this->pass();
			$this->assertStringContainsString('DNSBL Ports are not defined', $log);
			$this->assertStringNotContainsString('8.8.8.8', $this->tables()[0], $log);
			$groups[0]['logging'] = 'disabled_log';
			$this->saveGroups(...$groups);
		}
		$this->assertStringNotContainsString('8.8.8.8', (string) @file_get_contents("{$this->dir}/DNSBLIP_v4.txt"));
		$this->assertStringNotContainsString('8888', (string) @file_get_contents("{$this->dir}/DNSBLIP_v6.txt"));

		$log = $this->pass();
		$this->assertSame([self::V4 . "\n", self::V6 . "\n"], $this->tables(), "the next Update collects the addresses\n{$log}");
	}

	/** A start with /var on a RAM disk: only the alias files are back. The sources of Ads and Mixed can be read, that of Dead never could. */
	private function restartWithADeadFeed(): void
	{
		$this->given('on');
		foreach (['dnsdir', 'dnsorigdir', 'denydir', 'origdir', 'snapdir'] as $folder) {
			array_map('unlink', glob("{$GLOBALS['pfb'][$folder]}/*") ?: []);
		}
		array_map('unlink', glob("{$this->dir}/DNSBLIP_v*") ?: []);
		$this->saveGroups($this->feedGroup('Ads'), $this->feedGroup('Mixed'), $this->feedGroup('Dead'));
		$this->source('Mixed', "mixed.example\n");
	}

	/** Move the time of the first Update after the start back. */
	private function age(int $seconds): void
	{
		foreach (['_v4', '_v6'] as $family) {
			$fp = "{$this->dir}/DNSBLIP{$family}.txt.fp";
			$aged = preg_replace_callback('/^\*(\d+)$/m', static fn (array $m): string => '*' . ((int) $m[1] - $seconds), (string) file_get_contents($fp), -1, $count);
			$this->assertSame(1, $count, 'given: the time is on file');
			file_put_contents($fp, $aged);
		}
	}

	/** Nobody knows after such a start whether Dead gave an address, so all restored ones stay, but for one day only. */
	public function testAFeedNeverReadSinceTheStartKeepsTheRestoredAddressesForADay(): void
	{
		$this->restartWithADeadFeed();
		$log = $this->pass();
		$this->assertSame([self::V4 . "\n", self::V6 . "\n"], $this->tables(), $log);

		$this->age(86000);
		$log = $this->pass();
		$this->assertSame([self::V4 . "\n", self::V6 . "\n"], $this->tables(), $log);
		$this->assertNothingLoaded($log);

		$this->age(1000);
		$log = $this->pass();
		$this->assertSame(self::PLACEHOLDERS, $this->tables(), $log);

		// From now on Dead is a feed that never gave a list: an address leaves at once.
		$this->source('Mixed', "mixed.example\n" . self::V4 . "\n");
		$this->pass();
		$this->assertSame(self::V4 . "\n", $this->tables()[0]);
		$this->source('Mixed', "mixed.example\n");
		$log = $this->pass();
		$this->assertSame(self::PLACEHOLDERS, $this->tables(), $log);
		$this->assertStringNotContainsString('Dead', (string) file_get_contents("{$this->dir}/DNSBLIP_v4.txt.fp"));
	}

	/** Mixed was read after the start and is lost later: it is known to have given its addresses, so they stay after that day. */
	public function testAFeedThatWasReadSinceTheStartKeepsItsAddressesWithoutALimit(): void
	{
		$this->restartWithADeadFeed();
		$this->source('Mixed', "mixed.example\n" . self::V4 . "\n");
		$this->pass();
		unlink("{$GLOBALS['pfb']['dnsdir']}/Mixed.txt");
		unlink("{$GLOBALS['pfb']['dnsdir']}/Mixed_v4.ip");
		$this->mixedIsLost(FALSE);
		$this->age(90000);

		$log = $this->pass();

		$this->assertSame([self::V4 . "\n", self::PLACEHOLDERS[1]], $this->tables(), $log);
		$this->assertNothingLoaded($this->pass());
	}

	/** Settings are saved after the start, before the first Update: that Update still does not know the feeds. */
	public function testSavedSettingsAfterTheStartKeepTheRestoredAddresses(): void
	{
		$this->restartWithADeadFeed();
		$GLOBALS['pfb']['save'] = TRUE;
		sync_package_pfblockerng();
		$GLOBALS['pfb']['save'] = FALSE;

		$log = $this->pass();

		$this->assertSame([self::V4 . "\n", self::V6 . "\n"], $this->tables(), $log);
	}

	/** Saved settings read no feed, so they change nothing about what was collected. */
	public function testSavedSettingsLeaveTheCollectedAddresses(): void
	{
		$this->given('on');
		$files = ["{$this->dir}/DNSBLIP_v4.txt", "{$this->dir}/DNSBLIP_v4.txt.fp"];
		$before = array_map('file_get_contents', $files);

		$GLOBALS['pfb']['save'] = TRUE;
		sync_package_pfblockerng();
		$GLOBALS['pfb']['save'] = FALSE;

		$this->assertSame($before, array_map('file_get_contents', $files));
		$this->assertNothingLoaded($this->pass());
	}

	/** Mixed is switched to Permit and lost in the same Update: its addresses do not need to be kept. */
	public function testAPermitFeedThatCannotBeReadKeepsNothing(): void
	{
		$this->given('on');
		$this->saveGroups($this->feedGroup('Mixed', ['action' => 'Permit']));	// the removed group Ads clears the folder

		$log = $this->mixedIsLost(FALSE);

		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsdir']}/Mixed.txt", 'given: the list of the feed is lost');
		$this->assertSame(self::PLACEHOLDERS, $this->tables(), $log);
	}

	/** The first Update after an upgrade loads nothing, but it notes the feeds: from the second one on the addresses of a lost feed are kept. */
	public function testAnUpgradedBoxKeepsTheAddressesOfAFeedFromTheSecondUpdateOn(): void
	{
		$this->given('on');
		foreach (['_v4', '_v6'] as $family) {
			$files = glob("{$GLOBALS['pfb']['dnsdir']}/*{$family}.ip") ?: [];
			file_put_contents("{$this->dir}/DNSBLIP{$family}.txt.fp", pfb_dnsbl_loaded_fingerprint($files, TRUE));	// as earlier versions wrote it
		}
		$this->assertNothingLoaded($this->pass());
		$this->saveGroups($this->feedGroup('Mixed'));

		$log = $this->mixedIsLost(FALSE);

		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsdir']}/Mixed.txt", 'given: the list of the feed is lost');
		$this->assertSame([self::V4 . "\n", self::V6 . "\n"], $this->tables(), $log);
	}
}
