<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * issue #4602: a stored IP group named after an aggregate alias (`<Type>_Aggregated`).
 *
 * While that aggregate is not selected on the IP page, every Update removes the alias file and the table of its name, so
 * the group blocks nothing and nothing says so. An Update leaves such a group out, as it does a reserved Header, and
 * reports it once. The same for a group whose own type is another one than the selected aggregate of its name (issue #6257).
 * A group whose addresses are in use in the aggregate of its List Action is not left out.
 *
 * Real update passes on a temp tree (UpdatePassTrait).
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfblockerng_sync_cron')]
#[CoversFunction('pfb_ip_group_left_out')]
#[CoversFunction('pfb_schedule_runtime_config')]
final class AggregateNamedGroupUpdateTest extends TestCase
{
	use UpdatePassTrait;

	private const V4 = 'installedpackages/pfblockernglistsv4/config';

	private static function selected(string $types): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_agg_types', $types);
	}

	/** The rules, aliases and list files of the group $name. @return array{rules: int, alias: bool, table_removed: bool, member: bool} */
	private function made(string $name, string $folder = 'denydir'): array
	{
		$calls = (string) @file_get_contents("{$this->dir}/pfctl.log");
		return [
			'rules'         => count(array_filter(config_get_path('filter/rule', []), static fn(array $rule): bool => str_starts_with($rule['descr'], "pfB_{$name}_v4"))),
			'alias'         => in_array("pfB_{$name}_v4", array_column(config_get_path('aliases/alias', []), 'name'), TRUE),
			'table_removed' => str_contains($calls, "-t pfB_{$name}_v4 -T kill"),
			'member'        => is_file("{$GLOBALS['pfb'][$folder]}/{$name}_custom_v4.txt"),
		];
	}

	/** @return list<string> the notices about groups that were left out */
	private static function notices(): array
	{
		return array_values(array_filter(array_map(static fn(mixed $notice): string => implode(' ', array_filter((array) $notice, 'is_string')),
			$GLOBALS['pfb_test_file_notices']), static fn(string $text): bool => str_contains($text, 'left out')));
	}

	/** @return array<string, array{string, string, string}> name, List Action, selected aggregates */
	public static function unusedProvider(): array
	{
		return [
			'Deny'                              => ['Deny_Aggregated', 'Deny_Both', ''],
			'Permit'                            => ['Permit_Aggregated', 'Permit_Outbound', ''],
			'Match'                             => ['Match_Aggregated', 'Match_Both', ''],
			'Native'                            => ['Native_Aggregated', 'Alias_Native', ''],
			'only an unrelated one is selected' => ['Deny_Aggregated', 'Deny_Both', 'Permit,Match'],
		];
	}

	#[DataProvider('unusedProvider')]
	public function testAGroupWhoseTableEveryUpdateRemovesIsLeftOutAndReportedOnce(string $name, string $action, string $selected): void
	{
		self::selected($selected);
		$groups = [self::group($name, $action), self::group('Watch', 'Deny_Outbound', '198.51.100.7')];

		$this->updatePass(TRUE, ...$groups);

		$this->assertSame(['rules' => 0, 'alias' => FALSE, 'table_removed' => FALSE, 'member' => FALSE], $this->made($name));
		$this->assertSame($groups, config_get_path(self::V4), 'its settings are kept');
		$this->assertCount(1, self::notices(), implode("\n", self::notices()));
		$this->assertStringContainsString("{$name} (pfblockernglistsv4)", self::notices()[0]);
		$this->assertSame(1, substr_count((string) file_get_contents($GLOBALS['pfb']['log']), $name), 'one line in the log');
		$this->assertSame(['rules' => 1, 'alias' => TRUE, 'table_removed' => FALSE, 'member' => TRUE], $this->made('Watch'), 'the group next to it works');

		$GLOBALS['pfb_test_file_notices'] = $GLOBALS['pfb_test_write_config_calls'] = [];
		$this->assertSame(0, $this->updatePass(TRUE, ...$groups), 'the next Update does not reload the filter');
		$this->assertCount(0, self::notices(), 'and does not report it again');
		$this->assertSame(1, substr_count((string) file_get_contents($GLOBALS['pfb']['log']), $name), 'and still logs it');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'and does not write the configuration');
	}

	public function testAListOfAnEarlierUpdateMakesNoAliasAndNoRule(): void
	{
		$list = "{$GLOBALS['pfb']['denydir']}/Deny_Aggregated_custom_v4.txt";
		$this->assertNotFalse(file_put_contents($list, "192.0.2.1\n"));

		$this->updatePass(TRUE, self::group('Deny_Aggregated', 'Deny_Outbound'));

		$this->assertFileExists($list, 'the list was there when the rules were made: no script removes it here');
		$this->assertSame(0, $this->made('Deny_Aggregated')['rules']);
		$this->assertFalse($this->made('Deny_Aggregated')['alias']);
		$this->assertCount(1, self::notices());
	}

	public function testADisabledOneIsNotReported(): void
	{
		self::selected('Permit');	// with none selected, a Disabled group is not among the ones left out
		$this->updatePass(TRUE, self::group('Deny_Aggregated', 'Disabled'));

		$this->assertSame([], self::notices());
	}

	/** Issue #6313: one notice, and again only when the reported set is gone or changed. */
	public function testALeftOutGroupIsReportedOnceUntilSomethingChanges(): void
	{
		self::selected('');
		$groups = [self::group('Deny_Aggregated', 'Deny_Both'), self::group('Watch', 'Deny_Outbound', '198.51.100.7')];
		$record = "{$this->dir}/ip_group_left_out";

		$this->updatePass(TRUE, ...$groups);
		$this->assertCount(1, self::notices());
		$this->assertSame(1, substr_count((string) file_get_contents($GLOBALS['pfb']['log']), 'Deny_Aggregated'), 'one line in the log');

		// Dismissed, and nothing else changed: a reboot that keeps /var does not file it again. The log line does.
		close_notice('pfBlockerNG IP Group');
		$this->updatePass(TRUE, ...$groups);
		$this->assertSame([], self::notices());
		$this->assertSame(1, substr_count((string) file_get_contents($GLOBALS['pfb']['log']), 'Deny_Aggregated'), 'the log line stays');

		// The record is gone, as it is when /var is a RAM disk: the next Update files it again.
		$this->assertFileExists($record);
		$this->assertTrue(unlink($record));
		$this->updatePass(TRUE, ...$groups);
		$this->assertCount(1, self::notices());
	}

	public function testTheNoticeReturnsWhenAnotherGroupIsLeftOut(): void
	{
		self::selected('');
		$watch = self::group('Watch', 'Deny_Outbound', '198.51.100.7');
		$this->updatePass(TRUE, self::group('Deny_Aggregated', 'Deny_Both'), $watch);
		close_notice('pfBlockerNG IP Group');

		$this->updatePass(TRUE, self::group('Deny_Aggregated', 'Deny_Both'), self::group('Permit_Aggregated', 'Permit_Outbound'), $watch);

		$this->assertCount(1, self::notices());
		$this->assertStringContainsString('Deny_Aggregated (pfblockernglistsv4)', self::notices()[0]);
		$this->assertStringContainsString('Permit_Aggregated (pfblockernglistsv4)', self::notices()[0]);
	}

	public function testTheNoticeStaysAwayInLaterUpdatesAndAfterTheGroupsWereMoved(): void
	{
		self::selected('');
		$one = self::group('Deny_Aggregated', 'Deny_Both');
		$two = self::group('Permit_Aggregated', 'Permit_Outbound');
		$this->updatePass(TRUE, $one, $two);
		close_notice('pfBlockerNG IP Group');

		foreach ([[$one, $two], [$one, $two], [$two, $one]] as $groups) {
			$this->updatePass(TRUE, ...$groups);
			$this->assertSame([], self::notices());
		}
		$this->assertSame("Deny_Aggregated (pfblockernglistsv4)\ttype\nPermit_Aggregated (pfblockernglistsv4)\ttype",
			(string) file_get_contents("{$this->dir}/ip_group_left_out"));
	}

	public function testTheNoticeReturnsWhenTheReasonChanges(): void
	{
		$group = self::group('Deny_Aggregated', 'Permit_Outbound');
		$watch = self::group('Watch', 'Deny_Outbound', '198.51.100.7');
		self::selected('Deny');
		$this->updatePass(TRUE, $group, $watch);
		$this->assertCount(1, self::notices(), 'left out while the named aggregate is selected');
		close_notice('pfBlockerNG IP Group');

		self::selected('');
		$this->updatePass(TRUE, $group, $watch);
		$this->assertCount(1, self::notices(), 'the same group is left out for another reason');
		$this->assertSame(1, substr_count((string) file_get_contents($GLOBALS['pfb']['log']), 'Deny_Aggregated'));
	}

	public function testTheNoticeReturnsAfterTheGroupWasInUse(): void
	{
		$group = self::group('Deny_Aggregated', 'Deny_Both');
		$watch = self::group('Watch', 'Deny_Outbound', '198.51.100.7');
		self::selected('');
		$this->updatePass(TRUE, $group, $watch);
		$this->assertCount(1, self::notices());
		close_notice('pfBlockerNG IP Group');

		self::selected('Deny');
		$this->updatePass(TRUE, $group, $watch);
		$this->assertSame([], self::notices(), 'it is in use, so nothing is reported');

		self::selected('');
		$this->updatePass(TRUE, $group, $watch);
		$this->assertCount(1, self::notices(), 'left out again after it was in use');
	}

	/** @return array<string, array{string, string, string, string}> name, List Action, selected aggregates, folder of its list */
	public static function inUseProvider(): array
	{
		return [
			'the aggregate of its List Action holds its addresses'  => ['Permit_Aggregated', 'Deny_Both', 'Deny', 'denydir'],
			'the same for an Alias List Action'                     => ['Permit_Aggregated', 'Alias_Deny', 'Deny', 'denydir'],
			'the same for a Native one'                             => ['Deny_Aggregated', 'Alias_Native', 'Native', 'nativedir'],
			'an Alias List Action makes no rule'                    => ['Permit_Aggregated', 'Alias_Deny', 'Deny,Permit', 'denydir'],
			'Deny'   => ['Deny_Aggregated', 'Deny_Both', 'Deny', 'denydir'],
			'Deny, two aggregates' => ['Deny_Aggregated', 'Deny_Both', 'Deny,Permit', 'denydir'],
			'Permit' => ['Permit_Aggregated', 'Permit_Outbound', 'Permit', 'permitdir'],
			'Match'  => ['Match_Aggregated', 'Match_Both', 'Match', 'matchdir'],
			'Native' => ['Native_Aggregated', 'Alias_Native', 'Native', 'nativedir'],
		];
	}

	#[DataProvider('inUseProvider')]
	public function testAGroupWhoseAddressesAreInUseIsNotLeftOut(string $name, string $action, string $selected, string $folder): void
	{
		self::selected($selected);

		$this->updatePass(TRUE, self::group($name, $action));

		$this->assertTrue($this->made($name, $folder)['member'], 'its list is there for the aggregate');
		$this->assertTrue($this->made($name, $folder)['alias']);
		$this->assertSame([], self::notices());
	}

	/** A stored group named for one aggregate must not apply another type's rule to it (issue #6257). */
	public function testAGroupNamedForOneAggregateIsNotAppliedAsAnother(): void
	{
		self::selected('Permit');
		$groups = [self::group('Permit_Aggregated', 'Deny_Both', '192.0.2.9'), self::group('Office', 'Permit_Outbound', '198.51.100.8')];

		$this->updatePass(TRUE, ...$groups);

		$this->assertGreaterThan(0, $this->made('Office', 'permitdir')['rules'], 'the Permit group still makes its rule');
		$applied = [];
		foreach (config_get_path('filter/rule', []) as $rule) {
			foreach (['source', 'destination'] as $side) {
				if (($rule[$side]['address'] ?? '') === 'pfB_Permit_Aggregated_v4') {
					$applied[] = ($rule['type'] ?? '') . ' ' . ($rule['descr'] ?? '');
				}
			}
		}
		$this->assertSame([], $applied);
		$this->assertFalse($this->made('Permit_Aggregated', 'denydir')['member']);
		$this->assertCount(1, self::notices());
		$this->assertSame($groups, config_get_path(self::V4));

		$GLOBALS['pfb_test_file_notices'] = $GLOBALS['pfb_test_write_config_calls'] = [];
		$this->assertSame(0, $this->updatePass(TRUE, ...$groups));
		$this->assertCount(0, self::notices());
		$this->assertSame(1, substr_count((string) file_get_contents($GLOBALS['pfb']['log']), 'Permit_Aggregated'), 'the log line stays');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	/** A group whose name and List Action are the same type keeps blocking (issue #6257). */
	public function testAGroupOfItsOwnTypeStillBlocks(): void
	{
		self::selected('Deny');

		$this->updatePass(TRUE, self::group('Deny_Aggregated', 'Deny_Both'));

		$this->assertGreaterThan(0, $this->made('Deny_Aggregated')['rules']);
		$this->assertSame("192.0.2.1\n", (string) file_get_contents("{$GLOBALS['pfb']['aliasdir']}/pfB_Deny_Aggregated_v4.txt"));
		$this->assertSame([], self::notices());
	}

	/** @return array<string, array{string, string, string}> name, List Action, selected aggregates */
	public static function mismatchedProvider(): array
	{
		return [
			'Permit name, Deny action, Permit selected' => ['Permit_Aggregated', 'Deny_Both', 'Permit'],
			'Deny name, Permit action, Deny selected'   => ['Deny_Aggregated', 'Permit_Both', 'Deny'],
			'Deny name, Permit action, both selected'   => ['Deny_Aggregated', 'Permit_Both', 'Deny,Permit'],
			'Native name, Deny action, Native selected' => ['Native_Aggregated', 'Deny_Both', 'Native'],
		];
	}

	#[DataProvider('mismatchedProvider')]
	public function testAMismatchedAggregateNameIsLeftOut(string $name, string $action, string $selected): void
	{
		self::selected($selected);

		$this->updatePass(TRUE, self::group($name, $action));

		$this->assertSame(0, $this->made($name)['rules']);
		$this->assertFalse($this->made($name)['member']);
		$this->assertCount(1, self::notices());
		$this->assertSame([self::group($name, $action)], config_get_path(self::V4));
	}

	/** @return array<string, array{string, string, string}> name, List Action, selected aggregates */
	public static function invertedRuleProvider(): array
	{
		return [
			'a Permit rule on the Deny lists'  => ['Deny_Aggregated', 'Permit_Both', 'Deny,Native'],
			'a Deny rule on the Permit lists'  => ['Permit_Aggregated', 'Deny_Both', 'Permit,Native'],
			'a Deny rule on the Native lists'  => ['Native_Aggregated', 'Deny_Both', 'Native'],
			'the Deny lists, not its own'      => ['Deny_Aggregated', 'Deny_Both', 'Deny,Native'],
		];
	}

	/** Advanced Invert moves the addresses to the Native lists, but the group still makes the rule of its List Action. */
	#[DataProvider('invertedRuleProvider')]
	public function testAnInvertedGroupThatMakesARuleIsLeftOut(string $name, string $action, string $selected): void
	{
		self::selected($selected);

		$this->updatePass(TRUE, ['autoaddrnot_in' => 'on'] + self::group($name, $action));

		$this->assertSame(0, $this->made($name)['rules']);
		$this->assertCount(1, self::notices());
	}

	public function testAnInvertedGroupCountsAsNative(): void
	{
		// Advanced Invert turns the List Action into Alias Native, so its addresses are in that aggregate.
		$group = ['autoaddrnot_in' => 'on'] + self::group('Permit_Aggregated', 'Deny_Both');

		self::selected('Native');
		$this->updatePass(TRUE, $group);
		$this->assertSame([], self::notices());

		self::selected('Deny');
		$this->updatePass(TRUE, $group);
		$this->assertCount(1, self::notices());
	}

	/** @return array<string, array{string}> */
	public static function workingNameProvider(): array
	{
		return array_map(static fn(string $name): array => [$name], array_combine(
			$names = ['Asia', 'DNSBLIP', 'DoT_Block', 'DNS_Redirect', 'DNS_Redirect_lan', 'Aggregated', 'My_Deny_Aggregated', 'Deny_Aggregated_2'], $names));
	}

	/** A group stored under one of the other reserved names, or next to an aggregate name, works and goes on working. */
	#[DataProvider('workingNameProvider')]
	public function testAGroupThatWorksIsNotLeftOut(string $name): void
	{
		$this->updatePass(TRUE, self::group($name, 'Deny_Outbound'));

		$this->assertSame(['rules' => 1, 'alias' => TRUE, 'table_removed' => FALSE, 'member' => TRUE], $this->made($name));
		$this->assertSame("192.0.2.1\n", file_get_contents("{$GLOBALS['pfb']['aliasdir']}/pfB_{$name}_v4.txt"));
		$this->assertSame([], self::notices());
	}

	/** @return array<string, mixed> a group with one feed, a file of this firewall that is not there */
	private static function feedGroup(string $name, string $header): array
	{
		return ['cron' => 'EveryDay', 'custom' => '', 'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => '/var/db/pfblockerng/none.txt', 'header' => $header]]]
			+ self::group($name, 'Deny_Outbound');
	}

	public function testItsFeedsAreNotScheduled(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_scheduled_feed_updates', 'on');
		config_set_path(self::V4, [self::feedGroup('Deny_Aggregated', 'Out'), self::feedGroup('Watch', 'In')]);

		$entries = array_keys(pfb_schedule_runtime_config()['entries'] ?? []);

		$this->assertContains('ipv4:In_v4', $entries);
		$this->assertNotContains('ipv4:Out_v4', $entries);
	}

	public function testACheckOfAllFeedsPassesItsFeedsBy(): void
	{
		config_set_path(self::V4, [self::feedGroup('Deny_Aggregated', 'Out'), self::feedGroup('Watch', 'In')]);

		$GLOBALS['pfb']['reuse'] = '';
		pfblockerng_sync_cron(TRUE, 'ip');

		$log = (string) file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('In_v4', $log);
		$this->assertStringNotContainsString('Out_v4', $log);
	}
}
