<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Issue #6583 -- how a blocked name is answered and whether the block is logged are two settings; the one of an earlier version is split. */
#[CoversFunction('pfb_dnsbl_block_cells')]
#[CoversFunction('pfb_dnsbl_effective_block')]
#[CoversFunction('pfb_dnsbl_block_migrate')]
#[CoversFunction('pfb_dnsbl_policy_upgrade')]
#[CoversFunction('pfb_feeds_convert_stored')]
#[CoversFunction('pfb_sync_incoming_now')]
#[CoversFunction('pfb_core_policy_clients_settings')]
final class DnsblBlockSettingsTest extends TestCase
{
	private const DNSBL = PFB_SECTIONS['dnsbl'];
	private const GROUPS = 'installedpackages/pfblockernggroupsdnsbl/config';
	private const FORMER = 'installedpackages/pfblockerngdnsbl/config';
	private const DOUBLES = ['pfb_test_core_call', 'pfb_test_write_config_calls', 'pfb_test_write_config_hook', 'pfb_test_write_config_result', 'pfb_test_file_notices', 'pfb_test_config_read_hook'];

	/** The issue's table: an old value => the answer and the logging. */
	private const TABLE = [
		'disabled_log' => ['null', 'on'], 'disabled' => ['null', 'off'],
		'nxdomain_log' => ['nxdomain', 'on'], 'nxdomain' => ['nxdomain', 'off'],
		'nodata_log' => ['nodata', 'on'], 'nodata' => ['nodata', 'off'],
	];

	private array $prior;
	private string $dir;

	protected function setUp(): void
	{
		$this->prior = array_intersect_key($GLOBALS, array_flip(['pfb', 'config', ...self::DOUBLES]));
		foreach (self::DOUBLES as $name) {
			unset($GLOBALS[$name]);
		}
		$this->dir = sys_get_temp_dir() . '/pfb_block_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['pfb']['outpostdir'] = $GLOBALS['pfb']['dbdir'] = $this->dir;
		$GLOBALS['pfb']['log'] = $GLOBALS['pfb']['errlog'] = "{$this->dir}/log";
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		foreach (self::DOUBLES as $name) {
			unset($GLOBALS[$name]);
		}
		foreach ($this->prior as $name => $value) {
			$GLOBALS[$name] = $value;
		}
		pfb_sync_receive_changed(FALSE);
		rmdir_recursive($this->dir);
	}

	/** @return array<string, array{0: mixed, 1: array{string, string}, 2: array{string, string}, 3: array{string, string}}> old => global, group, group before #3288 */
	public static function oldValues(): array
	{
		$rows = array_map(static fn(array $new): array => [$new, $new, $new], self::TABLE);
		[$null, $default] = [['null', 'on'], ['default', 'default']];
		$out = [];
		foreach ($rows as $old => $new) {
			$out[$old] = [$old, ...$new];
		}
		return $out + [
			'default' => ['default', $null, $default, $default],
			'none' => [NULL, $null, $null, $default],
			'empty' => ['', $null, $null, $default],
			'the removed VIP' => ['enabled', $null, $null, $default],
			'the removed VIP, another case' => ['Enabled', $null, $null, $default],
			'unknown' => ['sinkhole', $null, $null, $null],
			'an array' => [['nxdomain'], $null, $null, $null],
			'a number' => [0, $null, $null, $null],
		];
	}

	#[DataProvider('oldValues')]
	public function testEachOldValueIsSplit(mixed $old, array $global, array $group, array $legacy): void
	{
		$this->assertSame($global, pfb_dnsbl_block_cells(['global_log' => $old], 'global_log'));
		$this->assertSame($group, pfb_dnsbl_block_cells(['logging' => $old], 'logging'));
		$this->assertSame($legacy, pfb_dnsbl_block_cells(['logging' => $old], 'logging', TRUE));
	}

	/** Each cell alone: a new one that is there wins, a missing, empty or unknown one comes from the old value, else it is the default. */
	public function testANewCellWinsAndTheOtherOneIsSplit(): void
	{
		$this->assertSame(['nodata', 'off'], pfb_dnsbl_block_cells(['block_response' => 'nodata', 'global_log' => 'nxdomain'], 'global_log'));
		$this->assertSame(['nxdomain', 'on'], pfb_dnsbl_block_cells(['block_log' => 'on', 'global_log' => 'nxdomain'], 'global_log'));
		$this->assertSame(['nodata', 'on'], pfb_dnsbl_block_cells(['block_response' => 'nodata', 'block_log' => ''], 'global_log'));
		$this->assertSame(['null', 'off'], pfb_dnsbl_block_cells(['block_response' => 'default', 'block_log' => 'off'], 'global_log'), 'the global answer cannot be the default');
		$this->assertSame(['nodata', 'default'], pfb_dnsbl_block_cells(['block_response' => 'nodata'], 'logging'));
		$this->assertSame(['null', 'off'], pfb_dnsbl_block_cells(['block_log' => 'off', 'logging' => ''], 'logging'));
		$this->assertSame(['default', 'off'], pfb_dnsbl_block_cells(['block_response' => 'refused', 'block_log' => 'off'], 'logging'));
	}

	/** @return array<string, array{0: PfbDnsblGlobalMode, 1: string, 2: string, 3: string, 4: bool}> */
	public static function effective(): array
	{
		[$inherit, $force] = [PfbDnsblGlobalMode::Default, PfbDnsblGlobalMode::Override];
		return [
			'both its own' => [$inherit, 'nodata', 'on', 'nodata', TRUE],
			'the global answer, its own logging' => [$inherit, 'default', 'on', 'nxdomain', TRUE],
			'its own answer, the global logging' => [$inherit, 'null', 'default', 'null', FALSE],
			'both global' => [$inherit, 'default', 'default', 'nxdomain', FALSE],
			'Override' => [$force, 'nodata', 'on', 'nxdomain', FALSE],
		];
	}

	#[DataProvider('effective')]
	public function testAGroupTakesEachSettingAlone(PfbDnsblGlobalMode $mode, string $response, string $log, string $answer, bool $logged): void
	{
		$policy = pfb_dnsbl_policy_config(['global_log_mode' => $mode->toStored(), 'block_response' => 'nxdomain', 'block_log' => 'off'], []);
		$this->assertSame([$answer, $logged], pfb_dnsbl_effective_block(['block_response' => $response, 'block_log' => $log], $policy));
	}

	/** What Core gets for the settings and the groups is the same before the conversion and after it. */
	#[DataProvider('oldValues')]
	public function testCoreReadsTheSameBeforeAndAfterTheConversion(mixed $old, array $global, array $_group, array $_legacy): void
	{
		foreach (['default', 'override', NULL] as $mode) {
			$GLOBALS['config'] = [];
			config_set_path(self::DNSBL, ['pfb_dnsbl' => 'on', 'global_log' => is_string($old) ? $old : ''] + ($mode === NULL ? [] : ['global_log_mode' => $mode]));
			$groups = [];
			foreach (self::oldValues() as [$logging]) {
				$groups[] = ['aliasname' => 'G' . count($groups), 'action' => 'unbound', 'item' => []] + ($logging === NULL ? [] : ['logging' => $logging]);
			}
			config_set_path(self::GROUPS, $groups);
			$read = static fn(): array => array_intersect_key(pfb_core_table_read(pfb_core_policy_dnsbl_fields()), ['blockResponse' => 0, 'logBlocks' => 0, 'groups' => 0]);
			$before = $read();
			$this->assertCount(count($groups), $before['groups'], 'vacuity guard: Core gets every group');
			$this->assertSame($global, [$before['blockResponse'], $before['logBlocks'] ? 'on' : 'off']);

			$this->assertTrue(pfb_feeds_convert_stored());
			$this->assertSame($before, $read());
			$this->assertArrayNotHasKey('global_log', config_get_path(self::DNSBL));
			$this->assertSame([], array_column(config_get_path(self::GROUPS), 'logging'));
			$this->assertSame($global, [config_get_path(self::DNSBL . '/block_response'), config_get_path(self::DNSBL . '/block_log')]);

			$converted = $GLOBALS['config'];
			$this->assertTrue(pfb_feeds_convert_stored());
			$this->assertSame($converted, $GLOBALS['config']);
			$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'a second run writes nothing');
			unset($GLOBALS['pfb_test_write_config_calls']);
		}
	}

	/** A 4.0 backup with a global NXDOMAIN and a group on the removed VIP, which followed it there: read with the rules of before #3288. */
	public function testARestoredBackupOf40KeepsTheAnswerOfAGroupThatFollowedTheGlobalOne(): void
	{
		config_set_path(self::DNSBL, ['pfb_dnsbl' => 'on', 'global_log' => 'nxdomain']);
		$row = ['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://a.example/l', 'header' => 'A'];
		config_set_path(self::FORMER, [['aliasname' => 'Follows', 'action' => 'unbound', 'cron' => 'EveryDay', 'logging' => 'enabled', 'row' => [$row]],
			['aliasname' => 'Own', 'action' => 'unbound', 'cron' => 'EveryDay', 'logging' => 'nodata_log', 'row' => [['header' => 'B', 'url' => 'https://b.example/l'] + $row]]]);
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		$this->assertSame(['override', 'nxdomain', 'off'], array_map(static fn(string $cell): mixed => config_get_path(self::DNSBL . "/{$cell}"), ['global_log_mode', 'block_response', 'block_log']));
		$cells = static fn(array $group): array => [$group['aliasname'], $group['block_response'], $group['block_log'], $group['logging'] ?? NULL];
		$this->assertSame([['Follows', 'default', 'default', NULL], ['Own', 'nodata', 'on', NULL]], array_map($cells, config_get_path(self::GROUPS)));
	}

	public function testAPolicyWithTheOldFieldIsRead(): void
	{
		$policy = static fn(array $cells): array => $cells + ['id' => 'a', 'name' => 'P', 'description' => '', 'enabled' => TRUE, 'userGroups' => [], 'schedule' => '', 'scheduleLabel' => '', 'bypassAll' => FALSE,
			'dnsblGroups' => []] + self::policyContent();
		$read = static function (array $policy): array {
			$clients = array_fill_keys(array_keys(pfb_core_policy_clients_fields()), []);
			$read = pfb_core_policy_clients_settings(base64_encode((string) json_encode(['policies' => [$policy]] + $clients)))['policies'];
			return array_map(static fn(array $p): array => [$p['blockResponse'], $p['logBlocks'], array_key_exists('logging', $p)], $read);
		};
		$this->assertSame([['nodata', FALSE, FALSE]], $read($policy(['blockResponse' => 'nodata', 'logBlocks' => FALSE])), 'vacuity guard: the document is one that is read');
		$old = array_diff_key($policy([]), ['blockResponse' => 0, 'logBlocks' => 0]);
		foreach (self::TABLE as $value => [$response, $log]) {
			$this->assertSame([[$response, $log === 'on', FALSE]], $read(['logging' => $value] + $old), $value);
		}
		$this->assertSame([['null', TRUE, FALSE]], $read(['logging' => 'default'] + $old));
	}

	private static function policyContent(): array
	{
		$content = [];
		foreach (pfb_core_policy_content_fields() as $name => [, $kind, $arg]) {
			$content[$name] = match ($kind) {
				'enum' => array_key_first($arg), 'toggle' => FALSE, 'range' => $arg[2], 'string' => '', default => [],
			};
		}
		return $content;
	}

	/** @return array<string, mixed> a payload of a version that has the one old setting, in its sections of today */
	private static function payload(): array
	{
		return [
			'pfblockerngdnsblsettings' => ['config' => [0 => ['pfb_dnsbl' => 'on', 'global_log' => 'nxdomain', 'global_log_mode' => 'default']]],
			'pfblockernggroupsdnsbl'   => ['config' => [0 => ['aliasname' => 'G', 'action' => 'unbound', 'logging' => 'nodata_log', 'item' => [0 => ['kind' => 'category', 'provider' => 'x', 'category' => 'ads', 'state' => 'Enabled', 'action' => 'Deny']]]]],
			'pfblockerngsync'          => ['config' => [0 => ['syncscope' => PFB_SYNC_POLICY]]],
		];
	}

	/** Runs a receive and writes its result, as pfSense does. */
	private function receive(array $sections): array
	{
		$result = pfblockerng_plugin_xmlrpc_recv(['installedpackages' => $sections]);
		foreach ($result as $path => $value) {
			if ($path !== 'xmlrpc_recv_result') {
				config_set_path($path, $value);
			}
		}
		return array_diff_key($result, ['xmlrpc_recv_result' => 0]);
	}

	public function testAReceivedPolicyOfAnEarlierVersionIsStoredSplitAndARepeatChangesNothing(): void
	{
		config_set_path(PFB_SECTIONS['sync'], ['syncscope' => PFB_SYNC_POLICY, 'varsynconchanges' => 'auto']);
		config_set_path(self::DNSBL, ['pfb_dnsbl' => 'on', 'block_response' => 'null', 'block_log' => 'on', 'global_log_mode' => 'default']);
		$this->assertNotSame([], $this->receive(self::payload()));
		$this->assertSame(['nxdomain', 'off'], pfb_dnsbl_block_cells(config_get_path(self::DNSBL), 'global_log'));
		$this->assertArrayNotHasKey('global_log', config_get_path(self::DNSBL));
		$group = config_get_path(self::GROUPS)[0];
		$this->assertSame(['nodata', 'on', NULL], [$group['block_response'], $group['block_log'], $group['logging'] ?? NULL]);
		$this->assertTrue(pfb_sync_receive_suppressed());
		$this->assertSame([], $this->receive(self::payload()));
	}

	/** @return iterable<string, array{string, bool, array<string, string>, array{string, string}}> */
	public static function scopesOfFourZero(): iterable
	{
		$inherits = ['default', 'default'];
		$override = ['global_log_mode' => 'override', 'block_response' => 'nxdomain', 'block_log' => 'off'];
		yield 'policy' => [PFB_SYNC_POLICY, TRUE, $override, $inherits];
		yield 'all' => ['all', TRUE, $override, $inherits];
		yield 'lists' => ['lists', FALSE, ['global_log_mode' => 'default', 'block_response' => 'nodata', 'block_log' => 'off'], ['null', 'on']];
	}

	/**
	 * A sender on 4.0 has its feeds as rows of the group. In settings without a mode `enabled`, or no choice, is a group that takes the global one. The
	 * scope "Lists" sends no settings: there it is the removed VIP response, which a user of 4.0 chose for the group, and so a null address that is logged.
	 *
	 * @param array<string, string> $global
	 * @param array{string, string} $vip
	 */
	#[DataProvider('scopesOfFourZero')]
	public function testAReceiveFromFourZeroIsSplitAsAnUpgradeThereWould(string $scope, bool $settings, array $global, array $vip): void
	{
		config_set_path(PFB_SECTIONS['sync'], ['syncscope' => $scope, 'varsynconchanges' => 'auto']);
		config_set_path(self::DNSBL, ['pfb_dnsbl' => 'on', 'global_log_mode' => 'default', 'block_response' => 'nodata', 'block_log' => 'off']);
		$group = static fn(string $name, array $cells): array => ['aliasname' => $name, 'description' => '', 'action' => 'unbound', 'cron' => 'EveryDay', 'dow' => '', 'sort' => 'sort', 'order' => 'default', 'custom' => '',
			'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => "https://feeds.example/{$name}.txt", 'header' => $name]]] + $cells;
		$sections = ['pfblockerngdnsbl' => ['config' => [$group('Vip', ['logging' => 'enabled']), $group('None', []), $group('Empty', ['logging' => []]), $group('Own', ['logging' => 'nodata_log'])]],
			'pfblockerngsync' => ['config' => [0 => $scope === PFB_SYNC_POLICY ? ['syncscope' => $scope] : ['varsynconchanges' => 'auto']]]]
			+ ($settings ? ['pfblockerngdnsblsettings' => ['config' => [0 => ['pfb_dnsbl' => 'on', 'global_log' => 'nxdomain']]]] : []);
		$this->assertNotSame([], $this->receive($sections));
		$this->assertEquals($global, array_intersect_key(config_get_path(self::DNSBL), $global + ['global_log' => 0]));
		$this->assertSame([['Vip', ...$vip, FALSE], ['None', ...$vip, FALSE], ['Empty', ...$vip, FALSE], ['Own', 'nodata', 'on', FALSE]],
			array_map(static fn(array $g): array => [$g['aliasname'], ...pfb_dnsbl_block_cells($g, 'logging'), isset($g['logging'])], config_get_path(self::GROUPS)));
	}

	/** An old cell that is no text is refused with its payload, as every other cell is: it must not become the default. */
	public function testAReceivedOldValueThatIsNoTextIsRefused(): void
	{
		config_set_path(PFB_SECTIONS['sync'], ['syncscope' => PFB_SYNC_POLICY, 'varsynconchanges' => 'auto']);
		config_set_path(self::DNSBL, ['pfb_dnsbl' => 'on', 'block_response' => 'nxdomain', 'block_log' => 'off', 'global_log_mode' => 'default']);
		foreach (['pfblockerngdnsblsettings/config/0/global_log', 'pfblockernggroupsdnsbl/config/0/logging'] as $cell) {
			$sections = self::payload();
			array_set_path($sections, $cell, ['x' => 'y']);
			$this->assertSame([], $this->receive($sections), $cell);
		}
	}

	/** The scope "Lists": the groups are split, and the global settings of this node stay. */
	public function testReceivedListsLeaveTheGlobalSettingsAlone(): void
	{
		config_set_path(self::DNSBL, $mine = ['pfb_dnsbl' => 'on', 'block_response' => 'nodata', 'block_log' => 'off', 'global_log_mode' => 'default']);
		$sections = array_diff_key(self::payload(), ['pfblockerngdnsblsettings' => 0]);
		$sections['pfblockerngsync'] = ['config' => [0 => ['varsynconchanges' => 'auto']]];
		$this->receive($sections);
		$this->assertSame($mine, config_get_path(self::DNSBL));
		$group = config_get_path(self::GROUPS)[0];
		$this->assertSame(['nodata', 'on', NULL], [$group['block_response'], $group['block_log'], $group['logging'] ?? NULL]);
	}

	/** @return iterable<string, array{string}> */
	public static function scopes(): iterable
	{
		yield 'policy' => [PFB_SYNC_POLICY];
		yield 'all' => ['all'];
		yield 'lists' => ['lists'];
	}

	/** The digests of the last accepted policy are of the old cells: a node that only received must not take the conversion for a change of its own. */
	#[DataProvider('scopes')]
	public function testTheConversionIsNoChangeOfThisNode(string $scope): void
	{
		foreach ([FALSE, TRUE] as $edited) {
			$GLOBALS['config'] = [];
			foreach (self::payload() as $section => $value) {
				config_set_path("installedpackages/{$section}", $value);
			}
			config_set_path(PFB_SECTIONS['sync'] . '/syncscope', $scope);
			$this->assertTrue(pfb_sync_receive_record('changed', pfb_sync_policy_current_digest(), '', $this->dir, legacy_digests: pfb_sync_legacy_digests(['all', 'lists'])));
			$this->assertTrue(pfb_sync_receive_suppressed(), 'vacuity guard: this node only received');
			if ($edited) {
				config_set_path(self::GROUPS . '/0/action', 'Disabled');
			}
			$this->assertTrue(pfb_feeds_convert_stored());
			$this->assertSame('nxdomain', config_get_path(self::DNSBL . '/block_response'));
			$this->assertSame(!$edited, pfb_sync_receive_suppressed());
		}
	}

	/** An old choice that this node changed since the last receive is still a change of its own after the conversion. */
	public function testAnEditOfTheOldValueIsStillSeen(): void
	{
		foreach (self::payload() as $section => $value) {
			config_set_path("installedpackages/{$section}", $value);
		}
		$this->assertTrue(pfb_sync_receive_record('changed', pfb_sync_policy_current_digest(), '', $this->dir, legacy_digests: pfb_sync_legacy_digests(['all', 'lists'])));
		$this->assertTrue(pfb_sync_receive_suppressed(), 'vacuity guard: this node only received');
		config_set_path(self::DNSBL . '/global_log', 'nodata');
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertFalse(pfb_sync_receive_suppressed());
	}
}
