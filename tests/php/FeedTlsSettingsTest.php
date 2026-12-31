<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/** Issue #6582 -- a feed's Download Mode Flex became two settings, Skip Certificate Check and Allow TLS 1.0 and 1.1, on every path that brings a feed. */
#[CoversFunction('pfb_feed_tls_cells')]
#[CoversFunction('pfb_feeds_without_flex')]
#[CoversFunction('pfb_feeds_convert')]
#[CoversFunction('pfb_feeds_convert_stored')]
#[CoversFunction('pfb_feed_credentials_convert')]
#[CoversFunction('pfb_shared_feed_native')]
#[CoversFunction('pfb_shared_feed_faults')]
#[CoversFunction('pfb_core_shared_feeds_merge')]
#[CoversFunction('pfb_sync_incoming_now')]
#[CoversFunction('pfb_sync_lists_local')]
final class FeedTlsSettingsTest extends TestCase
{
	private const FEEDS = ['ipv4' => 'installedpackages/pfblockerngfeedsv4/config', 'ipv6' => 'installedpackages/pfblockerngfeedsv6/config', 'dnsbl' => 'installedpackages/pfblockerngfeedsdnsbl/config'];
	private const GROUPS = 'installedpackages/pfblockernggroupsv4/config';
	private const A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
	private const B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
	private const BOTH = ['skip_cert' => 'on', 'old_tls' => 'on'];
	private const DOUBLES = ['pfb_test_core_call', 'pfb_test_write_config_calls', 'pfb_test_write_config_hook', 'pfb_test_write_config_result', 'pfb_test_file_notices', 'pfb_test_config_read_hook'];

	private array $prior;
	private string $dir;

	protected function setUp(): void
	{
		$this->prior = array_intersect_key($GLOBALS, array_flip(['pfb', 'config', ...self::DOUBLES]));
		foreach (self::DOUBLES as $name) {
			unset($GLOBALS[$name]);
		}
		$this->dir = sys_get_temp_dir() . '/pfb_feed_tls_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['pfb']['outpostdir'] = $GLOBALS['pfb']['dbdir'] = $this->dir;
		$GLOBALS['pfb']['log'] = $GLOBALS['pfb']['errlog'] = "{$this->dir}/log";
		$GLOBALS['pfb']['feeds'] = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/feeds.bundle';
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

	private static function feed(array $more = [], string $id = self::A, string $name = 'Mine'): array
	{
		return $more + ['id' => $id, 'name' => $name, 'url' => 'https://' . strtolower($name) . '.example/l', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay'];
	}

	private static function group(array $ids, array $more = []): array
	{
		return $more + ['aliasname' => 'G', 'description' => '', 'action' => 'Deny_Both', 'item' => array_map(static fn(string $id): array => ['kind' => 'feed', 'state' => 'Enabled', 'feed' => $id], $ids)];
	}

	/** @return array{0: mixed, 1: mixed, 2: mixed} the cells that this is about */
	private static function cells(array $feed): array
	{
		return [$feed['state'] ?? NULL, $feed['skip_cert'] ?? NULL, $feed['old_tls'] ?? NULL];
	}

	private static function read(string $gtype = 'ipv4'): array
	{
		return array_values(pfb_core_shared_feeds("feeds/{$gtype}", static fn(): array => [])['feeds']);
	}

	/** @return iterable<string, array{array<string, mixed>, array{mixed, mixed, mixed}}> the cells of a stored feed => what they become */
	public static function storedCells(): iterable
	{
		yield 'Flex' => [['state' => 'Flex'], ['Enabled', 'on', 'on']];
		yield 'Flex with an empty set' => [['state' => 'Flex', 'credential' => ''], ['Enabled', 'on', 'on']];
		yield 'Flex with a set, for which it did nothing' => [['state' => 'Flex', 'credential' => 'paid'], ['Enabled', NULL, NULL]];
		yield 'both settings with a set' => [self::BOTH + ['credential' => 'paid'], ['Enabled', NULL, NULL]];
		yield 'one setting' => [['state' => 'Hold', 'old_tls' => 'on'], ['Hold', NULL, 'on']];
		yield 'Normal' => [[], ['Enabled', NULL, NULL]];
		yield 'Hold' => [['state' => 'Hold'], ['Hold', NULL, NULL]];
	}

	/** An upgrade, and a backup that is restored: the same function converts the stored feeds of every type, once, and says which. */
	#[DataProvider('storedCells')]
	public function testTheStoredFeedsAreConverted(array $cells, array $now): void
	{
		foreach (self::FEEDS as $path) {
			config_set_path($path, [self::feed(), self::feed($cells, self::B, 'Other')]);
		}
		$this->assertTrue(pfb_feeds_convert_stored());
		$changes = self::cells(self::feed($cells)) !== $now;
		$this->assertCount($changes ? 1 : 0, $GLOBALS['pfb_test_write_config_calls'] ?? []);
		foreach (self::FEEDS as $path) {
			$this->assertSame(self::feed(), config_get_path($path)[0], 'another feed stays as it is');
			$feed = config_get_path($path)[1];
			$this->assertSame($now, self::cells($feed));
			$this->assertEquals(array_diff_key(self::feed($cells, self::B, 'Other'), ['state' => 0] + self::BOTH), array_diff_key($feed, ['state' => 0] + self::BOTH), 'and so does the rest of this one');
		}
		$notices = implode("\n", array_map(static fn(array $call): string => implode(' ', array_filter($call, 'is_string')), $GLOBALS['pfb_test_file_notices'] ?? []));
		$this->assertSame(($cells['state'] ?? '') === 'Flex' && $now[1] === 'on', str_contains($notices, 'Other'), 'the notice names a feed that got the two settings');
		$this->assertStringNotContainsString('Mine', $notices);

		$converted = $GLOBALS['config'];
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame($converted, $GLOBALS['config']);
		$this->assertCount($changes ? 1 : 0, $GLOBALS['pfb_test_write_config_calls'] ?? [], 'a second run writes nothing');
	}

	/** A 4.0 configuration has its feeds as rows of the groups. */
	public function testAFeedOf40IsConverted(): void
	{
		$row = static fn(string $name, string $state, array $more = []): array => $more + ['format' => 'auto', 'state' => $state, 'url' => 'https://same.example/l', 'header' => $name];
		config_set_path('installedpackages/pfblockernglistsv4/config', [['aliasname' => 'G', 'action' => 'Deny_Both', 'cron' => 'EveryDay', 'row' => [$row('Checked', 'Enabled'), $row('Flexible', 'Flex')]]]);
		$this->assertTrue(pfb_feeds_convert_stored());
		$feeds = array_column(config_get_path(self::FEEDS['ipv4']), NULL, 'name');
		$this->assertSame([['Enabled', NULL, NULL], ['Enabled', 'on', 'on']], [self::cells($feeds['Checked']), self::cells($feeds['Flexible'])],
			'one source, but a feed that checks the certificate and one that does not stay two');
	}

	/** What Core gets of a feed: never one of the two beside a credential set, or it would refuse all settings. */
	public function testCoreGetsTheTwoSettings(): void
	{
		$tls = static fn(array $feed): array => [$feed['state'], $feed['skipCertificateCheck'], $feed['allowOldTls']];
		foreach ([[['skip_cert' => 'on'], ['enabled', TRUE, FALSE]], [['old_tls' => 'on', 'state' => 'Hold'], ['hold', FALSE, TRUE]], [['skip_cert' => 'yes', 'old_tls' => ['on']], ['enabled', FALSE, FALSE]],
			[['credential' => 'paid'] + self::BOTH, ['enabled', FALSE, FALSE]]] as [$cells, $want]) {
			config_set_path(self::FEEDS['ipv4'], [self::feed($cells)]);
			$this->assertSame([$want], array_map($tls, self::read()), json_encode($cells));
		}
	}

	#[TestWith(['skipCertificateCheck', TRUE])]
	#[TestWith(['allowOldTls', TRUE])]
	#[TestWith(['allowOldTls', 'on'])]
	#[TestWith(['state', 'flex'])]
	public function testAFeedThatCoreWouldRefuseIsAFault(string $field, mixed $value): void
	{
		config_set_path(self::FEEDS['ipv4'], [self::feed(['credential' => 'paid'])]);
		$feed = self::read()[0];
		$faults = static fn(array $feed): array => array_column(pfb_shared_feed_faults($feed, 'ipv4', 'f', static fn(): array => [], []), 'field');
		$this->assertSame([], $faults($feed));
		$this->assertSame(["f.{$field}"], $faults([$field => $value] + $feed));
	}

	/** A change through Core's API is written to the cells, and one that is off again has none. */
	public function testASaveOfCoreIsStored(): void
	{
		config_set_path(self::FEEDS['ipv4'], [self::feed()]);
		foreach ([[TRUE, FALSE], [TRUE, TRUE], [FALSE, TRUE], [FALSE, FALSE]] as [$skip, $old]) {
			$merged = pfb_core_shared_feeds_merge('feeds/ipv4', ['feeds' => [['skipCertificateCheck' => $skip, 'allowOldTls' => $old] + self::read()[0]], 'groups' => []], static fn(): array => []);
			config_set_path(self::FEEDS['ipv4'], $merged[self::FEEDS['ipv4']]);
			$this->assertEquals(self::feed(($skip ? ['skip_cert' => 'on'] : []) + ($old ? ['old_tls' => 'on'] : [])), config_get_path(self::FEEDS['ipv4'])[0]);
		}
	}

	/** A key in the address of such a feed is not moved to a credential set, with which the feed would stop downloading. */
	#[TestWith([['state' => 'Flex']])]
	#[TestWith([['skip_cert' => 'on']])]
	#[TestWith([['old_tls' => 'on']])]
	public function testAKeyStaysInTheAddressOfSuchAFeed(array $cells): void
	{
		$url = ['url' => 'https://api.qfeeds.com/api?feed_type=malware_ip&api_token=s3cret'];
		$convert = static fn(array $feed): array => pfb_feed_credentials_convert([self::FEEDS['ipv4'] => [$feed]], TRUE);
		$this->assertCount(1, $convert(self::feed($url))[1], 'vacuity guard: without the setting it is moved');
		$this->assertSame([[], [], []], $convert(self::feed($url + $cells)));
	}

	/** @return array<string, mixed> what a node of the version before sends */
	private static function payload(string $scope): array
	{
		return ['pfblockerngfeedsv4' => ['config' => [self::feed(['state' => 'Flex']), self::feed(['state' => 'Flex', 'credential' => 'paid'], self::B, 'Set')]], 'pfblockernggroupsv4' => ['config' => [self::group([self::A, self::B])]],
			'pfblockerngsync' => ['config' => [0 => $scope === PFB_SYNC_POLICY ? ['syncscope' => $scope] : ['varsynconchanges' => 'auto']]]]
			+ ($scope === 'lists' ? [] : ['pfblockerngipsettings' => ['config' => [0 => ['pfb_agateway' => '']]]]);
	}

	/** Runs a receive and writes its result, as pfSense does. */
	private function receive(array $sections): array
	{
		$result = array_diff_key(pfblockerng_plugin_xmlrpc_recv(['installedpackages' => $sections]), ['xmlrpc_recv_result' => 0]);
		foreach ($result as $path => $value) {
			config_set_path($path, $value);
		}
		return $result;
	}

	#[TestWith([PFB_SYNC_POLICY])]
	#[TestWith(['all'])]
	#[TestWith(['lists'])]
	public function testAReceivedFeedIsConvertedAndARepeatChangesNothing(string $scope): void
	{
		config_set_path(PFB_SECTIONS['sync'], ['syncscope' => $scope, 'varsynconchanges' => 'auto']);
		$this->assertNotSame([], $this->receive(self::payload($scope)));
		$this->assertSame([['Enabled', 'on', 'on'], ['Enabled', NULL, NULL]], array_map(self::cells(...), config_get_path(self::FEEDS['ipv4'])));
		$stored = $GLOBALS['config'];
		$this->receive(self::payload($scope));
		$this->assertSame($stored, $GLOBALS['config']);
	}

	/**
	 * A receiver of an earlier version does not know the two cells. It stores them as it stores any cell that it does not know, so that they hold once it
	 * is upgraded: what is true of this version for a cell of a later one was true of that version for these two.
	 */
	#[TestWith([PFB_SYNC_POLICY])]
	#[TestWith(['all'])]
	#[TestWith(['lists'])]
	public function testAReceiverKeepsACellThatItDoesNotKnow(string $scope): void
	{
		config_set_path(PFB_SECTIONS['sync'], ['syncscope' => $scope, 'varsynconchanges' => 'auto']);
		$sections = self::payload($scope);
		$sections['pfblockerngfeedsv4']['config'][0] = self::feed(['of_a_later_version' => 'on'] + self::BOTH);
		foreach (['the first', 'a repeat'] as $time) {
			$this->receive($sections);
			$this->assertSame(['of_a_later_version' => 'on'] + self::BOTH, array_intersect_key(config_get_path(self::FEEDS['ipv4'])[0], ['of_a_later_version' => 0] + self::BOTH), $time);
		}
	}

	/**
	 * A 4.0 node sends its feeds as rows of the groups, and only the types that it has. A feed of another type that this node has not converted yet
	 * stays, and one that comes beside the rows is converted too.
	 */
	public function testARowOfAnotherTypeTouchesNoOtherFeed(): void
	{
		$rows = ['pfblockernglistsv4' => ['config' => [['aliasname' => 'G', 'action' => 'Deny_Both', 'cron' => 'EveryDay', 'row' => [['format' => 'auto', 'state' => 'Flex', 'url' => 'https://x.example/l', 'header' => 'X']]]]]];
		$six = ['pfblockerngfeedsv6' => ['config' => [self::feed(['state' => 'Flex'])]], 'pfblockernggroupsv6' => ['config' => [self::group([self::A])]]];
		$own = pfb_sync_incoming_now($rows, $six);
		$this->assertSame(['Enabled', 'on', 'on'], self::cells($own['pfblockerngfeedsv4']['config'][0]));
		$this->assertArrayNotHasKey('pfblockerngfeedsv6', $own, 'the sender sent nothing of this type');
		foreach ([[], $six] as $current) {
			$this->assertSame([['Enabled', 'on', 'on']], array_map(self::cells(...), pfb_sync_incoming_now($rows + $six, $current)['pfblockerngfeedsv6']['config']));
		}
	}

	/** The digests of the last receive are of the old cell: a node that only received must not take the conversion for a change of its own. */
	#[TestWith([PFB_SYNC_POLICY])]
	#[TestWith(['all'])]
	#[TestWith(['lists'])]
	public function testTheConversionIsNoChangeOfThisNode(string $scope): void
	{
		foreach ([FALSE, TRUE] as $edited) {
			$GLOBALS['config'] = [];
			foreach (self::payload($scope) as $section => $value) {
				config_set_path("installedpackages/{$section}", $value);
			}
			config_set_path(PFB_SECTIONS['sync'] . '/syncscope', $scope);
			$this->assertTrue(pfb_sync_receive_record('changed', pfb_sync_policy_current_digest(), '', $this->dir, legacy_digests: pfb_sync_legacy_digests(['all', 'lists'])));
			$this->assertTrue(pfb_sync_receive_suppressed(), 'vacuity guard: this node only received');
			if ($edited) {
				config_set_path(self::GROUPS . '/0/action', 'Disabled');
			}
			$this->assertTrue(pfb_feeds_convert_stored());
			$this->assertSame(['Enabled', 'on', 'on'], self::cells(config_get_path(self::FEEDS['ipv4'])[0]));
			$this->assertSame(!$edited, pfb_sync_receive_suppressed());
		}
	}

	/** A sync of the lists alone keeps an Exempt group of this node: its feed is the sender's only when both check the certificate in the same way. */
	#[TestWith([[], TRUE])]
	#[TestWith([['skip_cert' => 'on'], FALSE])]
	#[TestWith([['old_tls' => 'on'], FALSE])]
	public function testAFeedWithAnotherTlsSettingIsAnotherFeed(array $cells, bool $same): void
	{
		$current = ['pfblockerngfeedsv4' => ['config' => [self::feed($cells, self::B)]], 'pfblockernggroupsv4' => ['config' => [self::group([self::B], ['aliasname' => 'Ex', 'action' => 'Exempt'])]]];
		$got = pfb_sync_lists_local(['pfblockerngfeedsv4' => ['config' => [self::feed()]], 'pfblockernggroupsv4' => ['config' => [self::group([self::A])]]], $current);
		$this->assertCount($same ? 1 : 2, $got['pfblockerngfeedsv4']['config']);
		$this->assertSame($same ? self::A : self::B, $got['pfblockernggroupsv4']['config'][1]['item'][0]['feed']);
	}

	/** The same feed here, in an Exempt group and not converted yet: it is still the sender's feed. */
	public function testAFeedThatIsNotConvertedYetIsStillTheFeedOfTheSender(): void
	{
		config_set_path(self::FEEDS['ipv4'], [self::feed(['state' => 'Flex'], self::B)]);
		config_set_path(self::GROUPS, [self::group([self::B], ['aliasname' => 'Ex', 'action' => 'Exempt'])]);
		$this->receive(self::payload('lists'));
		$this->assertSame(['Mine', 'Set'], array_column(config_get_path(self::FEEDS['ipv4']), 'name'));
	}
}
