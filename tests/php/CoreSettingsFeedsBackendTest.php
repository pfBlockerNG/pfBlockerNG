<?php

declare(strict_types=1);

require_once __DIR__ . '/ConfigXmlDiskTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6119: the settings adapter reads Core's feed projections (`feeds/ipv4`, `feeds/ipv6`, `feeds/dnsbl`) from config.xml's feeds and
 * groups, and merges a write of them back (pfb_core_shared_feeds() and its two others, whose rules SharedFeedsAdapterTest covers):
 *   - the revision covers every projection, and one write_config() stores all that a request changes; a refused one changes nothing;
 *   - the interfaces are looked up once for a request, and bindAddress with bindAddressV6 are one interface's (issue #3946);
 *   - `renamed` names the stored groups whose names Core cleaned (issue #3977), and `feedIds` is there once a conversion wrote some.
 */
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_request_refusal')]
#[CoversFunction('pfb_core_settings_serve')]
final class CoreSettingsFeedsBackendTest extends TestCase
{
	use ConfigXmlDiskTrait;

	private const A = 'aaaaaaaa-1111-4111-8111-111111111111';
	private const B = 'bbbbbbbb-2222-4222-8222-222222222222';
	private const FEEDS = 'installedpackages/pfblockerngfeedsv4/config';
	private const GROUPS = 'installedpackages/pfblockernggroupsv4/config';
	private const MESSAGE = '[pfBlockerNG] pfBlockerNG Core saved the settings';

	/** The interfaces the seam reports: realif => its IPv4 and its IPv6 address ('' for one it does not have). */
	private const INTERFACES = ['em0' => ['192.0.2.1', '2001:db8::1'], 'em1' => ['10.0.0.1', ''], 'em2' => ['', ''], 'em3' => ['', '2001:db8::3'],
		'em4' => ['0.0.0.0', ''], 'em5' => ['0.0.0.0', '']];

	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	/** @var list<string> every PHP warning, notice or deprecation the adapter raised in this test */
	private array $warnings = [];

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_core_feeds_backend_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pending";
		$GLOBALS['pfb']['metrics_lock'] = "{$this->dir}/metrics.lock";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog'] = '';
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb']['outpostdir'] = $this->dir;
		$this->warnings = [];
		set_error_handler(function (int $level, string $message): bool {
			$this->warnings[] = $message;
			return TRUE;
		});
	}

	protected function tearDown(): void
	{
		restore_error_handler();
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		foreach (['write_config_calls', 'write_config_args', 'write_config_result', 'write_config_hook', 'config_read_hook', 'config_read_calls'] as $global) {
			unset($GLOBALS["pfb_test_{$global}"]);
		}
		rmdir_recursive($this->dir);
	}

	/** A stored feed and a stored group of it, for each type. @return array<string, list<mixed>> config path => what is stored there */
	private static function stored(): array
	{
		$out = [];
		foreach (['v4' => ['Spam', 'Deny_Inbound'], 'v6' => ['Six', 'Match_Both'], 'dnsbl' => ['Ads', 'unbound']] as $kind => [$name, $action]) {
			$out["installedpackages/pfblockerngfeeds{$kind}/config"] = [['id' => self::A, 'name' => "{$name}Feed", 'url' => "https://example.org/{$kind}", 'state' => 'Whatever',
				'cron' => 'EveryDay', 'srcint' => '', 'other' => 'kept']];
			$out["installedpackages/pfblockernggroups{$kind}/config"] = [['aliasname' => $name, 'action' => $action, 'description' => 'kept',
				'item' => [['kind' => 'feed', 'feed' => self::A, 'state' => 'Enabled']]]];
		}
		return $out;
	}

	private static function feed(string $id, string $name, array $more = []): array
	{
		return $more + ['id' => $id, 'name' => $name, 'url' => 'https://example.org/x', 'cron' => 'EveryDay'];
	}

	/** @param array<string, list<mixed>> $sections config path => its groups; becomes config.xml and the file on disk */
	private function arrange(array $sections): void
	{
		foreach ($sections as $path => $groups) {
			config_set_path($path, $groups);
		}
		$this->configXmlOnDisk();
	}

	private function backend(array $request): array
	{
		return pfb_core_settings_backend($request, "{$this->dir}/node_exporter", static fn(): array => self::INTERFACES);
	}

	/** @return array<string, mixed> the adapter's read, which must answer every projection */
	private function read(): array
	{
		$reply = $this->backend(['version' => 1, 'op' => 'read']);
		$this->assertSame(['dns', 'feeds/ipv4', 'feeds/ipv6', 'feeds/dnsbl', 'schedule', 'ingest', 'policy/ip', 'feeds/geoip', 'policy/dnsbl', 'extras', 'hooks', 'maintenance', 'pfbdns', 'crowdsec', 'events', 'spoa', 'credentials', 'policy/clients'], array_keys($reply['settings'] ?? []), 'the read answers: ' . json_encode($reply));
		return $reply;
	}

	/** @return array<string, mixed> Core's write of $settings at $revision */
	private function write(array $settings, int $revision): array
	{
		return $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $revision, 'settings' => $settings]);
	}

	/** @return array<string, scalar> every leaf of config.xml by its path */
	private static function leaves(array $config, string $prefix = ''): array
	{
		$out = [];
		foreach ($config as $key => $value) {
			is_array($value) ? $out += self::leaves($value, "{$prefix}{$key}/") : $out["{$prefix}{$key}"] = $value;
		}
		return $out;
	}

	/** Issue #6119: a restored configuration of an earlier version is converted by the next read, with one write, and Core gets the pairs. */
	public function testAReadConvertsTheGroupsOfAnEarlierVersion(): void
	{
		$this->arrange(['installedpackages/pfblockernglistsv4/config' => [['aliasname' => 'G', 'action' => 'Deny_Both', 'cron' => 'EveryDay',
			'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://a.example/l', 'header' => 'Own']]]]]);
		$first = $this->read();
		$feed = config_get_path('installedpackages/pfblockerngfeedsv4/config')[0];
		$this->assertSame([[$feed['id'], 'Own']], array_map(static fn(array $f): array => [$f['id'], $f['name']], $first['settings']['feeds/ipv4']['feeds']));
		$this->assertSame(['ipv4' => [['Own', $feed['id']]]], $first['platform']['feedIds']);
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		$this->assertSame($first, $this->read());
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'once');
	}

	/** Without its groups Core would drop every list, so it keeps the settings that it has. */
	public function testAReadThatCannotConvertIsUnavailable(): void
	{
		$old = [['aliasname' => 'G', 'action' => 'Deny_Both', 'cron' => 'EveryDay', 'row' => []]];
		config_set_path('installedpackages/pfblockernglistsv4/config', $old);
		$this->configXmlOnDisk(FALSE);
		$reply = $this->backend(['version' => 1, 'op' => 'read']);
		$this->assertSame('unavailable', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertArrayNotHasKey('settings', $reply);
		$this->assertSame($old, config_get_path('installedpackages/pfblockernglistsv4/config'));
	}

	/** @return list<string> the leaves of config.xml that differ between two copies, added or removed ones included */
	private static function changedLeaves(array $before, array $after): array
	{
		$a = self::leaves($before);
		$b = self::leaves($after);
		return array_values(array_unique(array_merge(array_keys(array_diff_assoc($a, $b)), array_keys(array_diff_assoc($b, $a)))));
	}

	private function assertWritten(array $reply): void
	{
		$this->assertSame(['version' => 1, 'revision' => $this->read()['revision']], $reply, 'the reply is the revision config.xml projects now');
		$this->assertSame([self::MESSAGE], $GLOBALS['pfb_test_write_config_calls'], 'one write_config(), with the Core message');
		$this->assertFileExists("{$this->dir}/pending", 'the change applies on the next Update');
		$this->assertSame($this->disk, $GLOBALS['config'], 'what was written is what config.xml holds');
	}

	private function assertNothingWritten(array $before, string $why): void
	{
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], "{$why}: write_config() was called");
		$this->assertSame([], self::changedLeaves($before, $GLOBALS['config']), "{$why}: config.xml changed");
		$this->assertFileDoesNotExist("{$this->dir}/pending", "{$why}: pending changes were marked");
	}

	// ----- the read -----

	public function testTheReadAnswersEachTypeFromItsOwnSectionsAndTheRevisionCoversThem(): void
	{
		$this->arrange(self::stored());
		$read = $this->read();
		$this->assertSame(pfb_core_settings_revision($read['settings']), $read['revision']);
		foreach (['feeds/ipv4' => 'Spam', 'feeds/ipv6' => 'Six', 'feeds/dnsbl' => 'Ads'] as $projection => $name) {
			$value = $read['settings'][$projection];
			$this->assertSame([["{$name}Feed"], [$name], [self::A]], [array_column($value['feeds'], 'name'), array_column($value['groups'], 'name'),
				array_column($value['groups'][0]['entries'], 'ref')]);
			$moved = $read['settings'];
			$moved[$projection]['feeds'][0]['url'] .= '?moved';
			$this->assertNotSame($read['revision'], pfb_core_settings_revision($moved), "{$projection} moves the revision");
		}
	}

	/** Core gets which of its files and states are now a feed's; an empty map would be a list in JSON, so there is none. */
	public function testTheReadGivesTheIdsThatAConversionWrote(): void
	{
		$this->assertArrayNotHasKey('feedIds', $this->read()['platform']);
		$this->assertTrue(pfb_feed_ids_add(['ipv4' => [['Old', self::A]]]));
		$this->assertSame(['ipv4' => [['Old', self::A]]], $this->read()['platform']['feedIds']);
	}

	public function testBindAddressAndBindAddressV6AreTheAddressesOfTheSourceInterface(): void
	{
		$feeds = [];
		foreach (['Plain' => '', 'Local' => 'lo0', 'Dual' => 'em0', 'Four' => 'em1', 'Six' => 'em3', 'Later' => 'em4', 'None' => 'em2'] as $name => $srcint) {
			$feeds[] = self::feed(sprintf('%08d-1111-4111-8111-111111111111', count($feeds)), $name, ['srcint' => $srcint]);
		}
		$this->arrange([self::FEEDS => $feeds]);
		$this->assertSame(['Plain' => ['', ''], 'Local' => ['127.0.0.1', '::1'], 'Dual' => ['192.0.2.1', '2001:db8::1'], 'Four' => ['10.0.0.1', ''], 'Six' => ['', '2001:db8::3'],
			'Later' => ['0.0.0.0', ''], 'None' => ['0.0.0.0', '']], array_map(static fn(array $f): array => [$f['bindAddress'], $f['bindAddressV6']],
			array_column($this->read()['settings']['feeds/ipv4']['feeds'], NULL, 'name')), 'one on an interface without an address binds nothing');
	}

	/**
	 * The addresses the adapter reads with pfSense answering these; the config is restored in tearDown().
	 *
	 * @param array<string, string> $names realif => interface name
	 * @param array<string, string> $v4 realif => IPv4 address
	 * @param array<string, string> $v6 device => IPv6 address
	 * @param array<string, string> $inet6 interface name => the device pfSense gives for its IPv6
	 */
	private static function addressesFromPfSense(array $names, array $v4, array $v6, array $inet6 = []): array
	{
		$doubles = ['pfb_test_realif_list' => $names, 'pfb_test_find_interface_ip' => $v4, 'pfb_test_find_interface_ipv6' => $v6, 'pfb_test_real_interface_inet6' => $inet6];
		$prior = array_intersect_key($GLOBALS, $doubles);
		foreach ($doubles as $name => $value) {
			$GLOBALS[$name] = $value;
		}
		try {
			return pfb_core_interface_addresses();
		} finally {
			foreach (array_keys($doubles) as $name) {
				unset($GLOBALS[$name]);
			}
			foreach ($prior as $name => $value) {
				$GLOBALS[$name] = $value;
			}
		}
	}

	public function testAnInterfacesAddressesAreReadFromPfSenseAndAnUnspecifiedOrZonedOneIsNone(): void
	{
		$this->assertSame(['em0' => ['192.0.2.1', '2001:db8::1'], 'em1' => ['', '2001:db8::2'], 'em2' => ['', ''], 'em3' => ['', ''], 'em4' => ['192.0.2.4', '']],
			self::addressesFromPfSense(['em0' => 'wan', 'em1' => 'lan', 'em2' => 'opt1', 'em3' => 'opt2', 'em4' => 'opt3'],
				['em0' => '192.0.2.1', 'em1' => '0.0.0.0', 'em4' => '192.0.2.4'],
				['em0' => '2001:db8::1', 'em1' => '2001:db8::2', 'em2' => '::', 'em4' => 'fe80::1%em4']));
	}

	/** Core fails a feed with 0.0.0.0 and keeps its list; one that did not project would lose it at the next Update. */
	public function testAnUnspecifiedIPv4AddressIsGivenToCoreWhenTheInterfaceHasNoUsableIPv6One(): void
	{
		$this->assertSame(['em0' => ['0.0.0.0', ''], 'em1' => ['0.0.0.0', ''], 'em2' => ['0.0.0.0', '']],
			self::addressesFromPfSense(['em0' => 'wan', 'em1' => 'lan', 'em2' => 'opt1'], ['em0' => '0.0.0.0', 'em1' => '0.0.0.0', 'em2' => '0.0.0.0'],
				['em1' => '::', 'em2' => 'fe80::1%em2']));
	}

	/** @return array<string, array{0: string, 1: string, 2: string}> pfSense's IPv6 type, the device it names for IPv6, the IPv6 address read */
	public static function ipv6Devices(): array
	{
		return [
			'6rd'                                         => ['6rd', 'wan_stf', '2001:db8:6::1'],
			'6to4'                                        => ['6to4', 'wan_stf', '2001:db8:6::1'],
			'DHCPv6 on the port below PPPoE'              => ['dhcp6', 'em0', '2001:db8:e::1'],
			'SLAAC on the port below PPPoE'               => ['slaac', 'em0', '2001:db8:e::1'],
			'DHCPv6 over PPPoE'                           => ['dhcp6', 'pppoe0', '2001:db8:0::1'],
			// pfSense names the port below for these too, but gives a static address to the PPPoE device, and none to the port
			'a static address over PPPoE'                 => ['2001:db8:0::1', 'em0', '2001:db8:0::1'],
			'no IPv6 on PPPoE, the port is another\'s'    => ['', 'em0', '2001:db8:0::1'],
		];
	}

	#[DataProvider('ipv6Devices')]
	public function testTheIPv6AddressIsReadFromTheDeviceThatPfSenseKeepsItOn(string $type, string $device, string $address): void
	{
		config_set_path('interfaces/wan', ['if' => 'pppoe0', 'ipaddr' => 'pppoe', 'ipaddrv6' => $type]);

		$this->assertSame(['pppoe0' => ['192.0.2.1', $address]],
			self::addressesFromPfSense(['pppoe0' => 'wan'], ['pppoe0' => '192.0.2.1'],
				['pppoe0' => '2001:db8:0::1', 'em0' => '2001:db8:e::1', 'wan_stf' => '2001:db8:6::1'], ['wan' => $device]));
	}

	// ----- the write -----

	public function testAFeedOnAnInterfaceWithoutAnAddressYetKeepsItsInterfaceWhenWrittenBack(): void
	{
		$this->arrange([self::FEEDS => [self::feed(self::A, 'F', ['srcint' => 'em5'])]]);
		$read = $this->read();
		$read['settings']['feeds/ipv4']['feeds'][0]['updateFrequency'] = 'Weekly';
		$this->assertWritten($this->write($read['settings'], $read['revision']));
		$this->assertSame(['em5', 'Weekly'], [config_get_path(self::FEEDS . '/0/srcint'), config_get_path(self::FEEDS . '/0/cron')], 'em4 has the same addresses and comes first');
	}

	/** @return array<string, array{0: string, 1: string, 2: string, 3: ?string}> the stored srcint, the addresses Core writes, and the srcint stored then */
	public static function bindWrites(): array
	{
		return [
			'an interface with both'           => ['', '192.0.2.1', '2001:db8::1', 'em0'],
			'an interface with IPv6 alone'     => ['', '', '2001:db8::3', 'em3'],
			'from both to IPv4 alone'          => ['em0', '10.0.0.1', '', 'em1'],
			'from IPv6 alone to the default'   => ['em3', '', '', NULL],
			'loopback'                         => ['', '127.0.0.1', '::1', 'lo0'],
		];
	}

	#[DataProvider('bindWrites')]
	public function testTheAddressesOfAnInterfaceAreStoredAsThatInterface(string $was, string $v4, string $v6, ?string $srcint): void
	{
		$this->arrange([self::FEEDS => [self::feed(self::A, 'F', ['srcint' => $was])]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/ipv4']['feeds'][0] = ['bindAddress' => $v4, 'bindAddressV6' => $v6] + $settings['feeds/ipv4']['feeds'][0];
		$this->assertWritten($this->write($settings, $read['revision']));
		$this->assertSame($srcint, config_get_path(self::FEEDS . '/0/srcint'));
	}

	public function testAWriteOfWhatTheReadGaveChangesNothingAndKeepsTheStoredTokens(): void
	{
		$this->arrange(self::stored());
		$read = $this->read();
		$before = $GLOBALS['config'];
		$this->assertSame(['version' => 1, 'revision' => $read['revision']], $this->write($read['settings'], $read['revision']));
		$this->assertNothingWritten($before, 'an unchanged write');
	}

	public function testOneWriteCarriesADnsChangeAFeedChangeAndAGroupChange(): void
	{
		$this->arrange(self::stored());
		$read = $this->read();
		$settings = $read['settings'];
		$settings['dns']['idnBlockMalicious'] = !$settings['dns']['idnBlockMalicious'];
		$settings['feeds/ipv6']['feeds'][0]['state'] = 'hold';
		$settings['feeds/dnsbl']['groups'][0]['entries'][0]['action'] = 'permit';
		$before = $GLOBALS['config'];

		$this->assertWritten($this->write($settings, $read['revision']));

		$this->assertSame($settings, $this->read()['settings']);
		$this->assertEqualsCanonicalizing(['installedpackages/pfblockerngdnsblsettings/config/0/pfb_idn_block_malicious', 'installedpackages/pfblockernggroupsdnsbl/config/0/item/0/action',
			'installedpackages/pfblockerngfeedsv6/config/0/state'], self::changedLeaves($before, $GLOBALS['config']));
	}

	public function testAWriteOfNoFeedAndNoGroupLeavesNone(): void
	{
		$this->arrange(self::stored());
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/ipv4'] = ['feeds' => [], 'groups' => []];
		$this->assertWritten($this->write($settings, $read['revision']));
		$this->assertSame([[], [], 1], [config_get_path(self::FEEDS), config_get_path(self::GROUPS), count(config_get_path('installedpackages/pfblockerngfeedsv6/config'))]);
	}

	/** @return array<string, array{0: Closure(array<string, mixed>): mixed, 1: string}> the value of feeds/ipv4 that Core sends, the field named */
	public static function invalidValues(): array
	{
		return [
			'no feeds'                      => [static fn(array $v): array => ['groups' => []], 'feeds/ipv4.feeds'],
			'a field of a former version'   => [static fn(array $v): array => ['feeds' => [['header' => 'F'] + $v['feeds'][0]]] + $v, 'feeds/ipv4.feeds[0].header'],
			'an address no interface holds' => [static fn(array $v): array => ['feeds' => [['bindAddress' => '198.51.100.9'] + $v['feeds'][0]]] + $v, 'feeds/ipv4.feeds[0].bindAddress'],
			'a pair no interface holds'     => [static fn(array $v): array => ['feeds' => [['bindAddress' => '10.0.0.1', 'bindAddressV6' => '2001:db8::1'] + $v['feeds'][0]]] + $v, 'feeds/ipv4.feeds[0].bindAddress'],
			'an entry of no feed'           => [static fn(array $v): array => ['feeds' => []] + $v, 'feeds/ipv4.groups[0].entries[0].ref'],
			'no object'                     => [static fn(array $v): string => 'x', 'feeds/ipv4'],
		];
	}

	#[DataProvider('invalidValues')]
	public function testAnInvalidValueIsRefusedNamingItAndChangesNothing(Closure $edit, string $field): void
	{
		$this->arrange(self::stored());
		$read = $this->read();
		$before = $GLOBALS['config'];
		$reply = $this->write(['feeds/ipv4' => $edit($read['settings']['feeds/ipv4'])] + $read['settings'], $read['revision']);
		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertContains($field, array_column($reply['error']['fieldErrors'], 'field'));
		$this->assertNothingWritten($before, $field);
	}

	/** An interface that lost its address after Core's read: the write names the feed, and does not take the default route for it. */
	public function testAFeedThatLostItsInterfaceSinceCoresReadIsRefused(): void
	{
		$this->arrange([self::FEEDS => [self::feed(self::A, 'F', ['srcint' => 'em0'])]]);
		$read = $this->read();
		$before = $GLOBALS['config'];
		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $read['settings']], "{$this->dir}/node_exporter",
			static fn(): array => ['em0' => ['', '']]);
		$this->assertContains('feeds/ipv4.feeds[0].bindAddress', array_column($reply['error']['fieldErrors'] ?? [], 'field'), json_encode($reply));
		$this->assertNothingWritten($before, 'a feed without its interface');
	}

	#[DataProvider('refusedWrites')]
	public function testAWriteThatPfSenseRefusesIsUnavailable(mixed $answer): void
	{
		$this->arrange(self::stored());
		$this->configXmlOnDisk($answer);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/ipv4']['feeds'][0]['state'] = 'hold';
		$this->assertSame('unavailable', $this->write($settings, $read['revision'])['error']['code'] ?? NULL);
		$this->assertFileDoesNotExist("{$this->dir}/pending");
	}

	/** @return callable(): array<string, array{0: string, 1: string}> a lookup that counts its calls in $calls and answers $maps in turn (the last one thereafter) */
	private static function lookup(int &$calls, array ...$maps): callable
	{
		return static function () use (&$calls, $maps): array {
			return $maps[min($calls++, count($maps) - 1)];
		};
	}

	public function testTheInterfaceLookupRunsOnceForARequest(): void
	{
		$this->arrange([self::FEEDS => [self::feed(self::A, 'A', ['srcint' => 'em0']), self::feed(self::B, 'B', ['srcint' => 'em1'])],
			'installedpackages/pfblockerngfeedsdnsbl/config' => [self::feed(self::A, 'D', ['srcint' => 'em0'])]]);
		$calls = 0;
		$read = pfb_core_settings_backend(['version' => 1, 'op' => 'read'], "{$this->dir}/node_exporter", self::lookup($calls, self::INTERFACES));
		$this->assertSame([['192.0.2.1', '10.0.0.1'], 1], [array_column($read['settings']['feeds/ipv4']['feeds'], 'bindAddress'), $calls]);

		// An address that passed the check is stored as its interface, even if a second lookup would answer otherwise
		$settings = $read['settings'];
		$settings['feeds/ipv4']['feeds'][0] = ['bindAddress' => '10.0.0.1', 'bindAddressV6' => ''] + $settings['feeds/ipv4']['feeds'][0];
		$calls = 0;
		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings], "{$this->dir}/node_exporter",
			self::lookup($calls, self::INTERFACES, ['em0' => ['192.0.2.1', ''], 'em1' => ['', '']]));
		$this->assertArrayNotHasKey('error', $reply, json_encode($reply));
		$this->assertSame(['em1', 1], [config_get_path(self::FEEDS . '/0/srcint'), $calls]);
	}

	// ----- names that Core cleans -----

	public function testAGroupWhoseNameIsNotCleanYet(): void
	{
		$stored = self::stored();
		$stored['installedpackages/pfblockernggroupsdnsbl/config'][] = ['aliasname' => 'Ad s!', 'action' => 'unbound', 'description' => 'mine'];
		$this->arrange($stored);
		$read = $this->read();
		$settings = $read['settings'];
		$this->assertSame(['Ads', 'Ad s!'], array_column($settings['feeds/dnsbl']['groups'], 'name'), 'as stored: Core cleans it');
		$this->assertSame(['Ads'], array_column($settings['policy/dnsbl']['groups'], 'name'), 'the clean one only, until the write-back cleans the other');

		// Core has a group of the clean name, so it leaves this one out; then another name, which it stores
		foreach (['' => 'Ad s!', 'Adz' => 'Adz'] as $clean => $want) {
			$settings['feeds/dnsbl']['groups'] = [$read['settings']['feeds/dnsbl']['groups'][0], ...($clean === '' ? [] : [['name' => $clean] + $read['settings']['feeds/dnsbl']['groups'][1]])];
			$settings['feeds/dnsbl']['feeds'][0]['hour'] = $clean === '' ? 5 : 6;	// a change, so that the write stores something
			$GLOBALS['pfb_test_write_config_calls'] = [];
			$this->assertWritten($this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings,
				'renamed' => ['feeds/dnsbl' => ['name' => ['Ad s!' => $clean]]]]));
			$this->assertSame([$want, 'mine'], [config_get_path('installedpackages/pfblockernggroupsdnsbl/config/1/aliasname'), config_get_path('installedpackages/pfblockernggroupsdnsbl/config/1/description')]);
		}
	}

	/** Issue #6548: the check of a changed action reads the stored group that the merge changes, in every list of IP groups. */
	public function testAStoredOpenPermitOfAGroupThatCoreCleanedTheNameOfStaysAndANewOneIsRefused(): void
	{
		$stored = self::stored();
		$stored['installedpackages/pfblockernggroupsv6/config'][] = ['aliasname' => 'C D', 'action' => 'Permit_Both'];
		$this->arrange($stored);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/ipv6']['groups'][1]['name'] = 'CD';
		$settings['feeds/ipv6']['feeds'][0]['hour'] = 5;	// a change, so that the write stores something
		$request = ['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'renamed' => ['feeds/ipv6' => ['name' => ['C D' => 'CD']]]];

		$open = $settings;
		$open['feeds/ipv6']['groups'][0]['action'] = 'Permit_Inbound';
		$reply = $this->backend($request + ['settings' => $open]);
		$this->assertSame(['invalid_argument', 'feeds/ipv6.groups[0].action'], [$reply['error']['code'] ?? NULL, $reply['error']['fieldErrors'][0]['field'] ?? NULL], json_encode($reply));

		$this->assertWritten($this->backend($request + ['settings' => $settings]));
		$this->assertSame(['CD', 'Permit_Both'], [config_get_path('installedpackages/pfblockernggroupsv6/config/1/aliasname'), config_get_path('installedpackages/pfblockernggroupsv6/config/1/action')]);
	}

	/** @return array<string, array{mixed}> renamed members the adapter refuses */
	public static function invalidRenamed(): array
	{
		return [
			'not a map'             => ['names'],
			'an unknown projection' => [['feeds/geoip' => ['name' => ['a b' => 'ab']]]],
			'an unknown field'      => [['feeds/ipv4' => ['url' => ['a b' => 'ab']]]],
			'the header of before'  => [['feeds/ipv4' => ['header' => ['a b' => 'ab']]]],
			'a value no string'     => [['feeds/ipv4' => ['name' => ['a b' => 1]]]],
			'a field no map'        => [['feeds/ipv4' => ['name' => 'ab']]],
		];
	}

	#[DataProvider('invalidRenamed')]
	public function testAWriteWhoseRenamedIsNotAMapOfGroupNamesIsRefusedAndChangesNothing(mixed $renamed): void
	{
		$this->arrange(self::stored());
		$read = $this->read();
		$before = $GLOBALS['config'];
		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $read['settings'],
			'renamed' => $renamed]);
		$this->assertSame(['invalid_argument', 'renamed'], [$reply['error']['code'] ?? NULL, $reply['error']['fieldErrors'][0]['field'] ?? NULL], json_encode($reply));
		$this->assertNothingWritten($before, 'a refused renamed');
	}
}
