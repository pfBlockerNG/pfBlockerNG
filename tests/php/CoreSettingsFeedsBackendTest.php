<?php

declare(strict_types=1);

require_once __DIR__ . '/ConfigXmlDiskTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3937: the settings adapter writes Core's feed projections (`feeds/ipv4`, `feeds/ipv6`, `feeds/dnsbl`) into config.xml by
 * merging, never by rewriting:
 *   - groups are matched by name and feeds by header; only the config.xml keys whose native value differs from what the read gives
 *     are written, so a stored token the read normalizes stays as it is until Core changes that field;
 *   - a new group or feed is appended with its projected keys only; a projected one missing from Core's list is deleted;
 *   - what does not project (a group or feed the read leaves out, a key no native field maps to) is never touched;
 *   - credentials go back into the URL's userinfo, a file:// URL back to its local path, an ASN source is stored HTML-escaped;
 *   - bindAddress and bindAddressV6 are an interface's IPv4 and IPv6 address, mapped together to and from `srcint` through the
 *     adapter's interface seam; a pair no interface has, like any value outside a field's rule, is invalid_argument naming the
 *     field, and changes nothing.
 *   - the adapter leaves out and never touches what it cannot project faithfully (issue #3946): a group whose Source Interface does not
 *     resolve to an address, whose name or whose rows' headers Core can then not repeat; a custom list is read as valid UTF-8, a script
 *     name is a plain file name, and a changed custom list is flagged for a rebuild, as the Groups editor flags it, once the write is stored.
 */
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_request_refusal')]
#[CoversFunction('pfb_core_settings_serve')]
final class CoreSettingsFeedsBackendTest extends TestCase
{
	use ConfigXmlDiskTrait;

	private const V4 = 'installedpackages/pfblockernglistsv4/config';
	private const V6 = 'installedpackages/pfblockernglistsv6/config';
	private const DNSBL = 'installedpackages/pfblockerngdnsbl/config';
	private const MESSAGE = '[pfBlockerNG] pfBlockerNG Core saved the settings';

	/** The interfaces the seam reports: realif => its IPv4 and its IPv6 address ('' for one it does not have). */
	private const INTERFACES = ['em0' => ['192.0.2.1', '2001:db8::1'], 'em1' => ['10.0.0.1', ''], 'em2' => ['', ''], 'em3' => ['', '2001:db8::3'],
		'em4' => ['0.0.0.0', ''], 'em5' => ['0.0.0.0', '']];

	/** The list folders a rebuild marker lands in, each as the sandbox folder name => the $pfb key that holds its path. */
	private const LIST_FOLDERS = ['deny' => 'denydir', 'permit' => 'permitdir', 'match' => 'matchdir', 'native' => 'nativedir', 'dnsbl' => 'dnsdir'];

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
		foreach (self::LIST_FOLDERS as $folder => $key) {
			$this->assertTrue(mkdir("{$this->dir}/{$folder}", 0700));
			$GLOBALS['pfb'][$key] = "{$this->dir}/{$folder}";
		}
		// The adapter process never sets these (only the update pass does)
		unset($GLOBALS['pfb']['reuse'], $GLOBALS['pfb']['reuse_dnsbl']);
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

	/** An IPv4 group as the Groups editor stores it: keys no native field maps to, legacy tokens, and a row that does not project. */
	private static function v4Group(): array
	{
		return [
			'aliasname' => 'Spam', 'description' => 'kept', 'action' => 'Deny_Inbound', 'cron' => 'EveryDay', 'sort' => 'sort', 'aliaslog' => 'enabled',
			'srcint' => '', 'script_pre' => '', 'script_post' => '', 'custom' => '', 'suppression_cidr' => 'Disabled', 'whois_convert' => '',
			'schedule_override' => '', 'autoproto_in' => 'any',
			'row' => [
				['format' => 'Auto', 'state' => 'Whatever', 'url' => 'https://example.org/a.txt', 'header' => 'A'],
				['format' => 'auto', 'state' => 'Enabled', 'url' => '', 'header' => 'Inert'],
				['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://example.org/b.txt', 'header' => 'B'],
			],
		];
	}

	private static function v6Group(): array
	{
		return ['aliasname' => 'Six', 'action' => 'Match_Both', 'cron' => 'Never', 'aliaslog' => 'enabled',
			'row' => [['format' => 'rsync', 'state' => 'Enabled', 'url' => 'rsync://example.org/six.txt', 'header' => 'S']]];
	}

	private static function dnsblGroup(): array
	{
		return ['aliasname' => 'Ads', 'action' => 'unbound', 'cron' => 'Never', 'logging' => 'enabled', 'order' => 'default', 'filter_top1m' => '',
			'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://example.com/hosts', 'header' => 'H', 'action' => 'Permit']]];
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

	/** @return list<string> the leaves of config.xml that differ between two copies, added or removed ones included */
	private static function changedLeaves(array $before, array $after): array
	{
		$a = self::leaves($before);
		$b = self::leaves($after);
		return array_values(array_unique(array_merge(array_keys(array_diff_assoc($a, $b)), array_keys(array_diff_assoc($b, $a)))));
	}

	/** $value with every map's keys sorted: a stored group compared key by key, whatever order the writer set them in */
	private static function sorted(mixed $value): mixed
	{
		if (!is_array($value)) {
			return $value;
		}
		if (!array_is_list($value)) {
			ksort($value);
		}
		return array_map(self::sorted(...), $value);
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

	public function testTheReadAnswersEachGroupTypeFromItsOwnSectionAndTheRevisionCoversThem(): void
	{
		$this->arrange([self::V4 => [self::v4Group()], self::V6 => [self::v6Group()], self::DNSBL => [self::dnsblGroup()]]);

		$read = $this->read();

		$this->assertSame(['Spam'], array_column($read['settings']['feeds/ipv4']['groups'], 'name'));
		$this->assertSame(['A', 'B'], array_column($read['settings']['feeds/ipv4']['groups'][0]['entries'], 'header'), 'the enabled row with no source does not project');
		$this->assertSame(['Six'], array_column($read['settings']['feeds/ipv6']['groups'], 'name'));
		$this->assertSame(['Ads'], array_column($read['settings']['feeds/dnsbl']['groups'], 'name'));
		$this->assertSame('permit', $read['settings']['feeds/dnsbl']['groups'][0]['entries'][0]['action']);
		$this->assertSame(pfb_core_settings_revision($read['settings']), $read['revision'], 'the revision is the one of all four projections');
		foreach (['feeds/ipv4', 'feeds/ipv6', 'feeds/dnsbl'] as $projection) {
			$moved = $read['settings'];
			$moved[$projection]['groups'][0]['entries'][0]['url'] .= '?moved';
			$this->assertNotSame($read['revision'], pfb_core_settings_revision($moved), "{$projection} moves the revision");
		}
	}

	public function testBindAddressAndBindAddressV6AreTheAddressesOfTheSourceInterface(): void
	{
		$groups = [];
		foreach (['Plain' => '', 'Local' => 'lo0', 'Dual' => 'em0', 'Four' => 'em1', 'Six' => 'em3'] as $name => $srcint) {
			$groups[] = ['aliasname' => $name, 'action' => 'Disabled', 'cron' => 'Never', 'srcint' => $srcint];
		}
		$this->arrange([self::V4 => $groups]);

		$read = $this->read();

		$this->assertSame(['Plain' => ['', ''], 'Local' => ['127.0.0.1', '::1'], 'Dual' => ['192.0.2.1', '2001:db8::1'], 'Four' => ['10.0.0.1', ''], 'Six' => ['', '2001:db8::3']],
			self::bound($read, 'feeds/ipv4'));
	}

	/** @return array<string, array{0: mixed, 1: mixed}> group name => its bindAddress and bindAddressV6 */
	private static function bound(array $read, string $projection): array
	{
		return array_map(static fn(array $g): array => [$g['bindAddress'] ?? NULL, $g['bindAddressV6'] ?? NULL], array_column($read['settings'][$projection]['groups'], NULL, 'name'));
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

	/** Core fails the feeds of a group with 0.0.0.0 and keeps their lists; a group that did not project would lose them at the next Update. */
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

	public function testAGroupOnAnInterfaceWithoutAnAddressYetKeepsItsInterfaceWhenWrittenBack(): void
	{
		$this->arrange([self::V4 => [['srcint' => 'em5'] + self::v4Group()]]);
		$read = $this->read();
		$settings = $read['settings'];
		$this->assertSame(['Spam' => ['0.0.0.0', '']], self::bound($read, 'feeds/ipv4'));
		$settings['feeds/ipv4']['groups'][0]['action'] = 'Deny_Both';

		$this->assertWritten($this->write($settings, $read['revision']));

		$this->assertSame('em5', config_get_path(self::V4 . '/0/srcint'), 'em4 has the same addresses and comes first');
	}

	/** @return array<string, array{0: string, 1: string, 2: string, 3: string}> the stored srcint, the addresses Core writes, and the srcint stored then */
	public static function bindWrites(): array
	{
		return [
			'an interface with both'           => ['', '192.0.2.1', '2001:db8::1', 'em0'],
			'an interface with IPv6 alone'     => ['', '', '2001:db8::3', 'em3'],
			'from both to IPv4 alone'          => ['em0', '10.0.0.1', '', 'em1'],
			'from IPv6 alone to the default'   => ['em3', '', '', ''],
			'loopback'                         => ['', '127.0.0.1', '::1', 'lo0'],
		];
	}

	#[DataProvider('bindWrites')]
	public function testTheAddressesOfAnInterfaceAreStoredAsThatInterface(string $was, string $v4, string $v6, string $srcint): void
	{
		$this->arrange([self::V4 => [['srcint' => $was] + self::v4Group()]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'][0]['bindAddress'] = $v4;
		$settings['feeds/ipv4']['groups'][0]['bindAddressV6'] = $v6;
		$before = $GLOBALS['config'];

		$this->assertWritten($this->write($settings, $read['revision']));

		$this->assertSame($srcint, config_get_path(self::V4 . '/0/srcint'));
		$this->assertSame([self::V4 . '/0/srcint'], self::changedLeaves($before, $GLOBALS['config']), 'no other config.xml key is touched');
		$this->assertSame($settings, $this->read()['settings'], 'the read gives back what Core asked for');
	}

	// ----- a changed field -----

	/**
	 * @return array<string, array{0: array<string, mixed>, 1: string, 2: mixed, 3: string, 4: string}> what is stored over v4Group(),
	 *   the native field of group 0 (`entries.0.<field>` for feed A), its new value, the config.xml key under group 0 and its stored value
	 */
	public static function fieldWrites(): array
	{
		$feedA = static fn(array $row): array => ['row' => [0 => $row]];
		return [
			'action'                             => [[], 'action', 'Permit_Outbound', 'action', 'Permit_Outbound'],
			'updateFrequency'                    => [[], 'updateFrequency', 'Weekly', 'cron', 'Weekly'],
			'feed preScript'                     => [[], 'entries.0.preScript', 'pfb_pre.sh', 'row/0/script_pre', 'pfb_pre.sh'],
			'feed postScript: to none'           => [$feedA(['script_post' => 'pfb_post.sh']), 'entries.0.postScript', '', 'row/0/script_post', ''],
			'feed preScript: none in a group an earlier release gave one' => [['script_pre' => 'pfb_pre.sh'], 'entries.0.preScript', '', 'row/0/script_pre', ''],
			'feed catalogFeed'                   => [[], 'entries.0.catalogFeed', 'spamhaus_drop', 'row/0/catalog_feed', 'spamhaus_drop'],
			'feed catalogSource: its own to the catalog\'s' => [$feedA(['catalog_feed' => 'x']), 'entries.0.catalogSource', TRUE, 'row/0/catalog_source', 'on'],
			'feed catalogSource: the catalog\'s to its own' => [$feedA(['catalog_source' => 'on']), 'entries.0.catalogSource', FALSE, 'row/0/catalog_source', ''],
			'feed catalogScript: its own to the catalog\'s' => [$feedA(['catalog_feed' => 'x']), 'entries.0.catalogScript', TRUE, 'row/0/catalog_script', 'on'],
			'feed catalogScript: the catalog\'s to its own' => [$feedA(['catalog_script' => 'on']), 'entries.0.catalogScript', FALSE, 'row/0/catalog_script', ''],
			'customList'                         => [[], 'customList', "192.0.2.0/24\nAS13335", 'custom', base64_encode("192.0.2.0/24\nAS13335")],
			'suppressionCidr: Disabled to 24'    => [[], 'suppressionCidr', 24, 'suppression_cidr', '24'],
			'suppressionCidr: 16 to Disabled'    => [['suppression_cidr' => '16'], 'suppressionCidr', 0, 'suppression_cidr', 'Disabled'],
			'whoisConvert: off to on'            => [[], 'whoisConvert', TRUE, 'whois_convert', 'on'],
			'whoisConvert: on to off'            => [['whois_convert' => 'on'], 'whoisConvert', FALSE, 'whois_convert', ''],
			'bindAddress: an interface address'  => [[], 'bindAddress', '10.0.0.1', 'srcint', 'em1'],
			'bindAddress: back to the default'   => [['srcint' => 'em1'], 'bindAddress', '', 'srcint', ''],
			'feed state: disabled'               => [[], 'entries.0.state', 'disabled', 'row/0/state', 'Disabled'],
			'feed state: hold'                   => [[], 'entries.0.state', 'hold', 'row/0/state', 'Hold'],
			'feed state: flex'                   => [[], 'entries.0.state', 'flex', 'row/0/state', 'Flex'],
			'feed state: disabled to enabled'    => [$feedA(['state' => 'Disabled']), 'entries.0.state', 'enabled', 'row/0/state', 'Enabled'],
			'feed format'                        => [[], 'entries.0.format', 'regex', 'row/0/format', 'regex'],
			'feed url'                           => [[], 'entries.0.url', 'https://example.org/c.txt', 'row/0/url', 'https://example.org/c.txt'],
			'feed url: a local path'             => [[], 'entries.0.url', 'file:///var/db/pfblockerng/own.txt', 'row/0/url', '/var/db/pfblockerng/own.txt'],
			'feed credentials: into the url'     => [[], 'entries.0.credentials', 'user:s3cret', 'row/0/url', 'https://user:s3cret@example.org/a.txt'],
			'feed credentials: out of the url'   => [$feedA(['url' => 'https://user:s3cret@example.org/a.txt']), 'entries.0.credentials', '', 'row/0/url', 'https://example.org/a.txt'],
		];
	}

	#[DataProvider('fieldWrites')]
	public function testAChangedFieldWritesOnlyItsKeyAndTheReadGivesBackWhatCoreAsked(array $preset, string $field, mixed $value, string $key, string $stored): void
	{
		$this->arrange([self::V4 => [array_replace_recursive(self::v4Group(), $preset)]]);
		$read = $this->read();
		$settings = $read['settings'];
		$node = &$settings['feeds/ipv4']['groups'][0];
		foreach (explode('.', $field) as $step) {
			$node = &$node[$step];
		}
		$this->assertNotSame($value, $node, 'before-state: the field holds another value');
		$node = $value;
		unset($node);
		$before = $GLOBALS['config'];

		$reply = $this->write($settings, $read['revision']);

		$this->assertWritten($reply);
		// The list class is derived from the stored action: a write that moves the action to a Permit family moves it, whatever Core sent
		$expected = $settings;
		$expected['feeds/ipv4']['groups'][0]['listClass'] = $field === 'action' ? 'permit' : $settings['feeds/ipv4']['groups'][0]['listClass'];
		$this->assertSame($expected, $this->read()['settings'], 'the read gives back what Core asked for');
		$this->assertSame($stored, config_get_path(self::V4 . "/0/{$key}"), "{$key} as stored");
		$this->assertSame([self::V4 . "/0/{$key}"], self::changedLeaves($before, $GLOBALS['config']), 'no other config.xml key is touched');
	}

	public function testAnAsnSourceIsStoredHtmlEscapedAsTheGroupsEditorStoresIt(): void
	{
		$this->arrange([self::V4 => [self::v4Group()]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'][0]['entries'][0]['format'] = 'asn';
		$settings['feeds/ipv4']['groups'][0]['entries'][0]['url'] = 'AS13335 & Cloudflare';

		$reply = $this->write($settings, $read['revision']);

		$this->assertWritten($reply);
		$this->assertSame(['format' => 'asn', 'state' => 'Whatever', 'url' => 'AS13335 &amp; Cloudflare', 'header' => 'A'], config_get_path(self::V4 . '/0/row/0'),
			'the unchanged state keeps its stored token');
		$this->assertSame($settings, $this->read()['settings']);
	}

	public function testAWriteOfWhatTheReadGaveChangesNothingAndKeepsTheStoredTokens(): void
	{
		// Given a group whose stored tokens the read normalizes (state Whatever reads enabled, format Auto reads auto)
		$this->arrange([self::V4 => [self::v4Group()], self::V6 => [self::v6Group()], self::DNSBL => [self::dnsblGroup()]]);
		$read = $this->read();
		$this->assertSame(['enabled', 'auto'], [$read['settings']['feeds/ipv4']['groups'][0]['entries'][0]['state'], $read['settings']['feeds/ipv4']['groups'][0]['entries'][0]['format']]);
		$before = $GLOBALS['config'];

		// When Core writes back what it read
		$reply = $this->write($read['settings'], $read['revision']);

		// Then nothing is written and the tokens stay
		$this->assertSame(['version' => 1, 'revision' => $read['revision']], $reply);
		$this->assertNothingWritten($before, 'an unchanged write');
		$this->assertSame('Whatever', config_get_path(self::V4 . '/0/row/0/state'));
	}

	public function testOneWriteCarriesADnsChangeAndAFeedChange(): void
	{
		$this->arrange([self::DNSBL => [self::dnsblGroup()]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['dns']['idnBlockMalicious'] = !$settings['dns']['idnBlockMalicious'];
		$settings['feeds/dnsbl']['groups'][0]['entries'][0]['action'] = 'deny';

		$reply = $this->write($settings, $read['revision']);

		$this->assertWritten($reply);
		$this->assertSame($settings, $this->read()['settings']);
		$this->assertSame('Deny', config_get_path(self::DNSBL . '/0/row/0/action'));
	}

	// ----- feeds added and deleted -----

	public function testANewFeedIsAppendedAfterTheRowsThatDoNotProjectWithItsProjectedKeysOnly(): void
	{
		$this->arrange([self::V4 => [self::v4Group()]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'][0]['entries'][] = ['header' => 'C', 'kind' => 'feed', 'code' => '', 'state' => 'hold', 'format' => 'regex', 'url' => 'https://example.org/c.html', 'credentials' => 'u:p', 'credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => [], 'preScript' => '', 'postScript' => '', 'catalogFeed' => '', 'catalogSource' => FALSE, 'catalogScript' => FALSE];
		$before = $GLOBALS['config'];

		$reply = $this->write($settings, $read['revision']);

		$this->assertWritten($reply);
		$rows = config_get_path(self::V4 . '/0/row');
		$this->assertSame(array_slice($before['installedpackages']['pfblockernglistsv4']['config'][0]['row'], 0, 3), array_slice($rows, 0, 3), 'the rows before it are untouched');
		$this->assertSame(self::sorted(['format' => 'regex', 'state' => 'Hold', 'url' => 'https://u:p@example.org/c.html', 'header' => 'C']), self::sorted($rows[3]));
		$this->assertCount(4, $rows);
		$this->assertSame($settings, $this->read()['settings']);
	}

	public function testANewDnsblFeedCarriesItsAction(): void
	{
		$this->arrange([self::DNSBL => [self::dnsblGroup()]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/dnsbl']['groups'][0]['entries'][] = ['header' => 'More', 'kind' => 'feed', 'state' => 'enabled', 'format' => 'auto', 'url' => 'https://example.com/more', 'credentials' => '', 'credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => [], 'preScript' => '', 'postScript' => '', 'catalogFeed' => '', 'catalogSource' => FALSE, 'catalogScript' => FALSE, 'action' => 'deny'];

		$reply = $this->write($settings, $read['revision']);

		$this->assertWritten($reply);
		$this->assertSame(self::sorted(['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://example.com/more', 'header' => 'More', 'action' => 'Deny']),
			self::sorted(config_get_path(self::DNSBL . '/0/row/1')));
	}

	public function testAFeedMissingFromCoresListIsDeletedAndTheRowThatDoesNotProjectStays(): void
	{
		$this->arrange([self::V4 => [self::v4Group()]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'][0]['entries'] = [$settings['feeds/ipv4']['groups'][0]['entries'][1]];
		$this->assertSame('B', $settings['feeds/ipv4']['groups'][0]['entries'][0]['header']);

		$reply = $this->write($settings, $read['revision']);

		$this->assertWritten($reply);
		$this->assertSame(array_slice(self::v4Group()['row'], 1), config_get_path(self::V4 . '/0/row'), 'A is gone; the inert row and B stay as stored');
		$this->assertSame('kept', config_get_path(self::V4 . '/0/description'));
	}

	// ----- groups added and deleted -----

	/** @return array<string, array{0: string, 1: string, 2: array<string, mixed>, 3: array<string, mixed>}> */
	public static function newGroups(): array
	{
		$feed = ['header' => 'F', 'kind' => 'feed', 'code' => '', 'state' => 'enabled', 'format' => 'auto', 'url' => 'https://example.org/f.txt', 'credentials' => '', 'credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => [], 'preScript' => '', 'postScript' => 'pfb_post.sh', 'catalogFeed' => '', 'catalogSource' => FALSE, 'catalogScript' => FALSE];
		$row = ['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://example.org/f.txt', 'header' => 'F', 'script_post' => 'pfb_post.sh'];
		$group = ['name' => 'New', 'action' => 'Deny_Both', 'updateFrequency' => '01hour', 'bindAddress' => '10.0.0.1', 'bindAddressV6' => '', 'customList' => 'x'];
		$stored = ['aliasname' => 'New', 'action' => 'Deny_Both', 'cron' => '01hour', 'srcint' => 'em1',
			'custom' => base64_encode('x')];
		return [
			'IPv4'  => ['feeds/ipv4', self::V4, $group + ['suppressionCidr' => 0, 'whoisConvert' => TRUE, 'listClass' => 'deny', 'entries' => [$feed]],
				$stored + ['suppression_cidr' => 'Disabled', 'whois_convert' => 'on', 'row' => [$row]]],
			'IPv6'  => ['feeds/ipv6', self::V6, $group + ['whoisConvert' => FALSE, 'listClass' => 'deny', 'entries' => [$feed]],
				$stored + ['whois_convert' => '', 'row' => [$row]]],
			'DNSBL' => ['feeds/dnsbl', self::DNSBL, array_merge($group, ['action' => 'unbound', 'entries' => [array_diff_key($feed, ['code' => '']) + ['action' => 'permit']]]),
				array_merge($stored, ['action' => 'unbound', 'row' => [$row + ['action' => 'Permit']]])],
		];
	}

	/**
	 * @param array<string, mixed> $group
	 * @param array<string, mixed> $stored
	 */
	#[DataProvider('newGroups')]
	public function testANewGroupIsAppendedWithItsProjectedKeysOnly(string $projection, string $path, array $group, array $stored): void
	{
		$this->arrange([self::V4 => [self::v4Group()], self::V6 => [self::v6Group()], self::DNSBL => [self::dnsblGroup()]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings[$projection]['groups'][] = $group;
		$first = config_get_path("{$path}/0");

		$reply = $this->write($settings, $read['revision']);

		$this->assertWritten($reply);
		$this->assertSame($first, config_get_path("{$path}/0"), 'the group before it is untouched');
		$this->assertSame(self::sorted($stored), self::sorted(config_get_path("{$path}/1")));
		$settings['schedule']['groups'][] = ['id' => substr($projection, 6) . '/' . $group['name'], 'override' => FALSE, 'weekday' => 7, 'hour' => 0, 'minute' => 0];
		usort($settings['schedule']['groups'], static fn(array $a, array $b): int => array_search(explode('/', $a['id'])[0], ['ipv4', 'ipv6', 'dnsbl'], TRUE)
			<=> array_search(explode('/', $b['id'])[0], ['ipv4', 'ipv6', 'dnsbl'], TRUE));
		if ($projection === 'feeds/dnsbl') {
			// policy/dnsbl lists the groups of feeds/dnsbl with the logging the Outpost derives (issue #4053: a stored VIP marker reads as Null Blocking (logging))
			$settings['policy/dnsbl']['groups'][] = ['name' => $group['name'], 'logging' => 'disabled_log', 'primary' => FALSE, 'top1mFilter' => FALSE];
		}
		$this->assertSame($settings, $this->read()['settings']);
	}

	public function testAGroupMissingFromCoresListIsDeletedAndAGroupThatDoesNotProjectStays(): void
	{
		$bad = ['aliasname' => 'ABCDEFGHIJKLMNOPQRSTUVWXY', 'action' => 'Deny_Inbound', 'cron' => 'Never'];	// over 24 characters: no IP alias name
		$other = ['aliasname' => 'Other', 'action' => 'Disabled', 'cron' => 'Never', 'description' => 'mine'];
		$this->arrange([self::V4 => [self::v4Group(), $bad, $other]]);
		$read = $this->read();
		$settings = $read['settings'];
		$this->assertSame(['Spam', 'Other'], array_column($settings['feeds/ipv4']['groups'], 'name'), 'before-state');
		$settings['feeds/ipv4']['groups'] = [$settings['feeds/ipv4']['groups'][1]];

		$reply = $this->write($settings, $read['revision']);

		$this->assertWritten($reply);
		$this->assertSame([$bad, $other], config_get_path(self::V4));
	}

	public function testAnEmptyJsonListOfGroupsDeletesEveryProjectedGroup(): void
	{
		// Given an IPv6 group, and a request as Core sends it: JSON text, `groups` a JSON array
		$this->arrange([self::V6 => [self::v6Group()]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/ipv6']['groups'] = [];
		$json = (string) json_encode(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings]);
		$this->assertStringContainsString('"feeds\/ipv6":{"groups":[]}', $json);

		// When the adapter serves it
		$reply = json_decode(pfb_core_settings_serve($json), TRUE);

		// Then the group is deleted
		$this->assertArrayNotHasKey('error', $reply, json_encode($reply));
		$this->assertSame([], config_get_path(self::V6));
		$this->assertSame(['version' => 1, 'revision' => $this->read()['revision']], $reply);
	}

	// ----- refusals -----

	/** @return array<string, array{0: string, 1: string}> a bindAddress and a bindAddressV6 that no single interface has */
	public static function addressesOfNoInterface(): array
	{
		return [
			'an unknown IPv4 address'                 => ['198.51.100.9', ''],
			'an unknown IPv6 address'                 => ['', '2001:db8::9'],
			'the IPv4 address of a dual one alone'    => ['192.0.2.1', ''],
			'the IPv6 address of a dual one alone'    => ['', '2001:db8::1'],
			'the addresses of two interfaces'         => ['10.0.0.1', '2001:db8::3'],
			'the two addresses in each other\'s field' => ['2001:db8::1', '192.0.2.1'],
		];
	}

	#[DataProvider('addressesOfNoInterface')]
	public function testAddressesNoInterfaceHoldsAreRefusedBeforeAnyLockAndChangeNothing(string $v4, string $v6): void
	{
		$this->arrange([self::V4 => [self::v4Group()]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'][0]['bindAddress'] = $v4;
		$settings['feeds/ipv4']['groups'][0]['bindAddressV6'] = $v6;
		$before = $GLOBALS['config'];

		$reply = $this->write($settings, $read['revision']);

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertContains('feeds/ipv4.groups[0].bindAddress', array_column($reply['error']['fieldErrors'] ?? [], 'field'));
		$this->assertNothingWritten($before, 'an unknown address');
	}

	/** @return array<string, array{0: callable(array): array, 1: string}> a change to a valid write, and the field its refusal names */
	public static function malformedWrites(): array
	{
		$v4 = static fn(callable $edit): callable => static function (array $s) use ($edit): array {
			$edit($s['feeds/ipv4']['groups'][0]);
			return $s;
		};
		$feed = static fn(callable $edit): callable => $v4(static function (array &$g) use ($edit): void {
			$edit($g['entries'][0]);
		});
		$set = static fn(string $field, mixed $value): callable => $v4(static function (array &$g) use ($field, $value): void {
			$g[$field] = $value;
		});
		$feedSet = static fn(string $field, mixed $value): callable => $feed(static function (array &$f) use ($field, $value): void {
			$f[$field] = $value;
		});
		$country = static fn(array $fields): callable => $feed(static function (array &$f) use ($fields): void {
			$f = array_replace($f, PFB_CORE_COUNTRY_NO_FIELDS, ['kind' => 'country', 'code' => 'DE', 'state' => 'enabled'], $fields);
		});
		$whole = static fn(callable $edit): callable => static function (array $s) use ($edit): array {
			$edit($s);
			return $s;
		};
		$prefix = 'feeds/ipv4.groups[0]';
		return [
			'a projection not an object'        => [$whole(static function (array &$s): void { $s['feeds/ipv6'] = 'x'; }), 'feeds/ipv6'],
			'a projection without groups'       => [$whole(static function (array &$s): void { $s['feeds/ipv6'] = []; }), 'feeds/ipv6.groups'],
			'a projection with another field'   => [$whole(static function (array &$s): void { $s['feeds/ipv6']['extra'] = 1; }), 'feeds/ipv6.extra'],
			'groups not a list'                 => [$whole(static function (array &$s): void { $s['feeds/ipv4']['groups'] = ['a' => $s['feeds/ipv4']['groups'][0]]; }), 'feeds/ipv4.groups'],
			'a group not an object'             => [$whole(static function (array &$s): void { $s['feeds/ipv4']['groups'][] = 'x'; }), 'feeds/ipv4.groups[1]'],
			'a duplicate name'                  => [$whole(static function (array &$s): void { $s['feeds/ipv4']['groups'][] = $s['feeds/ipv4']['groups'][0]; }), 'feeds/ipv4.groups[1].name'],
			'a name not a word'                 => [$set('name', 'a-b'), "{$prefix}.name"],
			'an empty name'                     => [$set('name', ''), "{$prefix}.name"],
			'an IP name over 24 characters'     => [$set('name', str_repeat('A', 25)), "{$prefix}.name"],
			'a missing field'                   => [$v4(static function (array &$g): void { unset($g['updateFrequency']); }), "{$prefix}.updateFrequency"],
			'an unknown field'                  => [$set('bogus', 1), "{$prefix}.bogus"],
			'a DNSBL action on an IP group'     => [$set('action', 'unbound'), "{$prefix}.action"],
			'an update frequency not a token'   => [$set('updateFrequency', 'Daily'), "{$prefix}.updateFrequency"],
			'a bindAddress not a string'        => [$set('bindAddress', 5), "{$prefix}.bindAddress"],
			'a bindAddressV6 not a string'      => [$set('bindAddressV6', 5), "{$prefix}.bindAddressV6"],
			'a script with a slash'             => [$feedSet('preScript', 'a/b.sh'), "{$prefix}.entries[0].preScript"],
			'a script with a control character' => [$feedSet('postScript', "b\x01.sh"), "{$prefix}.entries[0].postScript"],
			'a catalogFeed that is no ID'       => [$feedSet('catalogFeed', 'Spamhaus DROP'), "{$prefix}.entries[0].catalogFeed"],
			'a catalogSource not a bool'        => [$feedSet('catalogSource', 'on'), "{$prefix}.entries[0].catalogSource"],
			'a catalogScript not a bool'        => [$feedSet('catalogScript', 1), "{$prefix}.entries[0].catalogScript"],
			'a customList not a string'         => [$set('customList', ['x']), "{$prefix}.customList"],
			'a suppressionCidr over 32'         => [$set('suppressionCidr', 33), "{$prefix}.suppressionCidr"],
			'a suppressionCidr as a string'     => [$set('suppressionCidr', '8'), "{$prefix}.suppressionCidr"],
			'a whoisConvert not a bool'         => [$set('whoisConvert', 'on'), "{$prefix}.whoisConvert"],
			'entries not a list'                  => [$set('entries', 'x'), "{$prefix}.entries"],
			'a feed not an object'              => [$feed(static function (mixed &$f): void { $f = 'x'; }), "{$prefix}.entries[0]"],
			'a feed with an unknown field'      => [$feedSet('bogus', 1), "{$prefix}.entries[0].bogus"],
			'a feed missing a field'            => [$feed(static function (array &$f): void { unset($f['credentials']); }), "{$prefix}.entries[0].credentials"],
			'a header not a word'               => [$feedSet('header', 'a-b'), "{$prefix}.entries[0].header"],
			'a reserved header'                 => [$feedSet('header', 'pfB_Europe'), "{$prefix}.entries[0].header"],
			'a duplicate header'                => [$v4(static function (array &$g): void { $g['entries'][1]['header'] = 'A'; }), "{$prefix}.entries[1].header"],
			'a state not a token'               => [$feedSet('state', 'Enabled'), "{$prefix}.entries[0].state"],
			'a format not a token'              => [$feedSet('format', 'Auto'), "{$prefix}.entries[0].format"],
			'a url with <'                      => [$feedSet('url', 'https://example.org/<x>'), "{$prefix}.entries[0].url"],
			'an enabled feed without a url'     => [$feedSet('url', ''), "{$prefix}.entries[0].url"],
			'a url with the API key placeholder' => [$feedSet('url', 'https://example.org/_API_KEY_/a.txt'), "{$prefix}.entries[0].url"],
			'a url holding credentials'         => [$feedSet('url', 'https://u:p@example.org/a.txt'), "{$prefix}.entries[0].url"],
			'credentials with a quote'          => [$feedSet('credentials', 'u:"p'), "{$prefix}.entries[0].credentials"],
			'credentials on a source with no scheme' => [$feed(static function (array &$f): void { $f['format'] = 'asn'; $f['url'] = 'AS64500'; $f['credentials'] = 'u:p'; }), "{$prefix}.entries[0].url"],
			'a suppressionCidr on an IPv6 group' => [$whole(static function (array &$s): void { $s['feeds/ipv6']['groups'][0]['suppressionCidr'] = 0; }), 'feeds/ipv6.groups[0].suppressionCidr'],
			'a whoisConvert on a DNSBL group'   => [$whole(static function (array &$s): void { $s['feeds/dnsbl']['groups'][0]['whoisConvert'] = FALSE; }), 'feeds/dnsbl.groups[0].whoisConvert'],
			'an IP action on a DNSBL group'     => [$whole(static function (array &$s): void { $s['feeds/dnsbl']['groups'][0]['action'] = 'Deny_Inbound'; }), 'feeds/dnsbl.groups[0].action'],
			'an IP format on a DNSBL feed'      => [$whole(static function (array &$s): void { $s['feeds/dnsbl']['groups'][0]['entries'][0]['format'] = 'asn'; }), 'feeds/dnsbl.groups[0].entries[0].format'],
			'a country in a DNSBL group'        => [$whole(static function (array &$s): void { $s['feeds/dnsbl']['groups'][0]['entries'][0]['kind'] = 'country'; }), 'feeds/dnsbl.groups[0].entries[0].kind'],
			'a code on a DNSBL feed'            => [$whole(static function (array &$s): void { $s['feeds/dnsbl']['groups'][0]['entries'][0]['code'] = ''; }), 'feeds/dnsbl.groups[0].entries[0].code'],
			'the format GeoIP'                  => [$feedSet('format', 'geoip'), "{$prefix}.entries[0].format"],
			'a kind that is none'               => [$feedSet('kind', 'asn'), "{$prefix}.entries[0].kind"],
			'a code on a feed'                  => [$feedSet('code', 'DE'), "{$prefix}.entries[0].code"],
			'a code of other characters'        => [$country(['code' => '../DE']), "{$prefix}.entries[0].code"],
			'an enabled country without a code' => [$country(['code' => '']), "{$prefix}.entries[0].code"],
			'a country on Hold'                 => [$country(['state' => 'hold']), "{$prefix}.entries[0].state"],
			'a country with a source'           => [$country(['url' => 'https://example.org/a.txt']), "{$prefix}.entries[0].url"],
			'a country with a format'           => [$country(['format' => 'regex']), "{$prefix}.entries[0].format"],
			'a DNSBL feed action not a token'   => [$whole(static function (array &$s): void { $s['feeds/dnsbl']['groups'][0]['entries'][0]['action'] = 'Permit'; }), 'feeds/dnsbl.groups[0].entries[0].action'],
		];
	}

	#[DataProvider('malformedWrites')]
	public function testAWriteOutsideAFieldsRuleIsInvalidArgumentNamingItBeforeAnyLockOrWrite(callable $edit, string $field): void
	{
		$this->arrange([self::V4 => [self::v4Group()], self::V6 => [self::v6Group()], self::DNSBL => [self::dnsblGroup()]]);
		$read = $this->read();
		$this->assertNull(pfb_core_settings_request_refusal(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $read['settings']], static fn(): array => self::INTERFACES),
			'positive control: the unchanged write is valid');
		$before = $GLOBALS['config'];

		$reply = $this->write($edit($read['settings']), $read['revision']);

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertContains($field, array_column($reply['error']['fieldErrors'] ?? [], 'field'), 'the faulty field is named: ' . json_encode($reply));
		$this->assertNothingWritten($before, 'a malformed write');
	}

	// ----- edges of the adapter (issue #3946) -----

	/** @return list<string> every rebuild marker in the sandbox's list folders, as `<folder>/<file>` */
	private function markers(): array
	{
		$found = [];
		foreach (array_keys(self::LIST_FOLDERS) as $folder) {
			foreach (glob("{$this->dir}/{$folder}/*.update") ?: [] as $path) {
				$found[] = "{$folder}/" . basename($path);
			}
		}
		sort($found);
		return $found;
	}

	/** @return array<string, array{0: string}> a custom list as stored, in raw bytes */
	public static function customListBytes(): array
	{
		return [
			'a bad byte in the middle' => ["a\xff\nb"],
			'a bad byte at the end'    => ["ab\xff"],
			'an overlong encoding'     => ["x\xC0\x80y"],
			'a truncated sequence'     => ["x\xE2\x82"],
			'an empty list'            => [''],
			'valid UTF-8'              => ["h\u{e9}llo\n"],
		];
	}

	#[DataProvider('customListBytes')]
	public function testACustomListThatIsNotUtf8ReadsAsUtf8AndAnUnrelatedWriteLeavesItsStoredBytes(string $raw): void
	{
		// Given a group with a stored custom list, and another group
		$spam = array_replace(self::v4Group(), ['custom' => base64_encode($raw)]);
		$other = ['aliasname' => 'Other', 'action' => 'Disabled', 'cron' => 'Never'];
		$this->arrange([self::V4 => [$spam, $other]]);
		$list = $this->read()['settings']['feeds/ipv4']['groups'][0]['customList'];
		$this->assertTrue(mb_check_encoding($list, 'UTF-8'), 'the read holds valid UTF-8');
		$this->assertSame(mb_scrub($raw, 'UTF-8'), $list, 'a valid list reads as it is stored');

		// When Core writes back what it read through JSON, with one unrelated change
		$read = json_decode(pfb_core_settings_serve('{"version":1,"op":"read"}'), TRUE);
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'][1]['updateFrequency'] = 'Weekly';
		$before = $GLOBALS['config'];
		$reply = json_decode(pfb_core_settings_serve((string) json_encode(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings])), TRUE);

		// Then the stored list is byte-identical and the one change is the only one
		$this->assertArrayNotHasKey('error', $reply, (string) json_encode($reply));
		$this->assertSame(base64_encode($raw), config_get_path(self::V4 . '/0/custom'));
		$this->assertSame([self::V4 . '/1/cron'], self::changedLeaves($before, $GLOBALS['config']));
	}

	/** @return array<string, array{0: string, 1: string}> a feed projection and the config.xml section of its groups */
	public static function feedSections(): array
	{
		return ['IPv4' => ['feeds/ipv4', self::V4], 'IPv6' => ['feeds/ipv6', self::V6], 'DNSBL' => ['feeds/dnsbl', self::DNSBL]];
	}

	#[DataProvider('feedSections')]
	public function testAGroupWhoseSourceInterfaceDoesNotResolveIsLeftOutOfTheRead(string $projection, string $path): void
	{
		$groups = [];
		foreach (['Plain' => '', 'Local' => 'lo0', 'Bound' => 'em1', 'Missing' => 'em9', 'NoAddress' => 'em2', 'Second' => 'em0', 'Six' => 'em3'] as $name => $srcint) {
			$groups[] = ['aliasname' => $name, 'action' => 'Disabled', 'cron' => 'Never', 'srcint' => $srcint];
		}
		$this->arrange([$path => $groups]);

		$read = $this->read();

		$this->assertSame(['Plain' => ['', ''], 'Local' => ['127.0.0.1', '::1'], 'Bound' => ['10.0.0.1', ''], 'Second' => ['192.0.2.1', '2001:db8::1'], 'Six' => ['', '2001:db8::3']],
			self::bound($read, $projection), 'neither a missing interface nor one with no address reads as the default route');
	}

	/** @return list<array<string, mixed>> a group that projects, and one whose Source Interface does not resolve, with a row of its own */
	private static function unresolvedGroups(): array
	{
		return [self::v4Group(), ['aliasname' => 'Unbound', 'description' => 'mine', 'action' => 'Deny_Inbound', 'cron' => 'Weekly', 'srcint' => 'em9', 'custom' => 'eA==',
			'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://example.org/u.txt', 'header' => 'HiddenFeed']]]];
	}

	public function testAWriteLeavesAGroupWhoseSourceInterfaceDoesNotResolveWhereItIs(): void
	{
		$groups = self::unresolvedGroups();
		$this->arrange([self::V4 => $groups]);
		$read = $this->read();
		$this->assertSame(['Spam'], array_column($read['settings']['feeds/ipv4']['groups'], 'name'), 'before-state: the group is not in the read');
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'][0]['updateFrequency'] = 'Weekly';
		$before = $GLOBALS['config'];

		$reply = $this->write($settings, $read['revision']);

		$this->assertWritten($reply);
		$this->assertSame($groups[1], config_get_path(self::V4 . '/1'));
		$this->assertSame([self::V4 . '/0/cron'], self::changedLeaves($before, $GLOBALS['config']));
	}

	public function testANewGroupCannotTakeTheNameOfAGroupThatDoesNotProject(): void
	{
		$this->arrange([self::V4 => self::unresolvedGroups()]);
		$read = $this->read();
		$settings = $read['settings'];
		$new = ['name' => 'Unbound', 'action' => 'Deny_Both', 'updateFrequency' => 'Never', 'bindAddress' => '', 'bindAddressV6' => '',
			'customList' => '', 'suppressionCidr' => 0, 'whoisConvert' => FALSE, 'listClass' => 'deny', 'entries' => []];
		$at = count($settings['feeds/ipv4']['groups']);
		$settings['feeds/ipv4']['groups'][] = $new;
		$before = $GLOBALS['config'];

		$reply = $this->write($settings, $read['revision']);

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$message = array_column($reply['error']['fieldErrors'] ?? [], 'message', 'field')["feeds/ipv4.groups[{$at}].name"] ?? '';
		$this->assertStringContainsString('does not project', $message, 'the name is refused because a stored group holds it');
		$this->assertNothingWritten($before, 'a name a stored group holds');
		$settings['feeds/ipv4']['groups'][$at]['name'] = 'Fresh';
		$this->assertNull(pfb_core_settings_request_refusal(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings], static fn(): array => self::INTERFACES),
			'positive control: the same group under a name no stored group holds is valid');
	}

	/** @return list<array<string, mixed>> Spam (rows A, Inert that does not project, B), Other (row O) and Hidden: a group that does not project, with a row */
	private static function headerGroups(): array
	{
		$row = static fn(string $header): array => ['format' => 'auto', 'state' => 'Enabled', 'url' => "https://example.org/{$header}.txt", 'header' => $header];
		return [self::v4Group(), ['aliasname' => 'Other', 'action' => 'Deny_Both', 'cron' => 'Never', 'row' => [$row('O')]],
			['aliasname' => 'Hidden', 'action' => 'Deny_Both', 'cron' => 'Never', 'srcint' => 'em9', 'row' => [$row('HiddenFeed')]]];
	}

	/** @return array<string, array{0: int, 1: string, 2: bool}> the group a new feed goes to, its header, and whether the write is refused */
	public static function newFeedHeaders(): array
	{
		return [
			'the header of a row that does not project, in its group'     => [0, 'Inert', TRUE],
			'the header of a row that does not project, in another group' => [1, 'Inert', TRUE],
			'the header of a row of a group that does not project'        => [0, 'HiddenFeed', TRUE],
			'a header no stored row holds'                                => [1, 'Fresh', FALSE],
		];
	}

	#[DataProvider('newFeedHeaders')]
	public function testANewFeedCannotRepeatTheHeaderOfAStoredRowThatDoesNotProject(int $group, string $header, bool $refused): void
	{
		$this->arrange([self::V4 => self::headerGroups()]);
		$read = $this->read();
		$settings = $read['settings'];
		$at = count($settings['feeds/ipv4']['groups'][$group]['entries']);
		$settings['feeds/ipv4']['groups'][$group]['entries'][] = ['header' => $header, 'kind' => 'feed', 'code' => '', 'state' => 'enabled', 'format' => 'auto', 'url' => 'https://example.org/new.txt', 'credentials' => '', 'credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => [], 'preScript' => '', 'postScript' => '', 'catalogFeed' => '', 'catalogSource' => FALSE, 'catalogScript' => FALSE];
		$before = $GLOBALS['config'];

		$reply = $this->write($settings, $read['revision']);

		if (!$refused) {
			$this->assertWritten($reply);
			$this->assertSame($settings, $this->read()['settings']);
			return;
		}
		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$message = array_column($reply['error']['fieldErrors'] ?? [], 'message', 'field')["feeds/ipv4.groups[{$group}].entries[{$at}].header"] ?? '';
		$this->assertStringContainsString('does not project', $message, 'the header is refused because a stored row holds it');
		$this->assertNothingWritten($before, 'a header a stored row holds');
	}

	/** issue #5976: an earlier release stored the scripts on the group. Each feed that stores none of its own reads them, and a feed Core adds keeps its own choice. */
	public function testAGroupsStoredScriptIsItsFeedsAndANewFeedKeepsNone(): void
	{
		$this->arrange([self::V4 => [array_replace_recursive(self::v4Group(), ['script_pre' => 'pre.sh', 'row' => [2 => ['script_pre' => 'own.sh']]])]]);
		$read = $this->read();
		$settings = $read['settings'];
		$feeds = &$settings['feeds/ipv4']['groups'][0]['entries'];
		$this->assertSame(['pre.sh', 'own.sh'], array_column($feeds, 'preScript'));
		$feeds[] = array_replace($feeds[0], ['header' => 'C', 'url' => 'https://example.org/c.txt', 'preScript' => '']);
		unset($feeds);

		$this->assertWritten($this->write($settings, $read['revision']));

		$this->assertSame($settings, $this->read()['settings']);
	}

	/** @return array<string, array{0: string, 1: string}> a script name as stored, and what the read gives (a path reads as its file name) */
	public static function storedScriptNames(): array
	{
		return [
			'a dot'                      => ['.', ''],
			'two dots'                   => ['..', ''],
			'a path ending in two dots'  => ['/tmp/..', ''],
			'a leading dash'             => ['-x', ''],
			'two dashes'                 => ['--', ''],
			'a control character'        => ["x\x01", ''],
			'none'                       => ['', ''],
			'a path reads as its name'   => ['dir/b.sh', 'b.sh'],
			'a plain name'               => ['ok.sh', 'ok.sh'],
			'a dash inside'              => ['a-b', 'a-b'],
			'a leading space'            => [' leading space', ' leading space'],
			'a hidden file name'         => ['.hook', '.hook'],
		];
	}

	#[DataProvider('storedScriptNames')]
	public function testAScriptNameThatIsNotAPlainFileNameReadsAsNone(string $stored, string $read): void
	{
		$this->arrange([self::V4 => [array_replace_recursive(self::v4Group(), ['row' => [['script_pre' => $stored, 'script_post' => $stored]]])]]);

		$feed = $this->read()['settings']['feeds/ipv4']['groups'][0]['entries'][0];

		$this->assertSame([$read, $read], [$feed['preScript'], $feed['postScript']]);
	}

	/** @return array<string, array{0: string, 1: bool}> a script name Core writes, and whether the adapter accepts it */
	public static function writtenScriptNames(): array
	{
		return [
			'a dot'               => ['.', FALSE],
			'two dots'            => ['..', FALSE],
			'a leading dash'      => ['-x', FALSE],
			'two dashes'          => ['--', FALSE],
			'a slash'             => ['a/b', FALSE],
			'a control character' => ["x\x01", FALSE],
			'none'                => ['', TRUE],
			'a plain name'        => ['ok.sh', TRUE],
			'a dash inside'       => ['a-b', TRUE],
			'a leading space'     => [' leading space', TRUE],
			'a hidden file name'  => ['.hook', TRUE],
		];
	}

	#[DataProvider('writtenScriptNames')]
	public function testAScriptNameThatIsNotAPlainFileNameIsRefusedOnAWrite(string $name, bool $accepted): void
	{
		$this->arrange([self::V4 => [self::v4Group()]]);
		$read = $this->read();
		foreach (['preScript', 'postScript'] as $field) {
			$settings = $read['settings'];
			$settings['feeds/ipv4']['groups'][0]['entries'][0][$field] = $name;

			$refusal = pfb_core_settings_request_refusal(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings], static fn(): array => self::INTERFACES);

			if ($accepted) {
				$this->assertNull($refusal, "{$field} " . json_encode($name) . ' is accepted');
			} else {
				$this->assertSame('invalid_argument', $refusal['error']['code'] ?? NULL, "{$field} " . json_encode($name));
				$this->assertContains("feeds/ipv4.groups[0].entries[0].{$field}", array_column($refusal['error']['fieldErrors'] ?? [], 'field'));
			}
		}
	}

	/** @return array<string, array{0: string, 1: string, 2: array<string, mixed>}> a projection, its section and a stored group */
	public static function customLists(): array
	{
		return [
			'an IPv4 Deny group'                         => ['feeds/ipv4', self::V4, self::v4Group()],
			'an IPv4 Permit group'                       => ['feeds/ipv4', self::V4, array_replace(self::v4Group(), ['action' => 'Permit_Outbound'])],
			'an IPv4 group that inverts its destination' => ['feeds/ipv4', self::V4, array_replace(self::v4Group(), ['autoaddrnot_out' => 'on'])],
			'an IPv6 Deny group'                         => ['feeds/ipv6', self::V6, array_replace(self::v6Group(), ['action' => 'Deny_Both'])],
			'a DNSBL group'                              => ['feeds/dnsbl', self::DNSBL, self::dnsblGroup()],
		];
	}

	/**
	 * issue #4450: root writes nothing in Core's list folders. Core rebuilds every group's custom list from the settings
	 * projection on each apply, so no `<name>_custom*.update` flag is needed, and nothing reads one.
	 *
	 * @param array<string, mixed> $group
	 */
	#[DataProvider('customLists')]
	public function testAChangedCustomListFlagsNothingInCoresListFolders(string $projection, string $path, array $group): void
	{
		$this->arrange([$path => [$group]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings[$projection]['groups'][0]['customList'] = "192.0.2.0/24\n";

		$reply = $this->write($settings, $read['revision']);

		$this->assertWritten($reply);
		$this->assertSame([], $this->markers());
		$this->assertSame([], $this->warnings);
	}

	#[DataProvider('refusedWrites')]
	public function testAWriteThatPfSenseRefusesFlagsNothing(mixed $answer): void
	{
		$this->arrange([self::V4 => [self::v4Group()]]);
		$this->configXmlOnDisk($answer);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'][0]['customList'] = "x\n";

		$reply = $this->write($settings, $read['revision']);

		$this->assertSame('unavailable', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertSame([], $this->markers());
	}

	/** @return callable(): array<string, array{0: string, 1: string}> a lookup that counts its calls in $calls and answers $maps in turn (the last one thereafter) */
	private static function lookup(int &$calls, array ...$maps): callable
	{
		return static function () use (&$calls, $maps): array {
			return $maps[min($calls++, count($maps) - 1)];
		};
	}

	public function testTheInterfaceLookupRunsOnceForARead(): void
	{
		$bound = static fn(string $name, string $srcint): array => ['aliasname' => $name, 'action' => 'Disabled', 'cron' => 'Never', 'srcint' => $srcint];
		$this->arrange([self::V4 => [$bound('A', 'em0'), $bound('B', 'em1')], self::V6 => [$bound('C', 'em1')], self::DNSBL => [$bound('D', 'em0')]]);
		$calls = 0;

		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'read'], "{$this->dir}/node_exporter", self::lookup($calls, self::INTERFACES));

		$this->assertSame(['192.0.2.1', '10.0.0.1'], array_column($reply['settings']['feeds/ipv4']['groups'] ?? [], 'bindAddress'), 'the read answers');
		$this->assertSame(1, $calls, 'the interface lookup runs once per request');
	}

	public function testTheInterfaceLookupRunsOnceForAWrite(): void
	{
		$bound = static fn(string $name, string $srcint): array => ['aliasname' => $name, 'action' => 'Disabled', 'cron' => 'Never', 'srcint' => $srcint];
		$this->arrange([self::V4 => [$bound('A', 'em0'), $bound('B', 'em1')], self::DNSBL => [$bound('D', 'em0')]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'][1]['bindAddress'] = '192.0.2.1';
		$settings['feeds/ipv4']['groups'][1]['bindAddressV6'] = '2001:db8::1';
		$calls = 0;

		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings], "{$this->dir}/node_exporter",
			self::lookup($calls, self::INTERFACES));

		$this->assertArrayNotHasKey('error', $reply, json_encode($reply));
		$this->assertSame('em0', config_get_path(self::V4 . '/1/srcint'), 'the write is stored');
		$this->assertSame(1, $calls, 'the interface lookup runs once per request');
	}

	public function testAnAddressThatPassedValidationIsStoredAsItsInterfaceEvenIfTheLookupAnswersDifferentlyLater(): void
	{
		// Given a group on the default route, and a lookup under which em1 holds its address once and no address afterwards
		$this->arrange([self::V4 => [self::v4Group()]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'][0]['bindAddress'] = '10.0.0.1';
		$calls = 0;
		$this->assertSame('', config_get_path(self::V4 . '/0/srcint'), 'before-state: the default route');

		// When Core writes that address
		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings], "{$this->dir}/node_exporter",
			self::lookup($calls, self::INTERFACES, ['em0' => ['192.0.2.1', ''], 'em1' => ['', '']]));

		// Then the address the request was validated against is the one stored, as its interface
		$this->assertArrayNotHasKey('error', $reply, json_encode($reply));
		$this->assertSame('em1', config_get_path(self::V4 . '/0/srcint'));
		$this->assertSame('10.0.0.1', $this->read()['settings']['feeds/ipv4']['groups'][0]['bindAddress']);
	}

	/** @return array<string, mixed> a stored row that projects: auto format, enabled, a source of its own */
	private static function sourceRow(string $header): array
	{
		return ['format' => 'auto', 'state' => 'Enabled', 'url' => "https://example.org/{$header}.txt", 'header' => $header];
	}

	/** @return list<array<string, mixed>> the name Dup twice, the first on an interface that is gone (it does not project), and another group */
	private static function duplicateNameGroups(): array
	{
		$first = ['aliasname' => 'Dup', 'description' => 'first', 'action' => 'Deny_Inbound', 'cron' => 'Never', 'srcint' => 'em9', 'row' => [self::sourceRow('One')]];
		$second = ['aliasname' => 'Dup', 'description' => 'second', 'action' => 'Deny_Both', 'cron' => 'Weekly', 'srcint' => '', 'row' => [self::sourceRow('Two')]];
		return [$first, $second, ['aliasname' => 'Other', 'action' => 'Deny_Both', 'cron' => 'Never']];
	}

	public function testAGroupNameAHiddenGroupHoldsStaysHiddenInEveryLaterGroupOfThatName(): void
	{
		// Given the name Dup twice, the first copy hidden
		$groups = self::duplicateNameGroups();
		$this->arrange([self::V4 => $groups]);

		// Then the read has neither copy, in the feeds and in the schedule alike
		$read = $this->read();
		$this->assertSame(['Other'], array_column($read['settings']['feeds/ipv4']['groups'], 'name'), 'the later Dup does not take the place of the hidden one');
		$this->assertSame(['ipv4/Other'], array_column($read['settings']['schedule']['groups'], 'id'));

		// When Core writes an unrelated change, then neither copy is touched
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'][0]['updateFrequency'] = 'Weekly';
		$before = $GLOBALS['config'];
		$this->assertWritten($this->write($settings, $read['revision']));
		$this->assertSame([self::V4 . '/2/cron'], self::changedLeaves($before, $GLOBALS['config']));
		$this->assertSame([$groups[0], $groups[1]], array_slice(config_get_path(self::V4), 0, 2));
	}

	public function testCoreCannotWriteTheScheduleOfANameAHiddenGroupHolds(): void
	{
		// Given the name Dup twice, the first copy hidden, and a schedule write that overrides the slot of ipv4/Dup
		$groups = self::duplicateNameGroups();
		$this->arrange([self::V4 => $groups]);
		$read = $this->read();
		$other = array_values(array_filter($read['settings']['schedule']['groups'], static fn(array $g): bool => $g['id'] === 'ipv4/Other'));
		$this->assertCount(1, $other, 'before-state: the group that projects has its slot');
		$settings = $read['settings'];
		$settings['schedule']['groups'] = [['id' => 'ipv4/Dup', 'override' => TRUE, 'weekday' => 7, 'hour' => 5, 'minute' => 0], $other[0]];
		$before = $GLOBALS['config'];

		// When Core writes it
		$reply = $this->write($settings, $read['revision']);

		// Then it is refused: no group of that name projects, and neither copy takes the override
		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertContains('schedule.groups[0].id', array_column($reply['error']['fieldErrors'] ?? [], 'field'), json_encode($reply));
		$this->assertNothingWritten($before, 'a schedule slot of a group that does not project');
		$this->assertSame([$groups[0], $groups[1]], array_slice(config_get_path(self::V4), 0, 2));
	}

	public function testAHeaderAHiddenGroupHoldsStaysHiddenInEveryLaterGroup(): void
	{
		// Given a group on an interface that is gone with the rows F and E, and a later group with the rows F and K
		$hidden = ['aliasname' => 'Hidden', 'action' => 'Deny_Both', 'cron' => 'Never', 'srcint' => 'em9', 'row' => [self::sourceRow('F'), self::sourceRow('E')]];
		$shown = ['aliasname' => 'Shown', 'action' => 'Deny_Both', 'cron' => 'Never', 'row' => [self::sourceRow('F'), self::sourceRow('K')]];
		$this->arrange([self::V4 => [$hidden, $shown]]);

		// Then the read gives the later group the one feed whose header no earlier group's row holds
		$read = $this->read();
		$this->assertSame([['K']], array_map(static fn(array $g): array => array_column($g['entries'], 'header'), $read['settings']['feeds/ipv4']['groups']),
			'a header an earlier group holds is that group\'s, hidden or not');

		// When Core writes back what it read, nothing is written
		$before = $GLOBALS['config'];
		$reply = $this->write($read['settings'], $read['revision']);
		$this->assertSame(['version' => 1, 'revision' => $read['revision']], $reply);
		$this->assertNothingWritten($before, 'an unchanged write');

		// When Core drops K, no row of F or E goes with it
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'][0]['entries'] = [];
		$this->assertWritten($this->write($settings, $read['revision']));
		$this->assertSame(['F', 'E'], array_column(config_get_path(self::V4 . '/0/row'), 'header'));
		$this->assertSame(['F'], array_column(config_get_path(self::V4 . '/1/row'), 'header'), 'only K was dropped');
	}

	public function testAGroupThatProjectedAtCoresReadButLostItsInterfaceSinceIsRefusedAndNothingChanges(): void
	{
		// Given Core read a group bound to em0
		$bound = ['aliasname' => 'Bound', 'action' => 'Deny_Both', 'cron' => 'Never', 'srcint' => 'em0', 'custom' => '', 'row' => [self::sourceRow('F')]];
		$this->arrange([self::V4 => [$bound]]);
		$read = $this->read();
		$this->assertSame('192.0.2.1', $read['settings']['feeds/ipv4']['groups'][0]['bindAddress'], 'before-state: the group projected');
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'][0]['updateFrequency'] = 'Weekly';
		$settings['feeds/ipv4']['groups'][0]['customList'] = "x\n";
		$before = $GLOBALS['config'];

		// When em0 is gone by the time Core writes
		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings],
			"{$this->dir}/node_exporter", static fn(): array => ['em1' => ['10.0.0.1', '']]);

		// Then the write is refused for the group's name and its address, and nothing is written or flagged
		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$fields = array_column($reply['error']['fieldErrors'] ?? [], 'field');
		$this->assertContains('feeds/ipv4.groups[0].name', $fields, json_encode($reply));
		$this->assertContains('feeds/ipv4.groups[0].bindAddress', $fields, json_encode($reply));
		$this->assertNothingWritten($before, 'a group whose interface is gone');
		$this->assertSame([], $this->markers());
	}

	/** @return list<array<string, mixed>> A with the projected row H, B with a row H that does not project (it repeats A's header) */
	private static function movedHeaderGroups(): array
	{
		return [['aliasname' => 'A', 'action' => 'Deny_Both', 'cron' => 'Never', 'row' => [self::sourceRow('H')]],
			['aliasname' => 'B', 'action' => 'Deny_Both', 'cron' => 'Never', 'row' => [self::sourceRow('X'), self::sourceRow('H')]]];
	}

	public function testAHeaderCannotMoveIntoAGroupThatStoresAnUnprojectedRowOfIt(): void
	{
		$this->arrange([self::V4 => self::movedHeaderGroups()]);
		$read = $this->read();
		$settings = $read['settings'];
		$row = $settings['feeds/ipv4']['groups'][0]['entries'][0];
		$settings['feeds/ipv4']['groups'][0]['entries'] = [];
		$settings['feeds/ipv4']['groups'][1]['entries'][] = $row;
		$before = $GLOBALS['config'];

		$reply = $this->write($settings, $read['revision']);

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertContains('feeds/ipv4.groups[1].entries[1].header', array_column($reply['error']['fieldErrors'] ?? [], 'field'), json_encode($reply));
		$this->assertNothingWritten($before, 'a header moved next to an unprojected row of it');
	}

	public function testAHeaderTheGroupAlreadyProjectsMayBeEditedEvenIfItRepeatsAnUnprojectedRow(): void
	{
		$groups = self::movedHeaderGroups();
		$groups[0]['row'] = [self::sourceRow('Y')];
		$groups[1]['row'] = [self::sourceRow('H'), self::sourceRow('H')];
		$this->arrange([self::V4 => $groups]);
		$read = $this->read();
		$settings = $read['settings'];
		$this->assertSame(['H'], array_column($settings['feeds/ipv4']['groups'][1]['entries'], 'header'), 'before-state: B projects H');
		$settings['feeds/ipv4']['groups'][1]['entries'][0]['url'] = 'https://example.org/moved.txt';

		$reply = $this->write($settings, $read['revision']);

		$this->assertWritten($reply);
		$this->assertSame('https://example.org/moved.txt', config_get_path(self::V4 . '/1/row/0/url'));
	}

	// ----- names and headers as stored (issue #3977: Core sanitises them, the driver reads and writes them raw) -----

	/** A group as an import or an HA receive may store it: a name and a header with characters Core strips, and its own local keys. */
	private static function rawGroup(): array
	{
		return ['aliasname' => 'Pfb Group!', 'description' => 'kept', 'action' => 'Deny_Inbound', 'cron' => 'EveryDay', 'srcint' => 'em0',
			'script_pre' => 'pre.sh', 'script_post' => 'post.sh', 'agateway_in' => 'WAN_DHCP', 'agateway_out' => 'WAN_DHCP',
			'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://example.org/a.txt', 'header' => 'Pfb Header!1']]];
	}

	public function testTheReadGivesANameAndAHeaderAsTheyAreStored(): void
	{
		// Given a group whose name and header hold characters that are no word characters
		$this->arrange([self::V4 => [self::rawGroup()]]);

		// When Core reads the settings
		$groups = $this->read()['settings']['feeds/ipv4']['groups'];

		// Then the group projects with its name and its header as stored: Core sanitises them, not the driver
		$this->assertSame(['Pfb Group!'], array_column($groups, 'name'), 'the group projects with its stored name');
		$this->assertSame(['Pfb Header!1'], array_column($groups[0]['entries'] ?? [], 'header'), 'the feed projects with its stored header');
	}

	public function testAWriteBackOfSanitisedNamesPatchesTheStoredGroupAndKeepsItsOwnKeys(): void
	{
		// Given a raw group, read as stored
		$this->arrange([self::V4 => [self::rawGroup()]]);
		$read = $this->read();
		$settings = $read['settings'];
		$this->assertSame('Pfb Group!', $settings['feeds/ipv4']['groups'][0]['name'] ?? NULL, 'premise: the read gives the stored name');

		// When Core writes the sanitised name and header back, naming the stored value each came from
		$settings['feeds/ipv4']['groups'][0]['name'] = 'PfbGroup';
		$settings['feeds/ipv4']['groups'][0]['entries'][0]['header'] = 'PfbHeader1';
		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings,
			'renamed' => ['feeds/ipv4' => ['name' => ['Pfb Group!' => 'PfbGroup'], 'header' => ['Pfb Header!1' => 'PfbHeader1']]]]);

		// Then the stored group takes the clean name and header and keeps every key of its own
		$this->assertWritten($reply);
		$want = ['aliasname' => 'PfbGroup', 'row' => [['header' => 'PfbHeader1'] + self::rawGroup()['row'][0]]] + self::rawGroup();
		$this->assertSame(self::sorted([$want]), self::sorted(config_get_path(self::V4)), 'the one stored group is patched in place');
	}

	public function testPolicyDnsblLeavesOutAGroupWhoseStoredNameIsNotCleanYet(): void
	{
		// Given a DNSBL group stored with a name Core has not written back clean, beside a clean one
		$raw = ['aliasname' => 'Ad s!'] + self::dnsblGroup();
		$raw['row'][0]['header'] = 'H2';
		$this->arrange([self::DNSBL => [self::dnsblGroup(), $raw]]);

		// When Core reads the settings
		$settings = $this->read()['settings'];

		// Then feeds/dnsbl gives both as stored, and policy/dnsbl lists the clean one only, until the write-back cleans the other
		$this->assertSame(['Ads', 'Ad s!'], array_column($settings['feeds/dnsbl']['groups'], 'name'), 'feeds/dnsbl gives the stored names');
		$this->assertSame(['Ads'], array_column($settings['policy/dnsbl']['groups'], 'name'), 'policy/dnsbl lists only a clean name');
	}

	public function testTheScheduleLeavesOutAGroupWhoseStoredNameIsNotCleanYet(): void
	{
		// Given an IPv4 group stored with a name Core has not written back clean, beside a clean one
		$this->arrange([self::V4 => [self::v4Group(), self::rawGroup()]]);

		// When Core reads the settings
		$settings = $this->read()['settings'];

		// Then feeds/ipv4 gives both as stored, and the schedule names the clean one only, until the write-back cleans the other
		$this->assertSame(['Spam', 'Pfb Group!'], array_column($settings['feeds/ipv4']['groups'], 'name'), 'feeds/ipv4 gives the stored names');
		$this->assertSame(['ipv4/Spam'], array_column($settings['schedule']['groups'], 'id'), 'the schedule names only a clean group');
	}

	public function testAWriteBackOfAnIntegerLikeStoredNameIsTakenAsTheStringItIs(): void
	{
		// Given a group stored as "-5", which PHP turns into the integer key -5 when it decodes Core's renamed map
		$this->arrange([self::V4 => [['aliasname' => '-5'] + self::rawGroup()]]);
		$read = $this->read();
		$settings = $read['settings'];
		$this->assertSame('-5', $settings['feeds/ipv4']['groups'][0]['name'] ?? NULL, 'premise: the read gives the stored name');

		// When Core writes the sanitised name back, naming "-5" in renamed as the JSON decode gives it
		$settings['feeds/ipv4']['groups'][0]['name'] = '5';
		$settings['feeds/ipv4']['groups'][0]['entries'][0]['header'] = 'PfbHeader1';
		$renamed = json_decode('{"feeds/ipv4": {"name": {"-5": "5"}, "header": {"Pfb Header!1": "PfbHeader1"}}}', TRUE);
		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings,
			'renamed' => $renamed]);

		// Then the stored group takes the clean name and keeps its own keys
		$this->assertWritten($reply);
		$this->assertSame(['5', 'em0', 'WAN_DHCP'], [config_get_path(self::V4 . '/0/aliasname'), config_get_path(self::V4 . '/0/srcint'),
			config_get_path(self::V4 . '/0/agateway_in')], 'the stored group is patched in place');
	}

	public function testAWriteLeavesAStoredGroupAndAStoredRowThatCoreLeftOutAsTheyAre(): void
	{
		// Given a group whose name is empty once stripped, and a group with a row whose header is reserved once stripped
		$empty = ['aliasname' => '!!!', 'description' => 'mine'] + self::rawGroup();
		$empty['row'][0]['header'] = 'E1';
		$withReserved = ['aliasname' => 'Kept'] + self::rawGroup();
		$withReserved['row'] = [['header' => 'K1'] + self::rawGroup()['row'][0], ['header' => 'DNSBL IP'] + self::rawGroup()['row'][0]];
		$this->arrange([self::V4 => [$empty, $withReserved]]);
		$read = $this->read();
		$before = config_get_path(self::V4);

		// When Core writes back what it kept: neither the group it left out nor the row, each named with no clean value
		$settings = $read['settings'];
		$groups = array_column($settings['feeds/ipv4']['groups'], NULL, 'name');
		$kept = $groups['Kept'];
		$kept['entries'] = array_values(array_filter($kept['entries'], static fn(array $f): bool => $f['header'] === 'K1'));
		$kept['bindAddress'] = $kept['bindAddressV6'] = '';	// a change, so that the write stores something
		$settings['feeds/ipv4']['groups'] = [$kept];
		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings,
			'renamed' => ['feeds/ipv4' => ['name' => ['!!!' => ''], 'header' => ['DNSBL IP' => '']]]]);

		// Then both stay stored as they were: the group whole, the row in its group
		$this->assertWritten($reply);
		$stored = config_get_path(self::V4);
		$this->assertSame(self::sorted($before[0]), self::sorted($stored[0]), 'the group Core left out stays as it is');
		$this->assertSame(['K1', 'DNSBL IP'], array_column($stored[1]['row'], 'header'), 'the row Core left out stays in its group');
		$this->assertSame('', $stored[1]['srcint'], 'the change Core sent is stored');
	}

	public function testAWriteBackRenamesEachRowByItsOwnStoredHeaderInCoresOrderAndKeepsItsKeys(): void
	{
		// Given a group with two rows whose headers strip to different words, each row with a key of its own
		$group = ['aliasname' => 'Two'] + self::rawGroup();
		$group['row'] = [['header' => 'Fir st!', 'own' => 'first'] + self::rawGroup()['row'][0],
			['header' => 'Sec ond!', 'own' => 'second', 'url' => 'https://example.org/b.txt'] + self::rawGroup()['row'][0]];
		$this->arrange([self::V4 => [$group]]);
		$read = $this->read();
		$settings = $read['settings'];

		// When Core writes both clean headers back, in the other order
		[$first, $second] = $settings['feeds/ipv4']['groups'][0]['entries'];
		$settings['feeds/ipv4']['groups'][0]['entries'] = [['header' => 'Second'] + $second, ['header' => 'First'] + $first];
		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings,
			'renamed' => ['feeds/ipv4' => ['header' => ['Fir st!' => 'First', 'Sec ond!' => 'Second']]]]);

		// Then each stored row takes its own clean header, in Core's order, and keeps its own key
		$this->assertWritten($reply);
		$rows = config_get_path(self::V4 . '/0/row');
		$this->assertSame([['Second', 'second'], ['First', 'first']], array_map(static fn(array $r): array => [$r['header'], $r['own'] ?? NULL], $rows));
	}

	/** @return array<string, array{mixed}> renamed members the adapter refuses */
	public static function invalidRenamed(): array
	{
		return [
			'not a map'            => ['names'],
			'an unknown projection' => [['feeds/geoip' => ['name' => ['a b' => 'ab']]]],
			'an unknown field'     => [['feeds/ipv4' => ['url' => ['a b' => 'ab']]]],
			'a value no string'    => [['feeds/ipv4' => ['name' => ['a b' => 1]]]],
			'a field no map'       => [['feeds/ipv4' => ['name' => 'ab']]],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('invalidRenamed')]
	public function testAWriteWhoseRenamedIsNotAMapOfFeedNamesAndHeadersIsRefusedAndChangesNothing(mixed $renamed): void
	{
		$this->arrange([self::V4 => [self::v4Group()]]);	// clean: renamed is the request's one fault
		$read = $this->read();
		$before = $GLOBALS['config'];
		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $read['settings'],
			'renamed' => $renamed]);
		$this->assertSame(['invalid_argument', 'renamed'], [$reply['error']['code'] ?? NULL, $reply['error']['fieldErrors'][0]['field'] ?? NULL], json_encode($reply));
		$this->assertNothingWritten($before, 'a refused renamed');
	}
}
