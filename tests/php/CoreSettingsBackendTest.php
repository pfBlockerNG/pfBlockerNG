<?php

declare(strict_types=1);

require_once __DIR__ . '/support/ProcessRunner.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3924: on pfSense Core keeps no settings store; it runs the settings adapter (pfb_core_settings.sh, the `core_settings`
 * verb of pfblockerng.inc) once per call, one JSON request on stdin and one JSON reply on stdout (docs/misc/core-api-protocol.md).
 * Pinned here, for the adapter that answers over config.xml:
 *   - read: the 19 native `settings/dns` fields as pfb_core_dns_settings() projects them, beside the feed projections (issue #3937,
 *     CoreSettingsFeedsBackendTest; empty here: config.xml holds no group), with their revision;
 *   - write: every changed field reaches its registered config.xml key and only that key, with one
 *     write_config() and the pending-changes mark; the projection afterwards is what was asked for;
 *   - a write is stored whatever revision Core read (issue #5330: pfSense's last writer wins); a refused or failed write_config()
 *     and a failed client-IP privacy step answer unavailable and leave config.xml as it was; a malformed
 *     request answers invalid_argument before any write;
 *   - a read or a write while the configuration cannot be read answers unavailable, never the copy the process held before; any
 *     other request is served (issue #5575);
 *   - the verb prints one JSON object and nothing else, and the adapter calls Core, which is waiting on it, only for its DNS
 *     statistics methods: the client-IP privacy step (issue #4449).
 */
#[CoversFunction('pfb_core_settings_revision')]
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_serve')]
final class CoreSettingsBackendTest extends TestCase
{
	private const FIXTURE = __DIR__ . '/../core/fixtures/settings_dns_parity.json';
	private const MESSAGE = '[pfBlockerNG] pfBlockerNG Core saved the settings';
	private const WRAPPER = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfb_core_settings.sh';
	private const ENTRY = __DIR__ . '/bin/cli_dispatch_entry.php';

	/** The feed projections of a config.xml with no group (issue #3937): every read and write carries them beside `dns`. */
	private const FEEDS = ['feeds/ipv4' => ['groups' => []], 'feeds/ipv6' => ['groups' => []], 'feeds/dnsbl' => ['groups' => []]];

	/** The `schedule` projection of a config.xml that holds nothing of it (issue #3941): every field its default, after the feed projections. */
	private const SCHEDULE = ['scheduledUpdates' => TRUE, 'weekday' => 7, 'hour' => 0, 'minute' => 0, 'groups' => [], 'categoryUpdates' => FALSE,
		'categoryFrequency' => 'Never', 'categoryProviders' => []];

	/** The native field => [registry key, default native, default stored, other native, other stored]: the table the adapter must honour. */
	private const FIELDS = [
		'replyLogging'          => ['dnsbl/pfb_py_reply', TRUE, 'on', FALSE, ''],
		'tldWildcard'           => ['dnsbl/tld_wildcard', FALSE, '', TRUE, 'on'],
		'pslIncludePrivate'     => ['dnsbl/pfb_psl_include_private', TRUE, 'on', FALSE, ''],
		'pslAllowPrivate'       => ['dnsbl/pfb_psl_allow_private', FALSE, '', TRUE, 'on'],
		'pslFeedPrivatePolicy'  => ['dnsbl/pfb_psl_feed_private_policy', 'honor', 'honor', 'apex', 'apex'],
		'pslFeedIcannPolicy'    => ['dnsbl/pfb_psl_feed_icann_policy', 'honor', 'honor', 'ignore', 'ignore'],
		'idnMode'               => ['dnsbl/pfb_idn', 'off', '', 'confusable', 'confusable'],
		'idnBlockMalicious'     => ['dnsbl/pfb_idn_block_malicious', TRUE, 'on', FALSE, ''],
		'idnEscalateSuspicious' => ['dnsbl/pfb_idn_escalate_suspicious', FALSE, '', TRUE, 'on'],
		'decisionCacheMax'      => ['dnsbl/pfb_py_cache_max', 10000, '10000', 7777, '7777'],
		'cnameValidation'       => ['dnsbl/pfb_cname', FALSE, '', TRUE, 'on'],
		'control'               => ['dnsbl/pfb_control', FALSE, '', TRUE, 'on'],
		'controlLegacy'         => ['dnsbl/pfb_control_legacy', FALSE, '', TRUE, 'on'],
		'regexCap'              => ['dnsbl/pfb_regex_cap', FALSE, '', TRUE, 'on'],
		'metricsClientIp'       => ['gen/pfb_metrics_client_ip', FALSE, '', TRUE, 'on'],
	];

	private array $priorConfig;
	private array $priorG;
	private array $priorPfb;
	private string $dir;
	/** config.xml as the file holds it: what a read after a refused write returns */
	private array $disk = [];
	/** @var ?array{0: resource, 1: array<int, resource>, 2: string} the Core stand-in */
	private ?array $standIn = NULL;
	/** @var list<string> what happened, in order: each call to Core (its method, and `on` or `off` for the client-IP reconcile) and each write_config() */
	private array $events = [];
	/** @var list<string> each Core method the adapter called that is not one of Core's DNS statistics methods */
	private array $foreign = [];
	/** @var list<array> the params of each MetricsClientReconcile Core was asked for */
	private array $reconciles = [];
	/** @var array Core's answer to MetricsClientReconcile */
	private array $reconcileAnswer = ['status' => 200, 'body' => [], 'error' => NULL];

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorG = $GLOBALS['g'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_core_backend_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pending";
		$GLOBALS['pfb']['metrics_lock'] = "{$this->dir}/metrics.lock";
		$GLOBALS['pfb']['core_socket'] = "{$this->dir}/api.sock";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog'] = '';
		$GLOBALS['pfb_test_write_config_calls'] = [];
		// Core, which waits on the adapter, answers its DNS statistics methods (issue #4449): it reconciles client IPs as asked
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params): array {
			$this->events[] = $method . (isset($params['on']) ? ($params['on'] ? ' on' : ' off') : '');
			if (!in_array($method, ['MetricsClientReconcile', 'GetDNSBLStats', 'GetResolverStats'], TRUE)) {
				$this->foreign[] = $method;
			}
			if ($method !== 'MetricsClientReconcile') {
				return ['status' => 0, 'body' => NULL, 'error' => 'the Core API did not answer'];
			}
			$this->reconciles[] = $params;
			return $this->reconcileAnswer;
		};
	}

	/** Core waits on the adapter: whatever a case drives, the adapter calls Core only for its DNS statistics methods (issue #4449) */
	protected function assertPostConditions(): void
	{
		$this->assertSame([], $this->foreign, 'the adapter called Core for something else while Core waited on it');
	}

	protected function tearDown(): void
	{
		if ($this->standIn !== NULL) {
			[$process, $pipes] = $this->standIn;
			proc_terminate($process);
			fclose($pipes[1]);
			fclose($pipes[2]);
			proc_close($process);
		}
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['g'] = $this->priorG;
		$GLOBALS['pfb'] = $this->priorPfb;
		unset($GLOBALS['pfb_test_core_call']);
		foreach (['write_config_calls', 'write_config_args', 'write_config_result', 'write_config_hook', 'config_read_hook', 'config_read_result', 'config_read_calls', 'file_notices'] as $global) {
			unset($GLOBALS["pfb_test_{$global}"]);
		}
		rmdir_recursive($this->dir);
	}

	/** @return array<string, mixed> the parity fixture's `defaults` native values: all 19 fields in the protocol's order */
	private static function defaults(): array
	{
		return self::fixture()['defaults'];
	}

	/** @return array{defaults: array<string, mixed>, stored: array<string, array<string, mixed>>} */
	private static function fixture(): array
	{
		$doc = json_decode((string) file_get_contents(self::FIXTURE), TRUE, 512, JSON_THROW_ON_ERROR);
		$out = ['defaults' => [], 'stored' => []];
		foreach ($doc['cases'] as $case) {
			if ($case['id'] === 'defaults') {
				$out['defaults'] = $case['native'];
			}
			if ($case['source'] === 'stored' && $case['valid']) {
				$out['stored'][$case['id']] = $case;
			}
		}
		return $out;
	}

	/** @return array<string, array{0: array<string, mixed>}> */
	public static function storedCases(): array
	{
		return array_map(static fn(array $case): array => [$case], self::fixture()['stored']);
	}

	/** @param array<string, ?string> $stored registry key => stored value; becomes config.xml and the file on disk */
	private function arrange(array $stored): void
	{
		foreach ($stored as $key => $value) {
			[$alias, $leaf] = explode('/', $key, 2);
			if ($value !== NULL) {
				config_set_path(PFB_SECTIONS[$alias] . '/' . $leaf, $value);
			}
		}
		$this->disk = $GLOBALS['config'];
		// A read after a refused write is what the file holds
		$GLOBALS['pfb_test_config_read_hook'] = function (): void {
			$GLOBALS['config'] = $this->disk;
		};
		$GLOBALS['pfb_test_write_config_hook'] = function (string $description): void {
			if (!in_array($GLOBALS['pfb_test_write_config_result'] ?? TRUE, [FALSE, -1], TRUE)) {
				$this->disk = $GLOBALS['config'];
			}
		};
	}

	/** @return array<string, mixed> every projection the adapter answers ($logging: the derived DNSBL logging, by default what config.xml's DNSBL section gives): $dns, and the feed, schedule, ingest, policy/ip, policy/ip, feeds/geoip, policy/dnsbl, extras, hooks, maintenance, pfbdns, crowdsec, events and spoa projections of a config.xml with no group (issue #3975: nothing stored, nothing of the box listed) */
	private static function settings(array $dns, ?string $logging = NULL): array
	{
		$ingest = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_ingest_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$ingest['requireConverterScripts'] = FALSE;	// issue #5136: absent is off on pfSense, where Core's default is on
		$ingest['packageDisabled'] = TRUE;	// nothing stored: the master switch enable_cb is off (issue #4563)
		$maintenance = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_maintenance_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$policyIp = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_policy_ip_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$geoip = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_feeds_geoip_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$policyDnsbl = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_policy_dnsbl_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		// A DNSBL section that holds a key but no global_log_mode is a box saved before the mode: its logging is the legacy VIP response
		$policyDnsbl['logging'] = $policyDnsbl['blacklistLogging'] = $logging ?? pfb_dnsbl_policy_config(PfbConfig::readSection(PFB_SECTIONS['dnsbl']), [])['mechanism'];
		return ['dns' => $dns] + self::FEEDS + ['schedule' => self::SCHEDULE, 'ingest' => $ingest, 'policy/ip' => $policyIp, 'feeds/geoip' => $geoip, 'policy/dnsbl' => $policyDnsbl,
			'extras' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_extras_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'], 'hooks' => ['rows' => []], 'maintenance' => $maintenance,
			'pfbdns' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_pfbdns_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'],
			'crowdsec' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_crowdsec_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'],
			'events' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_events_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'],
			'spoa' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_spoa_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'], 'credentials' => ['sets' => []], 'policy/clients' => ['users' => [], 'userGroups' => [], 'policies' => [], 'policyOnlyGroups' => []]];
	}

	/** @return array<string, mixed> */
	private static function writeRequest(array $current, array $wanted, ?int $expected = NULL): array
	{
		return ['version' => 1, 'op' => 'write', 'expectedRevision' => $expected ?? pfb_core_settings_revision(self::settings($current)), 'settings' => self::settings($wanted)];
	}

	private function backend(array $request): array
	{
		return pfb_core_settings_backend($request, "{$this->dir}/node_exporter");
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

	private function assertNothingWritten(array $before, string $why): void
	{
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], "{$why}: write_config() was called");
		$this->assertSame([], self::changedLeaves($before, $GLOBALS['config']), "{$why}: config.xml changed");
		$this->assertFileDoesNotExist("{$this->dir}/pending", "{$why}: pending changes were marked");
	}

	// ----- the revision -----

	public function testTheRevisionIsAPositiveIntThatMovesWithAnyFieldAndIsPinnedForTheDefaults(): void
	{
		$defaults = self::settings(self::defaults());

		$revision = pfb_core_settings_revision($defaults);

		$key = (string) file_get_contents($GLOBALS['pfb']['core_revision_key']);
		$this->assertSame((int) hexdec(substr(hash_hmac('sha256', (string) json_encode($defaults), $key), 0, 13)), $revision,
			'the first 52 bits of the HMAC-SHA256 of the JSON of the defaults under the box key (#3937): Core compares it for equality only');
		$this->assertSame($revision, pfb_core_settings_revision($defaults), 'equal settings: equal revision');
		$this->assertLessThan(2 ** 52, $revision, 'exact in PHP, JSON and JS');
		foreach (self::FIELDS as $field => [, , , $other]) {
			$changed = $defaults;
			$changed['dns'][$field] = $other;
			$this->assertNotSame($revision, pfb_core_settings_revision($changed), "{$field} moves the revision");
		}
	}

	// ----- read -----

	/** @param array<string, mixed> $case */
	#[DataProvider('storedCases')]
	public function testReadAnswersTheFixturesNativeValuesWithTheirRevision(array $case): void
	{
		$this->arrange($case['values']);
		$native = array_merge(self::defaults(), $case['native']);

		$reply = $this->backend(['version' => 1, 'op' => 'read']);

		$this->assertSame(['version', 'revision', 'settings', 'platform'], array_keys($reply), "{$case['id']}: the reply's keys");
		$this->assertSame(1, $reply['version']);
		$this->assertSame(self::settings($native), $reply['settings'], "{$case['id']}: the 19 native fields, in the protocol's order");
		$this->assertSame(pfb_core_settings_revision(self::settings($native)), $reply['revision'], "{$case['id']}: the projection's revision");
		$this->assertGreaterThanOrEqual(1, $reply['revision']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	// ----- write -----

	/** @return array<string, array{0: string, 1: bool}> every field, from its default to the other value and back */
	public static function fieldWrites(): array
	{
		$cases = [];
		foreach (array_keys(self::FIELDS) as $field) {
			$cases["{$field}: default to other"] = [$field, TRUE];
			$cases["{$field}: other to default"] = [$field, FALSE];
		}
		return $cases;
	}

	#[DataProvider('fieldWrites')]
	public function testWriteStoresOnlyTheChangedFieldsMappedValueAndTheProjectionRoundTrips(string $field, bool $toOther): void
	{
		[$key, $default, $defaultStored, $other, $otherStored] = self::FIELDS[$field];
		$preset = $field === 'controlLegacy' ? ['dnsbl/pfb_control' => 'on'] : [];
		$this->arrange($preset + ($toOther ? [] : [$key => $otherStored]));
		$current = pfb_core_dns_settings();
		$this->assertSame($toOther ? $default : $other, $current[$field], 'before-state');
		$wanted = $current;
		$wanted[$field] = $toOther ? $other : $default;
		$before = $GLOBALS['config'];

		$reply = $this->backend(self::writeRequest($current, $wanted));

		$this->assertSame(['version' => 1, 'revision' => pfb_core_settings_revision(self::settings($wanted))], $reply);
		$this->assertSame($wanted, pfb_core_dns_settings(), 'the projection afterwards is what was asked for');
		[$alias, $leaf] = explode('/', $key, 2);
		$path = PFB_SECTIONS[$alias] . '/' . $leaf;
		$this->assertSame($toOther ? $otherStored : $defaultStored, config_get_path($path), "{$key} as stored");
		$this->assertSame([$path], self::changedLeaves($before, $GLOBALS['config']), 'no other config.xml key is touched');
		$this->assertSame([self::MESSAGE], $GLOBALS['pfb_test_write_config_calls'], 'one write_config(), with the Core message');
		$this->assertFileExists("{$this->dir}/pending", 'the change applies on the next Update');
		$this->assertSame($this->disk, $GLOBALS['config'], 'what was written is what config.xml holds');
	}

	public function testWriteOfSeveralFieldsPersistsThemAllInOneWrite(): void
	{
		$this->arrange([]);
		$current = pfb_core_dns_settings();
		$wanted = array_merge($current, ['idnBlockMalicious' => FALSE, 'idnMode' => 'on', 'decisionCacheMax' => 20000, 'pslFeedIcannPolicy' => 'apex']);

		$reply = $this->backend(self::writeRequest($current, $wanted));

		$this->assertSame(pfb_core_settings_revision(self::settings($wanted)), $reply['revision']);
		$this->assertSame($wanted, pfb_core_dns_settings());
		$this->assertSame([self::MESSAGE], $GLOBALS['pfb_test_write_config_calls'], 'one write_config() for all fields');
	}

	public function testATurnedOnControlDoesNotRevealAStoredLegacyTransportThatWasAskedOff(): void
	{
		// Given a legacy token stored beneath a control that is off: the projection holds controlLegacy false
		$this->arrange(['dnsbl/pfb_control' => '', 'dnsbl/pfb_control_legacy' => 'on']);
		$current = pfb_core_dns_settings();
		$this->assertFalse($current['controlLegacy'], 'before-state');
		$wanted = array_merge($current, ['control' => TRUE]);

		// When Core turns control on, controlLegacy false
		$reply = $this->backend(self::writeRequest($current, $wanted));

		// Then the projection is what Core asked for
		$this->assertSame($wanted, pfb_core_dns_settings(), 'controlLegacy stays off');
		$this->assertSame(pfb_core_settings_revision(self::settings($wanted)), $reply['revision']);
	}

	public function testWriteOfTheNoAaaaAndBypassFieldsStoresThemKeepingTheListsOtherLines(): void
	{
		// issue #4036: a list is merged into its text area: a comment or a line Core cannot hold stays, a dropped entry goes, a new one is appended
		$this->arrange(['dnsbl/pfb_noaaaa_list' => base64_encode("# keep me\nold.example\n.keep.example\nspace inside.example"),
			'dnsbl/pfb_gp_bypass_list' => base64_encode("# printers\n192.0.2.1\nfe80::1%em0")]);
		$current = pfb_core_dns_settings();
		$this->assertSame([['domain' => 'old.example'], ['domain' => '.keep.example']], $current['noAaaaList'], 'before-state');
		$this->assertSame([['cidr' => '192.0.2.1']], $current['groupPolicyBypassList'], 'before-state');
		$wanted = array_merge($current, ['noAaaa' => TRUE, 'noAaaaList' => [['domain' => '.keep.example'], ['domain' => 'new.example']],
			'groupPolicy' => TRUE, 'groupPolicyBypassList' => [['cidr' => '192.0.2.1'], ['cidr' => '10.0.0.0/8']]]);
		$before = $GLOBALS['config'];

		$reply = $this->backend(self::writeRequest($current, $wanted));

		$this->assertSame(['version' => 1, 'revision' => pfb_core_settings_revision(self::settings($wanted))], $reply);
		$this->assertSame($wanted, pfb_core_dns_settings(), 'the projection afterwards is what was asked for');
		$section = PFB_SECTIONS['dnsbl'];
		$this->assertSame('on', config_get_path("{$section}/pfb_noaaaa"));
		$this->assertSame('on', config_get_path("{$section}/pfb_gp"));
		$this->assertSame("# keep me\n.keep.example\nspace inside.example\nnew.example", base64_decode(config_get_path("{$section}/pfb_noaaaa_list")));
		$this->assertSame("# printers\n192.0.2.1\nfe80::1%em0\n10.0.0.0/8", base64_decode(config_get_path("{$section}/pfb_gp_bypass_list")));
		$this->assertEqualsCanonicalizing(["{$section}/pfb_noaaaa", "{$section}/pfb_noaaaa_list", "{$section}/pfb_gp", "{$section}/pfb_gp_bypass_list"],
			self::changedLeaves($before, $GLOBALS['config']), 'no other config.xml key is touched');
		$this->assertSame([self::MESSAGE], $GLOBALS['pfb_test_write_config_calls'], 'one write_config()');
		$this->assertFileExists("{$this->dir}/pending", 'the change applies on the next Update');
	}

	public function testWriteOfTheSameListEntriesInAnotherOrderChangesNothing(): void
	{
		$this->arrange(['dnsbl/pfb_noaaaa_list' => base64_encode("a.example\n.b.example"), 'dnsbl/pfb_gp_bypass_list' => base64_encode("192.0.2.1\n10.0.0.0/8")]);
		$current = pfb_core_dns_settings();
		$wanted = array_merge($current, ['noAaaaList' => array_reverse($current['noAaaaList']), 'groupPolicyBypassList' => array_reverse($current['groupPolicyBypassList'])]);
		$this->assertCount(2, $wanted['noAaaaList'], 'before-state');
		$before = $GLOBALS['config'];

		$reply = $this->backend(self::writeRequest($current, $wanted, pfb_core_settings_revision(self::settings($current))));

		$this->assertSame(['version' => 1, 'revision' => pfb_core_settings_revision(self::settings($current))], $reply, 'a list is a set: one domain is one flag');
		$this->assertNothingWritten($before, 'only the order changed');
	}

	public function testWriteOfAnUnchangedListWhoseEntriesAreEqualAsNumbersWritesNothing(): void
	{
		// '1.0' and '1.00' are one number but two entries: a list is compared as a set of strings, so their order changes nothing
		$this->arrange(['dnsbl/pfb_noaaaa_list' => base64_encode("1.0\n1.00")]);
		$current = pfb_core_dns_settings();
		$this->assertSame([['domain' => '1.0'], ['domain' => '1.00']], $current['noAaaaList'], 'before-state');
		$wanted = array_merge($current, ['noAaaaList' => array_reverse($current['noAaaaList'])]);
		$before = $GLOBALS['config'];

		$reply = $this->backend(self::writeRequest($current, $wanted));

		$this->assertSame(['version' => 1, 'revision' => pfb_core_settings_revision(self::settings($current))], $reply);
		$this->assertNothingWritten($before, 'only the order of the list changed');
	}

	/** @param array<string, mixed> $case */
	#[DataProvider('storedCases')]
	public function testAWriteOfWhatTheReadAnsweredIsAcceptedAndWritesNothing(array $case): void
	{
		// issue #4036: a client writes back what it read, a stored noAAAA entry the DNSBL page refuses included (lists-noaaaa-page-refused-kept)
		$this->arrange($case['values']);
		$read = $this->backend(['version' => 1, 'op' => 'read']);
		$before = $GLOBALS['config'];

		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $read['settings']]);

		$this->assertSame(['version' => 1, 'revision' => $read['revision']], $reply, "{$case['id']}: " . json_encode($reply));
		$this->assertNothingWritten($before, "{$case['id']}: nothing changed");
	}

	public function testAWriteMayAddANoAaaaEntryTheDnsblPageAccepts(): void
	{
		// issue #4036: the page's rule takes a name once its trailing dots are off (two here, which pfb_filter() alone refuses), a leading
		// dot (the wildcard flag) and a numeric label
		$this->arrange(['dnsbl/pfb_noaaaa_list' => base64_encode('*.example.com')]);
		$current = pfb_core_dns_settings();
		$this->assertSame([['domain' => '*.example.com']], $current['noAaaaList'], 'before-state: a held entry the page refuses');
		$added = [['domain' => '*.example.com'], ['domain' => 'example.com.'], ['domain' => '.ads.example.net'], ['domain' => '1.0'], ['domain' => 'example.org..']];

		$reply = $this->backend(self::writeRequest($current, array_merge($current, ['noAaaaList' => $added])));

		$this->assertArrayNotHasKey('error', $reply, json_encode($reply));
		$this->assertSame(['*.example.com', 'example.com.', '.ads.example.net', '1.0', 'example.org..'], array_column(pfb_core_dns_settings()['noAaaaList'], 'domain'),
			'the held entry kept and the four the page accepts added');
	}

	/** @return array<string, array{0: array<string, mixed>}> the parity fixture's `refused` rows (issue #4036) */
	public static function refusedRows(): array
	{
		$doc = json_decode((string) file_get_contents(self::FIXTURE), TRUE, 512, JSON_THROW_ON_ERROR);
		return array_combine(array_column($doc['refused'], 'id'), array_map(static fn(array $row): array => [$row], $doc['refused']));
	}

	/** @param array<string, mixed> $row */
	#[DataProvider('refusedRows')]
	public function testAWriteOfTheFixturesRefusedValueIsInvalidArgumentNamingTheFieldAndWritesNothing(array $row): void
	{
		// issue #4036: a hostile value, or a noAAAA entry the DNSBL page refuses, which a write may not add; Core refuses the same rows
		$this->arrange([]);
		$current = pfb_core_dns_settings();
		$before = $GLOBALS['config'];

		$reply = $this->backend(self::writeRequest($current, array_replace($current, $row['input'])));

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, "{$row['id']}: " . json_encode($reply));
		$faults = array_filter($reply['error']['fieldErrors'] ?? [], static fn(array $f): bool => !in_array($f['message'], ['no such field', 'required'], TRUE));
		$this->assertContains("dns.{$row['field']}", array_column($faults, 'field'), "{$row['id']}: {$row['description']} " . json_encode($reply));
		$this->assertNothingWritten($before, "{$row['id']}: refused");
	}

	public function testWriteOfWhatConfigXmlAlreadyHoldsChangesNothing(): void
	{
		$this->arrange(['dnsbl/pfb_idn_block_malicious' => '']);
		$current = pfb_core_dns_settings();
		$before = $GLOBALS['config'];

		$reply = $this->backend(self::writeRequest($current, $current));

		$this->assertSame(['version' => 1, 'revision' => pfb_core_settings_revision(self::settings($current))], $reply);
		$this->assertNothingWritten($before, 'nothing changed');
	}

	public function testAWriteMadeAtAnotherRevisionIsStoredAsAnyOther(): void
	{
		// issue #5330: pfSense's last writer wins with the whole of config.xml, so the adapter compares no revision and never answers conflict
		// Given config.xml at another revision than the one Core read
		$this->arrange([]);
		$current = pfb_core_dns_settings();
		$other = pfb_core_settings_revision(self::settings(array_merge($current, ['regexCap' => TRUE])));
		$wanted = array_merge($current, ['idnBlockMalicious' => FALSE]);
		$this->assertTrue($current['idnBlockMalicious'], 'before-state');

		// When Core writes against the revision it read
		$reply = $this->backend(self::writeRequest($current, $wanted, $other));

		// Then the change is stored, and the reply is the revision config.xml now projects
		$this->assertSame(['version' => 1, 'revision' => pfb_core_settings_revision(self::settings($wanted))], $reply, (string) json_encode($reply));
		$this->assertSame($wanted, pfb_core_dns_settings(), 'the projection afterwards is what was asked for');
		$this->assertSame([self::MESSAGE], $GLOBALS['pfb_test_write_config_calls'], 'one write_config()');
	}

	public function testAWriteThatChangesNothingAtAnotherRevisionAnswersTheRevisionConfigXmlProjects(): void
	{
		// issue #5330: nothing to store, so the reply names the revision config.xml is at, not the one Core sent
		$this->arrange([]);
		$current = pfb_core_dns_settings();
		$other = pfb_core_settings_revision(self::settings(array_merge($current, ['regexCap' => TRUE])));
		$before = $GLOBALS['config'];

		$reply = $this->backend(self::writeRequest($current, $current, $other));

		$this->assertSame(['version' => 1, 'revision' => pfb_core_settings_revision(self::settings($current))], $reply, (string) json_encode($reply));
		$this->assertNothingWritten($before, 'nothing changed');
	}

	/** @return array<string, array{0: bool|int}> what pfSense's write_config() answers for a refusal and for a file-write failure */
	public static function failedWrites(): array
	{
		return ['write refused' => [FALSE], 'file write failed' => [-1]];
	}

	#[DataProvider('failedWrites')]
	public function testAWriteConfigThatFailsIsUnavailableAndConfigXmlIsReadAgain(bool|int $result): void
	{
		$this->arrange([]);
		$current = pfb_core_dns_settings();
		$before = $GLOBALS['config'];
		$GLOBALS['pfb_test_write_config_result'] = $result;

		$reply = $this->backend(self::writeRequest($current, array_merge($current, ['idnBlockMalicious' => FALSE, 'control' => TRUE])));

		$this->assertSame('unavailable', $reply['error']['code']);
		$this->assertStringContainsString('refused the configuration write', $reply['error']['message']);
		$this->assertSame([self::MESSAGE], $GLOBALS['pfb_test_write_config_calls'], 'write_config() was asked once');
		$this->assertSame($current, pfb_core_dns_settings(), 'the copy of config.xml holds what the file holds, not the refused change');
		$this->assertSame([], self::changedLeaves($before, $GLOBALS['config']));
		$this->assertFileDoesNotExist("{$this->dir}/pending");
	}

	/** @return array<string, array{0: string}> the ops that answer the settings or store them */
	public static function settingsOps(): array
	{
		return ['read' => ['read'], 'write' => ['write']];
	}

	/**
	 * Issue #5575: while a restore copies over config.xml, a read of it fails and the process still holds its older copy. Core must
	 * not take that copy for the settings, and a write must not put it over the restored file.
	 */
	#[DataProvider('settingsOps')]
	public function testAConfigurationThatCannotBeReadIsUnavailableAndNothingIsWritten(string $op): void
	{
		$this->arrange([]);
		$current = pfb_core_dns_settings();
		$before = $GLOBALS['config'];
		$request = $op === 'write' ? self::writeRequest($current, array_merge($current, ['control' => TRUE])) : ['version' => 1, 'op' => $op];
		$GLOBALS['pfb_test_config_read_result'] = FALSE;

		$reply = $this->backend($request);

		$this->assertSame(['version' => 1, 'error' => ['code' => 'unavailable', 'message' => 'the configuration could not be read']], $reply);
		$this->assertNothingWritten($before, 'a failed read');

		$GLOBALS['pfb_test_config_read_result'] = TRUE;
		$this->assertArrayNotHasKey('error', $this->backend($request), 'the same request is served once the configuration can be read');
	}

	/** @return array<string, array{0: array<string, mixed>, 1: int}> a request of each op that reads no settings for Core, and the notices it files */
	public static function otherRequests(): array
	{
		return [
			'listeners'   => [['op' => 'listeners'], 0],
			'dns'         => [['op' => 'dns'], 0],
			'notify'      => [['op' => 'notify', 'faults' => ['a fault']], 1],
			'dns_notice'  => [['op' => 'dns_notice', 'text' => 'a notice'], 1],
			'core_notice' => [['op' => 'core_notice', 'text' => 'a notice'], 1],
		];
	}

	/**
	 * Issue #5575: these run DNS and file notices, and their callers ask again late or never: a refusal would leave pfB-DNS without
	 * its first platform data for minutes, or lose the safe-mode notice.
	 *
	 * @param array<string, mixed> $request
	 */
	#[DataProvider('otherRequests')]
	public function testARequestThatIsNoSettingsReadOrWriteIsServedWhileTheConfigurationCannotBeRead(array $request, int $notices): void
	{
		$this->arrange([]);
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_config_read_result'] = FALSE;

		$reply = $this->backend(['version' => 1] + $request);

		$this->assertArrayNotHasKey('error', $reply, (string) json_encode($reply));
		$this->assertCount($notices, $GLOBALS['pfb_test_file_notices']);
	}

	public function testAMetricsClientIpChangeSettlesThePrivacyDataBeforeConfigXmlIsWritten(): void
	{
		// Given client IP metrics on
		$this->arrange(['gen/pfb_metrics_client_ip' => 'on']);
		$disk = $GLOBALS['pfb_test_write_config_hook'];
		$GLOBALS['pfb_test_write_config_hook'] = function (string $description) use ($disk): void {
			$this->events[] = 'write_config';
			$disk($description);
		};
		$current = pfb_core_dns_settings();
		$this->assertTrue($current['metricsClientIp'], 'before-state');

		// When Core turns it off
		$reply = $this->backend(self::writeRequest($current, array_merge($current, ['metricsClientIp' => FALSE])));

		// Then Core purged the stored identities before write_config() ran
		$this->assertSame(pfb_core_settings_revision(self::settings(array_merge($current, ['metricsClientIp' => FALSE]))), $reply['revision'] ?? NULL,
			(string) json_encode($reply));
		$this->assertSame(['MetricsClientReconcile off', 'write_config'], $this->events, 'the privacy change comes before the write');
		$this->assertSame([self::MESSAGE], $GLOBALS['pfb_test_write_config_calls']);
	}

	public function testAFailedPrivacyStepIsUnavailableAndNothingIsWritten(): void
	{
		// Given the metrics lock cannot be opened (its directory is missing)
		$this->arrange([]);
		$GLOBALS['pfb']['metrics_lock'] = "{$this->dir}/missing/metrics.lock";
		$current = pfb_core_dns_settings();
		$before = $GLOBALS['config'];

		// When Core turns client IP metrics on together with another field
		$reply = $this->backend(self::writeRequest($current, array_merge($current, ['metricsClientIp' => TRUE, 'idnBlockMalicious' => FALSE])));

		// Then the metrics error is the refusal, and the other field was not written either
		$this->assertSame('unavailable', $reply['error']['code']);
		$this->assertStringContainsString('Client IP metrics could not be changed', $reply['error']['message']);
		$this->assertNothingWritten($before, 'a failed privacy step');
	}

	/** Issue #3927: the adapter gives up on a busy metrics lock after its own short wait (CoreSettingsAdapterDeadlineTest's budget), not the page's 10 s. */
	public function testABusyMetricsLockIsWaitedForOnlyTheAdaptersShortWait(): void
	{
		$this->arrange([]);
		$current = pfb_core_dns_settings();
		$before = $GLOBALS['config'];
		$holder = fopen($GLOBALS['pfb']['metrics_lock'], 'c');
		$this->assertTrue(flock($holder, LOCK_EX | LOCK_NB), 'before-state: the test holds the metrics lock');
		try {
			$reply = $this->backend(self::writeRequest($current, array_merge($current, ['metricsClientIp' => TRUE])));
		} finally {
			fclose($holder);
		}

		$this->assertSame('unavailable', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertStringContainsString('metrics publication stayed busy for 2 s', $reply['error']['message']);
		$this->assertNothingWritten($before, 'a busy metrics lock');
	}

	/**
	 * Issue #3927: a metrics database another writer holds is waited for only the adapter's SQLite wait, whatever the process's own;
	 * Core waits for it (issue #4449) as long as the adapter asks, and its refusal writes nothing.
	 */
	public function testABusyMetricsDatabaseIsWaitedForOnlyTheAdaptersSqliteWait(): void
	{
		$this->arrange(['gen/pfb_metrics_client_ip' => 'on']);
		$current = pfb_core_dns_settings();
		$before = $GLOBALS['config'];
		$this->reconcileAnswer = ['status' => 503, 'body' => ['error' => ['code' => 'unavailable',
			'message' => 'the DNSBL statistics: database is locked']], 'error' => NULL];

		$reply = $this->backend(self::writeRequest($current, array_merge($current, ['metricsClientIp' => FALSE])));

		$this->assertSame([PFB_CORE_SETTINGS_SQLITE_WAIT_MS], array_column($this->reconciles, 'waitMs'), 'Core is asked to wait the adapter\'s SQLite wait');
		$this->assertSame('unavailable', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertStringContainsString('the DNSBL statistics: database is locked', $reply['error']['message']);
		$this->assertNothingWritten($before, 'a busy metrics database');
	}

	#[DataProvider('failedWrites')]
	public function testARefusedWriteConfigAfterAClientIpChangePutsThePrivacyPolicyBack(bool|int $result): void
	{
		// Given client IP metrics off
		$this->arrange([]);
		$current = pfb_core_dns_settings();
		$before = $GLOBALS['config'];
		$GLOBALS['pfb_test_write_config_result'] = $result;

		// When Core turns it on and pfSense refuses the write
		$reply = $this->backend(self::writeRequest($current, array_merge($current, ['metricsClientIp' => TRUE])));

		// Then the write is unavailable, and neither config.xml nor the client-IP policy changed: Core was asked to grant nothing
		$this->assertSame('unavailable', $reply['error']['code']);
		$this->assertStringContainsString('refused the configuration write', $reply['error']['message']);
		$this->assertSame([], $this->reconciles, 'the policy is what config.xml still says');
		$this->assertSame([], self::changedLeaves($before, $GLOBALS['config']));
		$this->assertFileDoesNotExist("{$this->dir}/pending");
	}

	// ----- a malformed request -----

	/** @return array<string, mixed> a valid write request over the defaults that changes two fields */
	private static function validWrite(): array
	{
		$wanted = self::defaults();
		$wanted['idnBlockMalicious'] = FALSE;
		$wanted['regexCap'] = TRUE;
		return ['version' => 1, 'op' => 'write', 'expectedRevision' => pfb_core_settings_revision(self::settings(self::defaults())), 'settings' => self::settings($wanted)];
	}

	/** @return array<string, array{0: array<string, mixed>, 1: ?string}> a hostile write request, and the `dns.` field its error names */
	public static function malformedRequests(): array
	{
		$set = static function (array $path, mixed $value): array {
			$request = self::validWrite();
			$node = &$request;
			foreach ($path as $key) {
				$node = &$node[$key];
			}
			$node = $value;
			return $request;
		};
		$drop = static function (array $path): array {
			$request = self::validWrite();
			$node = &$request;
			$last = array_pop($path);
			foreach ($path as $key) {
				$node = &$node[$key];
			}
			unset($node[$last]);
			return $request;
		};
		return [
			'version 2'                     => [$set(['version'], 2), NULL],
			'version missing'               => [$drop(['version']), NULL],
			'version as a string'           => [$set(['version'], '1'), NULL],
			'version as a float'            => [$set(['version'], 1.0), NULL],
			'op unknown'                    => [$set(['op'], 'delete'), NULL],
			'op missing'                    => [$drop(['op']), NULL],
			'op not a string'               => [$set(['op'], 1), NULL],
			'expectedRevision missing'      => [$drop(['expectedRevision']), NULL],
			'expectedRevision a string'     => [$set(['expectedRevision'], '5'), NULL],
			'expectedRevision negative'     => [$set(['expectedRevision'], -1), NULL],
			'expectedRevision a float'      => [$set(['expectedRevision'], 5.0), NULL],
			'expectedRevision a bool'       => [$set(['expectedRevision'], TRUE), NULL],
			'an unknown top-level key'      => [$set(['force'], TRUE), NULL],
			'settings missing'              => [$drop(['settings']), NULL],
			'settings not an object'        => [$set(['settings'], 'x'), NULL],
			'settings without dns'          => [$set(['settings'], []), NULL],
			'settings with another projection' => [$set(['settings', 'other'], []), NULL],
			'dns not an object'             => [$set(['settings', 'dns'], 'x'), NULL],
			'dns missing a field'           => [$drop(['settings', 'dns', 'idnMode']), 'dns.idnMode'],
			'dns with an unknown field'     => [$set(['settings', 'dns', 'bogus'], TRUE), 'dns.bogus'],
			'a bool as "true"'              => [$set(['settings', 'dns', 'regexCap'], 'true'), 'dns.regexCap'],
			'a bool as 1'                   => [$set(['settings', 'dns', 'control'], 1), 'dns.control'],
			'an int as "5"'                 => [$set(['settings', 'dns', 'decisionCacheMax'], '5'), 'dns.decisionCacheMax'],
			'an int as a float'             => [$set(['settings', 'dns', 'decisionCacheMax'], 5.0), 'dns.decisionCacheMax'],
			'decisionCacheMax over the cap' => [$set(['settings', 'dns', 'decisionCacheMax'], 5000001), 'dns.decisionCacheMax'],
			'decisionCacheMax negative'     => [$set(['settings', 'dns', 'decisionCacheMax'], -1), 'dns.decisionCacheMax'],
			'decisionCacheMax 0, formerly unlimited' => [$set(['settings', 'dns', 'decisionCacheMax'], 0), 'dns.decisionCacheMax'],
			'decisionCacheMax below the minimum' => [$set(['settings', 'dns', 'decisionCacheMax'], 999), 'dns.decisionCacheMax'],
			'idnMode not a token'           => [$set(['settings', 'dns', 'idnMode'], 'ON'), 'dns.idnMode'],
			'idnMode not a string'          => [$set(['settings', 'dns', 'idnMode'], 5), 'dns.idnMode'],
			'a policy not a token'          => [$set(['settings', 'dns', 'pslFeedIcannPolicy'], 'x'), 'dns.pslFeedIcannPolicy'],
			'controlLegacy without control' => [$set(['settings', 'dns', 'controlLegacy'], TRUE), 'dns.controlLegacy'],
		];
	}

	/** @param array<string, mixed> $request */
	#[DataProvider('malformedRequests')]
	public function testAMalformedWriteIsInvalidArgumentBeforeAnyLockOrWrite(array $request, ?string $field): void
	{
		$this->arrange([]);
		$before = $GLOBALS['config'];

		$reply = $this->backend($request);

		$this->assertSame(1, $reply['version']);
		$this->assertSame('invalid_argument', $reply['error']['code'], json_encode($reply));
		$this->assertNotSame('', $reply['error']['message']);
		if ($field !== NULL) {
			$this->assertContains($field, array_column($reply['error']['fieldErrors'] ?? [], 'field'), 'the faulty field is named');
		}
		$this->assertNothingWritten($before, 'a malformed request');
	}

	/** @return array<string, array{0: array<string, mixed>}> */
	public static function malformedReads(): array
	{
		return [
			'version 2'            => [['version' => 2, 'op' => 'read']],
			'a read with a revision' => [['version' => 1, 'op' => 'read', 'expectedRevision' => 1]],
			'a read with settings' => [['version' => 1, 'op' => 'read', 'settings' => ['dns' => []]]],
			'an empty request'     => [[]],
		];
	}

	/** @param array<string, mixed> $request */
	#[DataProvider('malformedReads')]
	public function testAMalformedReadIsInvalidArgument(array $request): void
	{
		$reply = $this->backend($request);

		$this->assertSame('invalid_argument', $reply['error']['code'], json_encode($reply));
		$this->assertArrayNotHasKey('settings', $reply);
	}

	// ----- the verb -----

	/**
	 * Run the real `core_settings` verb of pfblockerng.inc (the dispatch the wrapper execs) with $stdin on its standard input.
	 *
	 * @return array{stdout: string, stderr: string, exit: int}
	 */
	private function verb(string $stdin): array
	{
		$in = "{$this->dir}/stdin";
		file_put_contents($in, $stdin);
		$command = [PHP_BINARY, self::ENTRY, 'core_settings'];
		$process = proc_open($command, [0 => ['file', $in, 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
		$this->assertIsResource($process);
		stream_set_blocking($pipes[1], FALSE);
		stream_set_blocking($pipes[2], FALSE);
		$run = pfb_test_finish_process([$process, $pipes, implode(' ', $command)], 60.0);
		return ['stdout' => $run['stdout'], 'stderr' => $run['stderr'], 'exit' => $run['exit']];
	}

	public function testTheVerbPrintsExactlyOneJsonObjectForARead(): void
	{
		$run = $this->verb('{"version":1,"op":"read"}');

		$this->assertSame(0, $run['exit'], $run['stderr']);
		$defaults = self::defaults();
		// The verb's sandbox config holds DNSBL settings and no mode: the legacy logging, Null Blocking since issue #4053. It has its own revision key (#3937): its revision is any positive int, the rest is exact
		$revision = json_decode($run['stdout'], TRUE)['revision'] ?? NULL;
		$this->assertIsInt($revision, $run['stdout']);
		$this->assertGreaterThan(0, $revision);
		// The pending token is the sandbox marker's own (issue #4031): none or one version, the rest is exact; a token nothing applied is pending (#4038)
		$token = json_decode($run['stdout'], TRUE)['platform']['pendingToken'] ?? NULL;
		$this->assertMatchesRegularExpression('/^(?:[0-9a-f]{16})?$/D', (string) $token, $run['stdout']);
		$this->assertSame(
			json_encode(['version' => 1, 'revision' => $revision, 'settings' => self::settings($defaults, 'disabled_log'), 'platform' => ['pendingToken' => $token, 'pendingApply' => $token !== NULL]]),
			$run['stdout'],
			'nothing but the reply on stdout: ' . $run['stderr']
		);
	}

	/** Issue #1621: the verb ends before the last includes of pfblockerng.inc, and its dns op needs what lists the aliases. */
	public function testTheVerbsDnsFactsHoldTheAliases(): void
	{
		$run = $this->verb('{"version":1,"op":"dns"}');

		$this->assertSame(0, $run['exit'], $run['stderr']);
		$reply = json_decode($run['stdout'], TRUE);
		$this->assertArrayHasKey('dns', $reply, $run['stdout']);
		$this->assertArrayHasKey('aliases', $reply, $run['stderr']);
	}

	/** @return array<string, array{0: string}> what stdin can hold that is no request */
	public static function hostileInputs(): array
	{
		return [
			'an empty array'     => ['[]'],
			'null'               => ['null'],
			'a string'           => ['"read"'],
			'a list'             => ['[1, 2]'],
			'not JSON'           => ['{"version":'],
			'nothing'            => [''],
			'over 32 MiB'        => ['{"version":1,"op":"read"}' . str_repeat(' ', PFB_CORE_SETTINGS_MAX_REQUEST)],
		];
	}

	#[DataProvider('hostileInputs')]
	public function testTheVerbAnswersInvalidArgumentForInputThatIsNoRequest(string $stdin): void
	{
		$run = $this->verb($stdin);

		$this->assertSame(0, $run['exit'], $run['stderr']);
		$reply = json_decode($run['stdout'], TRUE);
		$this->assertIsArray($reply, "stdout is one JSON object: {$run['stdout']}");
		$this->assertSame(json_encode($reply), $run['stdout'], 'nothing else on stdout');
		$this->assertSame(1, $reply['version']);
		$this->assertSame('invalid_argument', $reply['error']['code']);
	}

	public function testAWriteThatThrowsIsAnUnavailableReplyNotAFatalErrorAndTheLockIsReleased(): void
	{
		// Given a write_config() that throws
		$this->arrange([]);
		$current = pfb_core_dns_settings();
		$GLOBALS['pfb_test_write_config_hook'] = static function (): never {
			throw new RuntimeException('config.xml could not be written');
		};

		// When the adapter serves the write
		$out = pfb_core_settings_serve((string) json_encode(self::writeRequest($current, array_merge($current, ['idnBlockMalicious' => FALSE]))));

		// Then the reply is the refusal, as one JSON object, with nothing written
		$reply = json_decode($out, TRUE);
		$this->assertSame('unavailable', $reply['error']['code'], $out);
		$this->assertStringContainsString('config.xml could not be written', $reply['error']['message']);
		$this->assertSame($current, (static function (array $disk): array {
			$GLOBALS['config'] = $disk;
			return pfb_core_dns_settings();
		})($this->disk), 'config.xml on disk is as it was');
		$this->assertFileDoesNotExist("{$this->dir}/pending");
	}

	// ----- Core's DNS statistics methods, and no other call to Core -----

	public function testTheAdapterCallsCoreWhichIsWaitingOnItOnlyForTheDnsStatistics(): void
	{
		// Given a Core stand-in listening on the socket PHP would call, which takes the client-IP reconcile
		unset($GLOBALS['pfb_test_core_call']);
		$socket = "{$this->dir}/api.sock";
		$record = "{$this->dir}/requests";
		$this->standIn = pfb_test_start_process([PHP_BINARY, __DIR__ . '/support/CoreSettingsStandIn.php', $socket, $record,
			'{"GetVersion": [200, {}], "MetricsClientReconcile": [200, {}]}']);
		$deadline = hrtime(TRUE) + 10_000_000_000;
		for ($out = ''; !str_contains($out, 'ready'); usleep(1000)) {
			$out .= (string) stream_get_contents($this->standIn[1][1]);
			if (hrtime(TRUE) > $deadline) {
				throw new RuntimeException('STUCK/ENVIRONMENT: the stand-in never listened');
			}
		}
		$this->arrange(['gen/pfb_metrics_client_ip' => 'on']);
		$current = pfb_core_dns_settings();
		$methods = static fn (): array => array_map(static fn (string $line): string => json_decode($line, TRUE)['method'],
			@file($record, FILE_IGNORE_NEW_LINES) ?: []);

		// When the adapter reads
		$read = $this->backend(['version' => 1, 'op' => 'read']);

		// Then Core got nothing
		$this->assertArrayHasKey('settings', $read);
		$this->assertSame([], $methods(), 'a read calls Core');

		// When the adapter writes a change that runs the privacy step too
		$write = $this->backend(self::writeRequest($current, array_merge($current, ['metricsClientIp' => FALSE, 'idnBlockMalicious' => FALSE])));

		// Then it worked, and the one call Core got is the privacy step's: a statistics method (docs/misc/core-api-protocol.md)
		$this->assertSame(['version' => 1, 'revision' => pfb_core_settings_revision(self::settings(array_merge($current, ['metricsClientIp' => FALSE, 'idnBlockMalicious' => FALSE])))], $write);
		$this->assertSame(['MetricsClientReconcile'], $methods(), 'the adapter called Core for something else than its statistics');
		$this->assertSame(200, pfb_core_call('GetVersion')['status'], 'positive control: any other call is recorded');
		$this->assertSame(['MetricsClientReconcile', 'GetVersion'], $methods());
	}

	// ----- the wrapper -----

	public function testTheWrapperExecsTheVerbAndNothingElse(): void
	{
		$lines = file(self::WRAPPER, FILE_IGNORE_NEW_LINES);

		$this->assertIsArray($lines, 'the wrapper exists');
		$this->assertCount(3, $lines);
		$this->assertSame('#!/bin/sh', $lines[0]);
		$this->assertStringStartsWith('# ', $lines[1]);
		$this->assertSame('exec /usr/local/bin/php -d display_errors=stderr -f /usr/local/pkg/pfblockerng/pfblockerng.inc core_settings', $lines[2]);
		$this->assertTrue(is_executable(self::WRAPPER), 'the nightly port installs *.sh with their mode; Core execs it');
		$syntax = pfb_test_run_process(['/bin/sh', '-n', self::WRAPPER]);
		$this->assertSame(0, $syntax['exit'], $syntax['stderr']);
	}

	/** A warning or notice PHP prints while it loads or serves goes to stderr: Core reads stdout as exactly one JSON object. */
	public function testTheWrappersPhpOptionsKeepAWarningOffStdout(): void
	{
		$lines = file(self::WRAPPER, FILE_IGNORE_NEW_LINES);
		$this->assertIsArray($lines, 'the wrapper exists');
		$this->assertSame(1, preg_match('#^exec /usr/local/bin/php((?: \S+)*?) -f /usr/local/pkg/pfblockerng/pfblockerng\.inc core_settings$#', $lines[2], $m), $lines[2]);
		$options = array_values(array_filter(explode(' ', $m[1])));

		$run = pfb_test_run_process([PHP_BINARY, '-d', 'display_errors=1', '-d', 'error_reporting=-1', ...$options, '-r', 'echo $undefined; echo "{}";']);

		$this->assertSame('{}', $run['stdout'], 'stdout holds the reply only');
		$this->assertStringContainsString('Undefined variable $undefined', $run['stderr'], 'the warning went to stderr');
	}
}
