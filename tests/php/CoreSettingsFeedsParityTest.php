<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3937: freezes today's PHP behaviour for Core's feed projections `feeds/ipv4`, `feeds/ipv6` and `feeds/dnsbl` as the parity
 * fixture tests/core/fixtures/settings_feeds_parity.json; go/pfb_core/settings passes the same file.
 *   - A `stored` case is a type's feeds and groups as config.xml holds them: the settings adapter's read answers `native` for them, and the adapter's own write validation accepts what the read answered.
 *   - A `posted` case is a Groups editor save: the page's own validation, run as shipped, decides `valid`, and the adapter's write
 *     validation gives the same verdict on the case's `input` filled with the native defaults (the editor's group is a group and its feeds).
 *   - A `scriptNames` entry is a preScript/postScript name with the verdict both the adapter and Core give it (issue #3961).
 *   - A `listClasses` row (issue #4031) is an IP group's action and Advanced Inversions as config.xml holds them: `folder` is where
 *     today's apply pass builds the group's list (NULL: nowhere), `listClass` the derived field the adapter reads for it.
 */
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_request_refusal')]
final class CoreSettingsFeedsParityTest extends TestCase
{
	private const FIXTURE = __DIR__ . '/../core/fixtures/settings_feeds_parity.json';
	private const PAGE = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_category_edit.php';
	private const PROJECTIONS = ['feeds/ipv4', 'feeds/ipv6', 'feeds/dnsbl'];

	/** The projection => its config.xml sections of feeds and of groups, the Groups editor's $gtype and $type. */
	private const SECTION = [
		'feeds/ipv4'  => ['pfblockerngfeedsv4', 'pfblockernggroupsv4', 'ipv4', 'IPv4'],
		'feeds/ipv6'  => ['pfblockerngfeedsv6', 'pfblockernggroupsv6', 'ipv6', 'IPv6'],
		'feeds/dnsbl' => ['pfblockerngfeedsdnsbl', 'pfblockernggroupsdnsbl', 'dnsbl', 'DNSBL'],
	];
	private const ID = '00000001-1111-4111-8111-000000000001';

	private array $priorConfig;
	private array $priorPfb;
	private array $priorPost;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->priorPost = $_POST;
		$this->dir = sys_get_temp_dir() . '/pfb_core_feeds_parity_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog'] = '';
		$GLOBALS['pfb_test_write_config_calls'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		$_POST = $this->priorPost;
		unset($GLOBALS['pfb_test_write_config_calls']);
		rmdir_recursive($this->dir);
	}

	/** @return array<string, array{0: array<string, mixed>}> */
	public static function cases(): array
	{
		$doc = json_decode((string) file_get_contents(self::FIXTURE), TRUE, 512, JSON_THROW_ON_ERROR);
		$cases = [];
		foreach ($doc['cases'] as $case) {
			$cases[$case['id']] = [$case];
		}
		return $cases;
	}

	public function testTheFixtureIsTheThreeFeedProjectionsWithStoredAndPostedCasesForEach(): void
	{
		$doc = json_decode((string) file_get_contents(self::FIXTURE), TRUE, 512, JSON_THROW_ON_ERROR);
		$this->assertSame(1, $doc['schema']);
		$this->assertSame(self::PROJECTIONS, $doc['projections']);
		$seen = [];
		foreach ($doc['cases'] as $case) {
			$this->assertContains($case['projection'], self::PROJECTIONS, "{$case['id']}: a known projection");
			$this->assertContains($case['source'], ['stored', 'posted'], "{$case['id']}: a known source");
			$seen[$case['projection']][$case['source']] = TRUE;
		}
		foreach (self::PROJECTIONS as $projection) {
			$this->assertArrayHasKey('stored', $seen[$projection] ?? [], "{$projection} has a stored case");
		}
	}

	/** @return array<string, array{0: array<string, mixed>, 1: string}> every list class row of the fixture, for each IP projection */
	public static function listClasses(): array
	{
		$doc = json_decode((string) file_get_contents(self::FIXTURE), TRUE, 512, JSON_THROW_ON_ERROR);
		$rows = [];
		foreach ($doc['listClasses'] as $row) {
			foreach (['feeds/ipv4', 'feeds/ipv6'] as $projection) {
				$rows["{$projection} {$row['id']}"] = [$row, $projection];
			}
		}
		return $rows;
	}

	/** @return array<string, array{0: string, 1: bool}> */
	public static function scriptNames(): array
	{
		$doc = json_decode((string) file_get_contents(self::FIXTURE), TRUE, 512, JSON_THROW_ON_ERROR);
		$names = [];
		foreach ($doc['scriptNames'] as $script) {
			$names[json_encode($script['name'])] = [$script['name'], $script['valid']];
		}
		return $names;
	}

	/** A hostile script name gets the fixture's verdict from the adapter, in every projection, as a feed's preScript and postScript. */
	#[DataProvider('scriptNames')]
	public function testTheAdapterGivesTheFixturesVerdictOnAScriptName(string $name, bool $valid): void
	{
		$this->assertSame($valid, pfb_core_script_name_valid($name), json_encode($name));
		foreach (self::PROJECTIONS as $projection) {
			foreach (['preScript', 'postScript'] as $field) {
				$this->assertAdapterVerdict($valid, $projection, self::filled(['feeds' => [['id' => self::ID, 'name' => 'F', $field => $name]], 'groups' => []], $projection), "{$field} " . json_encode($name));
			}
		}
	}

	/** @param array<string, mixed> $case */
	#[DataProvider('cases')]
	public function testTodaysPhpGivesTheFixturesVerdictAndNativeValue(array $case): void
	{
		$projection = $case['projection'];
		[$feeds, $groups, $gtype, $type] = self::SECTION[$projection];
		if ($case['source'] === 'posted') {
			$this->assertSame($case['valid'], $this->pageAccepts($case['posted'], $gtype, $type), "{$case['id']}: the Groups editor's verdict on " . json_encode($case['posted']));
			$this->assertAdapterVerdict($case['valid'], $projection, self::filled($case['input'], $projection), $case['id']);
			return;
		}
		$this->assertSame('stored', $case['source']);
		$this->assertTrue($case['valid'], "{$case['id']}: PHP refuses no stored value");
		config_set_path("installedpackages/{$feeds}/config", $case['stored']['feeds']);
		config_set_path("installedpackages/{$groups}/config", $case['stored']['groups']);

		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'read']);

		$this->assertArrayHasKey('settings', $reply, "{$case['id']}: the read answered " . json_encode($reply));
		$this->assertArrayHasKey($projection, $reply['settings'], "{$case['id']}: the read answers {$projection}");
		$this->assertSame($case['native'], $reply['settings'][$projection], "{$case['id']}: the projection of what is stored");
		// What the read answers, the write takes back: Core never holds a value its own backend refuses
		$this->assertNull(pfb_core_settings_request_refusal(['version' => 1, 'op' => 'write', 'expectedRevision' => $reply['revision'], 'settings' => $reply['settings']]),
			"{$case['id']}: the adapter's write validation accepts what its read answered");
	}

	/**
	 * @param array<string, mixed> $row
	 */
	#[DataProvider('listClasses')]
	public function testTodaysPhpKeepsAnIpGroupsListInTheFolderTheFixtureNames(array $row, string $projection): void
	{
		[, $section, $gtype] = self::SECTION[$projection];
		config_set_path("installedpackages/{$section}/config/0", ['aliasname' => 'G'] + $row['stored']);
		$action = $row['stored']['action'];

		// A group with an action the pass skips, or a Disabled one, builds no list
		$folder = pfb_group_action_valid($action, $gtype) && $action !== 'Disabled' ? basename(pfb_determine_list_detail($action, 'G', $section, '0')['folder'] ?? '') : NULL;

		$this->assertSame($row['folder'], $folder, "{$row['id']}: the folder the pass builds {$projection}'s group in: {$row['description']}");
	}

	/**
	 * @param array<string, mixed> $row
	 */
	#[DataProvider('listClasses')]
	public function testTheAdapterProjectsTheFixturesListClassOfAnIpGroup(array $row, string $projection): void
	{
		[, $section] = self::SECTION[$projection];
		config_set_path("installedpackages/{$section}/config/0", ['aliasname' => 'G'] + $row['stored']);

		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'read']);

		$this->assertSame($row['listClass'], $reply['settings'][$projection]['groups'][0]['listClass'] ?? NULL, "{$row['id']}: {$row['description']} " . json_encode($reply['settings'][$projection] ?? NULL));
	}

	/**
	 * The adapter's verdict on a value of $projection: valid is no refusal; invalid is invalid_argument naming a field of its feed or group.
	 *
	 * @param array<string, mixed> $value
	 */
	private function assertAdapterVerdict(bool $valid, string $projection, array $value, string $id): void
	{
		$settings = ['dns' => pfb_core_dns_settings()];
		foreach (self::PROJECTIONS as $other) {
			$settings[$other] = ['feeds' => [], 'groups' => []];
		}
		$settings[$projection] = $value;
		$settings['schedule'] = ['scheduledUpdates' => TRUE, 'weekday' => 7, 'hour' => 0, 'minute' => 0, 'categoryUpdates' => FALSE,
			'categoryFrequency' => 'Never', 'categoryProviders' => []];
		$settings['ingest'] = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_ingest_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$settings['ingest']['requireConverterScripts'] = FALSE;	// issue #5136: absent is off on pfSense, where Core's default is on
		$settings['maintenance'] = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_maintenance_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$settings['pfbdns'] = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_pfbdns_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$settings['crowdsec'] = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_crowdsec_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$settings['spoa'] = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_spoa_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$settings['events'] = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_events_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$settings['policy/ip'] = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_policy_ip_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$settings['feeds/geoip'] = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_feeds_geoip_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$settings['policy/dnsbl'] = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_policy_dnsbl_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$settings['extras'] = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_extras_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$settings['hooks'] = ['rows' => []];
		$settings['credentials'] = ['sets' => []];
		$settings['policy/clients'] = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_policy_clients_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];

		$refusal = pfb_core_settings_request_refusal(['version' => 1, 'op' => 'write', 'expectedRevision' => 1, 'settings' => $settings]);

		if ($valid) {
			$this->assertNull($refusal, "{$id}: the adapter refused " . json_encode($value) . ': ' . json_encode($refusal));
			return;
		}
		$this->assertSame('invalid_argument', $refusal['error']['code'] ?? NULL, "{$id}: " . json_encode($refusal));
		$fields = array_column($refusal['error']['fieldErrors'] ?? [], 'field');
		$named = array_filter($fields, static fn(string $field): bool => preg_match('/^' . preg_quote($projection, '/') . '\.(?:feeds|groups)\[0\]\./', $field) === 1);
		$this->assertNotSame([], $named, "{$id}: the refusal names a field of the feed or group: " . json_encode($fields));
	}

	/**
	 * A fixture `input` with every field it leaves out at its native default.
	 *
	 * @param array{feeds: list<array<string, mixed>>, groups: list<array<string, mixed>>} $input
	 * @return array{feeds: list<array<string, mixed>>, groups: list<array<string, mixed>>}
	 */
	private static function filled(array $input, string $projection): array
	{
		$ip = $projection !== 'feeds/dnsbl';
		$feed = ['typed' => FALSE, 'text' => '', 'updateFrequency' => 'Never', 'ownTime' => FALSE, 'weekday' => 7, 'hour' => 0, 'minute' => 0, 'preScript' => '', 'postScript' => '',
			'catalogFeed' => '', 'state' => 'enabled', 'format' => 'auto', 'url' => '', 'credentials' => '', 'credential' => '', 'basicUser' => '', 'basicPassword' => '',
			'headers' => [], 'bindAddress' => '', 'bindAddressV6' => ''];
		$group = ['action' => 'Disabled'] + ($projection === 'feeds/ipv4' ? ['suppressionCidr' => 0] : []) + ($ip ? ['listClass' => 'none'] : []);
		$entry = ['kind' => 'feed'] + ($ip ? ['name' => '', 'preScript' => '', 'postScript' => ''] : ['action' => 'deny']);
		return ['feeds' => array_map(static fn(array $f): array => $f + $feed, $input['feeds']),
			'groups' => array_map(static fn(array $g): array => ['entries' => array_map(static fn(array $e): array => $e + $entry, $g['entries'])] + $g + $group, $input['groups'])];
	}

	/**
	 * The Groups editor's own validation of the projection's fields, run as shipped: the statements from the name check to the
	 * end of the source-row checks, over the posted fields. Core accepts every source it is asked to check (CheckFeedURL, issue
	 * #4510): its own gate is go/pfb_core's, tested there.
	 *
	 * @param array<string, string> $posted
	 */
	private function pageAccepts(array $posted, string $gtype, string $type): bool
	{
		$source = (string) file_get_contents(self::PAGE);
		$from = strpos($source, "if (empty(\$_POST['aliasname'])) {");
		$to = strpos($source, '// Validate Adv. firewall rule settings');
		$this->assertNotFalse($from, 'the Groups editor still checks aliasname');
		$this->assertNotFalse($to, 'the Groups editor still has its advanced-settings anchor');
		$this->assertGreaterThan($from, $to);
		$_POST = $posted;
		$pfb = $GLOBALS['pfb'];
		$pfb['maxmind_key'] = 'key';	// MaxMind configured: a GeoIP row is judged on its source alone
		$pfb['maxmind_account'] = '1';
		$line = 1;
		$input_errors = [];
		$GLOBALS['pfb_test_core_call'] = static fn(string $method): array => ['status' => 200, 'body' => ['allowed' => $method === 'CheckFeedURL'], 'error' => NULL];
		try {
			eval(substr($source, $from, $to - $from));
		} finally {
			unset($GLOBALS['pfb_test_core_call']);
		}
		return $input_errors === [];
	}
}
