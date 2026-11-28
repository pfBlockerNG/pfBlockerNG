<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3842: froze PHP's behaviour for Core's first settings projection, `settings/dns`, as the parity fixture
 * tests/core/fixtures/settings_dns_parity.json; go/pfb_core/settings passes the same file. Since #3977 PHP writes no ini: the
 * native values are checked against the settings adapter (CoreSettingsDnsSettingsTest), and the ini text stays frozen in the
 * fixture for pfB-DNS (decider core_settings_test.go). Checked here: the fixture's shape and the DNSBL page's verdicts. A `stored` case is a config.xml
 * value: PHP never refuses it, and the value Core holds is what pfb_unbound.ini carries for it. A `posted` case is the
 * DNSBL page's input: its save validation decides `valid`, and an accepted value, stored as posted, gives the ini value.
 *
 * Issue #4036: the noAAAA and Group Policy fields. The ini has no key for either switch: it writes the [noAAAA] and
 * [GP_Bypass_List] sections exactly while its switch is on, so a switch is the ini writer's own gate, and a list is what the
 * section holds with its switch turned on, as pfB-DNS reads it (decider/pfb_unbound.go): a noAAAA row is `domain,flag`, one
 * flag per domain (the last row's), the wildcard flag held as a leading dot; a bypass row is an address or CIDR, each once.
 * Not held, as documented in docs/misc/core-api-protocol.md: a noAAAA row with a '%' (one that is no valid interpolation makes
 * pfB-DNS refuse the whole ini) or a name with white space (it matches no query), and the netmask and zone forms of a bypass
 * entry the DNSBL page never saves. A case's `ini` is the raw text of the two sections today's writer gives for its stored
 * values (null: no section), so that pfB-DNS can be shown to build the same tables from either input. A `refused` row is a
 * value of these fields the adapter's write refuses, naming the field (CoreSettingsBackendTest); Core refuses it too.
 */
final class CoreSettingsDnsParityTest extends TestCase
{
	private const FIXTURE = __DIR__ . '/../core/fixtures/settings_dns_parity.json';

	/** The native field => its pfb_unbound.ini [MAIN] key. */
	private const INI_KEY = [
		'replyLogging'          => 'python_reply',
		'tldWildcard'           => 'python_tld_wildcard',
		'pslIncludePrivate'     => 'psl_include_private',
		'pslAllowPrivate'       => 'psl_allow_private',
		'pslFeedPrivatePolicy'  => 'psl_feed_private_policy',
		'pslFeedIcannPolicy'    => 'psl_feed_icann_policy',
		'idnMode'               => 'idn_mode',
		'idnBlockMalicious'     => 'python_idn_block_malicious',
		'idnEscalateSuspicious' => 'python_idn_escalate_suspicious',
		'decisionCacheMax'      => 'decisiondb_max',
		'cnameValidation'       => 'python_cname',
		'control'               => 'python_control',
		'controlLegacy'         => 'python_control_legacy',
		'regexCap'              => 'regex_cap',
		'metricsClientIp'       => 'metrics_client_ip',
	];

	/** The native switch => its list and the pfb_unbound.ini section that carries the list while the switch is on (issue #4036). */
	private const SECTIONS = [
		'noAaaa'      => ['noAaaaList', 'noAAAA'],
		'groupPolicy' => ['groupPolicyBypassList', 'GP_Bypass_List'],
	];

	private array $priorConfig;
	private array $priorG;
	private array $priorPfb;
	private array $priorPost;
	private string $root;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorG = $GLOBALS['g'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->priorPost = $_POST;
		$this->root = sys_get_temp_dir() . '/pfb_core_parity_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->root, 0700));
		$GLOBALS['config'] = [];
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0', ['pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443']);
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '192.0.2.53');
		config_set_path('installedpackages/pfblockerng/config/0/skipfeed', '');
		$GLOBALS['g']['unbound_chroot_path'] = $this->root;
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['g'] = $this->priorG;
		$GLOBALS['pfb'] = $this->priorPfb;
		$_POST = $this->priorPost;
		rmdir_recursive($this->root);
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

	public function testTheFixtureIsTheDnsProjectionAndCoversEveryField(): void
	{
		$doc = json_decode((string) file_get_contents(self::FIXTURE), TRUE, 512, JSON_THROW_ON_ERROR);
		$this->assertSame(1, $doc['schema']);
		$this->assertSame('dns', $doc['projection']);
		$defaults = array_values(array_filter($doc['cases'], static fn(array $c): bool => $c['id'] === 'defaults'));
		$this->assertCount(1, $defaults, 'one defaults case');
		$this->assertSame([...array_keys(self::INI_KEY), 'noAaaa', 'noAaaaList', 'groupPolicy', 'groupPolicyBypassList', 'pfbDnsEnabled'], array_keys($defaults[0]['native']),
			'the defaults case names every field');
		$refused = array_column($doc['refused'], 'id');
		$this->assertSame(array_values(array_unique($refused)), $refused, 'a refused row id appears once');
		$keys = ['dnsbl/pfb_noaaaa', 'dnsbl/pfb_noaaaa_list', 'dnsbl/pfb_gp', 'dnsbl/pfb_gp_bypass_list'];
		foreach ($doc['cases'] as $case) {
			// A regenerated fixture that drops the raw ini of a case touching the four fields of issue #4036 fails here
			$touches = array_intersect(array_keys($case['values']), $keys) !== []
				|| array_intersect(array_keys($case['native'] ?? []), ['noAaaa', 'noAaaaList', 'groupPolicy', 'groupPolicyBypassList']) !== [];
			$this->assertTrue(!$touches || array_key_exists('ini', $case), "{$case['id']}: a case touching the noAAAA or Group Policy fields carries its ini");
			if (array_key_exists('ini', $case)) {
				$this->assertSame(array_column(self::SECTIONS, 1), array_keys($case['ini']), "{$case['id']}: both sections, present or null");
			}
		}
	}

	/** @param array<string, mixed> $case */
	#[DataProvider('cases')]
	public function testTheDnsblPageGivesTheFixturesVerdict(array $case): void
	{
		if ($case['source'] === 'posted') {
			$this->assertSame($case['valid'], $this->pageAccepts($case['values']), "{$case['id']}: the DNSBL page's verdict on " . json_encode($case['values']));
		} else {
			$this->assertSame('stored', $case['source']);
			$this->assertTrue($case['valid'], "{$case['id']}: PHP refuses no stored value");
		}
		if (!$case['valid']) {
			$this->assertArrayNotHasKey('native', $case);
		}
	}

	/**
	 * The DNSBL page's own validation of the projection's fields, run as shipped: the statements from the decision-cache
	 * check to the IDN check (the only ones that refuse a projection field), over a POST of the page's untouched defaults.
	 *
	 * @param array<string, ?string> $values registry key => posted value
	 */
	private function pageAccepts(array $values): bool
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		$from = strpos($source, "if (isset(\$_POST['pfb_py_cache_max'])");
		$to = strpos($source, '// ADR-59: top1m_token');
		$this->assertNotFalse($from, 'the DNSBL page still checks pfb_py_cache_max');
		$this->assertNotFalse($to, 'the DNSBL page still has its top1m_token anchor');
		$this->assertGreaterThan($from, $to);
		$_POST = ['pfb_idn' => 'off', 'pfb_regex_list' => ''];
		foreach ($values as $key => $value) {
			if ($value !== NULL) {
				$_POST[explode('/', $key, 2)[1]] = $value;
			}
		}
		$input_errors = [];
		eval(substr($source, $from, $to - $from));
		return $input_errors === [];
	}
}
