<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #5040: readers of the stored DNSBL Regex List pass on a row that holds a NUL.
 * That row is refused before it is compiled, so leaving it out removes no block.
 * A deny or allow row is a different case: once the NUL is stripped the host is still live.
 */
final class StoredListNulRowTest extends TestCase
{
	private const DNSBL = 'installedpackages/pfblockerngdnsblsettings/config/0';

	/** @var Closure(array, array): array */
	private static Closure $page;

	private string $dir = '';

	private array $savedPfb = [];

	private array $savedConfig = [];

	private array $savedG = [];

	private array $savedPost = [];

	private bool $hadConfig = FALSE;

	public static function setUpBeforeClass(): void
	{
		parent::setUpBeforeClass();
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		if ($src === FALSE || !preg_match(
			'/\$pconfig\s*= array\(\);\n(.*?\n\s*\$pconfig\[\'tld_wildcard_blacklist\'\][^\n]*\n)/s',
			$src,
			$match
		)) {
			throw new RuntimeException('DNSBL page settings block was not found');
		}
		$page = eval(
			'return function (array $dconfig, array $default_tlds): array {'
			. ' global $pfb; $pfb[\'dconfig\'] = $dconfig;'
			. ' $pconfig = array();'
			. $match[1]
			. ' return $pconfig; };'
		);
		if (!$page instanceof Closure) {
			throw new RuntimeException('DNSBL page settings block did not load');
		}
		self::$page = $page;
	}

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? [];
		$this->savedG = $GLOBALS['g'] ?? [];
		$this->savedPost = $_POST;
		$this->dir = sys_get_temp_dir() . '/pfb_nul_row_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
		$GLOBALS['g'] = $this->savedG;
		$_POST = $this->savedPost;
		foreach (glob($this->dir . '/*') ?: [] as $path) {
			@unlink($path);
		}
		@rmdir($this->dir);
	}

	public function testTheResolverListLeavesOutRegexRowsHoldingANulAndLogsOnce(): void
	{
		$text = "^keep\\.example\\.com$\nbad\0one\nbad\0two\n";
		$ini = $this->emitIni('on', base64_encode($text));
		$this->assertSame(1, preg_match('/^regex_list = (\S+)/m', $ini, $match), 'the resolver list is written');
		$decoded = pfb_b64_text($match[1]);

		$this->assertSame(
			"^keep\\.example\\.com$\n",
			$decoded,
			'a regex row holding a NUL is left out of the resolver list'
		);
		$this->assertSame(1, substr_count($this->logText(), 'holding a NUL'), 'one log line for the read, not one per row');
		$this->assertSame(0, substr_count($this->errorLogText(), 'holding a NUL'));
	}

	/** Unbound loads a row whose NUL is only in its description, so that row still blocks. */
	public function testARowWithANulInItsDescriptionStaysWithoutTheNul(): void
	{
		$ini = $this->emitIni('on', base64_encode("^ads\\.example$ # my\0note\n#\0 a comment\n^x\\#\0y$ # escaped\n"));
		$this->assertSame(1, preg_match('/^regex_list = (\S+)/m', $ini, $match), 'the resolver list is written');

		$this->assertSame("^ads\\.example$ # mynote\n# a comment\n", pfb_b64_text($match[1]));
		$this->assertStringContainsString('dropped 1 stored row holding a NUL', $this->logText());
	}

	/** The upgrade's check reads a list by line feeds, and Unbound also ends a row at a carriage return. */
	public function testRowsThatEndInACarriageReturnStayRowsOfTheirOwn(): void
	{
		$result = $this->runUpgrade("bad\0one\r^good1\\.example$\r^good2\\.example$\r", static fn (string $contents): array => str_contains($contents, "\r") ? ['line 1: refused: control character'] : []);

		$this->assertSame("^good1\\.example$\n^good2\\.example$\n", $result['decoded'], 'both rows still block');
	}

	public function testAListOfOnlyRowsHoldingANulGivesTheResolverNoList(): void
	{
		$this->assertStringNotContainsString('regex_list', $this->emitIni('on', base64_encode("bad\0one\nbad\0two\n")));
	}

	public function testTheUpgradeStoresTheListWithoutTheRowWhenTheCheckAcceptsTheRest(): void
	{
		$result = $this->runUpgrade("^keep\\.example$\nbad\0one\n", static fn (): array => []);
		$this->assertSame("^keep\\.example$\n", $result['decoded']);

		$result = $this->runUpgrade("^keep\\.example$\n", static fn (): array => []);
		$this->assertNull($result['decoded'], 'a list without a NUL is not written again');
	}

	public function testARegexListWithoutANulIsTheSameBlobInTheResolverList(): void
	{
		$stored = base64_encode("^keep\\.example\\.com$\n");
		$ini = $this->emitIni('on', $stored);

		$this->assertStringContainsString("regex_list = {$stored}\n", $ini);
		$this->assertSame(0, substr_count($this->logText(), 'holding a NUL'));
	}

	public function testTheUpgradeLeavesOutRegexRowsHoldingANulAndStillCommentsARejectedRow(): void
	{
		$list = "^keep\\.example\\.com$\nbad\0one\n(unclosed\nbad\0two\n";
		$result = $this->runUpgrade($list, static function (string $contents): array {
			$errors = [];
			foreach (preg_split('/\n/', $contents) ?: [] as $index => $line) {
				if (str_contains($line, 'unclosed')) {
					$errors[] = 'line ' . ($index + 1) . ': leftover: broken';
				}
			}
			return $errors;
		});
		$decoded = (string) ($result['decoded'] ?? $list);

		$this->assertStringNotContainsString("\0", $decoded, 'a regex row holding a NUL is removed from the stored list');
		$this->assertStringContainsString("^keep\\.example\\.com$\n", $decoded);
		$this->assertStringContainsString("# (unclosed\n", $decoded, 'a row the probe rejects is still commented out');
		$this->assertSame(1, substr_count($this->logText(), 'holding a NUL'), 'one log line for the read, not one per row');
	}

	public function testTheUpgradeRemovesAListThatIsOnlyRowsHoldingANul(): void
	{
		$list = "bad\0one\nbad\0two\n";
		$probes = 0;
		$result = $this->runUpgrade($list, static function () use (&$probes): array {
			$probes++;
			return [];
		});

		$this->assertSame('', $result['decoded'], 'every regex row holding a NUL is removed, so the stored list is empty');
		$this->assertSame([], $result['notices'], 'removing the rows is not the upgrade comment');
		$this->assertSame(0, $probes, 'nothing remains for the probe');
		$this->assertSame(1, substr_count($this->logText(), 'holding a NUL'));
	}

	public function testTheDnsblPageLeavesOutRegexRowsHoldingANulAndLogsOnce(): void
	{
		$text = "^keep\\.example\\.com$\nbad\0one\nbad\0two\n";
		$shown = $this->pageRegexList(base64_encode($text));

		$this->assertSame("^keep\\.example\\.com$\n", $shown, 'the DNSBL page leaves out a regex row holding a NUL');
		$this->assertSame(1, substr_count($this->logText(), 'holding a NUL'), 'one log line for the read, not one per row');
	}

	public function testADenyRowAndAnAllowRowStillNameTheHost(): void
	{
		$deny = pfb_text_area_decode(base64_encode("evil\0.com\n"));
		$allow = pfb_text_area_decode(base64_encode("good\0.example\n"), TRUE, FALSE, FALSE);

		$this->assertSame("evil.com\n", $deny, 'stripping the NUL leaves the deny host, and the row still blocks');
		$this->assertSame(['good.example'], $allow, 'stripping the NUL leaves the allow host');
	}

	private function emitIni(string $toggle, string $stored): string
	{
		$GLOBALS['config'] = [];
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		$GLOBALS['pfb'] = array_merge($this->savedPfb, [
			'logdir'             => $this->dir,
			'log'                => $this->dir . '/pfblockerng.log',
			'errlog'             => $this->dir . '/error.log',
			'unbound_py_conf'    => $this->dir . '/pfb_unbound.ini',
			'unbound_py_wh'      => $this->dir . '/pfb_whitelist.txt',
			'unbound_py_sources' => $this->dir . '/pfb_sources.json',
		]);
		$gen = 'installedpackages/pfblockerng/config/0';
		$ip = 'installedpackages/pfblockerngipsettings/config/0';
		PfbConfig::writeSectionSystem($gen, ['pfb_min' => '0', 'pfb_hour' => '0', 'pfb_dailystart' => '0', 'skipfeed' => '0']);
		PfbConfig::writeSectionSystem($ip, [
			'suppression' => '', 'database_cc' => '', 'asn_token' => '', 'maxmind_account' => '',
			'maxmind_key' => '', 'maxmind_locale' => 'en', 'asn_reporting' => 'disabled',
		]);
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		PfbConfig::writeSectionSystem(self::DNSBL, [
			'pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443',
			'top1m_enable' => '', 'pfb_py_reply' => '', 'pfb_regex' => '', 'pfb_regex_list' => '',
			'pfb_cname' => '', 'tld_allow' => '', 'pfb_py_nolog' => '', 'pfb_noaaaa' => '', 'pfb_noaaaa_list' => '',
			'pfb_gp' => '', 'pfb_gp_bypass_list' => '', 'whitelist' => '', 'tld_wildcard' => '',
			'pfb_dnsbl' => '', 'pfb_dnsvip_auto' => '', 'dnsbl_interface' => 'lo0',
		]);
		$GLOBALS['pfb']['dnsbl_tld_wildcard'] = '';
		$GLOBALS['pfb']['dnsbl_control'] = PfbToggle::Off;
		$GLOBALS['pfb']['dnsbl_control_legacy'] = PfbToggle::Off;
		PfbConfig::writeSystem('dnsbl/pfb_regex', $toggle);
		PfbConfig::writeSystem('dnsbl/pfb_regex_list', $stored);
		pfb_unbound_python('enabled');
		$ini = file_get_contents($GLOBALS['pfb']['unbound_py_conf']);
		$this->assertNotFalse($ini, 'the Python ini is written');

		return $ini;
	}

	/**
	 * @param callable(string, bool): array $probe
	 * @return array{decoded: ?string, notices: list<array<int, mixed>>}
	 */
	private function runUpgrade(string $list, callable $probe): array
	{
		$GLOBALS['pfb']['log'] = $this->dir . '/pfblockerng.log';
		$GLOBALS['pfb']['errlog'] = $this->dir . '/error.log';
		$written = [];
		$notices = [];
		pfb_dnsbl_regex_upgrade_comment_out(
			static fn(): string => base64_encode($list),
			static function (string $key, mixed $value) use (&$written): void {
				$written[] = [$key, $value];
			},
			static function (string $message): void {
			},
			static function (string $status): void {
			},
			static function (...$args) use (&$notices): void {
				$notices[] = $args;
			},
			$probe,
			FALSE
		);

		return [
			'decoded' => $written === [] ? NULL : pfb_b64_text((string) $written[0][1]),
			'notices' => $notices,
		];
	}

	private function pageRegexList(string $stored): string
	{
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['log'] = $this->dir . '/pfblockerng.log';
		$GLOBALS['pfb']['errlog'] = $this->dir . '/error.log';
		config_set_path(self::DNSBL, ['pfb_regex_list' => $stored]);
		$policy = pfb_dnsbl_policy_config(['pfb_regex_list' => $stored], []);
		$GLOBALS['pfb']['dnsbl_global_log'] = $policy['mechanism'];
		$GLOBALS['pfb']['dnsbl_global_mode'] = $policy['mode'];
		$GLOBALS['pfb']['dnsbl_policy_legacy'] = $policy['legacy'];
		$pconfig = (self::$page)(['dnsbl_webpage' => 'dnsbl_default.php'], ['com', 'net']);

		return (string) $pconfig['pfb_regex_list'];
	}

	private function logText(): string
	{
		return (string) @file_get_contents($this->dir . '/pfblockerng.log');
	}

	private function errorLogText(): string
	{
		return (string) @file_get_contents($this->dir . '/error.log');
	}
}
