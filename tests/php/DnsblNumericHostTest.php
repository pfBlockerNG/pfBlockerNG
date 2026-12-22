<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * DNSBL feeds: a host a client reads as an IPv4 literal is an IP, never a domain rule.
 *
 * '0xc0.0xa8.0x1.0x64', '192.168.356', '3232235876' and friends all reach 192.168.1.100 in a
 * browser or libcurl, and no client ever sends a DNS query for them. The download loop used to
 * write six such dotted forms as domain rows (dead rules that block nothing) and reject the
 * dotless ones, so the address the feed listed was never blocked. They are now decoded with the
 * WHATWG rules (pfb_ipv4_numeric_host()) and collected through pfb_dnsbl_collect_feed_ip(), so
 * suppression still applies; numeric-but-invalid hosts go to the parse-error log. A URL's
 * userinfo ('http://decoy@host/') is removed so the real host is what gets classified.
 *
 * The plain-line step and the ABP-anchor step live inside sync_package_pfblockerng()'s feed loop
 * and are not unit-reachable, so both regions are eval-extracted verbatim from the REAL source
 * (house precedent: tests/php/DnsblFeedIdnWildcardTest.php).
 */
#[CoversFunction('pfb_dnsbl_abp_extract_ip')]
#[CoversFunction('pfb_dnsbl_extract_host')]
final class DnsblNumericHostTest extends TestCase
{
	private static string $plainRegion;
	private static string $abpRegion;
	private static string $hostsRegion;

	private string $failLog = '';
	private string $mainLog = '';
	private mixed $savedPfb = NULL;

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		if ($src === FALSE) {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_apply.inc');
		}
		if (!preg_match('/(\t+\$lite = FALSE;\n.*?@fwrite\(\$dhandle, \$domain_data\)[^\n]*\n[^\n]*\n[^\n]*\n\t+\})/s', $src, $plain)) {
			throw new RuntimeException('test bootstrap: DNSBL plain-line region not found');
		}
		if (!preg_match(
			'/(\t+if \(\$pfb\[\'dnsbl_ip\'\] != \'Disabled\'[^\n]*\) \{\n\t+\$abp_ip = pfb_dnsbl_abp_extract_ip\(\$line\);' .
			'.*?PfbDnsblRowKind::Abp, \$line\);\n\t+if \(!pfb_dnsbl_concat_write_ok\(@fwrite\(\$dhandle, \$domain_data\), \$domain_data\)\) \{\n\t+\$pfb_parse_ok = FALSE;\n\t+break;\n\t+\}\n\t+continue;\n\t+\})/s',
			$src,
			$abp
		)) {
			throw new RuntimeException('test bootstrap: DNSBL ABP-anchor region not found');
		}
		// The hosts-line space split runs before the plain region; start there to reach it.
		if (!preg_match('/(\t+\/\/ Typical Host Feed format.*?@fwrite\(\$dhandle, \$domain_data\)[^\n]*\n[^\n]*\n[^\n]*\n\t+\})/s', $src, $hosts)) {
			throw new RuntimeException('test bootstrap: DNSBL hosts-line region not found');
		}
		self::$hostsRegion = "\$rev_format = FALSE;\nforeach ([0] as \$pfb_test_iter) {\n{$hosts[1]}\n}\n";
		// Both regions drop a line with `continue`; give them a loop of their own inside eval().
		self::$plainRegion = "foreach ([0] as \$pfb_test_iter) {\n{$plain[1]}\n}\n";
		self::$abpRegion = "foreach ([0] as \$pfb_test_iter) {\n{$abp[1]}\n}\n";
	}

	protected function setUp(): void
	{
		$this->failLog = (string) tempnam(sys_get_temp_dir(), 'pfb_num_fail_');
		$this->mainLog = (string) tempnam(sys_get_temp_dir(), 'pfb_num_log_');
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
	}

	protected function tearDown(): void
	{
		@unlink($this->failLog);
		@unlink($this->mainLog);
		$GLOBALS['pfb'] = $this->savedPfb;
	}

	public function testRegionsStartAtExecutableCode(): void
	{
		$this->assertStringContainsString('$lite = FALSE;', self::$plainRegion);
		$this->assertStringContainsString('PFB_FILTER_DOMAIN', self::$plainRegion);
		$this->assertStringContainsString('pfb_dnsbl_abp_extract_ip($line)', self::$abpRegion);
		$this->assertStringContainsString('pfb_dnsbl_is_abp_rule_line($line)', self::$abpRegion);
	}

	/**
	 * Run one extracted region over one feed line.
	 *
	 * @return array{rows: list<array{0: string, 1: string}>, ip4: list<string>, ip6: list<string>, fail: string, log: string}
	 */
	private function runRegion(string $region, string $feedLine, bool $lenient = TRUE, bool $custom = TRUE,
		PfbToggle $supp = PfbToggle::Off, string $dnsblIp = 'Deny_Both'): array
	{
		$pfb = [
			'dnsbl_parse_mode' => $lenient ? PfbDnsblParseMode::Lenient : PfbDnsblParseMode::Strict,
			'dnsbl_parse_err' => $this->failLog,
			'dnsbl_ip'        => $dnsblIp,
			'supp'            => $supp,
			'log'             => $this->mainLog,
		];
		$GLOBALS['pfb'] = $pfb;
		$line = $feedLine;
		$oline = $feedLine;
		$header = 'testfeed';
		$dnsbl_lineno = 1;
		$pfb_scheme_skipped = 0;
		$domain_data_ip = [];
		$domain_data_ip6 = [];
		$ipcount = 0;
		$dnsbl_skip = [];
		$dhandle = fopen('php://memory', 'w+');
		$abp_feed = FALSE;
		$abp_regex_budget = PFB_ABP_REGEX_IP4_MAX_EXPANSIONS;
		eval($region);
		rewind($dhandle);
		$rows = [];
		while (($row = fgets($dhandle)) !== FALSE) {
			$rows[] = json_decode($row, TRUE, 512, JSON_THROW_ON_ERROR);
		}
		fclose($dhandle);
		return [
			'rows' => $rows,
			'ip4'  => $domain_data_ip,
			'ip6'  => $domain_data_ip6,
			'fail' => (string) file_get_contents($this->failLog),
			'log'  => (string) file_get_contents($this->mainLog),
		];
	}

	/** @return array<string, array{string}> */
	public static function decodedPlainLineProvider(): array
	{
		return [
			'dotted hex'        => ['0xc0.0xa8.0x1.0x64'],
			'dotted octal'      => ['0300.0250.01.0144'],
			'mixed bases'       => ['192.0xa8.01.100'],
			'class B short'     => ['192.11010404'],
			'class C short'     => ['192.168.356'],
			'dword'             => ['3232235876'],
			'hex dword'         => ['0xC0A80164'],
			'octal dword'       => ['030052000544'],
			'dword url'         => ['http://3232235876/login'],
			'userinfo decoy url' => ['http://secure.bank.com@3232235876/'],
		];
	}

	#[DataProvider('decodedPlainLineProvider')]
	public function testPlainNumericHostIsCollectedAsItsIpv4AndNeverADomain(string $feedLine): void
	{
		$out = $this->runRegion(self::$plainRegion, $feedLine);
		$this->assertSame(
			[[], ['192.168.1.100'], [], ''],
			[$out['rows'], $out['ip4'], $out['ip6'], $out['fail']],
			"line {$feedLine}: rows=" . json_encode($out['rows']) . ' ip4=' . json_encode($out['ip4']) . " fail={$out['fail']}"
		);
		$this->assertStringContainsString("IP literal decoded: [ {$this->hostOf($feedLine)} ] -> [ 192.168.1.100 ]", $out['log']);
	}

	private function hostOf(string $feedLine): string
	{
		return match ($feedLine) {
			'http://3232235876/login', 'http://secure.bank.com@3232235876/' => '3232235876',
			default => $feedLine,
		};
	}

	/** @return array<string, array{string, string}> */
	public static function paddedDecimalQuadProvider(): array
	{
		return [
			'padded last octets'        => ['192.168.010.1', '192.168.10.1'],
			'padded first octet'        => ['010.0.0.1', '10.0.0.1'],
			'invalid-octal digit'       => ['192.168.08.1', '192.168.8.1'],
			'single padded octet'       => ['192.168.01.100', '192.168.1.100'],
			'all octets padded'         => ['08.08.08.08', '8.8.8.8'],
		];
	}

	/** Rows without a scheme: a zero-padded all-decimal quad is decimal (the IP-feed rule), not WHATWG octal, in both modes. */
	#[DataProvider('paddedDecimalQuadProvider')]
	public function testPaddedDecimalQuadIsReadAsDecimal(string $feedLine, string $ip): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$out = $this->runRegion(self::$plainRegion, $feedLine, $lenient);
			$this->assertSame([[], [$ip], [], ''], [$out['rows'], $out['ip4'], $out['ip6'], $out['fail']], "line {$feedLine}");
		}
	}

	/** @return array<string, array{string, string, string}> */
	public static function schemeUrlOctalHostProvider(): array
	{
		return [
			'path'    => ['http://192.168.010.1/x', '192.168.8.1', '192.168.010.1'],
			'last at' => ['http://a@b@c@192.168.010.100/x', '192.168.8.100', '192.168.010.100'],
			'port'    => ['https://0300.0.02.04:8080/x', '192.0.2.4', '0300.0.02.04'],
			'no path' => ['http://192.168.010.1', '192.168.8.1', '192.168.010.1'],
		];
	}

	/** Issue #5428: a scheme:// host is the address a client dials (a padded octet is octal), in both modes. */
	#[DataProvider('schemeUrlOctalHostProvider')]
	public function testSchemeUrlHostIsOctal(string $feedLine, string $ip, string $host): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$out = $this->runRegion(self::$plainRegion, $feedLine, $lenient);
			$this->assertSame(
				[[], [$ip], [], ''],
				[$out['rows'], $out['ip4'], $out['ip6'], $out['fail']],
				"line {$feedLine} lenient=" . var_export($lenient, TRUE)
			);
			$this->assertStringContainsString("IP literal decoded: [ {$host} ] -> [ {$ip} ]", $out['log'], "line {$feedLine}");
		}
	}

	/** @return array<string, array{string}> */
	public static function schemeUrlInvalidHostProvider(): array
	{
		return [
			'host'     => ['http://08.08.08.08/login'],
			'userinfo' => ['http://user:p@ss@08.08.08.08/login'],
		];
	}

	/** Issue #5428: a scheme:// host with no valid reading is one parse error and is not collected, in both modes. */
	#[DataProvider('schemeUrlInvalidHostProvider')]
	public function testSchemeUrlInvalidHostIsAParseError(string $feedLine): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			file_put_contents($this->failLog, '');
			$out = $this->runRegion(self::$plainRegion, $feedLine, $lenient);
			$this->assertSame(
				[[], [], []],
				[$out['rows'], $out['ip4'], $out['ip6']],
				"line {$feedLine} lenient=" . var_export($lenient, TRUE) . ' ip4=' . json_encode($out['ip4'])
			);
			$this->assertSame(1, substr_count($out['fail'], "\n"), "line {$feedLine} fail={$out['fail']}");
			$this->assertStringContainsString($feedLine, $out['fail'], "line {$feedLine}");
		}
	}

	/** A hosts line whose target is a URL uses that host's octal reading, in both modes. */
	public function testHostsUrlTargetIsOctal(): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$out = $this->runRegion(self::$hostsRegion, '0.0.0.0 http://192.168.010.1/x', $lenient);
			$this->assertSame(
				[[], ['192.168.8.1'], [], ''],
				[$out['rows'], $out['ip4'], $out['ip6'], $out['fail']],
				'lenient=' . var_export($lenient, TRUE)
			);
			$this->assertStringContainsString('IP literal decoded: [ 192.168.010.1 ] -> [ 192.168.8.1 ]', $out['log']);
		}
	}

	/** Rows without a scheme keep a padded octet decimal. Strict reads '192.168.010.1/x' the same way. */
	public function testPaddedHostWithoutSchemeStaysDecimal(): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$port = $this->runRegion(self::$plainRegion, '192.168.010.1:8080', $lenient);
			$this->assertSame([[], ['192.168.10.1'], [], ''], [$port['rows'], $port['ip4'], $port['ip6'], $port['fail']], 'port');
			$path = $this->runRegion(self::$plainRegion, '192.168.010.1/x', $lenient);
			$this->assertSame([[], ['192.168.10.1'], [], ''], [$path['rows'], $path['ip4'], $path['ip6'], $path['fail']], 'path lenient=' . var_export($lenient, TRUE));
			$hosts = $this->runRegion(self::$hostsRegion, '0.0.0.0 192.168.010.1', $lenient);
			$this->assertSame([[], ['192.168.10.1'], [], ''], [$hosts['rows'], $hosts['ip4'], $hosts['ip6'], $hosts['fail']], 'hosts');
		}
	}

	/** An empty scheme is no scheme: Lenient reads the padding as decimal, and Strict refuses the path. */
	public function testPaddedHostAfterAnEmptySchemeStaysDecimal(): void
	{
		foreach (['://192.168.010.1/x' => '192.168.10.1', '://192.168.010.1:8080/x' => '192.168.10.1', '://08.08.08.08/x' => '8.8.8.8'] as $feedLine => $ip) {
			$out = $this->runRegion(self::$plainRegion, $feedLine, TRUE);
			$this->assertSame([[], [$ip], [], ''], [$out['rows'], $out['ip4'], $out['ip6'], $out['fail']], $feedLine);
		}
		$out = $this->runRegion(self::$plainRegion, '://192.168.010.1/x', FALSE);
		$this->assertSame([[], [], []], [$out['rows'], $out['ip4'], $out['ip6']]);
		$this->assertStringContainsString('://192.168.010.1/x', $out['fail']);
	}

	/** An unpadded URL host is collected unchanged and logs no decode notice, in both modes. */
	public function testUnpaddedUrlHostIsUnchanged(): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$out = $this->runRegion(self::$plainRegion, 'http://192.168.10.1/x', $lenient);
			$this->assertSame([[], ['192.168.10.1'], [], ''], [$out['rows'], $out['ip4'], $out['ip6'], $out['fail']], 'lenient=' . var_export($lenient, TRUE));
			$this->assertStringNotContainsString('IP literal decoded', $out['log']);
		}
	}

	public function testHostsLinePaddedDecimalTargetIsReadAsDecimal(): void
	{
		$out = $this->runRegion(self::$hostsRegion, '0.0.0.0 08.08.08.08');
		$this->assertSame([[], ['8.8.8.8'], [], ''], [$out['rows'], $out['ip4'], $out['ip6'], $out['fail']]);
	}

	public function testCanonicalQuadWithTrailingDotIsCollected(): void
	{
		// issue #5435: the same with a code point after the dot that the IDN mapping removes.
		foreach (['8.8.8.8.', "8.8.8.8.\u{FE00}", "http://8.8.8.8.\u{FE00}/"] as $feedLine) {
			$out = $this->runRegion(self::$plainRegion, $feedLine);
			$this->assertSame([[], ['8.8.8.8'], ''], [$out['rows'], $out['ip4'], $out['fail']], json_encode($feedLine));
		}
	}

	/** @return array<string, array{string}> */
	public static function invalidPlainLineProvider(): array
	{
		return [
			'out-of-range octet'  => ['192.168.256.1'],
			'non-number part'     => ['a.0x1'],
			'five parts'          => ['1.2.3.4.5'],
			'NUL in a label'      => ["1.2\x00.3.4"],
		];
	}

	#[DataProvider('invalidPlainLineProvider')]
	public function testPlainNumericButInvalidHostIsLoggedNotEmitted(string $feedLine): void
	{
		$out = $this->runRegion(self::$plainRegion, $feedLine);
		$this->assertSame([[], [], []], [$out['rows'], $out['ip4'], $out['ip6']], "line {$feedLine}: rows=" . json_encode($out['rows']));
		// A control character is shown escaped in the log (a raw one would end the row); the rest is verbatim.
		$this->assertStringContainsString(str_replace("\x00", '\\x00', $feedLine), $out['fail'], "line {$feedLine} missing from the parse-error log");
	}

	/** @return array<string, array{string, string}> */
	public static function hostsLineProvider(): array
	{
		return [
			'hex target'     => ['0.0.0.0 0xC0A80164', '0xC0A80164'],
			'dword target'   => ['127.0.0.1 3232235876', '3232235876'],
			'tab separated'  => ["0.0.0.0 \t0xC0A80164", '0xC0A80164'],
		];
	}

	#[DataProvider('hostsLineProvider')]
	public function testHostsLineNumericTargetIsDecodedOnThePlainPath(string $feedLine, string $target): void
	{
		$out = $this->runRegion(self::$hostsRegion, $feedLine);
		$this->assertSame([[], ['192.168.1.100'], [], ''], [$out['rows'], $out['ip4'], $out['ip6'], $out['fail']]);
		$this->assertStringContainsString("IP literal decoded: [ {$target} ] -> [ 192.168.1.100 ]", $out['log']);
	}

	public function testHostsLineInvalidNumericTargetIsLoggedNotEmitted(): void
	{
		$out = $this->runRegion(self::$hostsRegion, '0.0.0.0 1.2.3.4.5');
		$this->assertSame([[], [], []], [$out['rows'], $out['ip4'], $out['ip6']]);
		$this->assertStringContainsString('1.2.3.4.5', $out['fail']);
	}

	/** @return array<string, array{string, string}> */
	public static function emptySchemePrefixProvider(): array
	{
		return [
			'three octets'        => ['://5.8.67.', '5.8.67.0/24'],
			'other prefix'        => ['://199.191.50.', '199.191.50.0/24'],
			'caret'               => ['://5.8.67.^', '5.8.67.0/24'],
			'caret + options'     => ['://5.8.67.^$important', '5.8.67.0/24'],
			'padded octets'       => ['://05.008.067.', '5.8.67.0/24'],
		];
	}

	/** Issue #3408: an empty-scheme anchor with a three-octet trailing-dot prefix lists its /24, in both modes. */
	#[DataProvider('emptySchemePrefixProvider')]
	public function testEmptySchemeTrailingDotPrefixIsCollectedAsItsSlash24(string $feedLine, string $cidr): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$out = $this->runRegion(self::$plainRegion, $feedLine, $lenient);
			$this->assertSame(
				[[], [$cidr], [], ''],
				[$out['rows'], $out['ip4'], $out['ip6'], $out['fail']],
				"line {$feedLine} lenient=" . var_export($lenient, TRUE) . ': ip4=' . json_encode($out['ip4'])
			);
		}
	}

	/** @return array<string, array{string}> */
	public static function trailingDotPrefixRejectedProvider(): array
	{
		return [
			'plain three octets'          => ['5.68.45.'],
			'plain two octets'            => ['5.68.'],
			'plain dword'                 => ['167772161.'],
			'url host'                    => ['http://5.8.67./'],
			'empty scheme two octets'     => ['://5.68.'],
			'empty scheme one octet'      => ['://5.'],
			'empty scheme hex octet'      => ['://0x05.8.67.'],
			'empty scheme octet past 255' => ['://256.8.67.'],
		];
	}

	/** Issue #3408: every other trailing-dot prefix is a parse-error entry, never the short-form address. */
	#[DataProvider('trailingDotPrefixRejectedProvider')]
	public function testTrailingDotPrefixIsLoggedNotCollectedAsAnAddress(string $feedLine): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$out = $this->runRegion(self::$plainRegion, $feedLine, $lenient);
			$this->assertSame(
				[[], [], []],
				[$out['rows'], $out['ip4'], $out['ip6']],
				"line {$feedLine} lenient=" . var_export($lenient, TRUE) . ': rows=' . json_encode($out['rows']) . ' ip4=' . json_encode($out['ip4'])
			);
			// A control character is shown escaped in the log (a raw one would end the row); the rest is verbatim.
			$this->assertStringContainsString(str_replace("\x00", '\\x00', $feedLine), $out['fail'], "line {$feedLine} missing from the parse-error log");
		}
	}

	public function testHostsLineTrailingDotPrefixTargetIsLoggedNotCollected(): void
	{
		$out = $this->runRegion(self::$hostsRegion, '0.0.0.0 5.68.45.');
		$this->assertSame([[], [], []], [$out['rows'], $out['ip4'], $out['ip6']]);
		$this->assertStringContainsString('5.68.45.', $out['fail']);
	}

	/** @return array<string, array{string}> */
	public static function doubleTrailingDotProvider(): array
	{
		return [
			'empty scheme prefix' => ['://5.8.67..'],
			'plain prefix'        => ['5.8.67..'],
		];
	}

	#[DataProvider('doubleTrailingDotProvider')]
	public function testDoubleTrailingDotIsNeverCollectedAsAnAddress(string $feedLine): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$out = $this->runRegion(self::$plainRegion, $feedLine, $lenient);
			$this->assertSame([[], []], [$out['ip4'], $out['ip6']], "line {$feedLine} lenient=" . var_export($lenient, TRUE));
		}
	}

	/** @return array<string, array{string, string}> */
	public static function fullQuadTrailingDotProvider(): array
	{
		return [
			'plain 1.2.3.4.'          => ['1.2.3.4.', '1.2.3.4'],
			'plain 8.8.8.8.'          => ['8.8.8.8.', '8.8.8.8'],
			'empty scheme 1.2.3.4.'   => ['://1.2.3.4.', '1.2.3.4'],
		];
	}

	/** Issue #3408: a full quad keeps its trailing-dot spelling's address; only the prefix forms changed. */
	#[DataProvider('fullQuadTrailingDotProvider')]
	public function testFullQuadWithTrailingDotIsStillCollected(string $feedLine, string $ip): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$out = $this->runRegion(self::$plainRegion, $feedLine, $lenient);
			$this->assertSame([[], [$ip], [], ''], [$out['rows'], $out['ip4'], $out['ip6'], $out['fail']], "line {$feedLine}");
		}
	}

	/** Issue #3408 leaves an explicit '*' prefix alone: it is still a logged parse error, never an address. */
	public function testExplicitWildcardPrefixKeepsItsHandling(): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$out = $this->runRegion(self::$plainRegion, '://193.143.1.*', $lenient);
			$this->assertSame([[], [], []], [$out['rows'], $out['ip4'], $out['ip6']], 'lenient=' . var_export($lenient, TRUE));
			$this->assertStringContainsString('://193.143.1.*', $out['fail'], 'lenient=' . var_export($lenient, TRUE));
		}
	}

	public function testUserinfoIsRemovedSoTheRealDomainIsBlocked(): void
	{
		$out = $this->runRegion(self::$plainRegion, 'http://user@evil.com/');
		$this->assertSame([[['d', 'evil.com']], '', ], [$out['rows'], $out['fail']]);
	}

	public function testStrictModeAlsoResolvesUserinfo(): void
	{
		$decoy = $this->runRegion(self::$plainRegion, 'http://secure.bank.com@3232235876/', lenient: FALSE);
		$this->assertSame([[], ['192.168.1.100']], [$decoy['rows'], $decoy['ip4']]);
		// issue #4272: a domain that carried userinfo is no plain '<scheme>://<domain>/' -- strict skips it.
		$domain = $this->runRegion(self::$plainRegion, 'http://user@evil.com/', lenient: FALSE);
		$this->assertSame([], $domain['rows']);
		$this->assertStringContainsString('evil.com', $domain['fail']);
	}

	public function testSuppressionStillAppliesToADecodedAddress(): void
	{
		$control = $this->runRegion(self::$plainRegion, '0xC0A80164', custom: FALSE, supp: PfbToggle::Off);
		$this->assertContains('192.168.1.100', $control['ip4'], 'control: without suppression the decode collects the address');
		$out = $this->runRegion(self::$plainRegion, '0xC0A80164', custom: FALSE, supp: PfbToggle::On);
		$this->assertSame([[], []], [$out['rows'], $out['ip4']], 'a suppressed RFC1918 decode must not be collected or become a domain');
	}

	/** @return array<string, array{string, list<array{0: string, 1: string}>, list<string>, list<string>, bool}> */
	public static function unchangedPlainLineProvider(): array
	{
		return [
			'plain domain'              => ['example.com', [['d', 'example.com']], [], [], FALSE],
			'digit labels, alpha tld'   => ['1.2.example.com', [['d', '1.2.example.com']], [], [], FALSE],
			'canonical quad'            => ['192.168.1.100', [], ['192.168.1.100'], [], FALSE],
			'ipv6'                      => ['2001:db8::1', [], [], ['2001:db8::1'], FALSE],
			'bare userinfo (no scheme)' => ['secure.bank.com@3232235876', [], [], [], TRUE],
		];
	}

	/**
	 * @param list<array{0: string, 1: string}> $rows
	 * @param list<string> $ip4
	 * @param list<string> $ip6
	 */
	#[DataProvider('unchangedPlainLineProvider')]
	public function testNamesAndCanonicalAddressesKeepTheirPath(string $feedLine, array $rows, array $ip4, array $ip6, bool $logged): void
	{
		$out = $this->runRegion(self::$plainRegion, $feedLine);
		$this->assertSame([$rows, $ip4, $ip6, $logged], [$out['rows'], $out['ip4'], $out['ip6'], $out['fail'] !== ''], "line {$feedLine}");
	}

	/** @return array<string, array{string, string}> */
	public static function abpDecodedProvider(): array
	{
		return [
			'hex dword anchor'           => ['||0xC0A80164^', '192.168.1.100'],
			'dotted hex anchor + option' => ['||0xc0.0xa8.0x1.0x64^$important', '192.168.1.100'],
			'short form anchor'          => ['||192.168.356^', '192.168.1.100'],
			'quad trailing dot anchor'   => ['||8.8.8.8.^', '8.8.8.8'],
			'padded octal-looking quad'  => ['||08.08.08.08^', '8.8.8.8'],
		];
	}

	#[DataProvider('abpDecodedProvider')]
	public function testAbpNumericAnchorIsExtractedAsItsIpv4(string $feedLine, string $ip): void
	{
		$this->assertSame($ip, pfb_dnsbl_abp_extract_ip($feedLine));
		$out = $this->runRegion(self::$abpRegion, $feedLine);
		$this->assertSame([[], [$ip]], [$out['rows'], $out['ip4']], "line {$feedLine}: rows=" . json_encode($out['rows']));
	}

	/** @return array<string, array{string}> */
	public static function abpInvalidProvider(): array
	{
		return [
			'out-of-range octet anchor' => ['||192.168.256.1^'],
			'non-number anchor'    => ['||a.0x1^'],
			'cidr mask past /32'   => ['||10.0.0.0/33^'],
			'short-form cidr'      => ['||192.168.1/24^'],
			'three-octet prefix anchor' => ['||5.68.45.^'],
			'two-octet prefix anchor' => ['||5.68.^'],
		];
	}

	#[DataProvider('abpInvalidProvider')]
	public function testAbpNumericButInvalidAnchorIsLoggedNotPassedToPython(string $feedLine): void
	{
		$this->assertFalse(pfb_dnsbl_abp_extract_ip($feedLine));
		$out = $this->runRegion(self::$abpRegion, $feedLine);
		$this->assertSame([[], []], [$out['rows'], $out['ip4']], "line {$feedLine}: rows=" . json_encode($out['rows']));
		$this->assertStringContainsString($feedLine, $out['fail']);
	}

	/** @return array<string, array{string, list<string>, list<string>}> */
	public static function abpPortCidrProvider(): array
	{
		return [
			'v4 + port'                => ['||192.168.1.100:8080^', ['192.168.1.100'], []],
			'bracketed v6 + port'      => ['||[2001:db8::1]:443^', [], ['2001:db8::1']],
			'padded v4 + port'         => ['||192.168.010.1:8080^', ['192.168.10.1'], []],
			'v4 cidr'                  => ['||10.0.0.0/8^', ['10.0.0.0/8'], []],
			'v4 cidr keeps host bits'  => ['||10.0.0.1/8^', ['10.0.0.1/8'], []],
			'/24 host octet zeroed'    => ['||192.168.1.5/24^', ['192.168.1.0/24'], []],
			'v6 cidr'                  => ['||2001:db8::/32^', [], ['2001:db8::/32']],
		];
	}

	/**
	 * @param list<string> $ip4
	 * @param list<string> $ip6
	 */
	#[DataProvider('abpPortCidrProvider')]
	public function testAbpPortIsDroppedAndCidrIsCollectedNeverPassedToPython(string $feedLine, array $ip4, array $ip6): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$out = $this->runRegion(self::$abpRegion, $feedLine, lenient: $lenient);
			$this->assertSame([[], $ip4, $ip6, ''], [$out['rows'], $out['ip4'], $out['ip6'], $out['fail']], "line {$feedLine}");
		}
	}

	public function testAbpPortAnchorWithDnsblIpDisabledStillGoesToPython(): void
	{
		$out = $this->runRegion(self::$abpRegion, '||192.168.1.100:8080^', dnsblIp: 'Disabled');
		$this->assertSame([[['a', '||192.168.1.100:8080^']], [], ''], [$out['rows'], $out['ip4'], $out['fail']]);
	}

	public function testAbpDomainAnchorAndHostsLineAreUnchanged(): void
	{
		$this->assertSame('', pfb_dnsbl_abp_extract_ip('||example.com^'));
		$this->assertSame('', pfb_dnsbl_abp_extract_ip('||1.2.example.com^'));
		$this->assertSame('', pfb_dnsbl_abp_extract_ip('0.0.0.0 0xC0A80164'), 'hosts targets stay on the plain path');
		$out = $this->runRegion(self::$abpRegion, '||example.com^');
		$this->assertSame([['a', '||example.com^']], $out['rows']);
	}

	public function testAbpNumericAnchorWithDnsblIpDisabledStillGoesToPython(): void
	{
		// The extract block is skipped when DNSBL IP is off; Python then skips the anchor, the same
		// outcome as a dotted-quad anchor with the feature off.
		$out = $this->runRegion(self::$abpRegion, '||0xC0A80164^', dnsblIp: 'Disabled');
		$this->assertSame([[['a', '||0xC0A80164^']], []], [$out['rows'], $out['ip4']]);
	}

	/** @return array<string, array{string, bool, string|false}> */
	public static function extractHostProvider(): array
	{
		return [
			'userinfo domain lenient'   => ['http://user@evil.com/', FALSE, 'evil.com'],
			'userinfo domain strict'    => ['http://user@evil.com/', TRUE, FALSE],
			'userinfo decoy lenient'    => ['http://secure.bank.com@3232235876/', FALSE, '3232235876'],
			'user:pass, port'           => ['https://u:p@evil.com:8443/x', FALSE, 'evil.com'],
			'last @ wins'               => ['http://a@b@evil.com/', FALSE, 'evil.com'],
			'@ in the path only'        => ['http://evil.com/p@th', FALSE, 'evil.com'],
			'@ in the query only'       => ['http://evil.com?x=a@b', FALSE, 'evil.com'],
			'no scheme keeps userinfo'  => ['secure.bank.com@3232235876', FALSE, 'secure.bank.com@3232235876'],
			'numeric host + path lenient' => ['http://3232235876/login', FALSE, '3232235876'],
			'numeric host + path strict'  => ['http://3232235876/login', TRUE, '3232235876'],
			'decoy + path strict'       => ['http://secure.bank.com@3232235876/login', TRUE, '3232235876'],
			'numeric host + port + path strict' => ['http://3232235876:8080/login', TRUE, '3232235876'],
			'upper-case scheme strict'  => ['HTTP://3232235876/login', TRUE, '3232235876'],
			'@ in the query strict'     => ['http://3232235876?x=a@b', TRUE, '3232235876'],
			'@ in the fragment strict'  => ['http://3232235876#a@b/', TRUE, '3232235876'],
			'several @ strict'          => ['http://a@b@c@192.168.010.100/x', TRUE, '192.168.010.100'],
			'canonical quad + path strict' => ['http://192.168.1.100/login', TRUE, '192.168.1.100'],
			'name host + path strict'   => ['http://evil.com/login', TRUE, FALSE],
			'userinfo name + path strict' => ['http://user@evil.com/login', TRUE, FALSE],
			'empty port + path strict'  => ['http://0x7f000001:/x', TRUE, FALSE],
			'empty host + path strict'  => ['http:///login', TRUE, FALSE],
		];
	}

	#[DataProvider('extractHostProvider')]
	public function testExtractHostDropsUrlUserinfo(string $feedLine, bool $strict, string|false $host): void
	{
		$skipped = 0;
		$this->assertSame($host, pfb_dnsbl_extract_host($feedLine, $strict, 'testfeed', $feedLine, 1, $this->failLog, $skipped));
	}

	/** @return array<string, array{string}> */
	public static function strictNumericHostWithPathProvider(): array
	{
		return [
			'dword url'          => ['http://3232235876/login'],
			'userinfo decoy url' => ['http://secure.bank.com@3232235876/login'],
			'dword + port'       => ['http://3232235876:8080/login'],
		];
	}

	#[DataProvider('strictNumericHostWithPathProvider')]
	public function testStrictModeDecodesANumericHostWhateverThePath(string $feedLine): void
	{
		$out = $this->runRegion(self::$plainRegion, $feedLine, lenient: FALSE);
		$this->assertSame([[], ['192.168.1.100'], [], ''], [$out['rows'], $out['ip4'], $out['ip6'], $out['fail']], "line {$feedLine}");
		$this->assertStringContainsString('IP literal decoded: [ 3232235876 ] -> [ 192.168.1.100 ]', $out['log']);
	}

	public function testStrictModeDecodesTheHostAfterTheLastAt(): void
	{
		$out = $this->runRegion(self::$plainRegion, 'http://a@b@c@192.168.010.100/x', lenient: FALSE);
		$this->assertSame([[], ['192.168.8.100']], [$out['rows'], $out['ip4']]);
		$this->assertStringContainsString('IP literal decoded: [ 192.168.010.100 ] -> [ 192.168.8.100 ]', $out['log']);
	}

	/** @return array<string, array{string}> */
	public static function strictRejectedProvider(): array
	{
		return [
			'invalid numeric host + path'    => ['http://1.2.3.4.5/login'],
			'invalid numeric host + userinfo' => ['http://user:p@ss@1.2.3.4.5/login'],
			'name host + path (control)'     => ['http://evil.com/login'],
			'userinfo name + path (control)' => ['http://user@evil.com/login'],
		];
	}

	#[DataProvider('strictRejectedProvider')]
	public function testStrictModeStillRejectsWhatIsNotANumericHost(string $feedLine): void
	{
		$out = $this->runRegion(self::$plainRegion, $feedLine, lenient: FALSE);
		$this->assertSame([[], [], []], [$out['rows'], $out['ip4'], $out['ip6']], "line {$feedLine}: rows=" . json_encode($out['rows']));
		// A control character is shown escaped in the log (a raw one would end the row); the rest is verbatim.
		$this->assertStringContainsString(str_replace("\x00", '\\x00', $feedLine), $out['fail'], "line {$feedLine} missing from the parse-error log");
	}

	/**
	 * Issue #5448: Strict and Lenient collect a bracketed IPv6 URL host. An IPv4-mapped host is its IPv4.
	 *
	 * @return array<string, array{string, bool, list<string>, list<string>}>
	 */
	public static function ipv6UrlHostProvider(): array
	{
		$v6 = '2001:db8::7';
		$lines = [
			'path'               => ['http://[2001:db8::7]/a/b', [], [$v6]],
			'port and path'      => ['http://[2001:db8::7]:8080/a/b', [], [$v6]],
			'userinfo and path'  => ['http://u:p@[2001:db8::7]/a', [], [$v6]],
			'query and fragment' => ['HTTPS://[2001:db8::7]/a?x=1#y', [], [$v6]],
			'ipv4-mapped'        => ['http://[::ffff:198.51.100.7]:8080/a', ['198.51.100.7'], []],
		];
		$rows = [];
		foreach ($lines as $name => [$line, $ip4, $ip6]) {
			foreach ([FALSE, TRUE] as $lenient) {
				$rows[$name . ($lenient ? ' lenient' : ' strict')] = [$line, $lenient, $ip4, $ip6];
			}
		}
		return $rows;
	}

	/**
	 * @param list<string> $ip4
	 * @param list<string> $ip6
	 */
	#[DataProvider('ipv6UrlHostProvider')]
	public function testUrlWithAnIpv6HostIsCollected(string $feedLine, bool $lenient, array $ip4, array $ip6): void
	{
		$out = $this->runRegion(self::$plainRegion, $feedLine, $lenient);
		$this->assertSame(
			[$ip4, $ip6, [], ''],
			[$out['ip4'], $out['ip6'], $out['rows'], $out['fail']],
			"line {$feedLine} lenient=" . var_export($lenient, TRUE)
		);
	}

	/** Issue #5448: a zone ('%em0') names an interface of one machine: such a row is a parse error in every spelling and mode. */
	public function testAnIpv6AddressWithAZoneIsAParseError(): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			foreach (['http://[fe80::1%em0]/a', 'http://[fe80::1%em0]', '[fe80::1%em0]', 'fe80::1%em0'] as $feedLine) {
				file_put_contents($this->failLog, '');
				$out = $this->runRegion(self::$plainRegion, $feedLine, $lenient);
				$this->assertSame([[], [], []], [$out['ip4'], $out['ip6'], $out['rows']], $feedLine);
				$this->assertStringContainsString($feedLine, $out['fail'], $feedLine);
			}
		}
		foreach (['||[fe80::1%em0]^', '0.0.0.0 fe80::1%em0'] as $feedLine) {
			file_put_contents($this->failLog, '');
			$out = $this->runRegion(self::$abpRegion, $feedLine);
			$this->assertSame([[], [], []], [$out['ip4'], $out['ip6'], $out['rows']], $feedLine);
			$this->assertStringContainsString($feedLine, $out['fail'], $feedLine);
		}
	}

	/** @return array<string, array{string}> */
	public static function strictRefusedIpv6UrlProvider(): array
	{
		return [
			'unclosed bracket'   => ['http://[2001:db8::7'],
			'not an ip'          => ['http://[not-an-ip]/a'],
			'bracketed ipv4'     => ['http://[192.0.2.1]/a'],
			'junk after bracket' => ['http://[2001:db8::7]x/a'],
			// Without brackets the port would read as part of the address.
			'no brackets'        => ['http://2001:db8::7:8080/a'],
			'domain path'        => ['http://example.com/a'],
			'empty scheme path'  => ['://[2001:db8::7]/a^'],
		];
	}

	/** Issue #5448: Strict still logs and drops these. '://[2001:db8::7]/a^' stays refused. */
	#[DataProvider('strictRefusedIpv6UrlProvider')]
	public function testStrictModeStillRefusesANonAddressUrl(string $feedLine): void
	{
		$out = $this->runRegion(self::$plainRegion, $feedLine, lenient: FALSE);
		$this->assertSame([[], [], []], [$out['ip4'], $out['ip6'], $out['rows']], "line {$feedLine}");
		$this->assertStringContainsString($feedLine, $out['fail'], "line {$feedLine} missing from the parse-error log");
	}

	/**
	 * Issue #3366: a scheme-less '<canonical IP>/<valid mask>' line is a range and is collected as
	 * one through the sanitizers; every row asserts the whole outcome (ip4, ip6, domain rows).
	 *
	 * @return array<string, array{string, bool, PfbToggle, list<string>, list<string>}>
	 *         line, custom, suppression, expected ip4, expected ip6
	 */
	public static function plainCidrHonoredProvider(): array
	{
		$off = PfbToggle::Off;
		$cases = [
			['192.168.1.0/24', FALSE, $off, ['192.168.1.0/24'], []],
			['0.0.0.0 192.168.1.0/24', FALSE, $off, ['192.168.1.0/24'], []],
			['192.168.1.5/24', FALSE, $off, ['192.168.1.0/24'], []],
			['10.1.2.3/8', FALSE, $off, ['10.1.2.3/8'], []],
			['192.168.1.0/32', FALSE, $off, ['192.168.1.0'], []],
			['1.2.3.4/0', FALSE, $off, ['1.2.3.4'], []],
			['1.2.3.4/0', TRUE, $off, ['1.2.3.4/0'], []],
			['2001:db8::/32', FALSE, $off, [], ['2001:db8::/32']],
			['2001::/0', TRUE, $off, [], ['2001::/0']],
			['2001:db8::/0', FALSE, $off, [], ['2001:db8::']],
			['192.168.010.5/024', FALSE, $off, ['192.168.10.0/24'], []],
			['::/0', FALSE, $off, [], []],
			['::/0', TRUE, $off, [], []],
			['::ffff:192.168.1.0/120', FALSE, $off, ['192.168.1.0/24'], []],
			['::ffff:192.168.1.7/128', FALSE, $off, ['192.168.1.7'], []],
			['::ffff:192.168.1.0/96', FALSE, $off, ['192.168.1.0'], []],
			['::ffff:192.168.1.0/96', TRUE, $off, ['192.168.1.0/0'], []],
			['::ffff:0:0/95', FALSE, $off, [], ['::ffff:0.0.0.0/95']],
			['192.168.1.0/24', FALSE, PfbToggle::On, [], []],
			['192.0.2.0/24', FALSE, PfbToggle::On, [], []],
			['2001:db8::/0', FALSE, PfbToggle::On, [], []],
		];
		$rows = [];
		foreach ($cases as [$line, $custom, $supp, $ip4, $ip6]) {
			foreach ([TRUE, FALSE] as $lenient) {
				$rows[$line . ($custom ? ' custom' : ' feed') . ($supp === PfbToggle::On ? ' supp' : '')
					. ($lenient ? ' lenient' : ' strict')] = [$line, $lenient, $custom, $supp, $ip4, $ip6];
			}
		}
		return $rows;
	}

	/**
	 * @param list<string> $ip4
	 * @param list<string> $ip6
	 */
	#[DataProvider('plainCidrHonoredProvider')]
	public function testPlainCidrLineIsCollectedAsARange(string $feedLine, bool $lenient, bool $custom,
		PfbToggle $supp, array $ip4, array $ip6): void
	{
		$out = $this->runRegion(self::$hostsRegion, $feedLine, $lenient, $custom, $supp);

		$this->assertSame([$ip4, $ip6, [], ''], [$out['ip4'], $out['ip6'], $out['rows'], $out['fail']]);
	}

	public function testFeedV6SlashZeroIsDroppedAndClampLogged(): void
	{
		$out = $this->runRegion(self::$hostsRegion, '::/0', TRUE, FALSE);

		$this->assertSame([[], [], [], ''], [$out['ip4'], $out['ip6'], $out['rows'], $out['fail']]);
		$this->assertStringContainsString('Feed /0 CIDR clamped to single host', $out['log']);
	}

	public function testCustomV6SlashZeroIsDroppedWithoutClampLog(): void
	{
		$out = $this->runRegion(self::$hostsRegion, '::/0', TRUE, TRUE);

		$this->assertSame([[], [], [], ''], [$out['ip4'], $out['ip6'], $out['rows'], $out['fail']]);
		$this->assertStringNotContainsString('clamped', $out['log']);
	}

	public function testHonoredCidrWithDnsblIpDisabledIsSilent(): void
	{
		$out = $this->runRegion(self::$hostsRegion, '192.168.1.0/24', TRUE, FALSE, dnsblIp: 'Disabled');

		$this->assertSame([[], [], [], ''], [$out['ip4'], $out['ip6'], $out['rows'], $out['fail']]);
	}

	/** @return array<string, array{string, bool, string}> */
	public static function plainCidrRejectProvider(): array
	{
		$rows = [];
		foreach (['192.168.1.0/99', '192.168.1.0/00000000000000000000024', 'fe80::1%em0/64', '2001:db8::/129', '192.168.256.0/24', '000.0.0.0/8', '0xc0.0xa8.1.0/24', '3232235876/24',
			'192.168.1/24', '999.1.1.1/24', '::ffff:192.168.1.0/999', '192.168.1.0/' . str_repeat('9', 5000),
			'0.0.0.0 192.168.1.0/99'] as $line) {
			foreach ([TRUE, FALSE] as $lenient) {
				foreach (['Deny_Both', 'Disabled'] as $ip) {
					$rows[substr($line, 0, 40) . ' ' . ($lenient ? 'lenient' : 'strict') . " {$ip}"] = [$line, $lenient, $ip];
				}
			}
		}
		return $rows;
	}

	/** A bad mask or a non-canonical numeric network is a parse error whatever the DNSBL IP setting. */
	#[DataProvider('plainCidrRejectProvider')]
	public function testBadCidrLineCollectsNothingAndWritesParseError(string $feedLine, bool $lenient, string $ip): void
	{
		$out = $this->runRegion(self::$hostsRegion, $feedLine, $lenient, FALSE, dnsblIp: $ip);

		$this->assertSame([[], [], []], [$out['ip4'], $out['ip6'], $out['rows']]);
		$this->assertStringContainsString(
			substr(trim(substr($feedLine, (int) strrpos($feedLine, ' '))), 0, 40),
			$out['fail'],
			'the rejected line must be in the DNSBL parse-error log'
		);
	}

	/** @return array<string, array{string, bool, list<string>, list<string>, list<array{string, string}>}> */
	public static function plainCidrControlProvider(): array
	{
		$rows = [];
		foreach ([TRUE, FALSE] as $lenient) {
			$m = $lenient ? 'lenient' : 'strict';
			foreach ([
				'192.168.1.0/' => [['192.168.1.0'], [], []],
				'3232235876/' => [['192.168.1.100'], [], []],
				'http://192.168.1.0/24' => [['192.168.1.0'], [], []],
				'[2001:db8::]/32' => [[], ['2001:db8::'], []],
				'example.com/24' => [[], [], [['d', 'example.com']]],
				'cdn.example.com/v1.2/3' => [[], [], [['d', 'cdn.example.com']]],
				'example.com/path/setup_1.0/1' => [[], [], [['d', 'example.com']]],
				'example.com/1.2.3.4/24' => [[], [], [['d', 'example.com']]],
				'2001:db8::1' => [[], ['2001:db8::1'], []],
				'0:0:0:0:0:0:0:1' => [[], ['0:0:0:0:0:0:0:1'], []],
				'192.168.1.0' => [['192.168.1.0'], [], []],
				'192.168.010.1' => [['192.168.10.1'], [], []],
				'192.168.1.0/24^' => [['192.168.1.0'], [], []],
				'192.168.1.0/24;x' => [['192.168.1.0'], [], []],
				'192.168.1.0/24#x' => [['192.168.1.0'], [], []],
			] as $line => [$ip4, $ip6, $domains]) {
				// issue #4272: strict skips a domain followed by a path (testStrictModeSkipsNearMissDomainShapes).
				if (!$lenient && $domains !== []) {
					continue;
				}
				$rows["{$line} {$m}"] = [$line, $lenient, $ip4, $ip6, $domains];
			}
		}
		return $rows;
	}

	/**
	 * @param list<string> $ip4
	 * @param list<string> $ip6
	 * @param list<array{string, string}> $domains
	 */
	#[DataProvider('plainCidrControlProvider')]
	public function testNearMissCidrShapesAreStillCollected(string $feedLine, bool $lenient, array $ip4,
		array $ip6, array $domains): void
	{
		$out = $this->runRegion(self::$hostsRegion, $feedLine, $lenient, FALSE);

		$this->assertSame([$ip4, $ip6, $domains, ''], [$out['ip4'], $out['ip6'], $out['rows'], $out['fail']]);
	}

	/** A blank after a '/' is inside the row's URL part: the row is malformed, so it is logged and skipped. */
	public function testABlankInsideTheUrlPartOfARowIsAParseError(): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$out = $this->runRegion(self::$hostsRegion, '192.168.1.0/ 24', $lenient, FALSE);
			$this->assertSame([[], [], []], [$out['ip4'], $out['ip6'], $out['rows']]);
			$this->assertStringContainsString('192.168.1.0/ 24', $out['fail']);
		}
	}

	/** @return array<string, array{string}> */
	public static function strictNearMissDomainProvider(): array
	{
		$lines = ['example.com/24', 'cdn.example.com/v1.2/3', 'example.com/path/setup_1.0/1', 'example.com/1.2.3.4/24'];
		return array_combine($lines, array_map(static fn (string $line): array => [$line], $lines));
	}

	/** issue #4272: strict keeps a domain only when nothing but one trailing '/' follows it. */
	#[DataProvider('strictNearMissDomainProvider')]
	public function testStrictModeSkipsNearMissDomainShapes(string $feedLine): void
	{
		$out = $this->runRegion(self::$hostsRegion, $feedLine, FALSE, FALSE);

		$this->assertSame([[], [], []], [$out['ip4'], $out['ip6'], $out['rows']], "line {$feedLine}");
		$this->assertStringContainsString($feedLine, $out['fail'], 'the skipped line must be in the parse-error log');
	}
}
