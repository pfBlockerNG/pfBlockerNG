<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #5424: a range row in a DNSBL feed loads as the networks that cover it,
 * the same way an IP feed reads a range. A row that is not one family's range
 * keeps the reading it has today.
 *
 * The loop lives inside sync_package_pfblockerng() and is not unit-reachable, so
 * the region from the per-line scrub through the plain-path domain write is
 * eval-extracted verbatim (same region as DnsblFeedLineRoutingTest).
 */
final class DnsblRangeRowTest extends TestCase
{
	private const COVER = ['192.0.2.1/32', '192.0.2.2/31', '192.0.2.4/30', '192.0.2.8/31'];

	/** What those four rows collect, each on its own line: /32 is stored bare. */
	private const COVER_LITERAL = ['192.0.2.1', '192.0.2.2/31', '192.0.2.4/30', '192.0.2.8/31'];

	private static string $region;

	private string $failLog = '';
	private string $mainLog = '';
	private mixed $savedPfb = NULL;

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		if ($src === FALSE) {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_apply.inc');
		}
		if (!preg_match(
			'/(\t+\$line = pfb_dnsbl_scrub_line\(\$line\);\n.*?\$lite = FALSE;\n.*?@fwrite\(\$dhandle, \$domain_data\)[^\n]*\n[^\n]*\n[^\n]*\n\t+\})/s',
			$src,
			$m
		)) {
			throw new RuntimeException('test bootstrap: DNSBL scrub-to-plain-path region not found');
		}
		self::$region = "foreach ([0] as \$pfb_test_iter) {\n{$m[1]}\n}\n";
	}

	protected function setUp(): void
	{
		$this->failLog = (string) tempnam(sys_get_temp_dir(), 'pfb_range_fail_');
		$this->mainLog = (string) tempnam(sys_get_temp_dir(), 'pfb_range_log_');
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
	}

	protected function tearDown(): void
	{
		@unlink($this->failLog);
		@unlink($this->mainLog);
		$GLOBALS['pfb'] = $this->savedPfb;
	}

	/**
	 * @return array{ip4: list<string>, ip6: list<string>, rows: list<array{0: string, 1: string}>, fail: string}
	 */
	private function parseLine(string $feedLine, string $dnsblIp = 'Deny_Both', bool $lenient = FALSE): array
	{
		file_put_contents($this->failLog, '');
		$pfb = [
			'dnsbl_parse_mode' => $lenient ? PfbDnsblParseMode::Lenient : PfbDnsblParseMode::Strict,
			'dnsbl_parse_err' => $this->failLog,
			'dnsbl_ip'        => $dnsblIp,
			'supp'            => PfbToggle::Off,
			'log'             => $this->mainLog,
		];
		$GLOBALS['pfb'] = $pfb;
		$line = $feedLine;
		$oline = $feedLine;
		$header = 'testfeed';
		$dnsbl_lineno = 1;
		$pfb_scheme_skipped = 0;
		$abp_feed = FALSE;
		$abp_regex_budget = PFB_ABP_REGEX_IP4_MAX_EXPANSIONS;
		$domain_data_ip = [];
		$domain_data_ip6 = [];
		$ipcount = 0;
		$dnsbl_skip = [];
		$csv_parser = FALSE;
		$run_once = TRUE;
		$csv_type = '';
		$rev_format = FALSE;
		$alienvault_types = [];
		$dhandle = fopen('php://memory', 'w+');
		$this->assertNotFalse($dhandle);
		$domain_data = '';
		$custom = FALSE;
		eval(self::$region);
		rewind($dhandle);
		$rows = [];
		while (($row = fgets($dhandle)) !== FALSE) {
			$rows[] = json_decode($row, TRUE, 512, JSON_THROW_ON_ERROR);
		}
		fclose($dhandle);
		return [
			'ip4'  => $domain_data_ip,
			'ip6'  => $domain_data_ip6,
			'rows' => $rows,
			'fail' => (string) file_get_contents($this->failLog),
		];
	}

	/**
	 * @param list<string> $lines
	 * @return array{ip4: list<string>, ip6: list<string>}
	 */
	private function collectedFromLines(array $lines, bool $lenient): array
	{
		$ip4 = [];
		$ip6 = [];
		foreach ($lines as $line) {
			$parsed = $this->parseLine($line, 'Deny_Both', $lenient);
			foreach ($parsed['ip4'] as $row) {
				$ip4[] = $row;
			}
			foreach ($parsed['ip6'] as $row) {
				$ip6[] = $row;
			}
		}
		return ['ip4' => $ip4, 'ip6' => $ip6];
	}

	/** A range row collects the same networks as the rows that cover it, and writes no domain. */
	public function testARangeRowInADnsblFeedCollectsTheNetworksThatCoverIt(): void
	{
		$this->assertRangeCollectsCover('192.0.2.1-192.0.2.9');
	}

	/** The same range written backwards collects those same networks. */
	public function testAReversedRangeCollectsTheSameNetworks(): void
	{
		$this->assertRangeCollectsCover('192.0.2.9-192.0.2.1');
	}

	/** A range of one address collects what that address collects on its own line. */
	public function testARangeOfOneAddressCollectsThatAddress(): void
	{
		foreach ([FALSE, TRUE] as $lenient) {
			$mode = $lenient ? 'lenient' : 'strict';
			$expected = $this->collectedFromLines(['192.0.2.7'], $lenient);
			$this->assertSame(['192.0.2.7'], $expected['ip4'], "an address row collects that address ({$mode})");
			$this->assertSame([], $expected['ip6'], "an address row collects no IPv6 ({$mode})");
			$parsed = $this->parseLine('192.0.2.7-192.0.2.7', 'Deny_Both', $lenient);
			$this->assertSame($expected['ip4'], $parsed['ip4'], "a one-address range collects that address ({$mode})");
			$this->assertSame([], $parsed['ip6'], "a one-address range collects no IPv6 ({$mode})");
			$this->assertSame([], $parsed['rows'], "a one-address range writes no domain ({$mode})");
			$this->assertSame('', $parsed['fail'], "a one-address range logs no parse failure ({$mode})");
		}
	}

	/** A leading zero keeps the row from being read as a network. */
	public function testARangeWithALeadingZeroIsNotCollectedAsNetworks(): void
	{
		$this->assertNotCollected('192.0.2.01-192.0.2.9');
	}

	/** Ends of two families are not a network range. */
	public function testARangeWhoseEndsAreDifferentFamiliesIsNotCollectedAsNetworks(): void
	{
		$this->assertNotCollected('192.0.2.1-2001:db8::1');
	}

	/** An IPv6 range is not collected as networks. */
	public function testAnIpv6RangeIsNotCollectedAsNetworks(): void
	{
		$this->assertNotCollected('2001:db8::1-2001:db8::9');
	}

	/** A URL whose host looks like a range names no range: it loads no network and is logged. */
	public function testARangeInTheHostOfAUrlIsNotCollectedAsNetworks(): void
	{
		foreach ([FALSE, TRUE] as $lenient) {
			$mode = $lenient ? 'lenient' : 'strict';
			$parsed = $this->parseLine('http://192.0.2.1-192.0.2.9/', 'Deny_Both', $lenient);
			$this->assertSame([], $parsed['ip4'], "a URL host is not collected as IPv4 ({$mode})");
			$this->assertSame([], $parsed['ip6'], "a URL host is not collected as IPv6 ({$mode})");
			$this->assertSame([], $parsed['rows'], "a URL host writes no domain ({$mode})");
			$this->assertNotSame('', $parsed['fail'], "a URL host is logged as a row that failed to parse ({$mode})");
		}
	}

	/** A domain that holds a hyphen, and a numeric-looking label, stay domains. */
	public function testADomainThatHoldsAHyphenKeepsItsDomainReading(): void
	{
		foreach (['a-b.example.com', '1-2.example.com'] as $line) {
			foreach ([FALSE, TRUE] as $lenient) {
				foreach (['Deny_Both', 'Disabled'] as $dnsblIp) {
					$mode = $lenient ? 'lenient' : 'strict';
					$parsed = $this->parseLine($line, $dnsblIp, $lenient);
					$this->assertSame([['d', $line]], $parsed['rows'], "{$line} stays a domain ({$mode}, {$dnsblIp})");
					$this->assertSame([], $parsed['ip4'], "{$line} collects no address ({$mode}, {$dnsblIp})");
					$this->assertSame([], $parsed['ip6'], "{$line} collects no IPv6 ({$mode}, {$dnsblIp})");
					$this->assertSame('', $parsed['fail'], "{$line} logs no parse failure ({$mode}, {$dnsblIp})");
				}
			}
		}
	}

	/** With DNSBL IP disabled, an address row collects nothing and writes no domain. */
	public function testAnAddressRowCollectsNothingWhenDnsblIpIsDisabled(): void
	{
		foreach ([FALSE, TRUE] as $lenient) {
			$mode = $lenient ? 'lenient' : 'strict';
			$parsed = $this->parseLine('192.0.2.7', 'Disabled', $lenient);
			$this->assertSame([], $parsed['ip4'], "a disabled address row collects nothing ({$mode})");
			$this->assertSame([], $parsed['ip6'], "a disabled address row collects no IPv6 ({$mode})");
			$this->assertSame([], $parsed['rows'], "a disabled address row writes no domain ({$mode})");
			$this->assertSame('', $parsed['fail'], "a disabled address row logs no parse failure ({$mode})");
		}
	}

	/** With DNSBL IP disabled, a range row collects nothing and writes no domain. */
	public function testARangeRowCollectsNothingAndWritesNoDomainWhenDnsblIpIsDisabled(): void
	{
		foreach (['192.0.2.1-192.0.2.9', '192.0.2.9-192.0.2.1', '192.0.2.7-192.0.2.7'] as $line) {
			foreach ([FALSE, TRUE] as $lenient) {
				$mode = $lenient ? 'lenient' : 'strict';
				$parsed = $this->parseLine($line, 'Disabled', $lenient);
				$this->assertSame([], $parsed['ip4'], "a disabled range collects nothing ({$mode}) [{$line}]");
				$this->assertSame([], $parsed['ip6'], "a disabled range collects no IPv6 ({$mode}) [{$line}]");
				$this->assertSame([], $parsed['rows'], "a disabled range writes no domain ({$mode}) [{$line}]");
			}
		}
	}

	private function assertRangeCollectsCover(string $feedLine): void
	{
		foreach ([FALSE, TRUE] as $lenient) {
			$mode = $lenient ? 'lenient' : 'strict';
			$expected = $this->collectedFromLines(self::COVER, $lenient);
			$this->assertSame(self::COVER_LITERAL, $expected['ip4'], "the covering networks collect as themselves ({$mode})");
			$this->assertSame([], $expected['ip6'], "the covering networks are IPv4 ({$mode})");
			$parsed = $this->parseLine($feedLine, 'Deny_Both', $lenient);
			$this->assertSame($expected['ip4'], $parsed['ip4'], "a range row collects the networks that cover it ({$mode}) [{$feedLine}]");
			$this->assertSame([], $parsed['ip6'], "a range row collects no IPv6 ({$mode}) [{$feedLine}]");
			$this->assertSame([], $parsed['rows'], "a range row writes no domain ({$mode}) [{$feedLine}]");
			$this->assertSame('', $parsed['fail'], "a range row logs no parse failure ({$mode}) [{$feedLine}]");
		}
	}

	private function assertNotCollected(string $feedLine): void
	{
		foreach ([FALSE, TRUE] as $lenient) {
			$mode = $lenient ? 'lenient' : 'strict';
			$parsed = $this->parseLine($feedLine, 'Deny_Both', $lenient);
			$this->assertSame([], $parsed['ip4'], "not collected as IPv4 ({$mode}) [{$feedLine}]");
			$this->assertSame([], $parsed['ip6'], "not collected as IPv6 ({$mode}) [{$feedLine}]");
			$this->assertSame([], $parsed['rows'], "writes no domain ({$mode}) [{$feedLine}]");
		}
	}
}
