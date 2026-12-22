<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4272, at the DNSBL parse loop itself:
 *  - in an Adblock feed a line takes the ABP path, is kept as a hostname, hosts line or hostname mask,
 *    or is dropped, so a path rule never becomes a domain block;
 *  - in strict mode a domain line is kept only as '(<scheme>://)?<domain>/?', optionally followed by
 *    a space and a '#' comment.
 *
 * The loop lives inside sync_package_pfblockerng() and is not unit-reachable, so the region from the
 * per-line scrub through the plain-path domain write is eval-extracted verbatim from the REAL source
 * (house precedent: DnsblSchemeSeparatorTest, DnsblNumericHostTest).
 */
final class DnsblFeedLineRoutingTest extends TestCase
{
	private static string $region;

	private string $failLog = '';
	private string $mainLog = '';
	private mixed $savedPfb = NULL;
	private string $lastDomainData = '';

	/** @var list<string> IPv4 addresses collected by the last parseLine() */
	private array $lastAddresses = [];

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
		$this->failLog = (string) tempnam(sys_get_temp_dir(), 'pfb_route_fail_');
		$this->mainLog = (string) tempnam(sys_get_temp_dir(), 'pfb_route_log_');
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
	}

	protected function tearDown(): void
	{
		@unlink($this->failLog);
		@unlink($this->mainLog);
		$GLOBALS['pfb'] = $this->savedPfb;
	}

	/** @return list<array{0: string, 1: string}> the staged rows: ['a', rule] or ['d', domain] */
	private function parseLine(string $feedLine, bool $abpFeed, bool $lenient, bool $custom = FALSE): array
	{
		$pfb = [
			'dnsbl_parse_mode' => $lenient ? PfbDnsblParseMode::Lenient : PfbDnsblParseMode::Strict,
			'dnsbl_parse_err' => $this->failLog,
			'dnsbl_ip'        => 'Deny_Both',
			'supp'            => PfbToggle::Off,
			'log'             => $this->mainLog,
		];
		$GLOBALS['pfb'] = $pfb;
		$line = $feedLine;
		$oline = $feedLine;
		$header = 'testfeed';
		$dnsbl_lineno = 1;
		$pfb_scheme_skipped = 0;
		$abp_feed = $abpFeed;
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
		$domain_data = '';
		eval(self::$region);
		$this->lastDomainData = $domain_data;
		$this->lastAddresses = $domain_data_ip;
		rewind($dhandle);
		$rows = [];
		while (($row = fgets($dhandle)) !== FALSE) {
			$rows[] = json_decode($row, TRUE, 512, JSON_THROW_ON_ERROR);
		}
		fclose($dhandle);
		return $rows;
	}

	/** @return array<string, array{string, list<array{0: string, 1: string}>}> line => rows in an Adblock feed */
	public static function adblockFeedLineProvider(): array
	{
		return [
			'EasyPrivacy path rule'  => ['.imgur.com/lumbar.gif', []],
			'path rule with options' => ['.facebook.com/tr/$image', []],
			'file-name rule'         => ['-geoIP.js', []],
			// uBO reads these as ||host^, AdGuard DNS blocks the host (owner decision, #4272).
			'bare domain'            => ['imgur.com', [['d', 'imgur.com']]],
			'hosts line'             => ['0.0.0.0 imgur.com', [['d', 'imgur.com']]],
			'filename fragment'      => ['_chartbeat.js', []],
			'header'                 => ['[Adblock Plus 2.0]', []],
			'comment'                => ['! Title: EasyPrivacy', []],
			'anchored rule'          => ['||mp.imgur.com^', [['a', '||mp.imgur.com^']]],
			'anchored path rule'     => ['||imgur.com/albumview.gif?', [['a', '||imgur.com/albumview.gif?']]],
			'exception rule'         => ['@@||imgur.com/min/px.js$~third-party', [['a', '@@||imgur.com/min/px.js$~third-party']]],
			'cosmetic rule'          => ['imgur.com##.Top300x600', [['a', 'imgur.com##.Top300x600']]],
			// owner decisions, second round: Allow Ports-compatible hostnames, hosts lines, AdGuard DNS masks.
			'hostname with port'     => ['imgur.com:8080', [['d', 'imgur.com']]],
			'hostname, port, slash'  => ['imgur.com:443/', [['d', 'imgur.com']]],
			'hostname with slash'    => ['imgur.com/', [['d', 'imgur.com']]],
			'hosts line, aliases'    => ['0.0.0.0 imgur.com i.imgur.com # ads', [['d', 'imgur.com']]],
			'exact mask'             => ['|imgur.com^', [['d', 'imgur.com']]],
			'scheme mask'            => ['://imgur.com^', [['d', 'imgur.com']]],
			'end-anchored mask'      => ['imgur.com^', [['a', '||imgur.com^']]],
			'important mask'         => ['imgur.com^$important', [['a', '||imgur.com^$important']]],
			// issue #4284: AdGuard's subdomain-only mask is a rule: parse_abp() blocks the subdomains alone.
			'subdomain-only mask'    => ['.imgur.com^', [['a', '.imgur.com^']]],
			'wildcard mask'          => ['*.imgur.com^', []],
			'badfilter mask'         => ['imgur.com^$badfilter', []],
			'AdGuard extended CSS'   => ['eksisozluk.com#$?#.ads', [['a', 'eksisozluk.com#$?#.ads']]],
			'AdGuard HTML filter'    => ['imgur.com$$script[data-src]', []],
			'hosts line, IP target'  => ['0.0.0.0 1.2.3.4', []],
		];
	}

	/** A mask row counts as feed output: a feed of masks alone must not be taken for an empty one ('No Domains Found'). */
	public function testAMaskRowIsFeedOutput(): void
	{
		$this->assertSame([['a', '||imgur.com^']], $this->parseLine('imgur.com^', TRUE, FALSE));
		$this->assertNotSame('', $this->lastDomainData);
	}

	/** An AdGuard extended cosmetic rule takes the ABP path in any feed, so Lenient never cuts its site out. */
	public function testAnAdGuardExtendedCosmeticRuleIsNeverADomainBlock(): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$this->assertSame([['a', 'eksisozluk.com#$?#.ads']], $this->parseLine('eksisozluk.com#$?#.ads', FALSE, $lenient));
		}
	}

	/** @param list<array{0: string, 1: string}> $rows */
	#[DataProvider('adblockFeedLineProvider')]
	public function testAnAdblockFeedLineTakesTheAbpPathOrIsDropped(string $feedLine, array $rows): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$this->assertSame($rows, $this->parseLine($feedLine, TRUE, $lenient), "[{$feedLine}] lenient=" . var_export($lenient, TRUE));
		}
	}

	/** Control: without the header the same plain lines keep today's routing. */
	public function testTheSameLinesInAFeedWithoutTheHeaderKeepPerLineRouting(): void
	{
		$this->assertSame([['d', 'imgur.com']], $this->parseLine('imgur.com', FALSE, FALSE));
		$this->assertSame([['d', 'imgur.com']], $this->parseLine('0.0.0.0 imgur.com', FALSE, FALSE));
		$this->assertSame([['a', '||mp.imgur.com^']], $this->parseLine('||mp.imgur.com^', FALSE, FALSE));
		$this->assertSame([['d', 'imgur.com']], $this->parseLine('.imgur.com/lumbar.gif', FALSE, TRUE), 'lenient still cuts the host');
		$this->assertSame([['a', '.imgur.com^']], $this->parseLine('.imgur.com^', FALSE, TRUE), 'issue #4284: lenient never cuts a subdomain-only mask to the host');
	}

	/** Scheme-less URLs stay per-line until an anchored rule makes the feed Adblock (issue #5425). */
	public function testSchemeLessUrlsStayPerLineUntilAnAnchoredRule(): void
	{
		$lines = [
			'one.example.com/a/b.php',
			'two.example.net/',
			'198.51.100.7/auth/login',
			'example.org##top',
		];
		$anchored = $lines;
		$anchored[] = '||ads.example.com^';
		$path = (string) tempnam(sys_get_temp_dir(), 'pfb_route_feed_');
		$anchoredPath = (string) tempnam(sys_get_temp_dir(), 'pfb_route_feed_');
		try {
			file_put_contents($anchoredPath, implode("\n", $anchored) . "\n");
			$abp = pfb_dnsbl_feed_is_abp($anchoredPath);
			$this->assertTrue($abp, 'an anchored rule still marks the feed Adblock');
			$this->assertSame([], $this->parseLine('one.example.com/a/b.php', $abp, TRUE));

			file_put_contents($path, implode("\n", $lines) . "\n");
			$abp = pfb_dnsbl_feed_is_abp($path);
			$rows = [];
			$address = [];
			foreach ($lines as $line) {
				foreach ($this->parseLine($line, $abp, TRUE) as $row) {
					$rows[] = $row;
				}
				if ($line === '198.51.100.7/auth/login') {
					$address = $this->lastAddresses;
				}
			}
			$this->assertSame([
				['d', 'one.example.com'],
				['d', 'two.example.net'],
				['a', 'example.org##top'],
			], $rows, 'abp=' . var_export($abp, TRUE));
			$this->assertSame(['198.51.100.7'], $address);
		} finally {
			@unlink($path);
			@unlink($anchoredPath);
		}
	}

	/** Any bracketed first line naming an Adblock-family product heads an Adblock-syntax list (owner ruling, #4272). */
	public function testEveryAdblockFamilyBracketHeaderMarksTheFeedAsAdblock(): void
	{
		$path = (string) tempnam(sys_get_temp_dir(), 'pfb_route_hdr_');
		try {
			foreach (['[Adblock Plus 2.0]', '[Adblocker list]', '[AdGuardHome blocklist]', '[uBlock-mirror hosts]', '[ uBlock ]'] as $first) {
				file_put_contents($path, "{$first}\n");
				$this->assertTrue(pfb_dnsbl_feed_has_abp_header($path), "{$first} heads an Adblock-syntax list");
			}
		} finally {
			@unlink($path);
		}
	}

	/** @return array<string, array{string, list<array{0: string, 1: string}>}> line => rows in strict mode */
	public static function strictCommentProvider(): array
	{
		return [
			'comment after the domain'       => ['example.com # blocked', [['d', 'example.com']]],
			'comment after the slash'        => ['example.com/ # blocked', [['d', 'example.com']]],
			'tab before the comment'         => ["example.com/\t# blocked", [['d', 'example.com']]],
			'scheme, slash and comment'      => ['https://example.com/ # blocked', [['d', 'example.com']]],
			'fragment glued to the domain'   => ['example.com#blocked', []],
			'fragment glued to the slash'    => ['example.com/#blocked', []],
		];
	}

	/** @param list<array{0: string, 1: string}> $rows */
	#[DataProvider('strictCommentProvider')]
	public function testStrictModeAllowsASpaceSeparatedCommentOnly(string $feedLine, array $rows): void
	{
		$this->assertSame($rows, $this->parseLine($feedLine, FALSE, FALSE), "strict [{$feedLine}]");
	}

	/**
	 * issue #5435: an Adblock feed keeps these name endings, bare and in a hosts line.
	 * Two U+3002 stay dropped.
	 *
	 * @return array<string, array{string, list<array{0: string, 1: string}>}>
	 */
	public static function adblockNameEndingProvider(): array
	{
		$kept = [['d', 'example.com']];
		$names = [
			'U+3002'            => "example.com\u{3002}",
			'U+FF0E'            => "example.com\u{FF0E}",
			'U+FF61'            => "example.com\u{FF61}",
			'root dot, U+FE00'  => "example.com.\u{FE00}",
		];
		$rows = [];
		foreach ($names as $label => $name) {
			$rows[$label] = [$name, $kept];
			$rows["{$label}, hosts"] = ["0.0.0.0 {$name}", $kept];
		}
		$rows['IDN, two root dots'] = ["b\u{00FC}cher.example.com..", [['d', 'xn--bcher-kva.example.com']]];
		$rows['two U+3002'] = ["example.com\u{3002}\u{3002}", []];
		return $rows;
	}

	/** @param list<array{0: string, 1: string}> $rows */
	#[DataProvider('adblockNameEndingProvider')]
	public function testAnAdblockFeedKeepsAFullStopNameEnding(string $feedLine, array $rows): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$this->assertSame($rows, $this->parseLine($feedLine, TRUE, $lenient), "[{$feedLine}] lenient=" . var_export($lenient, TRUE));
		}
	}

	/** issue #5435: a line that holds no name besides its dots is dropped from an Adblock feed; the pass goes on. */
	public function testAnAdblockLineOfDotsAloneIsDropped(): void
	{
		foreach (['.', '...', './', '.^', '|.^', '0.0.0.0 .', ".\u{FE00}", "0.0.0.0 .\u{FE00}", "\u{3002}"] as $feedLine) {
			$this->assertSame([], $this->parseLine($feedLine, TRUE, FALSE), json_encode($feedLine));
		}
	}

	/**
	 * issue #5435: a root dot followed by code points the IDN mapping removes ends the name as a plain root dot does.
	 *
	 * @return array<string, array{string, list<array{0: string, 1: string}>}>
	 */
	public static function plainNameEndingProvider(): array
	{
		$kept = [['d', 'example.com']];
		$rows = [];
		foreach (["\u{034F}", "\u{180B}", "\u{180F}", "\u{FE00}", "\u{FE0F}", "\u{E0100}", "\u{E01EF}", "\u{FE00}\u{034F}"] as $removed) {
			$rows['root dot, ' . json_encode($removed)] = ["example.com.{$removed}", $kept];
		}
		return $rows + [
			'URL'                       => ["http://example.com.\u{FE00}/", $kept],
			'hosts line'                => ["0.0.0.0 example.com.\u{FE00}", $kept],
			'leading dot'               => [".example.com.\u{FE00}", $kept],
			'U+3002, U+FE00'            => ["example.com\u{3002}\u{FE00}", $kept],
			'IDN name'                  => ["b\u{00FC}cher.example.com.\u{FE00}", [['d', 'xn--bcher-kva.example.com']]],
			'U+FE00 without a root dot' => ["example.com\u{FE00}", $kept],
			'IDN, two root dots'        => ["b\u{00FC}cher.example.com..", []],
			'empty label'               => ["example..com.\u{FE00}", []],
		];
	}

	/** @param list<array{0: string, 1: string}> $rows */
	#[DataProvider('plainNameEndingProvider')]
	public function testAPlainFeedKeepsANameWhoseRootDotIsFollowedByARemovedCodePoint(string $feedLine, array $rows): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$this->assertSame($rows, $this->parseLine($feedLine, FALSE, $lenient), json_encode($feedLine) . ' lenient=' . var_export($lenient, TRUE));
		}
	}

	/** @return array<string, array{string}> */
	public static function siteFilterRowProvider(): array
	{
		$rows = [
			'HTML filter'              => ['site.example.com$$script[data-src="ad"]'],
			'HTML filter exception'    => ['site.example.com$@$div'],
			'HTML filter, name after a blank'    => ['site.example.com$$script[data-src="ad"] other.example.net'],
			'HTML filter, address after a blank' => ['site.example.com$$script[data-src="ad"] 198.51.100.7'],
			'HTML filter, two sites'   => ['a.example.com,b.example.com$$div'],
		];
		foreach (PFB_DNSBL_ELEMENT_HIDING_MARKERS as $marker) {
			$rows["non-ASCII site, {$marker}"] = ["b\u{00FC}cher.example.com{$marker}.banner"];
		}
		return $rows;
	}

	/** issue #5425: these rows name no host to block. A feed that is read line by line drops them, as an Adblock feed does. */
	#[DataProvider('siteFilterRowProvider')]
	public function testASiteFilterRowIsDroppedFromAPlainFeed(string $feedLine): void
	{
		foreach ([TRUE, FALSE] as $lenient) {
			$this->assertSame([], $this->parseLine($feedLine, FALSE, $lenient), 'lenient=' . var_export($lenient, TRUE));
			$this->assertSame([], $this->lastAddresses);
			$this->assertSame('', file_get_contents($this->failLog), 'a dropped row is no parse error');
		}
	}

	/** Near misses keep their reading: a path before the marker, and a site name without one. */
	public function testARowThatIsNoSiteFilterKeepsItsReading(): void
	{
		$name = 'xn--bcher-kva.example.com';
		foreach (["http://b\u{00FC}cher.example.com/a##top", "b\u{00FC}cher.example.com/a\$\$b", "b\u{00FC}cher.example.com#top", "b\u{00FC}cher.example.com"] as $feedLine) {
			$this->assertSame([['d', $name]], $this->parseLine($feedLine, FALSE, TRUE), $feedLine);
		}
		$this->assertSame([['d', $name]], $this->parseLine("b\u{00FC}cher.example.com##.ad", FALSE, TRUE, TRUE), 'a custom list is read as before');
	}
}
