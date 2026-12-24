<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A plain row whose host sits before its first comma is kept when it leads a feed.
 * CSV state stays across the rows of one feed. The loop is not a function, so the
 * scrub-to-domain region is eval-extracted from pfblockerng_apply.inc; a missing
 * region fails the bootstrap.
 */
final class DnsblCsvLeadingRowsTest extends TestCase
{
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
		$this->failLog = (string) tempnam(sys_get_temp_dir(), 'pfb_csvlead_fail_');
		$this->mainLog = (string) tempnam(sys_get_temp_dir(), 'pfb_csvlead_log_');
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
	}

	protected function tearDown(): void
	{
		@unlink($this->failLog);
		@unlink($this->mainLog);
		$GLOBALS['pfb'] = $this->savedPfb;
	}

	/**
	 * One feed. CSV state is kept from row to row; $custom and $abp_feed stay false.
	 *
	 * @param list<string> $rows
	 * @return array{domains: list<string>, ipv4: list<string>, errors: int}
	 */
	private function feed(array $rows, PfbDnsblParseMode $mode, string $dnsblIp): array
	{
		file_put_contents($this->failLog, '');
		unset($GLOBALS['pfb']['parse_fail_rows']);
		$pfb = [
			'dnsbl_parse_mode'    => $mode,
			'dnsbl_parse_err'     => $this->failLog,
			'dnsbl_ip'            => $dnsblIp,
			'supp'                => PfbToggle::Off,
			'log'                 => $this->mainLog,
			'feed_notice_budget'  => [],
		];
		$GLOBALS['pfb'] = $pfb;
		$header = 'testfeed';
		$dnsbl_lineno = 0;
		$pfb_scheme_skipped = 0;
		$abp_feed = FALSE;
		$abp_regex_budget = PFB_ABP_REGEX_IP4_MAX_EXPANSIONS;
		$domain_data_ip = [];
		$domain_data_ip6 = [];
		$ipcount = 0;
		$dnsbl_skip = [];
		$custom = FALSE;
		$csv_parser = FALSE;
		$run_once = FALSE;
		$csv_type = '';
		$rev_format = FALSE;
		$alienvault_types = array_flip(['domain', 'hostname', 'URL']);
		$dhandle = fopen('php://memory', 'w+');
		if ($dhandle === FALSE) {
			throw new RuntimeException('test bootstrap: failed to open the domain sink');
		}
		foreach ($rows as $feedLine) {
			$dnsbl_lineno++;
			$line = $feedLine;
			$oline = $feedLine;
			eval(self::$region);
		}
		rewind($dhandle);
		$domains = [];
		while (($row = fgets($dhandle)) !== FALSE) {
			$domains[] = json_decode($row, TRUE, 512, JSON_THROW_ON_ERROR)[1];
		}
		fclose($dhandle);
		$logged = (string) file_get_contents($this->failLog);
		return [
			'domains' => $domains,
			'ipv4'    => $domain_data_ip,
			'errors'  => $logged === '' ? 0 : substr_count($logged, "\n"),
		];
	}

	/**
	 * @return array<string, array{0: list<string>, 1: PfbDnsblParseMode, 2: string, 3: list<string>, 4: list<string>, 5: int}>
	 */
	public static function feedProvider(): array
	{
		$hosts = [
			'0.0.0.0 alpha.example.com remark, with, commas',
			'127.0.0.1 beta.example.net remark, with, commas',
			'0.0.0.0 gamma.example.org',
		];
		$hostDomains = ['alpha.example.com', 'beta.example.net', 'gamma.example.org'];
		$cases = [];
		foreach ([PfbDnsblParseMode::Ports, PfbDnsblParseMode::Strict, PfbDnsblParseMode::Lenient] as $mode) {
			$cases["hosts {$mode->value} comma rows first"] = [$hosts, $mode, 'Deny_Both', $hostDomains, [], 0];
			$cases["hosts {$mode->value} comma rows last"] = [
				array_reverse($hosts), $mode, 'Deny_Both', array_reverse($hostDomains), [], 0,
			];
		}

		$addressRows = [
			'http://198.51.100.7/a,b,c',
			'http://198.51.100.8/d,e,f',
			'http://198.51.100.9/x',
		];
		$addressIps = ['198.51.100.7', '198.51.100.8', '198.51.100.9'];
		$cases['address urls comma rows first'] = [$addressRows, PfbDnsblParseMode::Ports, 'Deny_Both', [], $addressIps, 0];
		$cases['address urls comma rows last'] = [
			array_reverse($addressRows), PfbDnsblParseMode::Ports, 'Deny_Both', [], array_reverse($addressIps), 0,
		];
		$cases['address urls dnsbl_ip disabled comma rows first'] = [
			$addressRows, PfbDnsblParseMode::Ports, 'Disabled', [], [], 0,
		];
		$cases['address urls dnsbl_ip disabled comma rows last'] = [
			array_reverse($addressRows), PfbDnsblParseMode::Ports, 'Disabled', [], [], 0,
		];

		$queryRows = [
			'https://alpha.example.com/search?q=one,two,three',
			'https://beta.example.net/look?q=four,five,six',
			'gamma.example.org',
		];
		$queryDomains = ['alpha.example.com', 'beta.example.net', 'gamma.example.org'];
		$cases['query urls lenient comma rows first'] = [
			$queryRows, PfbDnsblParseMode::Lenient, 'Deny_Both', $queryDomains, [], 0,
		];
		$cases['query urls lenient comma rows last'] = [
			array_reverse($queryRows), PfbDnsblParseMode::Lenient, 'Deny_Both', array_reverse($queryDomains), [], 0,
		];
		$cases['query urls ports comma rows first'] = [
			$queryRows, PfbDnsblParseMode::Ports, 'Deny_Both', ['gamma.example.org'], [], 2,
		];
		$cases['query urls ports comma rows last'] = [
			array_reverse($queryRows), PfbDnsblParseMode::Ports, 'Deny_Both', ['gamma.example.org'], [], 2,
		];

		$cases['only comma rows'] = [[
			'0.0.0.0 only-a.example.com remark, with, commas',
			'0.0.0.0 only-b.example.net remark, with, commas',
		], PfbDnsblParseMode::Ports, 'Deny_Both', ['only-a.example.com', 'only-b.example.net'], [], 0];

		$plain = [
			'0.0.0.0 lead-a.example.com remark, with, commas',
			'0.0.0.0 lead-b.example.net remark, with, commas',
		];
		$ptHeader = 'phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target';
		$cases['phishtank header below two plain rows'] = [[
			...$plain,
			$ptHeader,
			'7,http://listed.example.org/login,http://detail.example/7,2026-01-01,yes,2026-01-01,yes,Other',
		], PfbDnsblParseMode::Lenient, 'Deny_Both', [
			'lead-a.example.com', 'lead-b.example.net', 'listed.example.org',
		], [], 0];
		$cases['otx header below two plain rows'] = [[
			...$plain,
			'Indicator type,Indicator,Description',
			'URL,http://pulse.example.org/a,noted',
			'domain,pulse-name.example.com,noted',
			'hostname,pulse-host.example.net,noted',
		], PfbDnsblParseMode::Lenient, 'Deny_Both', [
			'lead-a.example.com', 'lead-b.example.net', 'pulse.example.org',
			'pulse-name.example.com', 'pulse-host.example.net',
		], [], 0];

		$cases['unknown columns then a plain row'] = [[
			'1,2,see other.example',
			'note word,x,y',
			'2026-01-01,http://b.example.org/,x',
			'plain.example.com',
		], PfbDnsblParseMode::Lenient, 'Deny_Both', ['plain.example.com'], [], 3];

		// The first column holds several words: none of them is the row's host.
		$wordy = [
			'Fake shop.example login page,http://ads.example.net/x,2026-12-01',
			'Host 8.8.8.8 seen,ads.example.net,tag',
			'Dec 21 2026,ads.example.net,tag',
			'12:30 shop.example seen,ads.example.net,tag',
			'21.12.2026 shop.example seen,ads.example.net,tag',
			'31.12.2026 8.8.8.8 seen,ads.example.net,tag',
			'1.5 shop.example seen,ads.example.net,tag',
		];
		foreach ([PfbDnsblParseMode::Ports, PfbDnsblParseMode::Strict, PfbDnsblParseMode::Lenient] as $mode) {
			$cases["unknown columns led by several words {$mode->value}"] = [$wordy, $mode, 'Deny_Both', [], [], count($wordy)];
		}

		// issue #5411: a plain row with no comma above them does not turn the rows of columns into plain rows.
		$wordyBelow = ['Seen shop.example today,http://ads.example.net/x,2026-12-01', ...$wordy];
		foreach ([PfbDnsblParseMode::Ports, PfbDnsblParseMode::Strict, PfbDnsblParseMode::Lenient] as $mode) {
			$cases["unknown columns below a plain row {$mode->value}"] = [
				['mid.example.com', ...$wordyBelow, 'last.example.org'], $mode, 'Deny_Both',
				['mid.example.com', 'last.example.org'], [], count($wordyBelow),
			];
		}
		$cases['hosts rows with comma remarks below a plain row'] = [
			['mid.example.com', ...$hosts], PfbDnsblParseMode::Ports, 'Deny_Both', ['mid.example.com', ...$hostDomains], [], 0,
		];
		$cases['phishtank header below a plain row'] = [[
			'mid.example.com',
			$ptHeader,
			'7,http://listed.example.org/login,http://detail.example/7,2026-01-01,yes,2026-01-01,yes,Other',
		], PfbDnsblParseMode::Lenient, 'Deny_Both', ['mid.example.com', 'listed.example.org'], [], 0];
		$cases['bambenek row below a plain row'] = [[
			'mid.example.com',
			'one.example,Domain used by X,2026-12-01 10:00,http://osint.bambenekconsulting.com/manual/x.txt',
		], PfbDnsblParseMode::Lenient, 'Deny_Both', ['mid.example.com', 'one.example'], [], 0];

		$semicolon = ['ads.example.com;tag1,tag2,tag3', 'plain.example.net'];
		$cases['semicolon columns lenient comma row first'] = [
			$semicolon, PfbDnsblParseMode::Lenient, 'Deny_Both', ['ads.example.com', 'plain.example.net'], [], 0,
		];
		$cases['semicolon columns lenient comma row last'] = [
			array_reverse($semicolon), PfbDnsblParseMode::Lenient, 'Deny_Both', ['plain.example.net', 'ads.example.com'], [], 0,
		];
		foreach (['::1', '0', '127.0.0.1'] as $address) {
			$cases["hosts row at {$address} with a comma remark"] = [
				["{$address} ads.example.com remark, with, commas"], PfbDnsblParseMode::Ports, 'Deny_Both', ['ads.example.com'], [], 0,
			];
		}
		// issue #5594: a hex, long-number or octal sink address reads as a hosts row as well, with or without
		// commas in its remark, wherever the row stands.
		foreach (['0x7f000001', '2130706433', '017700000001'] as $address) {
			$cases["hosts row at {$address} with a comma remark"] = [
				["{$address} ads.example.com seen, by, list"], PfbDnsblParseMode::Ports, 'Deny_Both', ['ads.example.com'], [], 0,
			];
			$cases["hosts row at {$address} with a comma remark below a plain row"] = [
				['mid.example.com', "{$address} ads.example.com seen, by, list"], PfbDnsblParseMode::Ports, 'Deny_Both',
				['mid.example.com', 'ads.example.com'], [], 0,
			];
			$cases["hosts row at {$address} without a comma"] = [
				["{$address} ads.example.com seen by list"], PfbDnsblParseMode::Ports, 'Deny_Both', ['ads.example.com'], [], 0,
			];
		}
		// A short dotted spelling has the shape of a decimal or a date, so its row of columns stays an error.
		foreach (['127.1', '127.0.1'] as $address) {
			$cases["row of columns led by {$address}"] = [
				["{$address} ads.example.com seen, by, list"], PfbDnsblParseMode::Ports, 'Deny_Both', [], [], 1,
			];
		}
		// A decimal below 16777216 reads as an address that starts with 0. (1 = 0.0.0.1, 2026 = 0.0.7.234): in a row
		// of columns it is an id, a count or a year, so its row stays an error, also when a decimal follows it.
		foreach (['1', '15', '2026', '16777215'] as $number) {
			$cases["row of columns led by the number {$number}"] = [
				["{$number} shop.example seen,ads.example.net,tag"], PfbDnsblParseMode::Ports, 'Deny_Both', [], [], 1,
			];
		}
		// A hex spelling is an address whatever its value, 0.0.0.0 included.
		$cases['hosts row at 0x00000000 with a comma remark'] = [
			['0x00000000 ads.example.com seen, by, list'], PfbDnsblParseMode::Ports, 'Deny_Both', ['ads.example.com'], [], 0,
		];
		$cases['row of columns led by a year and a decimal'] = [
			['2026 1.5 shop.example seen,ads.example.net,tag'], PfbDnsblParseMode::Ports, 'Deny_Both', [], [], 1,
		];
		// A number the hosts reader does not take as an address leaves the row of columns an error.
		$cases['row of columns led by a number too large for an address'] = [
			['99999999999 ads.example.com seen, by, list'], PfbDnsblParseMode::Ports, 'Deny_Both', [], [], 1,
		];

		$cases['phishtank rows'] = [[
			$ptHeader,
			'7,http://listed.example.org/login,http://detail.example/7,2026-01-01,yes,2026-01-01,yes,Other',
			'8,http://second.example.org/a,http://detail.example/8,2026-01-02,yes,2026-01-02,yes,Other',
		], PfbDnsblParseMode::Lenient, 'Deny_Both', ['listed.example.org', 'second.example.org'], [], 0];
		$cases['otx rows'] = [[
			'Indicator type,Indicator,Description',
			'URL,http://pulse.example.org/a,noted',
			'domain,pulse-name.example.com,noted',
			'hostname,pulse-host.example.net,noted',
		], PfbDnsblParseMode::Lenient, 'Deny_Both', [
			'pulse.example.org', 'pulse-name.example.com', 'pulse-host.example.net',
		], [], 0];
		$cases['et rows'] = [[
			'domain, category, score',
			'et-one.example.com,other,10',
			'et-two.example.net,other,20',
		], PfbDnsblParseMode::Lenient, 'Deny_Both', ['et-one.example.com', 'et-two.example.net'], [], 0];
		$cases['bambenek rows'] = [[
			'one.example,Domain used by X,2026-12-01 10:00,http://osint.bambenekconsulting.com/manual/x.txt',
			'two.example,Domain used by X,2026-12-01 10:00,http://osint.bambenekconsulting.com/manual/x.txt',
		], PfbDnsblParseMode::Lenient, 'Deny_Both', ['one.example', 'two.example'], [], 0];

		return $cases + self::blankHashCases();
	}

	/**
	 * A ' #' is a comment only in a format's last column, commas in the comment included. The picked column is
	 * then cut at its own ' #', as a row of a plain feed is.
	 *
	 * @return array<string, array{0: list<string>, 1: PfbDnsblParseMode, 2: string, 3: list<string>, 4: list<string>, 5: int}>
	 */
	private static function blankHashCases(): array
	{
		// format => [header, a row's columns, the column that holds the host, another column or NULL]
		$formats = [
			'phishtank' => ['phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target',
				['8', '', 'http://detail.example.org/8', '2026-01-02', 'yes', '2026-01-02', 'yes', 'Other'], 1, 2],
			'h3x'       => ['#family,type,url,status,first_seen,first_active,last_active,last_update',
				['family', 'type', '', 'active', 'seen', 'active', 'last', 'later'], 2, 3],
			'otx'       => ['Indicator type,Indicator,Description', ['URL', '', 'noted'], 1, NULL],
			'ponomocup' => ['timestamp,ip,domain,x,y,z,a,b,c', ['2026-01-01', 'x', '', 'd', 'e', 'f', 'g', 'h', 'i'], 2, 1],
			'et'        => ['domain, category, score', ['', 'other', '10'], 0, 1],
			'bambenek'  => [NULL, ['', 'Domain used by X', '2026-12-01 10:00', 'http://osint.bambenekconsulting.com/manual/x.txt'], 0, 1],
		];
		$cases = [];
		foreach ($formats as $format => [$header, $columns, $pick, $other]) {
			$last = array_key_last($columns);
			$row = static fn(string $host, array $changed = []): string => implode(',', array_replace($columns, [$pick => $host], $changed));
			$kept = $row('kept.example.com');
			$rows = [
				"' #' in the last column"      => [$row('one.example.com', [$last => "{$columns[$last]} # note"]), 'one.example.com'],
				'comment with commas'          => [$row('one.example.com', [$last => "{$columns[$last]} # note, with, commas"]), 'one.example.com'],
				'a column too many'            => ["{$row('one.example.com')},extra", NULL],
				'a column too many, comment'   => ["{$row('one.example.com')},extra # note", NULL],
				'a column too few'             => [substr($kept, 0, (int) strrpos($kept, ',')), NULL],
			];
			if ($other !== NULL) {
				$rows["' #' in another column"] = [$row('one.example.com', [$other => 'Domain #2 by Y']), 'one.example.com'];
				// issue #5470: the columns after a last column with a ' #' belong to the comment.
				$rows["' #' in another column, comment with commas"] = [
					$row('one.example.com', [$other => 'Domain #2 by Y', $last => "{$columns[$last]} # note, with, commas"]), 'one.example.com',
				];
				$rows["' #' in another column, a column too many"] = ["{$row('one.example.com', [$other => 'Domain #2 by Y'])},extra", NULL];
			}
			// A Bambenek row starts with a bare host, never with a URL that has a path.
			if ($format !== 'bambenek') {
				$rows["' #' in the URL"]        = [$row('http://login.example.net/ #top'), 'login.example.net'];
				$rows["tab and '#' in the URL"] = [$row("http://login.example.net/\t#top"), 'login.example.net'];
				$rows["' #' in a quoted URL"]   = [$row('"http://login.example.net/ #top"'), 'login.example.net'];
				$rows['a blank in the URL']     = [$row('http://login.example.net/a page'), NULL];
				$rows["' #' in the URL, comment with commas"] = [
					$row('http://login.example.net/ #top', [$last => "{$columns[$last]} # note, with, commas"]), 'login.example.net',
				];
			}
			foreach ($rows as $name => [$line, $host]) {
				foreach ([PfbDnsblParseMode::Lenient, PfbDnsblParseMode::Ports] as $mode) {
					$cases["{$format}, {$name}, {$mode->value}"] = [
						array_values(array_filter([$header, $kept, $line, $kept], is_string(...))), $mode, 'Deny_Both',
						$host === NULL ? ['kept.example.com', 'kept.example.com'] : ['kept.example.com', $host, 'kept.example.com'],
						[], $host === NULL ? 1 : 0,
					];
				}
			}
		}
		$cases["bambenek, ' #' in the first row"] = [
			['one.example.com,Domain #2 by Y,2026-12-01 10:00,http://osint.bambenekconsulting.com/manual/x.txt', 'kept.example.com'],
			PfbDnsblParseMode::Ports, 'Deny_Both', ['one.example.com', 'kept.example.com'], [], 0,
		];
		// Commas in the comment of a plain row do not make it a row of columns.
		$cases['plain row, comment with commas'] = [
			['note one.example.com # a, b, c, d', '0.0.0.0 kept.example.com # a, b, c, d'],
			PfbDnsblParseMode::Ports, 'Deny_Both', ['one.example.com', 'kept.example.com'], [], 0,
		];
		$page = ['Indicator type,Indicator,Description', 'URL,http://login.example.net/page #top,noted'];
		$cases['a URL with a path and a \' #\', lenient'] = [$page, PfbDnsblParseMode::Lenient, 'Deny_Both', ['login.example.net'], [], 0];
		$cases['a URL with a path and a \' #\', ports'] = [$page, PfbDnsblParseMode::Ports, 'Deny_Both', [], [], 1];

		return $cases;
	}

	/**
	 * @param list<string> $rows
	 * @param list<string> $domains
	 * @param list<string> $ipv4
	 */
	#[DataProvider('feedProvider')]
	public function testEachFeedYieldsItsDomainsAddressesAndParseErrors(
		array $rows,
		PfbDnsblParseMode $mode,
		string $dnsblIp,
		array $domains,
		array $ipv4,
		int $parseErrors
	): void {
		$got = $this->feed($rows, $mode, $dnsblIp);
		$this->assertSame($domains, $got['domains']);
		$this->assertSame($ipv4, $got['ipv4']);
		$this->assertSame($parseErrors, $got['errors']);
	}
}
