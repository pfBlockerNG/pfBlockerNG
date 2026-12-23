<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * A DNSBL feed row names the host the feed lists. A row must never stage a different
 * name than the one it lists: a ';' inside the host, a dotted host before '://', a raw
 * blank inside a URL, or a column that merely contains a provider's name must not
 * switch how the rest of the feed is read. TOP1M rows with an empty label are refused.
 */
#[CoversFunction('pfb_dnsbl_extract_host')]
#[CoversFunction('pfb_dnsbl_scheme_pos')]
#[CoversFunction('pfb_dnsbl_hosts_prefix_strip')]
#[CoversFunction('pfb_dnsbl_csv_extract')]
#[CoversFunction('pfb_top1m_parse_source_row')]
final class DnsblFeedRowTrustTest extends TestCase
{
	private string $dir;
	private string $parseErr;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_rowtrust_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir($this->dir, 0777, TRUE);
		$this->parseErr = "{$this->dir}/parse.err";
		$GLOBALS['pfb']['supp'] = PfbToggle::Off;
	}

	protected function tearDown(): void
	{
		foreach (glob("{$this->dir}/{,.}*", GLOB_BRACE) ?: [] as $f) {
			if (is_file($f)) {
				@unlink($f);
			}
		}
		@rmdir($this->dir);
	}

	private function extract(string $line, bool $strict): string|false
	{
		$skipped = 0;
		return pfb_dnsbl_extract_host($line, $strict, 'hdr', $line, 7, $this->parseErr, $skipped);
	}

	/** @return array{action:string,line:string,csv_type:string,csv_parser:bool} */
	private function csv(string $line, string $type = ''): array
	{
		$ip4 = [];
		$ip6 = [];
		return pfb_dnsbl_csv_extract($line, str_getcsv($line, ',', '"', '"'), $type, TRUE, TRUE,
			['domain' => 0], TRUE, FALSE, $ip4, $ip6, 'hdr', $line, 3, $this->parseErr);
	}

	// -- ';' in the host --------------------------------------------------------------

	public function testASemicolonInTheHostIsAParseErrorNotACutPoint(): void
	{
		foreach ([FALSE, TRUE] as $strict) {
			$this->assertFalse($this->extract('https://bank.example.org;.phish.example.net/', $strict), 'scheme row');
			$this->assertFalse($this->extract('http://d.com;jsessionid=1:80', $strict));
		}
		$this->assertFileExists($this->parseErr, 'a refused row is written to the parse-error log');
	}

	public function testASchemeLessRowWithSemicolonColumnsKeepsItsFirstColumn(): void
	{
		$this->assertSame('other1.com', $this->extract('other1.com;2024-01-01;malware', FALSE));
		$this->assertSame('1.2.3.4', $this->extract('1.2.3.4;x', FALSE));
		$this->assertSame('1.2.3.4', $this->extract('1.2.3.4;x', TRUE));
	}

	public function testASemicolonAfterThePathIsStillCutWithThePath(): void
	{
		$this->assertSame('d.com', $this->extract('http://d.com/a;b', FALSE));
		$this->assertSame('d.com', $this->extract('d.com?x=1;2', FALSE));
	}

	// -- dotted host before '://' ----------------------------------------------------

	public function testADottedPrefixBeforeSeparatorIsNotAScheme(): void
	{
		$this->assertFalse(pfb_dnsbl_scheme_pos('panel.example.net://bank.example.org/'));
		$this->assertSame(4, pfb_dnsbl_scheme_pos('http://bank.example.org/'));
		$this->assertSame(0, pfb_dnsbl_scheme_pos('://1.2.3.4'));
		$this->assertFalse(pfb_dnsbl_scheme_pos('other.com/x?u=http://8.8.8.8/'));
	}

	public function testAPortHostBracketUserinfoOrParameterBeforeSeparatorIsNotAScheme(): void
	{
		foreach (['[2001:db8::1]://bank.example.org/', 'other;url=http://bank.example.org/', 'other:80://bank.example.org/',
				'user@other://bank.example.org/', 'a=b://bank.example.org/', 'other;x://bank.example.org/',
				'a[b://bank.example.org/', 'a]b://bank.example.org/'] as $row) {
			$this->assertFalse(pfb_dnsbl_scheme_pos($row), $row);
			$this->assertNotSame('bank.example.org', $this->extract($row, FALSE), $row);
		}
		$this->assertSame(3, pfb_dnsbl_scheme_pos('123://other.com'));
		$this->assertSame(0, pfb_dnsbl_scheme_pos('://other.com'));
		$this->assertSame(5, pfb_dnsbl_scheme_pos('!!bad://other.com'));
		$this->assertSame(9, pfb_dnsbl_scheme_pos('pkg+https://fakepkg.com'));
	}

	public function testADottedPrefixRowNeverStagesTheNameAfterTheSeparator(): void
	{
		foreach ([FALSE, TRUE] as $strict) {
			$this->assertNotSame('bank.example.org', $this->extract('panel.example.net://bank.example.org/', $strict));
		}
		$this->assertSame('other.com', $this->extract('other.com/x?u=http://8.8.8.8/', FALSE));
	}

	// -- hosts-format blank strip ------------------------------------------------------

	public function testHostsPrefixIsDroppedOnlyBeforeAnyUrlPartAndABlankInsideAUrlIsRefused(): void
	{
		$this->assertSame('ads.example.com', pfb_dnsbl_hosts_prefix_strip('0.0.0.0 ads.example.com'));
		$this->assertSame('ads.example.com', pfb_dnsbl_hosts_prefix_strip('127.0.0.1 ads.example.com'));
		$this->assertSame('ads.example.com', pfb_dnsbl_hosts_prefix_strip(':: ads.example.com'));
		$this->assertSame('http://8.8.8.8', pfb_dnsbl_hosts_prefix_strip('note http://8.8.8.8'));
		$this->assertFalse(pfb_dnsbl_hosts_prefix_strip('http://phish.example.net/a bank.example.org/login'));
		$this->assertFalse(pfb_dnsbl_hosts_prefix_strip('phish.example.net/a b.example.org'));
		$this->assertFalse(pfb_dnsbl_hosts_prefix_strip('phish.example.net?q=a b.example.org'));
		$this->assertFalse(pfb_dnsbl_hosts_prefix_strip('192.168.1.0/ 24'));
		$this->assertSame('plain.example.net', pfb_dnsbl_hosts_prefix_strip('plain.example.net'));
	}

	public function testEverySpellingOfASinkAddressIsDropped(): void
	{
		foreach (['000.000.000.000', '127.000.000.001', '127.1', '0x7f.1', '127.0.0.1:53', '0.0.0.0:80', '2130706433', '127.000.000.008'] as $sink) {
			$this->assertSame('ads.example.com', pfb_dnsbl_hosts_prefix_strip("{$sink} ads.example.com"), $sink);
		}
	}

	public function testAHostNameBeforeTheBlankIsNotASinkAddress(): void
	{
		$this->assertFalse(pfb_dnsbl_hosts_prefix_strip('phish.example.net bank.example.org/login'));
		$this->assertFalse(pfb_dnsbl_hosts_prefix_strip('phish.example.net bank.example.org'));
		$this->assertFalse(pfb_dnsbl_hosts_prefix_strip('phish.example.net 128.0.0.0/1'));
		$this->assertFalse(pfb_dnsbl_hosts_prefix_strip('phish.example.net:80 bank.example.org'));
		$this->assertFalse(pfb_dnsbl_hosts_prefix_strip('host:80 bank.example.org'));
		$this->assertFalse(pfb_dnsbl_hosts_prefix_strip('[::1] bank.example.org'));
	}

	public function testAnAddressLookingPrefixWithTrailingJunkIsNotASinkAddress(): void
	{
		$this->assertFalse(pfb_dnsbl_hosts_prefix_strip("127.0.0.1\t bank.example.org"));
	}

	// -- CSV dialect sniff ---------------------------------------------------------------

	public function testNoRowSelectsTheBambenekDialectForTheFeed(): void
	{
		foreach ([
			'http://x.example/a,b,c,osint.bambenekconsulting.com.other.example',
			'http://x.example/?u=osint.bambenekconsulting.com,b,c,d',
			'http://other.example,a,b,osint.bambenekconsulting.com:x@other.net/',
			'http://other.example,b,c,http://osint.bambenekconsulting.com/',
			'foo.example,Domain used by X,2026-12-01 10:00,http://osint.bambenekconsulting.com/manual/x.txt',
		] as $row) {
			$r = $this->csv($row);
			$this->assertSame('', $r['csv_type'], $row);
		}
	}

	public function testARowRecognisedAsBambenekDoesNotChangeHowTheNextRowIsRead(): void
	{
		$first = $this->csv('http://other.example,b,c,http://osint.bambenekconsulting.com/');
		$this->assertSame('use', $first['action']);
		$this->assertSame('http://other.example', $first['line']);
		$this->assertSame('', $first['csv_type'], 'the row does not select the format for the feed');
		$out = $this->feedRows(['http://other.example,b,c,http://osint.bambenekconsulting.com/', 'x.example,y,z,w', 'a.example,b,c']);
		$this->assertSame(['http://other.example'], $out['staged'], 'the rows that follow are sniffed on their own: none is read as Bambenek');
	}

	/**
	 * The rows through the parse loop's CSV state, with the loop's own transitions: while it is off, a row with two
	 * commas turns the CSV mode on, a row no sniff knows turns it off again. The columns come from pfb_dnsbl_csv_columns().
	 *
	 * @param list<string> $rows
	 * @return array{staged: list<string>, skipped: int}
	 */
	private function feedRows(array $rows): array
	{
		$csvParser = $runOnce = FALSE;
		$csvType = '';
		$staged = [];
		$skipped = 0;
		foreach ($rows as $row) {
			$line = explode(' #', $row, 2)[0];
			$csvline = $csvParser || str_contains($row, ',') ? pfb_dnsbl_csv_columns($row, $csvType) : [];
			if (!$csvParser && str_contains($row, ',')) {
				$csvParser = substr_count($line, ',') >= 2 || pfb_dnsbl_csv_is_bambenek($csvline);
			}
			$ip4 = [];
			$ip6 = [];
			$r = pfb_dnsbl_csv_extract($line, $csvline, $csvType, $csvParser, $runOnce, ['domain' => 0], TRUE, FALSE,
				$ip4, $ip6, 'hdr', $line, 3, $this->parseErr);
			[$csvType, $csvParser, $runOnce] = [$r['csv_type'], $r['csv_parser'], $r['run_once']];
			if ($r['action'] === 'skip') {
				$skipped++;
				continue;
			}
			$staged[] = $r['line'];
		}
		return ['staged' => $staged, 'skipped' => $skipped];
	}

	public function testEveryRowOfABambenekFeedIsReadByItsFirstColumn(): void
	{
		$bbc = static fn(string $host): string => "{$host},Domain used by X,2026-12-01 10:00,http://osint.bambenekconsulting.com/manual/x.txt";
		$out = $this->feedRows([$bbc('one.example'), $bbc('two.example'), $bbc('three.example')]);
		$this->assertSame(['one.example', 'two.example', 'three.example'], $out['staged']);
		$this->assertSame(0, $out['skipped']);
	}

	public function testAMalformedRowInABambenekFeedCostsThatRowAndNoOtherRow(): void
	{
		$bbc = static fn(string $host, string $note = 'Domain used by X'): string => "{$host},{$note},2026-12-01 10:00,http://osint.bambenekconsulting.com/manual/x.txt";
		$out = $this->feedRows([$bbc('one.example'), 'malformed,onlytwocols', $bbc('three.example'), $bbc('four.example')]);
		$this->assertSame(['one.example', 'three.example', 'four.example'], $out['staged'], 'a row of two columns');
		$this->assertSame(1, $out['skipped'], 'a row of two columns');
	}

	/** A ' #' in the description is part of that column: the row is kept, as the first row and further down. */
	public function testABambenekRowWithAHashInItsDescriptionIsKept(): void
	{
		$bbc = static fn(string $host, string $note = 'Domain used by X'): string => "{$host},{$note},2026-12-01 10:00,http://osint.bambenekconsulting.com/manual/x.txt";
		$out = $this->feedRows([$bbc('one.example', 'Domain #1 by Y'), $bbc('two.example', 'Domain #2 by Y'), $bbc('three.example')]);
		$this->assertSame(['one.example', 'two.example', 'three.example'], $out['staged']);
		$this->assertSame(0, $out['skipped']);
	}

	public function testAUrlRowWithAProviderNameInColumnFourIsNotABambenekRow(): void
	{
		foreach ([
			'other.example:80,b,c,osint.bambenekconsulting.com',
			'other.example,b,c,osint.bambenekconsulting.com,extra',
			'0.0.0.0 other.example,a,b,osint.bambenekconsulting.com',
			"other.example\t,b,c,osint.bambenekconsulting.com",
			'other.example,b,c,osint.bambenekconsulting.com.other.example',
			'other.example,b,c,osint.bambenekconsulting.com:x@other.net/',
		] as $row) {
			$r = $this->csv($row);
			$this->assertSame('skip', $r['action'], $row);
		}
		// A comma after '/', '?' or '#' sits past the host: the row stays whole, and it is not a Bambenek row.
		foreach ([
			'http://other.example/?x=1,2,3,http://osint.bambenekconsulting.com/',
			'http://other.example/a,b,c,http://osint.bambenekconsulting.com/,extra',
			'other.example/a,b,c,osint.bambenekconsulting.com',
			'other.example?q=1,b,c,osint.bambenekconsulting.com',
			'other.example#f,b,c,osint.bambenekconsulting.com',
		] as $row) {
			$before = is_file($this->parseErr) ? (string) file_get_contents($this->parseErr) : '';
			$r = $this->csv($row);
			$this->assertSame($row, $r['line'], $row);
			$this->assertSame('', $r['csv_type'], $row);
			$this->assertFalse($r['csv_parser'], $row);
			$this->assertFalse($r['run_once'], $row);
			$this->assertSame('use', $r['action'], $row);
			$after = is_file($this->parseErr) ? (string) file_get_contents($this->parseErr) : '';
			$this->assertSame($before, $after, $row);
		}
	}

	/** A row with no comma, tried as CSV only because a Bambenek row came first, is kept. */
	public function testABambenekShapedFirstRowInAPlainFeedCostsNoOtherRow(): void
	{
		$out = $this->feedRows(['http://other.example,b,c,http://osint.bambenekconsulting.com/', 'good1.example', 'good2.example', 'good3.example']);
		$this->assertSame(['http://other.example', 'good1.example', 'good2.example', 'good3.example'], $out['staged']);
		$this->assertSame(0, $out['skipped']);
		$this->assertFileDoesNotExist($this->parseErr);
	}

	public function testAFirstColumnEndingInANewlineIsNotABambenekRow(): void
	{
		$ip4 = [];
		$ip6 = [];
		$r = pfb_dnsbl_csv_extract("other.example\n,b,c,osint.bambenekconsulting.com",
			["other.example\n", 'b', 'c', 'osint.bambenekconsulting.com'], '', TRUE, TRUE, ['domain' => 0], TRUE, FALSE, $ip4, $ip6, 'hdr', 'raw', 3, $this->parseErr);
		$this->assertSame('skip', $r['action']);
	}

	public function testARealBambenekRowIsUsedByItsFirstColumn(): void
	{
		foreach ([
			'foo.example,Domain used by X,2026-12-01 10:00,http://osint.bambenekconsulting.com/manual/x.txt',
			'foo.example,Domain used by X,2026-12-01 10:00,osint.bambenekconsulting.com',
			'foo.example,Domain used by X,2026-12-01 10:00,https://osint.bambenekconsulting.com:443/x',
			'foo.example,Domain used by X,2026-12-01 10:00,HTTP://OSINT.BambenekConsulting.COM/x',
			'https://foo.example,Domain used by X,2026-12-01 10:00,http://osint.bambenekconsulting.com/manual/x.txt',
		] as $row) {
			$r = $this->csv($row);
			$this->assertSame('use', $r['action'], $row);
			$this->assertSame(preg_replace('~,.*~', '', $row), $r['line']);
		}
	}

	public function testThePhishtankUrlColumnIsKeptAsItIs(): void
	{
		$r = $this->csv('7,http://some host.example/login,http://d/7,t,yes,t,yes,Other', 'pt');
		$this->assertSame('use', $r['action']);
		$this->assertSame('http://some host.example/login', $r['line']);
		$this->assertFalse(pfb_dnsbl_hosts_prefix_strip($r['line']), 'the blank inside the URL is then refused, not collapsed into another name');
	}

	public function testAPartialPhishtankHeaderDoesNotSelectTheDialect(): void
	{
		$r = $this->csv('phish_id,url,phish_detail_url,a,b,c,d,e');
		$this->assertNotSame('pt', $r['csv_type']);
	}

	public function testOnlyTheFullPhishtankAndPonomocupHeadersSelectTheirDialects(): void
	{
		$r = $this->csv('phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target');
		$this->assertSame('pt', $r['csv_type']);
		$r = $this->csv('timestamp,ip,domain,x,y,z,a,b,c');
		$this->assertSame('pon', $r['csv_type']);
		$r = $this->csv('http://x.example/phish_id,url,phish_detail_url');
		$this->assertNotSame('pt', $r['csv_type']);
		$r = $this->csv('a.example,timestamp,c');
		$this->assertNotSame('pon', $r['csv_type']);
		$r = $this->csv(' TIMESTAMP ,ip,domain,x,y,z,a,b,c');
		$this->assertSame('pon', $r['csv_type'], 'the first cell is trimmed and compared without case');
		$r = $this->csv('phish_id , url,phish_detail_url,submission_time,verified,verification_time,online,target');
		$this->assertSame('pt', $r['csv_type'], 'each header cell is trimmed');
		$r = $this->csv('timestamp,a,b');
		$this->assertNotSame('pon', $r['csv_type'], 'nine columns are required');
		foreach (['timestamp.other.example,a,b,c,d,e,f,g,h', 'http://x.example/timestamp,b,c,d,e,f,g,h,i'] as $row) {
			$r = $this->csv($row);
			$this->assertNotSame('pon', $r['csv_type'], $row);
		}
	}

	// -- TOP1M ---------------------------------------------------------------------------

	public function testATop1mRowWithAnEmptyLabelIsRefused(): void
	{
		$provider = pfb_top1m_providers()['tranco'];
		$this->assertSame('example.com', pfb_top1m_parse_source_row("7,Example.COM\n", $provider));
		$this->assertNull(pfb_top1m_parse_source_row("7,www..x.com\n", $provider));
		$this->assertNull(pfb_top1m_parse_source_row("7,x..com\n", $provider));
	}
}
