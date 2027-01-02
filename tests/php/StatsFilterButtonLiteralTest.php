<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/AlertsPageLoader.php';
require_once __DIR__ . '/PageStatementLoader.php';
require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';

/**
 * Issues #6842, #5871, #5928 and #5778: the filter button of a Stats row lists the events that row counts and no other, also when another
 * value contains its own, and whatever characters its value holds: a \DDD escape the resolver writes, a regular expression operator, an
 * HTML character, a leading '!', or an invisible character that an older row still holds. A filter typed into the filter form is still read
 * as a regular expression.
 *
 * The button's value is taken from the rendered panel, posted through the page's own steps for a Stats filter button
 * (the region of pfblockerng_alerts.php that turns it into the filter fields), and matched by the report's own row
 * readers: convert_dns_reply_log() and convert_dnsbl_log() against each row as the report reads it, and
 * pfb_match_filter_field() against the fields of an IP row.
 */
#[CoversFunction('pfb_stats_panel')]
#[CoversFunction('pfb_alerts_id_token')]
final class StatsFilterButtonLiteralTest extends TestCase
{
	private const ALERTS_PHP = 'src/usr/local/www/pfblockerng/pfblockerng_alerts.php';

	/** The filter form fields: the page posts each of them with a Stats button, empty unless the user filled it in. */
	private const FORM_FIELDS = ['iprule', 'ipint', 'ipproto', 'ipsrcip', 'ipdstip', 'ipsrcport', 'ipdstport', 'ipgeoip', 'ipalias',
		'ipfeed', 'ipdsthostname', 'ipsrchostname', 'ipasn', 'ipdate', 'dnsblint', 'dnsblsrcip', 'dnsbldomain', 'dnsblgroup',
		'dnsblfeed', 'dnsblsrchostname', 'dnsbltype', 'dnsblmode', 'dnsbltransport', 'dnsbllistenerip', 'dnsbllistenerinterface',
		'dnsbldate', 'replytype', 'replyorec', 'replyrec', 'replyttl', 'replydomain', 'replysrcip', 'replydstip', 'replygeoip',
		'replydate', 'replytransport', 'replylistenerip', 'replylistenerinterface'];

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	private string $errlog = '';

	public static function setUpBeforeClass(): void
	{
		pfb_test_load_alerts_page_functions();
	}

	protected function setUp(): void
	{
		foreach (['pfb', 'pfb_webgui_dark', 'local_hosts', 'dnsbl_int', 'filterfieldsarray', 'clists', 'dnsbl_unlock', 'dup', 'counter',
			'pfbentries', 'skipcount', 'dnsblfilterlimit', 'dnsblfilterlimitentries', 'dnsfilterlimit', 'dnsfilterlimitentries',
			'pfb_filter_off', 'pfb_filter_ignored', 'config', '_POST'] as $name) {
			$this->savedGlobals[$name] = $GLOBALS[$name] ?? NULL;
		}
		$this->errlog = (string) tempnam(sys_get_temp_dir(), 'pfb-errlog-');
		$GLOBALS['pfb'] = ['filterlogentries' => TRUE, 'unidnsbl' => 'none', 'errlog' => $this->errlog];
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_webgui_dark'] = $GLOBALS['pfb_filter_off'] = FALSE;
		$GLOBALS['dnsbl_int'] = $GLOBALS['dnsbl_unlock'] = [];
		$GLOBALS['local_hosts'] = ['10.0.0.9' => ''];
		$GLOBALS['clists'] = [
			'dnsbl'                  => ['options' => []],
			'dnsblwhitelist'         => ['data' => []],
			'tld_wildcard_exclusion' => ['data' => []],
		];
		$GLOBALS['dup'] = ['DNSBL' => 0];
		$GLOBALS['counter'] = ['DNSBL' => 0, 'DNS' => 0, 'Unified' => 0];
		$GLOBALS['pfbentries'] = 1000;
		$GLOBALS['skipcount'] = 0;
		$GLOBALS['dnsblfilterlimit'] = $GLOBALS['dnsfilterlimit'] = FALSE;
		$GLOBALS['dnsblfilterlimitentries'] = $GLOBALS['dnsfilterlimitentries'] = 100;
	}

	protected function tearDown(): void
	{
		@unlink($this->errlog);
		foreach ($this->savedGlobals as $name => $value) {
			if ($value === NULL) {
				unset($GLOBALS[$name]);
			} else {
				$GLOBALS[$name] = $value;
			}
		}
	}

	/** The value the filter button of the Stats row $key of $statType posts, as the browser sends it. */
	private function buttonValue(string $view, string $statType, string $key): string
	{
		$stype = pfb_stats_definitions($view, 'max')[$statType];
		$html = pfb_stats_panel($statType, $stype, [$key => 3], 'max', [])['html'];
		$pattern = '/name="filterlogentries_submit_' . $statType . '"[^>]* value="([^"]*)"/';
		$this->assertMatchesRegularExpression($pattern, $html, "{$statType} row of [{$key}] has a filter button");
		preg_match($pattern, $html, $m);
		return html_entity_decode($m[1], ENT_QUOTES | ENT_HTML5, 'UTF-8');
	}

	/**
	 * The filter fields the page builds from a POST, through its own region that reads the Stats buttons and the
	 * filter form.
	 *
	 * @param array<string, string> $post
	 * @return array<int, array<int, string>>
	 */
	private function filterFields(array $post): array
	{
		$region = pfb_test_page_region(self::ALERTS_PHP, "\t\$filter_type = array();\n", "\t// Clear Filter Alerts");
		$prior = $_POST;
		try {
			$_POST = $post;
			foreach (self::FORM_FIELDS as $name) {
				$_POST['filterlogentries_' . $name] ??= '';
			}
			$scope = pfb_test_page_eval($region, ['pfb' => ['filterlogentries' => FALSE], 'filterfieldsarray' => [0 => [], 1 => [], 2 => []]]);
		} finally {
			$_POST = $prior;
		}
		$this->assertTrue($scope['pfb']['filterlogentries'], 'the POST turns the filter on');
		return $scope['filterfieldsarray'];
	}

	/** @return array<int, array<int, string>> the filter fields the Stats button of the row $key of $statType sets */
	private function buttonFilter(string $view, string $statType, string $key): array
	{
		return $this->filterFields(['filterlogentries_submit_' . $statType => $this->buttonValue($view, $statType, $key)]);
	}

	/**
	 * Whether the DNS Reply report lists a row under $filter.
	 *
	 * @param array<int, array<int, string>> $filter
	 * @param array<int, string> $row the dns_reply.log fields that differ from a plain A reply
	 */
	private function replyListed(array $filter, array $row): bool
	{
		$GLOBALS['filterfieldsarray'] = $filter;
		$GLOBALS['dnsfilterlimit'] = FALSE;
		$fields = array_replace(['DNS-reply', '2026-01-01 00:00:00', 'reply', 'A', 'A', '300', 'host.example.org', '10.0.0.9',
			'198.51.100.9', 'US'], $row);
		ob_start();
		try {
			convert_dns_reply_log('Reports', $fields);
		} finally {
			$html = (string) ob_get_clean();
		}
		return $html !== '';
	}

	/**
	 * Whether the DNSBL report lists a row under $filter.
	 *
	 * @param array<int, array<int, string>> $filter
	 * @param array<int, string> $row the dnsbl.log fields that differ from a plain block
	 */
	private function dnsblListed(array $filter, array $row): bool
	{
		$GLOBALS['filterfieldsarray'] = $filter;
		$GLOBALS['dnsblfilterlimit'] = FALSE;
		$fields = array_replace(['DNSBL-python', '2026-01-01 00:00:00', 'ads.example.net', '10.0.0.9', 'Python', 'DNSBL', 'Group',
			'ads.example.net', 'Feed', '+', 'A'], $row);
		ob_start();
		try {
			convert_dnsbl_log('Reports', $fields);
		} finally {
			$html = (string) ob_get_clean();
		}
		return $html !== '';
	}

	/**
	 * @param array<int, array<int, string>> $filter
	 * @param array<int, string> $fields the IP row fields the filter reads, keyed as the report keys them
	 */
	private function ipListed(array $filter, array $fields): bool
	{
		return pfb_match_filter_field($fields, $filter[0] ?? []);
	}

	/**
	 * @return array<string, array{string, string, array<int, string>, array<int, string>}> the Reply Stats type, the row
	 *         value, a row it counts (and its button must list), a row it does not count (and its button must leave out)
	 */
	public static function replyRows(): array
	{
		return [
			'a type that another contains'       => ['replytype', 'NX', [2 => 'NX'], [2 => 'NXDOMAIN']],
			'a domain that another contains'     => ['replydomain', 'a.example', [6 => 'a.example'], [6 => 'a.example.org']],
			'a domain whose dot is a dot'        => ['replydomain', 'a.example', [6 => 'a.example'], [6 => 'axexample']],
			'a source that another contains'     => ['replysrcip', '10.0.0.9', [7 => '10.0.0.9'], [7 => '10.0.0.99']],
			'a resolved IP that another contains' => ['replydstip', '192.0.2.1', [8 => '192.0.2.1'], [8 => '192.0.2.10']],
			'a country that another contains'    => ['replygeoip', 'US', [9 => 'US'], [9 => 'AUS']],
			'a value that is not logged'         => ['replygeoip', 'Unknown', [9 => ''], [9 => 'US']],
			'a day'                              => ['replydate', '2026-01-02', [1 => '2026-01-02 10:00:00'], [1 => '2026-01-03 10:00:00']],
			'a type with a \DDD escape'          => ['replytype', 'NX\173DOMAIN', [2 => 'NX\173DOMAIN'], [2 => 'NX{DOMAIN']],
			'a type with an escaped bracket'     => ['replytype', 'NX\133DOMAIN', [2 => 'NX\133DOMAIN'], [2 => 'NX[DOMAIN']],
			'a type an older row holds with a bidi control' => ['replytype', "NX\u{202E}DOMAIN", [2 => "NX\u{202E}DOMAIN"], [2 => 'NXDOMAIN']],
			'a type an older row holds with a soft hyphen'  => ['replytype', "NX\u{00AD}DOMAIN", [2 => "NX\u{00AD}DOMAIN"], [2 => 'NXDOMAIN']],
			'a type an older row holds with U+0085'         => ['replytype', "NX\u{0085}DOMAIN", [2 => "NX\u{0085}DOMAIN"], [2 => 'NXDOMAIN']],
			'a plain type'                       => ['replytype', 'NXDOMAIN', [2 => 'NXDOMAIN'], [2 => 'NX\173DOMAIN']],
			'a type with a blank at the end'     => ['replytype', 'NXDOMAIN ', [2 => 'NXDOMAIN '], [2 => 'NXDOMAIN']],
			'a type with a blank at the start'   => ['replytype', ' NXDOMAIN', [2 => ' NXDOMAIN'], [2 => 'NXDOMAIN']],
			'a domain an older row holds with a byte that is not UTF-8' => ['replydomain', "bad\xFF.example.org",
				[6 => "bad\xFF.example.org"], [6 => "bad\u{FFFD}.example.org"]],
			'a domain with a plus sign'          => ['replydomain', 'a+b.example.org', [6 => 'a+b.example.org'], [6 => 'aab.example.org']],
			'a domain with an asterisk'          => ['replydomain', '*.example.org', [6 => '*.example.org'], [6 => 'example.org']],
			'a domain that starts with !'        => ['replydomain', '!x.example.org', [6 => '!x.example.org'], [6 => 'y.example.org']],
			'a domain an older row holds with &' => ['replydomain', 'a&b.example.org', [6 => 'a&b.example.org'], [6 => 'ab.example.org']],
			'a domain with a dollar and a caret' => ['replydomain', 'a$^b.example.org', [6 => 'a$^b.example.org'], [6 => 'ab.example.org']],
			'a TLD with a \DDD escape'           => ['replytld', 'c\173m', [6 => 'host.example.c\173m'], [6 => 'host.example.c{m']],
			'an original record with a brace'    => ['replyorec', 'A{2}', [3 => 'A{2}'], [3 => 'AA']],
			'a record with a pipe'               => ['replyrec', 'A|B', [4 => 'A|B'], [4 => 'A']],
			'a source domain/IP pair'            => ['replysrcipd', 'a+b.example.org,10.0.0.9', [6 => 'a+b.example.org'], [6 => 'aab.example.org']],
			'a pair whose IP another contains'   => ['replysrcipd', 'a.example,10.0.0.9', [6 => 'a.example'], [6 => 'a.example', 7 => '10.0.0.99']],
		];
	}

	/**
	 * Given  a DNS Reply Stats row whose value holds an escape, an operator, an HTML character or an invisible character
	 * When   the report is filtered by that row's button
	 * Then   the report lists the rows that hold that value and leaves out a row that holds another value
	 *
	 * @param array<int, string> $counted
	 * @param array<int, string> $other
	 */
	#[DataProvider('replyRows')]
	public function testAReplyButtonListsTheRowsOfItsValue(string $statType, string $value, array $counted, array $other): void
	{
		$filter = $this->buttonFilter('dnsbl_reply_stat', $statType, $value);
		$this->assertTrue($this->replyListed($filter, $counted), "{$statType} button of [{$value}] lists its own row");
		$this->assertFalse($this->replyListed($filter, $other), "{$statType} button of [{$value}] leaves out another value");
	}

	/**
	 * @return array<string, array{string, string, array<int, string>, array<int, string>}> the DNSBL Stats type, the row
	 *         value, a row it counts, a row it does not count
	 */
	public static function dnsblRows(): array
	{
		return [
			'a group that another contains' => ['dnsblgptotal', 'Ads', [6 => 'Ads'], [6 => 'Ads_Extra']],
			'a feed that another contains' => ['dnsblfeed', 'Feed', [8 => 'Feed'], [8 => 'Feed2']],
			'a source that another contains' => ['dnsblip', '10.0.0.1', [3 => '10.0.0.1'], [3 => '10.0.0.10']],
			'a mode that another contains' => ['dnsblmode', 'DNSBL_A', [5 => 'DNSBL_A'], [5 => 'DNSBL_AAAA']],
			'a domain that another contains' => ['dnsbldomain', 'ads.example,DNSBL', [2 => 'ads.example'], [2 => 'www.ads.example.net']],
			'a domain with a CNAME' => ['dnsbldomain', 'www.example,DNSBL_CNAME', [2 => 'www.example', 5 => 'DNSBL_CNAME', 7 => 'ads.example.net'],
				[2 => 'x.example', 5 => 'DNSBL_CNAME', 7 => 'www.example']],
			'a domain with a Unicode form' => ['dnsbldomain', 'xn--bcher-kva.example,DNSBL', [2 => 'xn--bcher-kva.example'], [2 => 'xn--bcher-kva.example.net']],
			'a TLD of a name with a CNAME' => ['dnsbltld', 'example', [2 => 'www.example', 5 => 'DNSBL_CNAME', 7 => 'ads.example.net'],
				[2 => 'www.example.net', 5 => 'DNSBL_CNAME', 7 => 'ads.example']],
			'a TLD of a name with a Unicode form' => ['dnsbltld', 'example', [2 => 'xn--bcher-kva.example'], [2 => 'xn--bcher-kva.example.net']],
			'an evaluated domain' => ['dnsblevald', 'TLD,ads.example', [2 => 'www.ads.example', 7 => 'ads.example'], [2 => 'www.xads.example', 7 => 'xads.example']],
			'an evaluated CNAME target' => ['dnsblevald', 'TLD_CNAME,ads.example', [5 => 'TLD_CNAME', 7 => 'ads.example'], [5 => 'TLD_CNAME', 7 => 'ads.example.net']],
			'a type of page' => ['dnsblwebtype', 'DNSBL-HTTP', [0 => 'DNSBL-HTTP'], [0 => 'DNSBL-HTTPS']],
			'an agent that another contains' => ['dnsblagent', 'Python', [4 => 'Python'], [4 => 'Python_2']],
			'an agent in a list' => ['dnsblagent', 'curl', [4 => 'a | b | curl | d'], [4 => 'a | b | curl2 | d']],
			'an agent in a list without blanks' => ['dnsblagent', 'curl', [4 => 'a|b|curl|d'], [4 => 'a|b|curl2|d']],
			'an agent in a different slot' => ['dnsblagent', 'curl', [4 => 'a|b|curl|d'], [4 => 'a|curl|Firefox|d']],
			'an agent with a distinct case' => ['dnsblagent', 'curl', [4 => 'a|b|curl|d'], [4 => 'a|b|Curl|d']],
			'a type of page alone' => ['dnsblwebtype', 'DNSBL-Full', [0 => 'DNSBL-Full', 4 => '', 10 => ''], [0 => 'DNSBL-Full2', 4 => '', 10 => '']],
			'a day' => ['dnsbldate', '2026-01-02', [1 => '2026-01-02 10:00:00'], [1 => '2026-01-03 10:00:00']],
			'an hour' => ['dnsbldatehr', '2026-01-02 10', [1 => '2026-01-02 10:59:00'], [1 => '2026-01-02 11:00:00']],
			'a minute' => ['dnsbldatehrmin', '2026-01-02 10:30', [1 => '2026-01-02 10:30:59'], [1 => '2026-01-02 10:31:00']],
			'an evaluated domain with a Unicode form' => ['dnsblevald', 'TLD,xn--bcher-kva.example', [2 => 'xn--bcher-kva.example'], [2 => 'xn--bcher-kva.example.net']],
			'an evaluated domain above a name with a Unicode form' => ['dnsblevald', 'TLD,example', [2 => 'xn--bcher-kva.example'], [2 => 'xn--bcher-kva.example.net']],
			'an evaluated CNAME target with a Unicode form' => ['dnsblevald', 'TLD_CNAME,xn--bcher-kva.example', [5 => 'TLD_CNAME', 7 => 'xn--bcher-kva.example'],
				[5 => 'TLD_CNAME', 7 => 'xn--bcher-kva.example.net']],
			'a domain with a \DDD escape' => ['dnsbldomain', 'ads\173x.example.net,DNSBL', [2 => 'ads\173x.example.net', 7 => 'ads\173x.example.net'],
				[2 => 'ads{x.example.net', 7 => 'ads{x.example.net']],
			'a domain with a plus sign'   => ['dnsbldomain', 'a+b.example.net,DNSBL', [2 => 'a+b.example.net', 7 => 'a+b.example.net'],
				[2 => 'aab.example.net', 7 => 'aab.example.net']],
			'an evaluated domain with a \DDD escape' => ['dnsblevald', 'DNSBL,x\173y.example.net', [2 => 'x\173y.example.net', 7 => 'x\173y.example.net'],
				[2 => 'x{y.example.net', 7 => 'x{y.example.net']],
			'a TLD with a \DDD escape'    => ['dnsbltld', 'c\173m', [2 => 'ads.example.c\173m', 7 => 'ads.example.c\173m'],
				[2 => 'ads.example.c{m', 7 => 'ads.example.c{m']],
			'a TLD with a plus sign'      => ['dnsbltld', 'c+m', [2 => 'ads.example.c+m', 7 => 'ads.example.c+m'],
				[2 => 'ads.example.ccm', 7 => 'ads.example.ccm']],
			'a feed with a plus sign'     => ['dnsblfeed', 'Feed+1', [8 => 'Feed+1'], [8 => 'Feeed1']],
			'a group with an ampersand'   => ['dnsblgpblock', 'Ads&Trackers', [6 => 'Ads&Trackers'], [6 => 'Ads']],
			'a domain an older row holds with a bidi control' => ['dnsbldomain', "ex\u{202E}ample.net,DNSBL",
				[2 => "ex\u{202E}ample.net", 7 => "ex\u{202E}ample.net"], [2 => 'ads.example.com', 7 => 'ads.example.com']],
		];
	}

	/**
	 * Given  a DNSBL Stats row whose value holds an escape, an operator or an HTML character
	 * When   the report is filtered by that row's button
	 * Then   the report lists the rows that hold that value and leaves out a row that holds another value
	 *
	 * @param array<int, string> $counted
	 * @param array<int, string> $other
	 */
	#[DataProvider('dnsblRows')]
	public function testADnsblButtonListsTheRowsOfItsValue(string $statType, string $value, array $counted, array $other): void
	{
		$filter = $this->buttonFilter('dnsbl_stat', $statType, $value);
		$this->assertTrue($this->dnsblListed($filter, $counted), "{$statType} button of [{$value}] lists its own row");
		$this->assertFalse($this->dnsblListed($filter, $other), "{$statType} button of [{$value}] leaves out another value");
	}

	/**
	 * @return array<string, array{string, string, array<int, string>, array<int, string>}> the IP Stats type, the row
	 *         value, the IP row fields it counts, the fields of a row it does not count
	 */
	public static function ipRows(): array
	{
		return [
			'an address that another contains' => ['ipsrcipin', '10.0.0.1,US,host', [7 => '10.0.0.1', 12 => 'US'], [7 => '10.0.0.10', 12 => 'US']],
			'a source out'                   => ['ipsrcipout', '10.0.0.1,US,host', [7 => '10.0.0.1', 12 => 'US'], [7 => '10.0.0.1', 12 => 'AUS']],
			'a destination out'              => ['ipdstipout', '10.0.0.1,US,host', [8 => '10.0.0.1', 12 => 'US'], [8 => '10.0.0.10', 12 => 'US']],
			'an address without a country, beside one that has it' => ['ipdstipin', '10.0.0.1,', [8 => '10.0.0.1', 12 => ''], [8 => '10.0.0.1', 12 => 'US']],
			'a day'                          => ['ipdate', '2026-01-02', [99 => '2026-01-02 10:00:00'], [99 => '2026-01-03 10:00:00']],
			'an address without a country'   => ['ipdstipin', '10.0.0.1,', [8 => '10.0.0.1', 12 => ''], [8 => '110.0.0.1', 12 => '']],
			'an interface that another contains' => ['ipinterface', 'LAN', [2 => 'LAN'], [2 => 'LAN2']],
			'a protocol that another contains' => ['ipprotocol', 'TCP', [6 => 'TCP'], [6 => 'TCP-S']],
			'an alias that another contains' => ['ipaliasname', 'pfB_A_v4', [13 => 'pfB_A_v4'], [13 => 'pfB_A_v4_2']],
			'a feed that another contains'   => ['ipfeed', 'Feed', [15 => 'Feed'], [15 => 'Feed2']],
			'a country that another contains' => ['ipgeoip', 'US', [12 => 'US'], [12 => 'AUS']],
			'an ASN that is not logged'      => ['ipasn', 'Unknown', [18 => ''], [18 => 'AS64500']],
			'a port'                         => ['ipdstport', '80', [10 => '80'], [10 => '8080']],
			'a feed with a plus sign'        => ['ipfeed', 'Feed+1', [15 => 'Feed+1'], [15 => 'Feeed1']],
			'an alias with a dollar sign'    => ['ipaliasname', 'pfB_A$B', [13 => 'pfB_A$B'], [13 => 'pfB_AB']],
			'an interface with a backslash'  => ['ipinterface', 'LAN\1', [2 => 'LAN\1'], [2 => "LAN\1"]],
			'a source IP and its GeoIP'      => ['ipsrcipin', '192.0.2.1,U+S,host', [7 => '192.0.2.1', 12 => 'U+S'], [7 => '192.0.2.1', 12 => 'UUS']],
			'a GeoIP that starts with !'     => ['ipsrcipin', '192.0.2.1,!US,host', [7 => '192.0.2.1', 12 => '!US'], [7 => '192.0.2.1', 12 => 'US']],
		];
	}

	/**
	 * Given  an IP Stats row whose value holds an operator
	 * When   the report is filtered by that row's button
	 * Then   the filter matches the rows that hold that value and not a row that holds another value
	 *
	 * @param array<int, string> $counted
	 * @param array<int, string> $other
	 */
	#[DataProvider('ipRows')]
	public function testAnIpButtonListsTheRowsOfItsValue(string $statType, string $value, array $counted, array $other): void
	{
		$filter = $this->buttonFilter('ip_stat', $statType, $value);
		$this->assertTrue($this->ipListed($filter, $counted), "{$statType} button of [{$value}] lists its own row");
		$this->assertFalse($this->ipListed($filter, $other), "{$statType} button of [{$value}] leaves out another value");
	}

	/** Reports has no filter for the direction. */
	public function testADirectionHasNoButton(): void
	{
		$this->assertNull(pfb_stats_filter('ipdirection', 'in'));
	}

	/**
	 * Given  a name typed into the filter form
	 * When   the report is filtered by it
	 * Then   it is still read as a regular expression, as before
	 */
	public function testATypedFilterIsStillAPattern(): void
	{
		$filter = $this->filterFields(['filterlogentries_replytype' => '^NX.DOMAIN$', 'filterlogentries_submit' => 'Apply Filter']);
		$this->assertTrue($this->replyListed($filter, [2 => 'NX{DOMAIN']));
		$this->assertTrue($this->replyListed($filter, [2 => 'NX-DOMAIN']));
		$this->assertFalse($this->replyListed($filter, [2 => 'NXDOMAIN']));

		$negated = $this->filterFields(['filterlogentries_replydomain' => '!example', 'filterlogentries_submit' => 'Apply Filter']);
		$this->assertFalse($this->replyListed($negated, [6 => 'host.example.org']));
		$this->assertTrue($this->replyListed($negated, [6 => 'host.other.org']));
	}

	/**
	 * Given  the Top Reply TTL row of a TTL, short or of nine or more digits (issue #5928)
	 * When   the report is filtered by that row's button
	 * Then   the report lists the rows of that TTL and no other: each row counts one exact TTL
	 */
	public function testATtlButtonListsTheRowsOfItsTtl(): void
	{
		foreach (['300' => '3000', '1700000000' => '1500000000', '1500000000' => '1512345678'] as $ttl => $other) {
			$this->assertSame("^{$ttl}$", $this->buttonValue('dnsbl_reply_stat', 'replyttl', (string) $ttl));
			$filter = $this->buttonFilter('dnsbl_reply_stat', 'replyttl', (string) $ttl);
			$this->assertTrue($this->replyListed($filter, [5 => (string) $ttl]), "TTL {$ttl} lists its own row");
			$this->assertFalse($this->replyListed($filter, [5 => (string) $other]), "TTL {$ttl} leaves out {$other}");
		}
	}

	/**
	 * Given  a Top Reply TLD row of the 2nd or 3rd level, whose count includes a reply for the name itself (issue #5928)
	 * When   the report is filtered by that row's button
	 * Then   the report lists that name and the names under it, and not a name that only ends in it
	 */
	public function testAReplyTldButtonOfALowerLevelListsTheNameItself(): void
	{
		foreach (['replytld2' => 'co.uk', 'replytld3' => 'example.co.uk'] as $type => $suffix) {
			$filter = $this->buttonFilter('dnsbl_reply_stat', $type, $suffix);
			$this->assertTrue($this->replyListed($filter, [6 => $suffix]), "{$type} {$suffix} lists the name itself");
			$this->assertTrue($this->replyListed($filter, [6 => "www.{$suffix}"]), "{$type} {$suffix} lists a name under it");
			$this->assertFalse($this->replyListed($filter, [6 => "x{$suffix}"]), "{$type} {$suffix} leaves out x{$suffix}");
		}
		// The 1st level counts no one-label name, so its button lists the names under the TLD only.
		$this->assertSame('\.uk$', $this->buttonValue('dnsbl_reply_stat', 'replytld', 'uk'));
	}

	/**
	 * Given  the Blocking Type row "Unknown", whose rows the report shows without an agent (issue #5928)
	 * When   the Stats panel is drawn
	 * Then   that row has no filter button, which could list none of its rows; a row of a named agent keeps its button
	 */
	public function testTheUnknownBlockingTypeRowHasNoFilterButton(): void
	{
		$stype = pfb_stats_definitions('dnsbl_stat', 'max')['dnsblagent'];
		$html = pfb_stats_panel('dnsblagent', $stype, ['Unknown' => 3, 'Python' => 2], 'max', [])['html'];
		$this->assertSame(1, substr_count($html, 'name="filterlogentries_submit_dnsblagent"'));
		$this->assertStringContainsString('title="Filter Alerts for [ Python ]"', $html);
	}

	/**
	 * Given  a name that holds a bidi control or a soft hyphen
	 * When   an action icon carries it as an operand
	 * Then   the operand is that name, not the name without the character
	 */
	public function testAnActionOperandKeepsAnInvisibleCharacter(): void
	{
		foreach (["ex\u{202E}ample.net", "ex\u{00AD}ample.net", "ex\u{200E}ample.net"] as $name) {
			$token = pfb_alerts_id_token($name);
			$this->assertSame($name, html_entity_decode($token, ENT_QUOTES | ENT_HTML5, 'UTF-8'), bin2hex($name));
		}
		$this->assertSame('a%7Cb%25c&lt;&quot;&#039;&amp;', pfb_alerts_id_token("a|b%c<\"'&"));
	}
}
