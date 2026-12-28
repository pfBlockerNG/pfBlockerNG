<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A number after an address inside a URL is part of the URL, not a prefix length: the address loads alone (issue #5504).
 *
 * A URL runs from its scheme ('http:' and 'https:' also without '//') to a blank, a column separator, a quote or an angle
 * bracket. A network that stands outside every URL of the row keeps its prefix length, also when a URL holds it too.
 */
#[CoversFunction('pfb_ip_parse_line')]
#[CoversFunction('pfb_ip_regex_matches')]
final class IpUrlPrefixTest extends TestCase
{
	/** @return array<string, array{0: string, 1: list<string>, 2?: list<string>|null, 3?: int}> line, entries, Regex entries when they differ, parse failures */
	public static function rows(): array
	{
		$rows = [
			// Inside a URL.
			'query'                          => ['http://name.example/?ip=8.8.8.8/1', ['8.8.8.8']],
			'query, then a fragment'         => ['http://name.example/x?ip=8.8.8.1/1#top', ['8.8.8.1']],
			'query, then a semicolon'        => ['http://name.example/x?ip=8.8.8.1/1;y=2', ['8.8.8.1']],
			'query without a path'           => ['http://name.example?8.8.8.8/1', ['8.8.8.8']],
			'query, a usual length'          => ['http://name.example/x?net=8.8.8.0/24', ['8.8.8.0']],
			'query, later parameter'         => ['http://name.example/?a=8.8.8.8&b=9.9.9.9/1', ['8.8.8.8', '9.9.9.9']],
			'query, in parentheses'          => ['http://name.example/?a=(8.8.8.8/1)', ['8.8.8.8']],
			'query, in brackets'             => ['http://name.example/?a=[8.8.8.8/1]', ['8.8.8.8']],
			'query, zero-padded'             => ['http://name.example/?ip=008.008.008.008/1', ['8.8.8.8']],
			'query, after a range'           => ['http://name.example/?r=192.0.2.0-192.0.2.255&ip=8.8.8.8/1', ['8.8.8.8'], NULL, 1],
			'query, end of a range'          => ['http://name.example/?r=1.1.1.1-2.2.2.2/1', ['1.1.1.1', '2.2.2.2']],
			'query, after a decoded host'    => ['http://0x08080404/?ip=8.8.8.8/1', ['8.8.4.4', '8.8.8.8']],
			'query, after an escaped host'   => ["http://caf\u{E9}.example/?ip=8.8.8.8/1", ['8.8.8.8']],
			'query, URL in a later column'   => ['c2,http://name.example/?ip=8.8.8.8/1', ['8.8.8.8']],
			'query, URL after text'          => ['c2 http://name.example/?ip=8.8.8.8/1', ['8.8.8.8']],
			'query, capitals'                => ['HTTP://name.example/?ip=8.8.8.8/1', ['8.8.8.8']],
			'query, other scheme'            => ['x,svn+ssh://name.example/?ip=8.8.8.8/1', ['8.8.8.8']],
			'query, long'                    => ['http://name.example/?a=' . str_repeat('a', 10000) . '&ip=8.8.8.8/1', ['8.8.8.8']],
			'query, escaped ampersand'       => ['<a href="http://name.example/?a=1&amp;ip=8.8.8.8/1">x</a>', ['8.8.8.8']],
			'query, ampersand as a number'   => ['<a href="http://name.example/?a=1&#38;ip=8.8.8.8/1">x</a>', ['8.8.8.8']],
			'query, ampersand, padded number' => ['<a href="http://name.example/?a=1&#038;ip=8.8.8.8/1">x</a>', ['8.8.8.8']],
			'query, ampersand in capitals'   => ['<a href="http://name.example/?a=1&AMP;ip=8.8.8.8/1">x</a>', ['8.8.8.8']],
			'query, ampersand in hex'        => ['<a href="http://name.example/?a=1&#x26;ip=8.8.8.8/1">x</a>', ['8.8.8.8']],
			'query, two URLs'                => ['http://a.example/?ip=8.8.8.8/1 http://b.example/?ip=9.9.9.9/1', ['8.8.8.8', '9.9.9.9']],
			'query, URL after a name'        => ['Org:http://name.example/?ip=8.8.8.8/1', ['8.8.8.8']],
			'query, scheme with a digit'     => ['s3://name.example/?ip=8.8.8.8/1', ['8.8.8.8']],
			'query, scheme with a dot'       => ['a.b://name.example/?ip=8.8.8.8/1', ['8.8.8.8']],
			'query, scheme with a hyphen'    => ['a-b://name.example/?ip=8.8.8.8/1', ['8.8.8.8']],
			'path, after a parenthesis'      => ['http://name.example/x)8.8.8.8/1', ['8.8.8.8']],
			'path, after a bracket'          => ['http://name.example/x]8.8.8.8/1', ['8.8.8.8']],
			'fragment'                       => ['http://name.example/#8.8.8.8/1', ['8.8.8.8']],
			'fragment, named'                => ['http://name.example/x#ip=8.8.8.8/1', ['8.8.8.8']],
			'path, after an equals sign'     => ['http://name.example/ip=8.8.8.8/1', ['8.8.8.8']],
			'port'                           => ['http://name.example:44.44.44.44/1', ['44.44.44.44']],
			'port, URL in a later column'    => ['c2,http://name.example:44.44.44.44/1', ['44.44.44.44']],
			'port, address host'             => ['http://44.44.44.44:44.44.44.44/1', ['44.44.44.44']],
			'no slashes'                     => ['http:8.8.8.1/1', ['8.8.8.1']],
			'no slashes, https'              => ['https:8.8.8.1/1', ['8.8.8.1']],
			'no slashes, a later column'     => ['c2,http:8.8.8.1/1', ['8.8.8.1']],
			'a slash and a backslash'        => ['http:/\\8.8.8.1/1', ['8.8.8.1']],
			'two backslashes'                => ['http:\\\\8.8.8.1/1', ['8.8.8.1']],
			'no slashes, query'              => ['http:name.example?ip=8.8.8.1/1', ['8.8.8.1']],

			// Outside a URL: the prefix length is read as before.
			'link text'                      => ['<a href="http://name.example/?ip=8.8.8.8/1">9.9.9.0/24</a>', ['8.8.8.8', '9.9.9.0/24']],
			'link without quotes'            => ['<a href=http://name.example/?ip=8.8.8.8/1>9.9.9.0/24</a>', ['8.8.8.8', '9.9.9.0/24']],
			'the same network, both places'  => ['http://name.example/?net=8.8.8.0/24,8.8.8.0/24', ['8.8.8.0/24']],
			'network, then a hash'           => ['8.8.8.0/24#name', ['8.8.8.0/24']],
			'network, then a semicolon'      => ['8.8.8.0/24;name', ['8.8.8.0/24']],
			'network, then a URL'            => ['8.8.8.0/24,http://name.example/?a', ['8.8.8.0/24']],
			'network, URL in a comment'      => ['8.8.8.0/24 # http://name.example/?a', ['8.8.8.0/24']],
			'network, URL right after #'     => ['8.8.8.0/24#http://name.example/?ip=9.9.9.9/1', ['8.8.8.0/24'], ['8.8.8.0/24', '9.9.9.9']],
			'network after a name'           => ['Org:8.8.8.0/24', ['8.8.8.0/24']],
			'network after an AS number'     => ['AS15169:8.8.8.0/24', ['8.8.8.0/24']],
			'network after a longer word'    => ['xhttp:8.8.8.0/24', ['8.8.8.0/24']],
			'network after a query key only' => ['ip=8.8.8.0/24', ['8.8.8.0/24']],
			'network after "http: "'         => ['http: 8.8.8.0/24', ['8.8.8.0/24']],
			'address host, a path'           => ['http://8.8.8.8/1', ['8.8.8.8']],
			'URL ending in amp, a semicolon' => ['http://name.example/camp;8.8.8.0/24', ['8.8.8.0/24']],
			'link text, no-break space'      => ['http://name.example/?a&nbsp;8.8.8.0/24', ['8.8.8.0/24']],
			'network after a drive letter'   => ['c:/x=8.8.8.0/24', ['8.8.8.0/24']],
			'network after a digit and http' => ['1http:8.8.8.0/24', ['8.8.8.0/24']],
			'network after a hyphen'         => ['-http:8.8.8.0/24', ['8.8.8.0/24']],
		];
		// Every byte that ends a URL.
		foreach ([' ', "\t", "\v", "\f", "\r", "\n", ',', ';', '|', '"', "'", '<', '>'] as $byte) {
			$rows['URL, ' . json_encode($byte) . ', network'] = ["http://name.example/?a{$byte}8.8.8.0/24", ['8.8.8.0/24']];
		}
		return $rows;
	}

	/**
	 * @param list<string> $entries
	 * @param list<string>|null $regex
	 */
	#[DataProvider('rows')]
	public function testPrefixLengthInUrl(string $line, array $entries, ?array $regex = NULL, int $failures = 0): void
	{
		foreach (['auto' => $entries, 'regex' => $regex ?? $entries] as $pftype => $want) {
			$result = pfb_ip_parse_line($line, self::config('_v4', $pftype));
			$this->assertSame([$want, $failures], [$result['entries'], $result['parse_fail_delta']], "{$pftype}: {$line}");
		}
	}

	/** @return array<string, array{string, list<string>}> */
	public static function rowsV6(): array
	{
		return [
			'query'                 => ['http://name.example/?ip=2001:4860::8888/1', ['2001:4860::8888']],
			'query, then a hash'    => ['http://name.example/?ip=2001:4860::8888/1#top', ['2001:4860::8888']],
			'query, escaped ampersand' => ['http://name.example/?a=1&amp;ip=2001:4860::8888/1', ['2001:4860::8888']],
			'fragment'              => ['http://name.example/#2001:4860::8888/16', ['2001:4860::8888']],
			'comment, then network' => ['x#y 2001:4860::/32', ['2001:4860::/32']],
			'URL, blank, network'   => ['http://name.example/?q 2001:4860::/32', ['2001:4860::/32']],
			'column, then network'  => ['x,2001:4860::/32', ['2001:4860::/32']],
			'network, then a URL'   => ['2001:4860::/32,http://name.example/?a', ['2001:4860::/32']],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('rowsV6')]
	public function testPrefixLengthInUrlOnAnIpv6List(string $line, array $entries): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			$this->assertSame($entries, pfb_ip_parse_line($line, self::config('_v6', $pftype))['entries'], "{$pftype}: {$line}");
		}
	}

	/** A feed row holds up to 1 MiB: whatever fills its URL, the address in it loads alone. */
	#[DataProvider('fillers')]
	public function testPrefixLengthInAUrlAsLongAsARowMayBe(string $filler): void
	{
		$line = 'http://name.example/?' . str_repeat($filler, intdiv(1048000, strlen($filler))) . 'ip=8.8.8.8/1';
		$this->assertSame(['8.8.8.8'], pfb_ip_parse_line($line, self::config('_v4', 'regex'))['entries']);
	}

	/** @return array<string, array{string}> */
	public static function fillers(): array
	{
		return ['text' => ['a'], 'ampersands' => ['&'], 'parameters' => ['a&'], 'escaped ampersands' => ['&amp;'], 'in hex' => ['&#x26;']];
	}

	/** The URL is read to its end, so the network before it keeps its prefix length. */
	#[DataProvider('longUrls')]
	public function testNetworkBesideALongUrlKeepsItsPrefixLength(string $filler): void
	{
		$line = '8.8.8.0/24,http://name.example/?' . str_repeat($filler, intdiv(1048000, strlen($filler))) . 'ip=9.9.9.9/1';
		$this->assertSame(['8.8.8.0/24', '9.9.9.9'], pfb_ip_parse_line($line, self::config('_v4', 'regex'))['entries']);
	}

	/** @return array<string, array{string}> */
	public static function longUrls(): array
	{
		return ['ampersands' => ['&'], 'parameters' => ['a&'], 'escaped ampersands' => ['&amp;']];
	}

	public function testASearchForUrlsThatFailsKeepsNoPrefixLength(): void
	{
		$line = 'http://name.example/?' . str_repeat('&amp;', 20000) . 'ip=8.8.8.8/1';
		$limit = ini_set('pcre.backtrack_limit', '3000');
		try {
			$this->assertSame(['8.8.8.8'], pfb_ip_regex_matches('v4', $line, pfb_ip_regex_config()));
		} finally {
			ini_set('pcre.backtrack_limit', (string) $limit);
		}
	}

	public function testTheSearchedTextIsTheRowWhenNoRowIsGiven(): void
	{
		$this->assertSame(['8.8.8.0/24', '9.9.9.9'],
		    pfb_ip_regex_matches('v4', '8.8.8.0/24 http://name.example/?ip=9.9.9.9/1', pfb_ip_regex_config()));
		$this->assertSame(['8.8.8.8'], pfb_ip_regex_matches('v4', 'http://name.example/?ip=8.8.8.8/1', pfb_ip_regex_config()));
	}

	/**
	 * A comma, semicolon, pipe or quote after a URL starts a new column in some feeds and is part of the URL in others. Up to
	 * the next blank or angle bracket a network wider than /8 loads as its address, which is right for both (issue #5998).
	 *
	 * @return array<string, array{string, list<string>}>
	 */
	public static function wideNetworksAfterAUrl(): array
	{
		$rows = [
			'later value of a parameter'    => ['http://name.example/x?y=2;ip=8.8.8.1/1', ['8.8.8.1']],
			'list of values'                => ['http://name.example/?ids=1,2,3,8.8.8.8/1', ['8.8.8.8']],
			'widest'                        => ['http://name.example/?ids=1,8.8.8.8/0', ['8.8.8.8']],
			'first length that is cut'      => ['http://name.example/list,8.0.0.0/7', ['8.0.0.0']],
			'first length that stays'       => ['http://name.example/list,8.0.0.0/8', ['8.0.0.0/8']],
			'beside a usual network'        => ['http://name.example/list,8.8.8.0/24,9.9.9.9/2', ['8.8.8.0/24', '9.9.9.9']],
			'URL in a later column'         => ['c2,http://name.example/list,8.8.8.8/1', ['8.8.8.8']],
			'URL with an address host'      => ['http://9.9.9.9/list,8.8.8.8/1', ['9.9.9.9', '8.8.8.8']],
			'URL with a decoded host'       => ['http://0x08080404/list,8.8.8.8/1', ['8.8.4.4', '8.8.8.8']],
			'after the second URL'          => ['http://a.example/ http://b.example/,8.8.8.8/1', ['8.8.8.8']],
			'before a blank and a network'  => ['http://name.example/,8.8.8.8/1 9.0.0.0/7', ['8.8.8.8', '9.0.0.0/7']],
			// Every other wide network keeps its prefix length.
			'no URL'                        => ['8.0.0.0/7', ['8.0.0.0/7']],
			'no URL, in a column'           => ['name,8.0.0.0/7', ['8.0.0.0/7']],
			'before the URL'                => ['8.0.0.0/7,http://name.example/list', ['8.0.0.0/7']],
			'before and after the URL'      => ['8.0.0.0/7,http://name.example/list,8.0.0.0/7', ['8.0.0.0/7']],
			'after a URL and a blank'       => ['http://name.example/list 8.0.0.0/7', ['8.0.0.0/7']],
			'after a URL and a tab'         => ["http://name.example/list\t8.0.0.0/7", ['8.0.0.0/7']],
			'text of a link'                => ['<a href="http://name.example/">8.0.0.0/7</a>', ['8.0.0.0/7']],
		];
		foreach ([',', ';', '|', '"', "'"] as $byte) {
			$rows["URL, {$byte}, network"] = ["http://name.example/list{$byte}8.8.8.8/1", ['8.8.8.8']];
		}
		return $rows;
	}

	/** @param list<string> $entries */
	#[DataProvider('wideNetworksAfterAUrl')]
	public function testAWideNetworkRightAfterAUrlLoadsAsItsAddress(string $line, array $entries): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			$result = pfb_ip_parse_line($line, self::config('_v4', $pftype));
			$this->assertSame([$entries, 0], [$result['entries'], $result['parse_fail_delta']], "{$pftype}: {$line}");
		}
	}

	/**
	 * A range of more than 2^24 addresses right after a URL loads as its first address. One of 2^24 addresses, and every
	 * range that is not in that place, stays whole (issue #6258).
	 *
	 * @return array<string, array{string, list<string>|null}>
	 */
	public static function rangesAfterAUrl(): array
	{
		return [
			'more than 2^24'       => ['http://name.example/?a=1,8.0.0.0-200.0.0.0', ['8.0.0.0']],
			'one past a /8'        => ['http://name.example/list,10.0.0.0-11.0.0.0', ['10.0.0.0']],
			'in the tail, another range after a blank' => ['http://name.example/list,8.0.0.0-200.0.0.0 9.0.0.0-9.0.0.1', ['8.0.0.0']],
			'exactly 2^24 stays'   => ['http://name.example/list,10.0.0.0-10.255.255.255', ['10.0.0.0/8']],
			'no URL stays whole'   => ['8.0.0.0-200.0.0.0', NULL],
			'before the URL'       => ['8.0.0.0-200.0.0.0,http://name.example/list', NULL],
			'after a blank'        => ['http://name.example/list 8.0.0.0-200.0.0.0', NULL],
			'before the URL, padded' => ['008.0.0.0-200.0.0.0,http://name.example/list', NULL],
			'two ranges before a URL' => ['8.0.0.0-200.0.0.0,9.0.0.0-9.0.0.1,http://name.example/list', NULL],
			'after a blank, beside another range' => ['http://name.example/list 8.0.0.0-200.0.0.0,9.0.0.0-9.0.0.1', NULL],
			'end before the start' => ['http://name.example/list,200.0.0.0-8.0.0.0', ['200.0.0.0']],
			'behind a name of its own' => ['c2,http://name.example/?a=1,x:8.0.0.0-200.0.0.0', ['8.0.0.0']],
		];
	}

	/** @param list<string>|null $entries null: the same networks as the range with no URL */
	#[DataProvider('rangesAfterAUrl')]
	public function testAWideRangeRightAfterAUrlLoadsAsItsFirstAddress(string $line, ?array $entries): void
	{
		$whole = pfb_ip_parse_line('8.0.0.0-200.0.0.0', self::config('_v4', 'auto'))['entries'];
		$this->assertGreaterThan(1, count($whole));
		foreach (['auto', 'regex'] as $pftype) {
			$result = pfb_ip_parse_line($line, self::config('_v4', $pftype));
			$this->assertSame([$entries ?? $whole, 0], [$result['entries'], $result['parse_fail_delta']], "{$pftype}: {$line}");
		}
	}

	/** @return array<string, array{string, list<string>}> */
	public static function wideIpv6NetworksAfterAUrl(): array
	{
		return [
			'wider than /16'           => ['http://name.example/?a=1,2000::/3', ['2000::']],
			'/7'                       => ['http://name.example/list,2001:4860::/7', ['2001:4860::']],
			'first length that is cut' => ['http://name.example/list,2000::/15', ['2000::']],
			'first length that stays'  => ['http://name.example/list,2000::/16', ['2000::/16']],
			'no URL'                   => ['2000::/3', ['2000::/3']],
			'before the URL'           => ['2000::/3,http://name.example/list', ['2000::/3']],
			'after a blank'            => ['http://name.example/list 2000::/3', ['2000::/3']],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('wideIpv6NetworksAfterAUrl')]
	public function testAWideIpv6NetworkRightAfterAUrlLoadsAsItsAddress(string $line, array $entries): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			$result = pfb_ip_parse_line($line, self::config('_v6', $pftype));
			$this->assertSame([$entries, 0], [$result['entries'], $result['parse_fail_delta']], "{$pftype}: {$line}");
		}
	}

	/** @return array{vtype:string,pftype:string,custom:bool,cidr_floor_v4:string,cidr_floor_v6:string,suppression:string,range:string,ipv4:string,range6:string,ipv6:string} */
	private static function config(string $vtype, string $pftype): array
	{
		return pfb_ip_regex_config() + [
			'vtype'         => $vtype,
			'pftype'        => $pftype,
			'custom'        => FALSE,
			'cidr_floor_v4' => 'Disabled',
			'cidr_floor_v6' => 'Disabled',
			'suppression'   => 'off',
		];
	}
}
