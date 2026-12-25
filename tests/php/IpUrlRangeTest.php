<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * IPv4 lists: a range in the path, the query or the fragment of a URL is part of the URL. It loads nothing and counts one
 * parse failure (issue #5997). A URL is read as in IpUrlPrefixTest; its user name, password, host and port are in
 * IpUrlAuthorityRangeTest.
 *
 * A range that also stands outside every URL of the row loads, and so does one after a ':' that ends the row or stands
 * before a blank, a '#' or a column separator, as in a PeerGuardian row whose name is a URL.
 */
#[CoversFunction('pfb_ip_parse_line')]
#[CoversFunction('pfb_ip_range_in_url')]
final class IpUrlRangeTest extends TestCase
{
	private const RANGE = ['192.0.2.0/24'];

	private const R = '192.0.2.0-192.0.2.255';

	/** @return array<string, array{string, list<string>, int}> line, entries, parse failures */
	public static function rows(): array
	{
		$r = self::R;
		$wide = '64.0.0.0-127.255.255.255';
		$rows = [
			// Inside a URL.
			'query, a wide range'            => ["http://name.example/?r={$wide}", [], 1],
			'path'                           => ["http://name.example/x/{$r}", [], 1],
			'path, then more'                => ["http://name.example/x/{$r}/y", [], 1],
			'path, blanks round the hyphen'  => ['http://name.example/x/192.0.2.0 - 192.0.2.255', [], 1],
			'path, zero-padded'              => ['http://name.example/x/192.000.002.000-192.000.002.255', [], 1],
			'path, in brackets'              => ["http://name.example/[{$r}]", [], 1],
			'path, after an at sign'         => ["http://name.example/@{$r}", [], 1],
			'path, after a colon, then text' => ["http://name.example/x:{$r}/y", [], 1],
			'path, a URL in it'              => ["http://name.example/http://{$r}/", [], 1],
			'path of another scheme'         => ["x,svn+ssh://name.example/{$r}", [], 1],
			'path, scheme in capitals'       => ["HTTP://name.example/{$r}", [], 1],
			'path, no slashes'               => ["http:name.example/{$r}", [], 1],
			'path, no slashes, https'        => ["c2,https:name.example/{$r}", [], 1],
			'path, host not in ASCII'        => ["http://caf\u{E9}.example/{$r}", [], 1],
			'query, escaped host'            => ["http://caf%C3%A9.example/x?r={$r}", [], 1],
			'path, blanks before the URL'    => ["  \thttp://name.example/{$r}", [], 1],
			'path, URL after a name'         => ["Org:http://name.example/{$r}", [], 1],
			'path, URL after text'           => ["Org http://name.example/{$r}", [], 1],
			'query, in parentheses'          => ["http://name.example/?r=({$r})", [], 1],
			'query, then a parameter'        => ["http://name.example/?r={$r}&x=1", [], 1],
			'query, long'                    => ['http://name.example/?a=' . str_repeat('a', 10000) . "&r={$r}", [], 1],
			'query, second URL of the row'   => ["http://a.example/ http://b.example/?r={$r}", [], 1],
			'query, escaped ampersand'       => ["<a href=\"http://name.example/?a=1&amp;r={$r}\">x</a>", [], 1],
			'query, ampersand as a number'   => ["<a href=\"http://name.example/?a=1&#38;r={$r}\">x</a>", [], 1],
			'query, ampersand, padded'       => ["<a href=\"http://name.example/?a=1&#038;r={$r}\">x</a>", [], 1],
			'query, ampersand in hex'        => ["<a href=\"http://name.example/?a=1&#x26;r={$r}\">x</a>", [], 1],
			'fragment, named'                => ["http://name.example/x#r={$r}", [], 1],
			'password, a long user name'     => ['c2,http://' . str_repeat('a', 5000) . ":{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			'host, no slashes, a user name'  => ["c2,http:u:{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			'host, no slashes, a name'       => ["http:{$r}-x.example/", [], 1],
			'then a network in a column'     => ["http://name.example/?r={$r},8.8.8.0/24", ['8.8.8.0/24'], 1],
			'then a network, after a blank'  => ["c2,http://name.example/?r={$r} 8.8.8.0/24", ['8.8.8.0/24'], 1],
			'then an address in the query'   => ["http://name.example/?r={$r}&ip=198.51.100.1", ['198.51.100.1'], 1],
			'link, another address as text'  => ["<a href=\"http://name.example/{$r}\">198.51.100.1</a>", ['198.51.100.1'], 1],

			'then a range with the same start' => ["http://name.example/?r={$wide},64.0.0.0-64.0.0.1", [], 1],
			'password, after a decoded host' => ["http://1.1 , http://u:{$wide}/192.0.2.0-192.0.2.255", ['1.0.0.1'], 1],
			'query, after a decoded host'    => ["http://0x08080404 http://name.example/?r={$wide}/192.0.2.0-192.0.2.255", ['8.8.4.4'], 1],
			'password, after an escaped and a decoded host' => ["http://u@0x08080404,a@b%20c , http://u:{$wide}/192.0.2.0-192.0.2.255", ['8.8.4.4'], 1],
			'password, a NUL at the row end' => ["http://u:{$r}\0", [], 1],

			// Outside a URL, or a range that a URL does not hold alone: as before.
			'link, the range as text too'    => ["<a href=\"http://name.example/{$r}\">{$r}</a>", self::RANGE, 0],
			'link, the range padded as text' => ["<a href=\"http://name.example/{$r}\">192.000.002.000 - 192.000.002.255</a>", self::RANGE, 0],
			'the range in a column too'      => ["http://name.example/?r={$r},x,{$r}", self::RANGE, 0],
			'range, then a URL that has it'  => ["{$r},http://name.example/?r={$r}", self::RANGE, 0],
			'range, then a URL'              => ["{$r} http://name.example/x", self::RANGE, 0],
			'link text only'                 => ["<a href=\"http://name.example/x\">{$r}</a>", self::RANGE, 0],
			'URL, then a range in a column'  => ["http://name.example/x?y=1,{$r}", self::RANGE, 0],
			'URL ending in amp, a semicolon' => ["http://name.example/camp;{$r}", self::RANGE, 0],
			'no scheme'                      => ["name.example/x?r={$r}", self::RANGE, 0],
			'a longer word than http'        => ["xhttp:{$r}", self::RANGE, 0],
			'whole host, no slashes'         => ["http:{$r}/x", self::RANGE, 0],
			'whole host, three slashes'      => ["http:///{$r}/x", self::RANGE, 0],
			'whole host, backslashes'        => ["http:\\\\{$r}/x", self::RANGE, 0],
			'whole host, blanks before it'   => ["  http://{$r}/", self::RANGE, 0],
			'whole host, a user name'        => ["http:u@{$r}:80/x", self::RANGE, 0],
			'an address before the URL'      => ["198.51.100.1,http://name.example/?r={$r}", ['198.51.100.1'], 0],
			'PeerGuardian, a path in the name' => ["http://name.example/list:{$r}", self::RANGE, 0],
			'PeerGuardian, text and a path'  => ["Org http://name.example/list:{$r}", self::RANGE, 0],
			'PeerGuardian, a query, a blank' => ["Org http://name.example/?a=1:{$r} note", self::RANGE, 0],
		];
		foreach ([',', ';', "\t", '|', '"', "'", '#'] as $byte) {
			$rows['path, a colon, the range, ' . json_encode($byte)] = ["Org http://name.example/list:{$r}{$byte}note", self::RANGE, 0];
		}
		return $rows;
	}

	/** @param list<string> $entries */
	#[DataProvider('rows')]
	public function testRangeInUrl(string $line, array $entries, int $failures): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			$result = pfb_ip_parse_line($line, self::config($pftype));
			$this->assertSame(
				[$entries, $failures, $failures > 0],
				[$result['entries'], $result['parse_fail_delta'], $result['detailed_parse_fail']],
				"{$pftype}: {$line}"
			);
		}
	}

	/** A feed row holds up to 1 MiB: whatever fills its URL, the range in it loads nothing and the network beside it does. */
	#[DataProvider('fillers')]
	public function testRangeInAUrlAsLongAsARowMayBe(string $filler): void
	{
		$line = 'http://name.example/?' . str_repeat($filler, intdiv(1048000, strlen($filler))) . 'r=' . self::R . ',8.8.8.0/24';
		$result = pfb_ip_parse_line($line, self::config('regex'));
		$this->assertSame([['8.8.8.0/24'], 1], [$result['entries'], $result['parse_fail_delta']]);
	}

	/** @return array<string, array{string}> */
	public static function fillers(): array
	{
		return ['text' => ['a'], 'ampersands' => ['&'], 'parameters' => ['a&'], 'escaped ampersands' => ['&amp;'], 'schemes' => ['http:'],
		    'slashes' => ['/'], 'colons' => [':'], 'URLs with columns' => ['x http://y/']];
	}

	/** Many URLs that end in one blank before the range: the search passes each of them once. */
	public function testManySchemesInTheUrlBeforeTheRange(): void
	{
		$line = str_repeat('http://', 149000) . ' http://name.example/?r=' . self::R . ',8.8.8.0/24';
		$result = pfb_ip_parse_line($line, self::config('regex'));
		$this->assertSame([['8.8.8.0/24'], 1], [$result['entries'], $result['parse_fail_delta']]);
	}

	/** A Custom List of resolved addresses says 'suppressed' for a private range, in a URL too, so an emptied list is replaced. */
	public function testAPrivateRangeInAUrlOfAResolvedListIsMarkedSuppressed(): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			$result = pfb_ip_parse_line('http://name.example/?r=10.0.0.0-10.0.0.255', ['suppression' => 'on', 'resolved' => TRUE] + self::config($pftype));
			$this->assertSame([[], 0, TRUE], [$result['entries'], $result['parse_fail_delta'], $result['suppressed']], $pftype);
		}
	}

	public function testASearchForTheUrlThatFailsLoadsNoRange(): void
	{
		$before = 'http://name.example/?' . str_repeat('&amp;', 20000) . 'r=';
		$line = $before . self::R;
		$limit = ini_set('pcre.backtrack_limit', '3000');
		$jit = ini_set('pcre.jit', '0');
		try {
			$this->assertTrue(pfb_ip_range_in_url($line, strlen($before), strlen(self::R), explode('-', self::R), pfb_ip_regex_config()));
		} finally {
			ini_set('pcre.backtrack_limit', (string) $limit);
			ini_set('pcre.jit', (string) $jit);
		}
	}

	/** @return array{vtype:string,pftype:string,custom:bool,cidr_floor_v4:string,cidr_floor_v6:string,suppression:string,range:string,ipv4:string,range6:string,ipv6:string} */
	private static function config(string $pftype): array
	{
		return pfb_ip_regex_config() + [
			'vtype'         => '_v4',
			'pftype'        => $pftype,
			'custom'        => FALSE,
			'cidr_floor_v4' => 'Disabled',
			'cidr_floor_v6' => 'Disabled',
			'suppression'   => 'off',
		];
	}
}
