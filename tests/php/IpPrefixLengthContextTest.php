<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * IP feeds: '/number' after an address is a prefix length only where a network can stand (issue #5401).
 *
 * In 'http://8.8.8.1/1?x' the '/1' starts the path of a URL, so the address of the row loads as one host. A network
 * in any column, quote, tag or bracket of a row keeps its prefix length.
 */
#[CoversFunction('pfb_ip_regex_config')]
#[CoversFunction('pfb_ip_parse_line')]
final class IpPrefixLengthContextTest extends TestCase
{
	/** @return array<string, array{string, string, list<string>}> vtype, line, entries */
	public static function rows(): array
	{
		return [
			// The host of a URL is one address, whatever its path starts with.
			'url, numeric path'             => ['_v4', 'http://8.8.8.1/24', ['8.8.8.1']],
			'url, number then query'        => ['_v4', 'http://8.8.8.1/1?x', ['8.8.8.1']],
			'url, number then fragment'     => ['_v4', 'http://8.8.8.1/1#x', ['8.8.8.1']],
			'url with user name'            => ['_v4', 'ftp://user@8.8.8.1/8', ['8.8.8.1']],
			'url in a column'               => ['_v4', 'c2,http://8.8.8.1/8,2026', ['8.8.8.1']],
			'url in quotes'                 => ['_v4', '{"url":"http://8.8.8.1/8"}', ['8.8.8.1']],
			'url beside a network'          => ['_v4', 'http://8.8.8.1/24 8.8.4.0/24', ['8.8.8.1', '8.8.4.0/24']],
			// Without a scheme, a character that continues a path shows the number is not a prefix length.
			'path, percent escape'          => ['_v4', '8.8.8.1/1%20x', ['8.8.8.1']],
			'path, query'                   => ['_v4', '8.8.8.1/1?x=2', ['8.8.8.1']],
			'path, hyphen'                  => ['_v4', '8.8.8.1/1-login/x', ['8.8.8.1']],
			'path, tilde'                   => ['_v4', '8.8.8.1/1~x', ['8.8.8.1']],
			'path, plus'                    => ['_v4', '8.8.8.1/1+x', ['8.8.8.1']],
			'path, equals'                  => ['_v4', '8.8.8.1/1=x', ['8.8.8.1']],
			'path, at sign'                 => ['_v4', '8.8.8.1/1@x', ['8.8.8.1']],
			'path, dollar sign'             => ['_v4', '8.8.8.1/1$x', ['8.8.8.1']],
			'path, asterisk'                => ['_v4', '8.8.8.1/1*x', ['8.8.8.1']],
			'path, exclamation mark'        => ['_v4', '8.8.8.1/1!x', ['8.8.8.1']],
			'IPv6 path, query'              => ['_v6', '2a00:1450::5/1?x', ['2a00:1450::5']],
			'IPv6 path, percent escape'     => ['_v6', '2a00:1450::5/1%20x', ['2a00:1450::5']],
			'query value'                   => ['_v4', 'http://name.example/x?ip=8.8.8.1/1&y=2', ['8.8.8.1']],
			'query value, HTML text'        => ['_v4', '<a href="/x?ip=8.8.8.1/1&amp;y=2">x</a>', ['8.8.8.1']],
			'query value, decimal entity'   => ['_v4', '<a href="/x?ip=8.8.8.1/1&#38;y=2">x</a>', ['8.8.8.1']],
			'query value, hex entity'       => ['_v4', '<a href="/x?ip=8.8.8.1/1&#x26;y=2">x</a>', ['8.8.8.1']],
			'query value, then a flag'      => ['_v4', 'http://name.example/x?ip=8.8.8.1/1&debug', ['8.8.8.1']],
			'query value, then an index'    => ['_v4', 'http://name.example/x?ip=8.8.8.1/1&y[0]=1', ['8.8.8.1']],
			'query value, entity name'      => ['_v4', 'http://name.example/x?ip=8.8.8.1/1&lt=5', ['8.8.8.1']],
			'query value, dotted name'      => ['_v4', 'http://name.example/x?ip=8.8.8.1/1&lt.x=5', ['8.8.8.1']],
			'query value, indexed name'     => ['_v4', 'http://name.example/x?ip=8.8.8.1/1&gt[0]=5', ['8.8.8.1']],
			'query value, twice escaped'    => ['_v4', '<a href="/x?ip=8.8.8.1/1&amp;amp;y=2">x</a>', ['8.8.8.1']],
			// In the query or fragment of a URL, '#' or ';' after the number does not make it a prefix length (issue #5504).
			'query value, then a fragment'   => ['_v4', 'http://name.example/x?ip=8.8.8.1/1#top', ['8.8.8.1']],
			'query value, then a semicolon'  => ['_v4', 'http://name.example/x?ip=8.8.8.1/1;y=2', ['8.8.8.1']],
			'fragment value'                => ['_v4', 'http://name.example/x#ip=8.8.8.1/1', ['8.8.8.1']],
			'query value, then a network'   => ['_v4', 'http://name.example/x?ip=8.8.8.1/1 8.8.4.0/24', ['8.8.8.1', '8.8.4.0/24']],
			// A column or a remark ends the query.
			'query, then a column'          => ['_v4', 'http://name.example/x?id=1,8.8.8.0/24', ['8.8.8.0/24']],
			'url, query, then a column'     => ['_v4', 'http://8.8.8.0/24?x=1,1.2.3.0/24', ['8.8.8.0', '1.2.3.0/24']],
			'query, semicolon, column'      => ['_v4', 'http://name.example/x?ip=8.8.8.1/1;y=2,8.8.4.0/24', ['8.8.8.1', '8.8.4.0/24']],
			'query, semicolon then a network' => ['_v4', 'http://name.example/x?id=1;8.8.8.0/24', ['8.8.8.0/24']],
			'path column, then a fragment'  => ['_v4', 'http://name.example/path,note#8.8.8.0/24', ['8.8.8.0/24']],
			'query, then a pipe column'     => ['_v4', 'http://name.example/x?id=1|8.8.8.0/24', ['8.8.8.0/24']],
			'query, remark in parentheses'  => ['_v4', 'http://a.example/x?y=1(8.8.8.0/24)', ['8.8.8.0/24']],
			// A URL later in the row is read the same way.
			'link, query then a fragment'   => ['_v4', '<a href="http://name.example/x?ip=8.8.8.1/1#top">x</a>', ['8.8.8.1']],
			'cell, query then a semicolon'  => ['_v4', '<td>http://name.example/x?ip=8.8.8.1/1;y=2</td>', ['8.8.8.1']],
			// A client reads the host of 'http:' without the '//' too (issue #5504).
			'url without slashes'           => ['_v4', 'http:8.8.8.1/1', ['8.8.8.1']],
			'url, slash then backslash'     => ['_v4', 'http:/\\8.8.8.1/1', ['8.8.8.1']],
			'url with backslashes'          => ['_v4', 'https:\\\\8.8.8.1/24', ['8.8.8.1']],
			'url, slashes then backslash'   => ['_v4', 'http://\\8.8.8.1/1', ['8.8.8.1']],
			// Without '/' after the colon, only a plain address and a port are read as a host: 'proto:value' rows stay text.
			'url without slashes, hex host' => ['_v4', 'http:0x08080801/1', []],
			'url without slashes, network'  => ['_v4', 'http:8.8.8.1/24 8.8.4.0/24', ['8.8.8.1', '8.8.4.0/24']],
			'IPv6 query value, then a flag' => ['_v6', 'http://name.example/x?ip=2a00:1450::5/1&debug', ['2a00:1450::5']],
			'IPv6 query value, HTML text'   => ['_v6', '<a href="/x?ip=2a00:1450::5/1&amp;y=2">x</a>', ['2a00:1450::5']],
			'IPv6 url without brackets'     => ['_v6', 'http://2a00:1450::5/1', ['2a00:1450::5']],
			'IPv6 url with a user name'     => ['_v6', 'http://user@2a00:1450::5/8', ['2a00:1450::5']],
			'IPv6 url beside a network'     => ['_v6', 'http://2a00:1450::5/1 2a00:1451::/32', ['2a00:1450::5', '2a00:1451::/32']],

			// A network keeps its prefix length wherever feeds write one.
			'alone'                         => ['_v4', '8.8.8.0/24', ['8.8.8.0/24']],
			'in text'                       => ['_v4', 'net 8.8.8.0/24 seen', ['8.8.8.0/24']],
			'beside a comma'                => ['_v4', 'a,8.8.8.0/24,b', ['8.8.8.0/24']],
			'beside a semicolon'            => ['_v4', 'a;8.8.8.0/24;b', ['8.8.8.0/24']],
			'beside a pipe'                 => ['_v4', 'a|8.8.8.0/24|b', ['8.8.8.0/24']],
			'JSON value'                    => ['_v4', '{"cidr":"8.8.8.0/24","rir":"arin"}', ['8.8.8.0/24']],
			'single quotes'                 => ['_v4', "add('8.8.8.0/24')", ['8.8.8.0/24']],
			'HTML cell'                     => ['_v4', '<td>8.8.8.0/24</td>', ['8.8.8.0/24']],
			'HTML cell with an entity'      => ['_v4', '<td>8.8.8.0/24&nbsp;</td>', ['8.8.8.0/24']],
			'HTML cell, numeric entity'     => ['_v4', '<td>8.8.8.0/24&#160;</td>', ['8.8.8.0/24']],
			'HTML cell, open entity'        => ['_v4', '<td>8.8.8.0/24&nbsp</td>', ['8.8.8.0/24']],
			'escaped HTML cell'             => ['_v4', '&lt;td&gt;8.8.8.0/24&lt;/td&gt;', ['8.8.8.0/24']],
			'escaped quotes'                => ['_v4', '&quot;8.8.8.0/24&quot;', ['8.8.8.0/24']],
			'escaped quotes, numeric'       => ['_v4', 'x &#039;8.8.8.0/24&#039;', ['8.8.8.0/24']],
			'escaped blank, hex'            => ['_v4', 'x 8.8.8.0/24&#xA0;y', ['8.8.8.0/24']],
			'open entity at the end'        => ['_v4', 'x 8.8.8.0/24&nbsp', ['8.8.8.0/24']],
			'remark in parentheses'         => ['_v4', '8.8.8.0/24(Google)', ['8.8.8.0/24']],
			'rule address list'             => ['_v4', 'alert ip [8.8.8.0/24,8.8.4.0/24] any', ['8.8.8.0/24', '8.8.4.0/24']],
			'parentheses'                   => ['_v4', 'Google (8.8.8.0/24)', ['8.8.8.0/24']],
			'key=value'                     => ['_v4', 'net=8.8.8.0/24', ['8.8.8.0/24']],
			'colon after'                   => ['_v4', '8.8.8.0/24: Google', ['8.8.8.0/24']],
			'comment after'                 => ['_v4', '8.8.8.0/24#Google', ['8.8.8.0/24']],
			'IPv6 JSON value'               => ['_v6', '{"cidr":"2a00:1450::/32"}', ['2a00:1450::/32']],
			'IPv6 comment after'            => ['_v6', '2a00:1450::/32#Google', ['2a00:1450::/32']],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('rows')]
	public function testPrefixLengthIsReadOnlyFromANetwork(string $vtype, string $line, array $entries): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			foreach (['off', 'on'] as $suppression) {
				$result = pfb_ip_parse_line($line, pfb_ip_regex_config() + [
					'vtype'         => $vtype,
					'pftype'        => $pftype,
					'custom'        => FALSE,
					'cidr_floor_v4' => 'Disabled',
					'cidr_floor_v6' => 'Disabled',
					'suppression'   => $suppression,
				]);
				$this->assertSame([$entries, 0], [$result['entries'], $result['parse_fail_delta']],
					"{$vtype} {$pftype}, Suppression {$suppression}: {$line}");
			}
		}
	}
}
