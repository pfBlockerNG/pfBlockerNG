<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * IPv4 lists: a range inside the authority of a URL loads only when it is the whole host.
 *
 * A range in the user name or password, at the start of a name host, or in a port that runs on into a path, a query,
 * an '@' or more host text loads nothing, and the row counts one parse failure. Everything else on the row loads as
 * before. A whole host, in brackets or not, loads; so does a range after a ':' that ends the row or stands before a
 * blank, a '#' or a column separator, as in a PeerGuardian row whose name is a URL. For the path, the query and the fragment
 * see IpUrlRangeTest. The ranges are documentation ranges.
 */
#[CoversFunction('pfb_ip_parse_line')]
#[CoversFunction('pfb_ip_range_in_url')]
final class IpUrlAuthorityRangeTest extends TestCase
{
	private const RANGE = ['192.0.2.0/24'];

	private const R = '192.0.2.0-192.0.2.255';

	/** @return array<string, array{string, list<string>, int, 3?: list<string>}> line, entries, parse failures, Regex entries when they differ */
	public static function rows(): array
	{
		$r = self::R;
		$both = ['192.0.2.0/24', '198.51.100.1'];
		$rows = [
			// A range in the user name or password.
			'password, after a column'       => ["c2,http://u:{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			'password, in a link'            => ["<a href=\"http://u:{$r}@name.example/\">x</a>", [], 1],
			'password, row start'            => ["http://u:{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			'user name'                      => ["http://{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			'password, after text'           => ["x http://u:{$r}@198.51.100.1", ['198.51.100.1'], 1],
			'password, empty host'           => ["c2,http://u:{$r}@/", [], 1],
			'password, zero-padded range'    => ['c2,http://u:192.000.002.000-192.000.002.255@198.51.100.1/', ['198.51.100.1'], 1],
			'password, long user name'       => ['c2,http://' . str_repeat('a', 100) . ":{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			'scheme with a digit'            => ["x,h2://u:{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			'scheme with a plus'             => ["x,a+://u:{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			'scheme with a dot'              => ["x,a.://u:{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			'scheme with a hyphen'           => ["x,a-://u:{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			'scheme in capitals'             => ["x,HTTP://u:{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			// A range at the start of a name host, or inside one.
			'name host'                      => ["http://{$r}-x.example/", [], 1],
			'name host after a bracket'      => ["http://u]@{$r}-x.example/", [], 1],
			'name host, after a hyphen'      => ["http://x.example-{$r}", [], 1],
			'name host, after an ampersand'  => ["c2,http://name.example&{$r}", [], 1],
			// A range in a port that runs on into more of the URL.
			'port, then a path'              => ["http://name.example:{$r}/", [], 1],
			'port, then a longer path'       => ["http://name.example:{$r}/x", [], 1],
			'port, then a path, named row'   => ["Org http://x.example:{$r}/p", [], 1],
			'port, then a backslash'         => ["Org http://x.example:{$r}\\p", [], 1],
			'port, then a query'             => ["Org http://x.example:{$r}?q", [], 1],
			'port, then an at sign'          => ["Org http://x.example:{$r}@h", [], 1],
			'port, then host text'           => ["Org http://x.example:{$r}-x.example", [], 1],

			// Rows that load as before.
			'whole host'                     => ["http://{$r}/", self::RANGE, 0],
			'whole host, row end'            => ["http://{$r}", self::RANGE, 0],
			'whole host, port'               => ["http://{$r}:80/x", self::RANGE, 0],
			'whole host, port at row end'    => ["http://{$r}:80", self::RANGE, 0],
			'whole host in brackets'         => ["http://[{$r}]/", self::RANGE, 0],
			'whole host in brackets, port'   => ["http://[{$r}]:80/", self::RANGE, 0],
			'whole host after a user name'   => ["http://u@{$r}/", self::RANGE, 0],
			'brackets after a user name'     => ["http://u@[{$r}]/", self::RANGE, 0],
			'whole host after a column'      => ["c2,http://{$r}/x", self::RANGE, 0],
			'whole host, then a column'      => ["c2,http://u@{$r},198.51.100.1", $both, 0],
			'scheme after a digit'           => ["1a://u:{$r}@198.51.100.1/", $both, 0],
			'no scheme'                      => ["x,://u:{$r}@198.51.100.1/", $both, 0],
			'one slash'                      => ["x:/,{$r}-y", self::RANGE, 0],
			'one slash, then text'           => ["x:a/{$r}-y", self::RANGE, 0],
			'two slashes, no colon'          => ["xa//{$r}-y", self::RANGE, 0],
			'PeerGuardian, URL name'         => ["http://name.example:{$r}", self::RANGE, 0],
			'PeerGuardian, text and URL'     => ["Some name http://name.example:{$r}", self::RANGE, 0],
			'PeerGuardian, blank and CR'     => ["Some name http://name.example:{$r} \r", self::RANGE, 0],
			'PeerGuardian, blanks to the end' => ["http://name.example:{$r} \t\r\n", self::RANGE, 0],
			'PeerGuardian, blanks round it'  => ['Some name http://name.example:192.0.2.0 - 192.0.2.255', self::RANGE, 0],
			'PeerGuardian, plain name'       => ["JKS Media, LLC:{$r}", self::RANGE, 0],
			'after a colon, then a note'     => ["Org http://x.example:{$r} note", self::RANGE, 0],
			'after a colon, then text'       => ["c2,http://u:{$r} more", self::RANGE, 0],
			'after a colon, a short range'   => ['c2,http://u:192.0.2.1-192.0.2.6 more', ['192.0.2.1', '192.0.2.2/31', '192.0.2.4/31', '192.0.2.6'], 0],
			'after a colon, then an address' => ["c2,http://u:{$r} 198.51.100.1", self::RANGE, 0, $both],
			'after a colon, then a comment'  => ["Org http://x.example:{$r} #note", self::RANGE, 0],
			'after a colon, then a hash'     => ["Org http://x.example:{$r}#n", self::RANGE, 0],
			'path'                           => ["http://name.example/{$r}", [], 1],
			'query'                          => ["http://name.example/x?r={$r}", [], 1],
			'fragment'                       => ["http://name.example#{$r}", [], 1],
			'plain range'                    => [$r, self::RANGE, 0],
			'address before the range'       => ["http://198.51.100.1@{$r}-x.example/", ['198.51.100.1'], 0],
			'address in brackets before it'  => ["http://[198.51.100.1]@{$r}-x.example/", ['198.51.100.1'], 0],
			'range and a dotted name'        => ["http://{$r}.x.example/", ['192.0.2.0'], 0],
			'URL, then a network'            => ['https://www.example.org/x,8.8.8.0/24', ['8.8.8.0/24'], 0],
			'network, blank, URL'            => ['8.8.8.0/24 https://www.example.org/x', ['8.8.8.0/24'], 0],
			'address host, no-break space'   => ["http://93.184.216.34\u{A0}x", [], 0],
			'address host, escaped blank'    => ['http://93.184.216.34%20x', [], 0],
			'address host, curly quote'      => ["http://93.184.216.34\u{201D}", [], 0],
			'zero-padded host with 8'        => ['http://08.08.08.08/', [], 1],
			'zero-padded host with 9'        => ['http://09.09.09.09/', [], 1],
			'address host, plus and a label' => ['c2,http://93.184.216.34+x.1/', ['93.184.216.34'], 0],
		];
		// A byte that ends the authority but not the URL (issue #5997), then the bytes that end the URL.
		foreach (['\\', '?', '(', ')'] as $byte) {
			$rows['name host, then ' . json_encode($byte)] = ["c2,http://name.example{$byte}{$r}", [], 1];
		}
		foreach ([' ', "\t", "\n", "\r", "\v", "\f", ';', '|', '"', "'", '<', '>'] as $byte) {
			$rows['name host, then ' . json_encode($byte)] = ["c2,http://name.example{$byte}{$r}", self::RANGE, 0];
		}
		// A whole host followed by a byte that no host name holds.
		foreach ([']x/', '&x', '*x', '`x', '}x', '=x'] as $tail) {
			$rows["whole host, then {$tail}"] = ["http://{$r}{$tail}", self::RANGE, 0];
		}
		$rows['whole host after a user name, then ]'] = ["c2,http://u@{$r}]", self::RANGE, 0];
		// A range after a ':' that stands before a column separator.
		foreach ([',', ';', "\t", '|', '"', "'"] as $byte) {
			$rows['after a colon, then ' . json_encode($byte)] = ["Org http://x.example:{$r}{$byte}note", self::RANGE, 0];
		}
		return $rows;
	}

	/**
	 * @param list<string> $entries
	 * @param list<string>|null $regex
	 */
	#[DataProvider('rows')]
	public function testRangeInUrlAuthority(string $line, array $entries, int $failures, ?array $regex = NULL): void
	{
		foreach (['auto' => $entries, 'regex' => $regex ?? $entries] as $pftype => $want) {
			$result = pfb_ip_parse_line($line, self::config($pftype, 'off', FALSE));
			$this->assertSame(
				[$want, $failures, $failures > 0],
				[$result['entries'], $result['parse_fail_delta'], $result['detailed_parse_fail']],
				"{$pftype}: {$line}"
			);
		}
	}

	/** @return array<string, array{string, bool, array{auto: array{list<string>, int}, regex: array{list<string>, int}}}> */
	public static function suppressedRows(): array
	{
		$kept = 'c2,http://u:10.0.0.0-10.0.0.255 more';
		$password = 'c2,http://u:10.0.0.0-10.0.0.255@8.8.4.4/';
		return [
			'kept range, suppressed'         => [$kept, FALSE, ['auto' => [[], 0], 'regex' => [[], 1]]],
			'password range, suppressed'     => [$password, FALSE, ['auto' => [['8.8.4.4'], 1], 'regex' => [['8.8.4.4'], 1]]],
			'password range, resolved list'  => [$password, TRUE, ['auto' => [['8.8.4.4'], 0], 'regex' => [['8.8.4.4'], 0]]],
		];
	}

	/** @param array{auto: array{list<string>, int}, regex: array{list<string>, int}} $want */
	#[DataProvider('suppressedRows')]
	public function testSuppressedRangeInUrlAuthority(string $line, bool $resolved, array $want): void
	{
		foreach ($want as $pftype => $expected) {
			$result = pfb_ip_parse_line($line, self::config($pftype, 'on', $resolved));
			$this->assertSame($expected, [$result['entries'], $result['parse_fail_delta']], "{$pftype}: {$line}");
		}
	}

	public function testAutoKeepsTheRangeAsTheLine(): void
	{
		$result = pfb_ip_parse_line('c2,http://u:' . self::R . ' more', self::config('auto', 'off', FALSE));
		$this->assertSame(self::R, $result['line']);
	}

	/** @return array<string, mixed> */
	private static function config(string $pftype, string $suppression, bool $resolved): array
	{
		return pfb_ip_regex_config() + [
			'vtype'         => '_v4',
			'pftype'        => $pftype,
			'custom'        => FALSE,
			'resolved'      => $resolved,
			'cidr_floor_v4' => 'Disabled',
			'cidr_floor_v6' => 'Disabled',
			'suppression'   => $suppression,
		];
	}
}
