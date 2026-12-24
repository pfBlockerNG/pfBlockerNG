<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * IPv4 lists: a range inside the authority of a URL loads only when it is the whole host.
 *
 * A range in the user name or password, in a port, or at the start of a name host loads nothing, and the row counts
 * one parse failure. Everything else on the row loads as before. A whole host, in brackets or not, and the range that
 * ends a PeerGuardian row whose name is a URL still load. The ranges are documentation ranges.
 */
#[CoversFunction('pfb_ip_parse_line')]
final class IpUrlAuthorityRangeTest extends TestCase
{
	private const RANGE = ['192.0.2.0/24'];

	/** @return array<string, array{string, list<string>, int, 3?: list<string>}> line, entries, parse failures, Regex entries when they differ */
	public static function rows(): array
	{
		$r = '192.0.2.0-192.0.2.255';
		return [
			// A range in the user name or password.
			'password, after a column'       => ["c2,http://u:{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			'password, in a link'            => ["<a href=\"http://u:{$r}@name.example/\">x</a>", [], 1],
			'password, row start'            => ["http://u:{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			'user name'                      => ["http://{$r}@198.51.100.1/", ['198.51.100.1'], 1],
			'password, after text'           => ["x http://u:{$r}@198.51.100.1", ['198.51.100.1'], 1],
			// A range at the start of a name host.
			'name host'                      => ["http://{$r}-x.example/", [], 1],
			'name host after a bracket'      => ["http://u]@{$r}-x.example/", [], 1],
			// A range in a port, when it does not end the row.
			'port, then a path'              => ["http://name.example:{$r}/", [], 1],
			'port, then a longer path'       => ["http://name.example:{$r}/x", [], 1],
			'port, then text'                => ["c2,http://u:{$r} more", [], 1],
			'port, then an address'          => ["c2,http://u:{$r} 198.51.100.1", [], 1, ['198.51.100.1']],

			// Rows that load as before.
			'whole host'                     => ["http://{$r}/", self::RANGE, 0],
			'whole host, row end'            => ["http://{$r}", self::RANGE, 0],
			'whole host, port'               => ["http://{$r}:80/x", self::RANGE, 0],
			'whole host in brackets'         => ["http://[{$r}]/", self::RANGE, 0],
			'whole host in brackets, port'   => ["http://[{$r}]:80/", self::RANGE, 0],
			'whole host after a user name'   => ["http://u@{$r}/", self::RANGE, 0],
			'whole host after a column'      => ["c2,http://{$r}/x", self::RANGE, 0],
			'whole host, then a column'      => ["c2,http://u@{$r},198.51.100.1", ['192.0.2.0/24', '198.51.100.1'], 0],
			'PeerGuardian, URL name'         => ["http://name.example:{$r}", self::RANGE, 0],
			'PeerGuardian, text and URL'     => ["Some name http://name.example:{$r}", self::RANGE, 0],
			'PeerGuardian, blank and CR'     => ["Some name http://name.example:{$r} \r", self::RANGE, 0],
			'PeerGuardian, plain name'       => ["JKS Media, LLC:{$r}", self::RANGE, 0],
			'path'                           => ["http://name.example/{$r}", self::RANGE, 0],
			'query'                          => ["http://name.example/x?r={$r}", self::RANGE, 0],
			'fragment'                       => ["http://name.example#{$r}", self::RANGE, 0],
			'plain range'                    => [$r, self::RANGE, 0],
			'address before the range'       => ["http://198.51.100.1@{$r}-x.example/", ['198.51.100.1'], 0],
			'address in brackets before it'  => ["http://[198.51.100.1]@{$r}-x.example/", ['198.51.100.1'], 0],
			'range and a dotted name'        => ["http://{$r}.x.example/", ['192.0.2.0'], 0],
			'network, then a URL'            => ['8.8.8.0/24,https://www.example.org/x', ['8.8.8.0'], 0, ['8.8.8.0/24']],
			'URL, then a network'            => ['https://www.example.org/x,8.8.8.0/24', ['8.8.8.0/24'], 0],
			'network, blank, URL'            => ['8.8.8.0/24 https://www.example.org/x', ['8.8.8.0/24'], 0],
			'address host, no-break space'   => ["http://93.184.216.34\u{A0}x", [], 0],
			'address host, escaped blank'    => ['http://93.184.216.34%20x', [], 0],
			'address host, curly quote'      => ["http://93.184.216.34\u{201D}", [], 0],
			'zero-padded host with 8'        => ['http://08.08.08.08/', [], 1],
			'zero-padded host with 9'        => ['http://09.09.09.09/', [], 1],
			'address host, plus and a label' => ['c2,http://93.184.216.34+x.1/', ['93.184.216.34'], 0],
		];
	}

	/**
	 * @param list<string> $entries
	 * @param list<string>|null $regex
	 */
	#[DataProvider('rows')]
	public function testRangeInUrlAuthority(string $line, array $entries, int $failures, ?array $regex = NULL): void
	{
		foreach (['auto' => $entries, 'regex' => $regex ?? $entries] as $pftype => $want) {
			$result = pfb_ip_parse_line($line, pfb_ip_regex_config() + [
				'vtype'         => '_v4',
				'pftype'        => $pftype,
				'custom'        => FALSE,
				'cidr_floor_v4' => 'Disabled',
				'cidr_floor_v6' => 'Disabled',
				'suppression'   => 'off',
			]);
			$this->assertSame([$want, $failures], [$result['entries'], $result['parse_fail_delta']], "{$pftype}: {$line}");
		}
	}
}
