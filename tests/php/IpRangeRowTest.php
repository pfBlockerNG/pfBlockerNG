<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * IPv4 lists: 'start-end' ranges (and, at the end, IPv6 rows with a hyphen).
 *
 * The first entry of a row decides: a range loads only when it comes first, or first after the name of a PeerGuardian
 * row ('<name>:<start>-<end>'). A later range never loads, and single addresses load as in a row without a range: in the
 * Auto format, a row that starts with an address and a blank loads that address only. Zero-padded octets are decimal in
 * a range, as they are in a single address.
 */
#[CoversFunction('pfb_ip_parse_line')]
final class IpRangeRowTest extends TestCase
{
	/** @param list<string> $entries */
	private function assertEntries(array $entries, string $line, string $pftype, int $failures = 0): void
	{
		foreach (['off', 'on'] as $suppression) {
			$result = pfb_ip_parse_line($line, pfb_ip_regex_config() + [
				'vtype'         => '_v4',
				'pftype'        => $pftype,
				'custom'        => FALSE,
				'cidr_floor_v4' => 'Disabled',
				'cidr_floor_v6' => 'Disabled',
				'suppression'   => $suppression,
			]);
			$this->assertSame([$entries, $failures], [$result['entries'], $result['parse_fail_delta']],
				"{$pftype}, Suppression {$suppression}: {$line}");
		}
	}

	/** @return array<string, array{string, list<string>}> line, entries */
	public static function remarkRows(): array
	{
		return [
			'address, remark'                => ['93.184.216.34 # net:8.8.0.0-8.8.255.255', ['93.184.216.34']],
			'address, remark without blank'  => ['93.184.216.34#net:8.8.0.0-8.8.255.255', ['93.184.216.34']],
			'address, text without #'        => ['93.184.216.34 net:8.8.0.0-8.8.255.255', ['93.184.216.34']],
			'network, remark'                => ['93.184.216.0/24 # net:8.8.8.8-8.8.8.8', ['93.184.216.0/24']],
			'range, remark'                  => ['8.8.4.0-8.8.4.255 # net:8.8.8.8-8.8.8.8', ['8.8.4.0/24']],
			'start, end and prefix columns'  => ["8.8.4.0\t8.8.4.255\t24\t9\tName\tUS\tnet:8.8.8.8-8.8.8.8", ['8.8.4.0/24']],
			// PeerGuardian rows, whatever their name holds.
			'name'                           => ['Name, LLC:4.53.2.12-4.53.2.15', ['4.53.2.12/30']],
			'name with a colon'              => ['Name: Second:4.53.2.12-4.53.2.15', ['4.53.2.12/30']],
			'name, range, remark'            => ['Name:4.53.2.12-4.53.2.15 # was 9.9.9.9', ['4.53.2.12/30']],
			'name, range, remark at once'    => ['Name, LLC:4.53.2.12-4.53.2.15#9.9.9.9', ['4.53.2.12/30']],
			'name, padded range, remark'     => ['Name:004.053.002.012-004.053.002.015 # was 9.9.9.9', ['4.53.2.12/30']],
			'name that starts with a number' => ['1.2.3 Name:4.53.2.12-4.53.2.15', ['4.53.2.12/30']],
			'no name'                        => [':4.53.2.12-4.53.2.15', ['4.53.2.12/30']],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('remarkRows')]
	public function testARemarkNeverReplacesTheAddressOfItsRow(string $line, array $entries): void
	{
		$this->assertEntries($entries, $line, 'auto');
	}

	/** @return array<string, array{string, list<string>}> line, entries, the same in both formats */
	public static function firstEntryRows(): array
	{
		return [
			// An address first: no range of the row loads, nor do its ends.
			'range in a URL path'           => ['http://93.184.216.34/x/8.8.0.0-8.8.255.255', ['93.184.216.34']],
			'range at the end of a URL'     => ['http://93.184.216.34/x:8.8.0.0-8.8.255.255', ['93.184.216.34']],
			'range in the path of an address' => ['93.184.216.34/8.8.8.8-8.8.8.8/login.php', ['93.184.216.34']],
			'range in a later column'       => ['93.184.216.34,see 8.8.0.0-8.8.255.255', ['93.184.216.34']],
			'range after a colon'           => ['93.184.216.34,net:8.8.0.0-8.8.255.255', ['93.184.216.34']],
			'range between addresses'       => ['93.184.216.34,8.8.0.0-8.8.255.255,1.1.1.1', ['93.184.216.34', '1.1.1.1']],
			'network, then a range'         => ['93.184.216.0/24,8.8.0.0-8.8.255.255', ['93.184.216.0/24']],
			'range in a remark'             => ['93.184.216.34 # net 8.8.0.0-8.8.255.255', ['93.184.216.34']],
			'decoded URL host, then a range' => ['http://0x5db8d822/8.8.0.0-8.8.255.255', ['93.184.216.34']],
			'mail column with a range'      => ['93.184.216.34,name,8.8.8.8-8.8.8.8@mail.example', ['93.184.216.34']],
			// A range first: it loads, with the single addresses after it.
			'range, then an address'        => ['8.8.4.0-8.8.4.255,93.184.216.34', ['8.8.4.0/24', '93.184.216.34']],
			'range, then a second range'    => ['8.8.4.0-8.8.4.255,8.8.0.0-8.8.255.255', ['8.8.4.0/24']],
			'range, second range, address'  => ['8.8.4.0-8.8.4.255,8.8.0.0-8.8.255.255,93.184.216.34', ['8.8.4.0/24', '93.184.216.34']],
			'text, then a range'            => ['name,8.8.4.0-8.8.4.255,93.184.216.34', ['8.8.4.0/24', '93.184.216.34']],
			'padded range, then an address' => ['008.008.004.000-008.008.004.255,93.184.216.34', ['8.8.4.0/24', '93.184.216.34']],
			'range that holds the address'  => ['8.8.4.4-8.8.4.4,8.8.4.4', ['8.8.4.4']],
			// PeerGuardian rows: the range is the first entry after the name.
			'name with an address inside'   => ['Host 93.184.216.34 Ltd:4.53.2.12-4.53.2.15', ['4.53.2.12/30']],
			'the same, then a remark'       => ['Host 93.184.216.34 Ltd:4.53.2.12-4.53.2.15 # note', ['4.53.2.12/30']],
			'the same, then a column'       => ['Host 93.184.216.34 Ltd:4.53.2.12-4.53.2.15,1.1.1.1', ['4.53.2.12/30', '1.1.1.1']],
			'name that ends in a range'     => ['Org:8.8.0.0-8.8.255.255:4.53.2.12-4.53.2.15', ['4.53.2.12/30']],
			'the same name, then a column'  => ['Org:8.8.0.0-8.8.255.255:4.53.2.12-4.53.2.15,1.1.1.1', ['4.53.2.12/30', '1.1.1.1']],
			'range in the remark of a name' => ['Name: Second:4.53.2.12-4.53.2.15 # net:8.8.0.0-8.8.255.255', ['4.53.2.12/30']],
			'range in a later column of a name' => ['Org:4.53.2.12-4.53.2.15,1.1.1.1,net:8.8.0.0-8.8.255.255', ['4.53.2.12/30', '1.1.1.1']],
			'range, then one that is none'  => ['Name:4.53.2.12-4.53.2.15:256.1.1.1-256.1.1.2,1.1.1.1', ['4.53.2.12/30', '1.1.1.1']],
			'two ranges, then a remark'     => ['Org:4.53.2.12-4.53.2.15 # was:8.8.0.0-8.8.255.255 before', ['4.53.2.12/30']],
			'the same, zero-padded'         => ['Host 93.184.216.34 Ltd:004.053.002.012-004.053.002.015', ['4.53.2.12/30']],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('firstEntryRows')]
	public function testTheFirstEntryOfARowDecides(string $line, array $entries): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			$this->assertEntries($entries, $line, $pftype);
		}
	}

	public function testARangeAfterAnInvalidUrlHostDoesNotLoad(): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			$this->assertEntries([], 'http://08.08.08.08/8.8.0.0-8.8.255.255', $pftype, 1);
		}
	}

	/** A padded range is read like an unpadded one: its remark is dropped, and a range Suppression drops is no parse error. */
	public function testAPaddedRangeInTheAutoFormatIsReadLikeAnUnpaddedOne(): void
	{
		foreach (['1.9.96.0-1.9.96.255', '001.009.096.000-001.009.096.255', '1.9.96.0-001.009.096.255', '1.9.96.0 - 1.9.96.255'] as $range) {
			$this->assertEntries(['1.9.96.0/24'], "{$range} # 8.8.8.8", 'auto');
			$this->assertEntries(['1.9.96.0/24'], "{$range}#8.8.8.8", 'auto');
		}
		foreach (['192.0.2.1-192.0.2.10', '192.000.002.001-192.000.002.010', '192.0.2.1 - 192.0.2.10'] as $range) {
			$result = pfb_ip_parse_line($range, pfb_ip_regex_config() + [
				'vtype'         => '_v4',
				'pftype'        => 'auto',
				'custom'        => FALSE,
				'cidr_floor_v4' => 'Disabled',
				'cidr_floor_v6' => 'Disabled',
				'suppression'   => 'on',
			]);
			$this->assertSame([[], 0], [$result['entries'], $result['parse_fail_delta']], $range);
		}
	}

	/** @return array<string, array{string, list<string>}> line, entries */
	public static function paddedRows(): array
	{
		return [
			'range'                 => ['001.009.096.000-001.009.096.255', ['1.9.96.0/24']],
			'one padded end'        => ['4.53.2.12-004.053.002.015', ['4.53.2.12/30']],
			'PeerGuardian row'      => ['Name:001.009.096.000-001.009.096.255', ['1.9.96.0/24']],
			'range in text'         => ['net 005.188.010.000-005.188.011.255 seen', ['5.188.10.0/23']],
			'digits that look octal' => ['008.008.004.010-008.008.004.011', ['8.8.4.10/31']],
			'zero octets'           => ['008.000.000.000-008.000.000.255', ['8.0.0.0/24']],
			'plain range'           => ['8.8.4.0-8.8.4.255', ['8.8.4.0/24']],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('paddedRows')]
	public function testZeroPaddedRangeEndsAreDecimal(string $line, array $entries): void
	{
		// In 'range in text' the Auto format keeps only the first word; the range is found in the whole row.
		foreach (['auto', 'regex'] as $pftype) {
			$this->assertEntries($entries, $line, $pftype);
		}
	}

	/** @return array<string, array{string, list<string>, list<string>}> line, entries in the Auto format, in the Regex format */
	public static function columnRows(): array
	{
		return [
			// Start, end and prefix length in tab-separated columns are one network in the Auto format, padded or not (issue #5506).
			'tab columns'                 => ["8.8.4.0\t8.8.4.255\t24", ['8.8.4.0/24'], ['8.8.4.0', '8.8.4.255']],
			'tab columns, padded'         => ["008.008.004.000\t008.008.004.255\t24", ['8.8.4.0/24'], ['8.8.4.0', '8.8.4.255']],
			'tab columns, one padded end' => ["8.8.4.0\t008.008.004.255\t24", ['8.8.4.0/24'], ['8.8.4.0', '8.8.4.255']],
			// A range with blanks round the hyphen, as in ipfilter.dat (issue #5506).
			'ipfilter row'                => ['8.8.4.0 - 8.8.4.255 , 000 , name', ['8.8.4.0/24'], ['8.8.4.0/24']],
			'ipfilter row, padded'        => ['008.008.004.000 - 008.008.004.255 , 000 , name', ['8.8.4.0/24'], ['8.8.4.0/24']],
			'blank before the hyphen'     => ['8.8.4.0 -8.8.4.255', ['8.8.4.0/24'], ['8.8.4.0/24']],
			'blanks, then an address'     => ['8.8.4.0 - 8.8.4.255,93.184.216.34', ['8.8.4.0/24', '93.184.216.34'], ['8.8.4.0/24', '93.184.216.34']],
			'address, then a remark'      => ['8.8.8.8 - name', ['8.8.8.8'], ['8.8.8.8']],
			// A network is no end of a range: the address and the network load as written.
			'address, blanks, a network'  => ['8.8.4.0 - 8.8.5.0/24', ['8.8.4.0'], ['8.8.4.0', '8.8.5.0/24']],
			'address, hyphen, a network'  => ['8.8.4.0-8.8.5.0/24', ['8.8.4.0', '8.8.5.0/24'], ['8.8.4.0', '8.8.5.0/24']],
			// A tab is a column: a hyphen in a column of its own between two addresses makes no range.
			'hyphen in a tab column'      => ["8.8.4.0\t-\t8.8.4.255", ['8.8.4.0', '8.8.4.255'], ['8.8.4.0', '8.8.4.255']],
			'hyphen in a tab column, name' => ["8.8.4.0\t-\t8.8.4.255\tname", ['8.8.4.0', '8.8.4.255'], ['8.8.4.0', '8.8.4.255']],
		];
	}

	/**
	 * @param list<string> $auto
	 * @param list<string> $regex
	 */
	#[DataProvider('columnRows')]
	public function testAStartAndEndInColumnsAreOneNetwork(string $line, array $auto, array $regex): void
	{
		$this->assertEntries($auto, $line, 'auto');
		$this->assertEntries($regex, $line, 'regex');
	}

	/** @return array<string, array{string, list<string>}> line, entries in both formats */
	public static function ipv6HyphenRows(): array
	{
		return [
			// A row with one hyphen that is no range is searched for addresses, as with none or two (issue #5449).
			'address, name with a hyphen'    => ['2a00:1450::5,some-host', ['2a00:1450::5']],
			'address, name without a hyphen' => ['2a00:1450::5,host', ['2a00:1450::5']],
			'address, name with two hyphens' => ['2a00:1450::5,some-host-name', ['2a00:1450::5']],
			'two addresses round a name'     => ['2a00:1450::5 some-host 2a00:1450::6', ['2a00:1450::5', '2a00:1450::6']],
			'range'                          => ['2001:db8::1-2001:db8::5', ['2001:db8::1/128', '2001:db8::2/127', '2001:db8::4/127']],
			'range with blanks'              => ['2001:db8::1 - 2001:db8::5', ['2001:db8::1/128', '2001:db8::2/127', '2001:db8::4/127']],
			// Networks round a hyphen are no range: each loads as a network.
			'networks round a hyphen'        => ['2001:db8:1::/48-2001:db8:2::/48', ['2001:db8:1::/48', '2001:db8:2::/48']],
			'networks, blanks round a hyphen' => ['2001:db8:1::/48 - 2001:db8:2::/48', ['2001:db8:1::/48', '2001:db8:2::/48']],
			'hyphen in a tab column'         => ["2001:db8::1\t-\t2001:db8::5", ['2001:db8::1', '2001:db8::5']],
			// A network and an address round a hyphen are searched, as on an IPv4 list ('8.8.8.0/24-8.8.8.1').
			'network, then an address'       => ['2607:f8b0:4000::/48-2607:f8b0:4000::1', ['2607:f8b0:4000::', '2607:f8b0:4000::1']],
			'address, then a network'        => ['2001:db8::1-2001:db8::ff/64', ['2001:db8::1', '2001:db8::ff/64']],
			'the same network twice'         => ['2001:db8:1::/48-2001:db8:1::/48', ['2001:db8:1::/48']],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('ipv6HyphenRows')]
	public function testAnIpv6RowWithAHyphenThatIsNoRangeIsSearched(string $line, array $entries): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			$result = pfb_ip_parse_line($line, pfb_ip_regex_config() + [
				'vtype'         => '_v6',
				'pftype'        => $pftype,
				'custom'        => FALSE,
				'cidr_floor_v4' => 'Disabled',
				'cidr_floor_v6' => 'Disabled',
				'suppression'   => 'off',
			]);
			$this->assertSame([$entries, 0], [$result['entries'], $result['parse_fail_delta']], "{$pftype}: {$line}");
		}
	}

	/** @return array<string, array{string, list<string>}> line, entries in both formats */
	public static function ipv6RangeInRowRows(): array
	{
		$range = ['2001:db8::1/128', '2001:db8::2/127', '2001:db8::4/127'];
		return [
			// An IPv6 range in a column or an HTML tag of its own loads, as on an IPv4 list; the first entry decides (issue #5579).
			'range, then a column'        => ['2001:db8::1-2001:db8::5,2a00:1450::9', [...$range, '2a00:1450::9']],
			'range, then an address'      => ['2001:db8::1-2001:db8::5 2a00:1450::9', [...$range, '2a00:1450::9']],
			'range with blanks in a tag'  => ['<td>2001:db8::1 - 2001:db8::5</td>', $range],
			'text, then a range'          => ['name,2001:db8::1-2001:db8::5', $range],
			'name, then a blank'          => ['Org 2001:db8::1-2001:db8::5', $range],
			'range in quotes'             => ['"2001:db8::1-2001:db8::5"', $range],
			'range in single quotes'      => ["'2001:db8::1-2001:db8::5'", $range],
			'range in parentheses'        => ['(2001:db8::1-2001:db8::5)', $range],
			'range between semicolons'    => ['a;2001:db8::1-2001:db8::5;b', $range],
			'range between pipes'         => ['a|2001:db8::1-2001:db8::5|b', $range],
			'range between tabs'          => ["a\t2001:db8::1-2001:db8::5\tb", $range],
			// Any other character next to the range is no column separator, and the row reads as before: a range after a
			// PeerGuardian name ('Org:'), in brackets or after '=' loads its ends as addresses, or the end only.
			'PeerGuardian row'            => ['Org:2001:db8::1-2001:db8::5', ['2001:db8::5']],
			'PeerGuardian row, column'    => ['Org:2001:db8::1-2001:db8::5,x', ['2001:db8::5']],
			'column, PeerGuardian row'    => ['x,Org:2001:db8::1-2001:db8::5', ['2001:db8::5']],
			'range in brackets'           => ['[2001:db8::1-2001:db8::5]', ['2001:db8::1', '2001:db8::5']],
			'range after an equals sign'  => ['key=2001:db8::1-2001:db8::5', ['2001:db8::1', '2001:db8::5']],
			'name with a colon'           => ['Org: Second:2001:db8::1-2001:db8::5', ['2001:db8::5']],
			'name ending in a-f'          => ['Ltd:2001:db8::1-2001:db8::5', ['2001:db8::5']],
			'name ending in a-f, column'  => ['Ltd:2001:db8::1-2001:db8::5,x', ['2001:db8::5']],
			'name ending in C'            => ['Name, LLC:2001:db8::1-2001:db8::5', ['2001:db8::5']],
			'name ending in digits'       => ['AS112:2001:db8::1-2001:db8::5', ['2001:db8::5']],
			// A range that does not come first loads its two ends, as today; so does every range after the first.
			'address, then a range'       => ['2a00:1450::9,2001:db8::1-2001:db8::5', ['2a00:1450::9', '2001:db8::1', '2001:db8::5']],
			'unread range, then a range'  => ['key=2001:4860:4860::1-2001:4860:4860:1::1,2607:f8b0:4000::1-2607:f8b0:4000::5',
			    ['2001:4860:4860::1', '2001:4860:4860:1::1', '2607:f8b0:4000::1', '2607:f8b0:4000::5']],
			'the same, then a blank'      => ['key=2001:4860:4860::1-2001:4860:4860:1::1 2607:f8b0:4000::1-2607:f8b0:4000::5',
			    ['2001:4860:4860::1', '2001:4860:4860:1::1', '2607:f8b0:4000::1', '2607:f8b0:4000::5']],
			'range in brackets, a range'  => ['[2001:ffff::1-2002::1],2607:f8b0:4000::1-2607:f8b0:4000::5',
			    ['2001:ffff::1', '2002::1', '2607:f8b0:4000::1', '2607:f8b0:4000::5']],
			// A range from '::' loads nothing ('::' is no address), so its ends stay as they are today.
			'range from ::, then a column' => ['::-::ff,x', ['::ff']],
			'range to ::, then a column'  => ['::ff-::,x', ['::ff']],
			'column, then a range from ::' => ['x,::-::1', ['::1']],
			'two ranges in columns'       => ['2001:db8::1-2001:db8::5,2001:db8::10-2001:db8::15', [...$range, '2001:db8::10', '2001:db8::15']],
			'two ranges in tags'          => ['<td>2001:db8::1-2001:db8::5</td><td>2001:db8::10-2001:db8::12</td>', [...$range, '2001:db8::10', '2001:db8::12']],
			// A tab is a column: a hyphen in a column of its own between two addresses makes no range.
			'text, then a tab column'     => ["name\t2001:db8::1\t-\t2001:db8::5", ['2001:db8::1', '2001:db8::5']],
			// Such a range loads only when its two ends share their first four groups of hex digits, so no reading of the row
			// loads more than a /64. A row whose range does not is read as before: a name whose last word is hex digits
			// ('List A:') may stand for the first group of the start.
			'name ends in a hex word'     => ['List A:2607:f8b0:4000::1-2607:f8b0:4000::5', ['a:2607:f8b0:4000::1', '2607:f8b0:4000::5']],
			'name ends in a number'       => ['Level 3:2001:db8::1-2001:db8::5', ['3:2001:db8::1', '2001:db8::5']],
			'name ends in two digits'     => ['Server 10:2001:db8::1-2001:db8::5', ['10:2001:db8::1', '2001:db8::5']],
			'name ends in a hex letter'   => ['Company A:2001:db8::1-2001:db8::5', ['a:2001:db8::1', '2001:db8::5']],
			'name with a comma'           => ['List, A:2001:db8::1-2001:db8::5', ['a:2001:db8::1', '2001:db8::5']],
			'name ends in a hex word, F'  => ['Group F:2607:f8b0:4000::1-2607:f8b0:4000::5', ['f:2607:f8b0:4000::1', '2607:f8b0:4000::5']],
			'name ends in BEEF'           => ['Node BEEF:2607:f8b0:4000::1-2607:f8b0:4000::5', ['beef:2607:f8b0:4000::1', '2607:f8b0:4000::5']],
			'hex word after a blank'      => ['My ACE:2607:f8b0:4000::1-2607:f8b0:4000::5', ['ace:2607:f8b0:4000::1', '2607:f8b0:4000::5']],
			'hex word after a tag'        => ['<td>ACE:2607:f8b0:4000::1-2607:f8b0:4000::5</td>', ['ace:2607:f8b0:4000::1', '2607:f8b0:4000::5']],
			'hex word name, then a column' => ['Beef:2001:db8::1-2001:db8::5,x', ['beef:2001:db8::1', '2001:db8::5']],
			'hex name in a hex spelling'  => ['List A:2a01:4f8::c633:6400-2a01:4f8::c633:64ff', ['a:2a01:4f8::c633:6400', '2a01:4f8::c633:64ff']],
			'two hex words in a name'     => ['Node AB:CD:2607:f8b0:4000::1-2607:f8b0:4000::5', ['ab:cd:2607:f8b0:4000::1', '2607:f8b0:4000::5']],
			'two hex words, then a column' => ['Dead:Beef:2607:f8b0:4000::1-2607:f8b0:4000::5,x', ['dead:beef:2607:f8b0:4000::1', '2607:f8b0:4000::5']],
			'hex word, ends apart'        => ['List A:2001:ffff::1-2002::1', ['a:2001:ffff::1', '2002::1']],
			'ends in two first groups'    => ['2001:ffff:ffff:ffff:ffff:ffff:ffff:fffe-2002::1,x', ['2001:ffff:ffff:ffff:ffff:ffff:ffff:fffe', '2002::1']],
			'end shorter than the start'  => ['2607:f8b0::1-f8b0::5,x', ['2607:f8b0::1', 'f8b0::5']],
			'such ends reversed'          => ['2607:f8b0::5-f8b0::1,x', ['2607:f8b0::5', 'f8b0::1']],
			'such ends after text'        => ['note 2607:f8b0::1-f8b0::5', ['2607:f8b0::1', 'f8b0::5']],
			'such ends after a name'      => ['Org:2607:f8b0::1-f8b0::5', ['f8b0::5']],
			'such ends, name and column'  => ['Org:2607:f8b0::1-f8b0::5,x', ['f8b0::5']],
			'a short end, then a column'  => ['2001:db8::1-db8::5,x', ['2001:db8::1', 'db8::5']],
			'a word that is a group'      => ['Org 2001:2001:db8::1-2001:db8::5', ['2001:2001:db8::1', '2001:db8::5']],
			'a range of one /64'          => ['2001:db8::-2001:db8::ffff:ffff:ffff:ffff,x', ['2001:db8::/64']],
			// Letters glued to hex digits stand next to no separator.
			'letters, then the address'   => ['ip2001:db8::1-2001:db8::5', ['2001:db8::5']],
			'letters, then the address 2' => ['net2001:db8::1-2001:db8::5', ['2001:db8::5']],
			'letters, then ends apart'    => ['ip2001:db8::1-2002:db8::1', ['2002:db8::1']],
			'net, then a short start'     => ['net2001:db8::1-db8::5', ['db8::5']],
			'ip, then a short start'      => ['ip2001:db8::1-db8::5', ['db8::5']],
			'a word ending in a-f, glued' => ['Shed2001:db8::1-db8::5', ['db8::5']],
			// A Cloudflare error page footer is no list data, also when it holds a range.
			'range in a Cloudflare footer' => ['<div class="cf-footer-item">2607:f8b0:4000::1-2607:f8b0:4000::5</div>', []],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('ipv6RangeInRowRows')]
	public function testAnIpv6RangeInARowLoads(string $line, array $entries): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			$result = pfb_ip_parse_line($line, pfb_ip_regex_config() + [
				'vtype'         => '_v6',
				'pftype'        => $pftype,
				'custom'        => FALSE,
				'cidr_floor_v4' => 'Disabled',
				'cidr_floor_v6' => 'Disabled',
				'suppression'   => 'off',
			]);
			$this->assertSame([$entries, 0], [$result['entries'], $result['parse_fail_delta']], "{$pftype}: {$line}");
		}
	}

	/** @return array<string, array{string, list<string>}> line, entries in both formats with Suppression on */
	public static function ipv6RangeNotFirstSuppressedRows(): array
	{
		return [
			'address, then a documentation range' => ['2a00:1450::9,2001:db8::1-2001:db8::5', ['2a00:1450::9']],
			'unread range, then such a range'     => ['key=2001:ffff::1-2002::1,2001:db8::1-2001:db8::5', ['2001:ffff::1', '2002::1']],
		];
	}

	/**
	 * With Suppression on, the ends of a range that does not load are dropped as single addresses are, and the row says so.
	 *
	 * @param list<string> $entries
	 */
	#[DataProvider('ipv6RangeNotFirstSuppressedRows')]
	public function testTheEndsOfAnIpv6RangeThatDoesNotLoadAreSuppressed(string $line, array $entries): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			$result = pfb_ip_parse_line($line, pfb_ip_regex_config() + [
				'vtype'         => '_v6',
				'pftype'        => $pftype,
				'custom'        => FALSE,
				'cidr_floor_v4' => 'Disabled',
				'cidr_floor_v6' => 'Disabled',
				'suppression'   => 'on',
			]);
			$this->assertSame([$entries, TRUE, 0], [$result['entries'], $result['suppressed'], $result['parse_fail_delta']],
			    "{$pftype}: {$line}");
		}
	}
}
