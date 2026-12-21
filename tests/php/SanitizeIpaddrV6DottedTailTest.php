<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Suppression judges an IPv6 address written with a dotted IPv4 tail by the address itself.
 *
 * pfb_sanitize_ipaddr_v6() ran its private/reserved filter on the text as written, and that filter reads any
 * dotted tail as an IPv4-mapped address (::ffff:a.b.c.d). With Suppression on, a public address such as
 * 2600:1f18:1::10.20.30.40 was dropped, while the same address in hex (2600:1f18:1::a14:1e28) was kept.
 * Both spellings now give the same verdict, and an address that is private or reserved is still dropped
 * however it is written.
 */
#[CoversFunction('pfb_sanitize_ipaddr_v6')]
#[CoversFunction('pfb_ip_parse_line')]
final class SanitizeIpaddrV6DottedTailTest extends TestCase
{
	private static function sanitize(string $ipaddr, string|int $floor = 'Disabled'): ?string
	{
		return pfb_sanitize_ipaddr_v6($ipaddr, FALSE, $floor, PfbToggle::On)['address'];
	}

	/** @return array<string, array{string, string}> [dotted spelling, hex spelling of the same address] */
	public static function publicProvider(): array
	{
		return [
			'host'                   => ['2600:1f18:1::10.20.30.40', '2600:1f18:1::a14:1e28'],
			'full groups'            => ['2a02:c207:1:2:3:4:5.6.7.8', '2a02:c207:1:2:3:4:506:708'],
			'upper-case hex'         => ['2A02:C207::192.0.2.1', '2a02:c207::c000:201'],
			'cidr'                   => ['2600:1f18:1::10.20.30.0/120', '2600:1f18:1::a14:1e00/120'],
		];
	}

	#[DataProvider('publicProvider')]
	public function testPublicAddressWithDottedTailIsKeptLikeItsHexSpelling(string $dotted, string $hex): void
	{
		$this->assertSame($hex, self::sanitize($hex), 'control: the hex spelling is kept');
		$this->assertSame($hex, self::sanitize($dotted), 'the dotted spelling gets the same verdict as the hex one');
	}

	public function testDottedTailCidrUnderTheFloorIsClampedLikeItsHexSpelling(): void
	{
		$this->assertSame('2600:1f18:1::a14:1e00', self::sanitize('2600:1f18:1::a14:1e00/120', 121));
		$this->assertSame('2600:1f18:1::a14:1e00', self::sanitize('2600:1f18:1::10.20.30.0/120', 121));
	}

	/** @return array<string, array{string, string}> [dotted spelling, hex spelling of the same address] */
	public static function reservedProvider(): array
	{
		return [
			'ipv4-mapped'          => ['::ffff:1.2.3.4', '::ffff:102:304'],
			'unique local'         => ['fc00::1.2.3.4', 'fc00::102:304'],
			'link-local'           => ['fe80::1.2.3.4', 'fe80::102:304'],
			'documentation'        => ['2001:db8::1.2.3.4', '2001:db8::102:304'],
			'nat64'                => ['64:ff9b::1.2.3.4', '64:ff9b::102:304'],
			'multicast'            => ['ff02::1.2.3.4', 'ff02::102:304'],
		];
	}

	#[DataProvider('reservedProvider')]
	public function testPrivateOrReservedAddressIsDroppedInEitherSpelling(string $dotted, string $hex): void
	{
		$this->assertNull(self::sanitize($hex), 'the hex spelling is dropped');
		$this->assertNull(self::sanitize($dotted), 'the dotted spelling is dropped');
	}

	/**
	 * An address in ::/96 other than :: and ::1 (IPv4-compatible, deprecated) is not one of the ranges the filter
	 * drops, and inet_ntop() prints it with a dotted tail: ::102:304 is written ::1.2.3.4. Both spellings stay kept.
	 *
	 * @return array<string, array{string, string|int, string}> [address, CIDR Limit, published form]
	 */
	public static function compatibleProvider(): array
	{
		return [
			'hex spelling'             => ['::102:304', 'Disabled', '::1.2.3.4'],
			'dotted spelling'          => ['::1.2.3.4', 'Disabled', '::1.2.3.4'],
			'hex cidr under the limit' => ['::102:304/96', 97, '::1.2.3.4'],
			'dotted cidr'              => ['::1.2.3.0/120', 'Disabled', '::1.2.3.0/120'],
		];
	}

	#[DataProvider('compatibleProvider')]
	public function testIpv4CompatibleAddressIsKeptInEitherSpelling(string $addr, string|int $floor, string $published): void
	{
		$this->assertSame($published, self::sanitize($addr, $floor));
	}

	/** @return array<string, mixed> */
	private static function config(string $pftype): array
	{
		return pfb_ip_regex_config() + [
			'vtype'         => '_v6',
			'pftype'        => $pftype,
			'custom'        => FALSE,
			'cidr_floor_v4' => 8,
			'cidr_floor_v6' => 32,
			'suppression'   => PfbToggle::On,
		];
	}

	/** @return array<string, array{string, string}> */
	public static function lineProvider(): array
	{
		$rows = [];
		foreach (['auto', 'regex'] as $pftype) {
			$rows["bare line ({$pftype})"] = ['2600:1f18:1::10.20.30.40', $pftype];
			$rows["url host ({$pftype})"]  = ['http://[2600:1f18:1::10.20.30.40]/a.sh', $pftype];
		}
		return $rows;
	}

	#[DataProvider('lineProvider')]
	public function testFeedLineWithDottedTailPublishesTheAddress(string $line, string $pftype): void
	{
		$hex = pfb_ip_parse_line(str_replace('10.20.30.40', 'a14:1e28', $line), self::config($pftype));
		$this->assertSame(['2600:1f18:1::a14:1e28'], $hex['entries'], 'control: the hex spelling is published');

		$result = pfb_ip_parse_line($line, self::config($pftype));
		$this->assertSame(['2600:1f18:1::a14:1e28'], $result['entries']);
		$this->assertFalse($result['suppressed']);
	}
}
