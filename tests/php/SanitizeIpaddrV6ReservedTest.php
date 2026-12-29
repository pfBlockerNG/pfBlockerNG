<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5343 — with Suppression on, a feed row in a reserved IPv6 prefix that PHP's filter
 * leaves in place is not loaded. A prefix that can still be a real peer stays loaded, so a
 * Deny list that holds it keeps blocking it. A typed Custom List, and Suppression off, keep
 * the row. A resolved Custom List is filtered like a feed.
 */
final class SanitizeIpaddrV6ReservedTest extends TestCase
{
	private array $savedPost = [];
	private mixed $savedConfig = null;
	private mixed $savedPfb = null;

	protected function setUp(): void
	{
		$this->savedPost   = $_POST;
		$this->savedConfig = $GLOBALS['config'] ?? null;
		$this->savedPfb    = $GLOBALS['pfb'] ?? null;
	}

	protected function tearDown(): void
	{
		$_POST = $this->savedPost;
		$GLOBALS['config'] = $this->savedConfig;
		if ($this->savedPfb === null) {
			unset($GLOBALS['pfb']);
		} else {
			$GLOBALS['pfb'] = $this->savedPfb;
		}
	}

	/** @param array<string,mixed> $override @return list<string> */
	private static function entries(string $line, array $override = []): array
	{
		return pfb_ip_parse_line($line, $override + pfb_ip_regex_config() + [
			'vtype'         => '_v6',
			'pftype'        => 'auto',
			'custom'        => FALSE,
			'cidr_floor_v4' => 'Disabled',
			'cidr_floor_v6' => 'Disabled',
			'suppression'   => PfbToggle::On,
		])['entries'];
	}

	/** @return array<string, array{string}> */
	public static function droppedProvider(): array
	{
		return [
			'NAT64'                     => ['64:ff9b::1'],
			'discard-only'              => ['100::1'],
			'discard-only network'      => ['100::'],
			'deprecated site-local'     => ['fec0::1'],
			'documentation'             => ['3fff::1'],
			'documentation end'         => ['3fff:fff::1'],
			'segment routing'           => ['5f00::1'],
			'IPv4-compatible'           => ['::2'],
			'IPv4-compatible embedded'  => ['::c000:201'],
			'benchmarking'              => ['2001:2::1'],
			'deprecated ORCHID'         => ['2001:10::1'],
			'deprecated ORCHID end'     => ['2001:1f::1'],
		];
	}

	#[DataProvider('droppedProvider')]
	public function testSuppressionDropsAPrefixThatIsNotAPeer(string $line): void
	{
		$bin = inet_pton($line);
		$this->assertNotFalse($bin);
		$kept = inet_ntop($bin);
		$this->assertSame([], self::entries($line), 'Suppression on');
		$this->assertSame([$kept], self::entries($line, ['suppression' => PfbToggle::Off]), 'Suppression off');
		$this->assertSame([$kept], self::entries($line, ['custom' => TRUE]), 'typed Custom List');
		$this->assertSame([], self::entries($line, ['custom' => TRUE, 'resolved' => TRUE]), 'resolved Custom List');
	}

	/** @return array<string, array{string}> */
	public static function keptProvider(): array
	{
		return [
			'6to4'                => ['2002::1'],
			'Teredo'              => ['2001::1'],
			'PCP anycast'         => ['2001:1::1'],
			'TURN anycast'        => ['2001:1::2'],
			'DNS-SD anycast'      => ['2001:1::3'],
			'rest of 2001:1::/32' => ['2001:1::4'],
			'AMT'                 => ['2001:3::1'],
			'AS112-v6'            => ['2001:4:112::1'],
			'rest of 2001:4::/32' => ['2001:4::1'],
			'ORCHIDv2'            => ['2001:20::1'],
			'drone remote id'     => ['2001:30::1'],
			'unallocated 2001::'  => ['2001:5::1'],
			'dummy prefix'        => ['100:0:0:1::1'],
			'above documentation' => ['3fff:1000::1'],
			'above segment routing' => ['5f01::1'],
			'above site-local'    => ['fe00::1'],
			'public'              => ['2606:4700:4700::1111'],
		];
	}

	#[DataProvider('keptProvider')]
	public function testADenyListKeepsAPrefixThatCanBeAPeer(string $line): void
	{
		$bin = inet_pton($line);
		$this->assertNotFalse($bin);
		$this->assertSame([inet_ntop($bin)], self::entries($line));
	}

	/** @return array<string, array{string, list<string>}> */
	public static function wideProvider(): array
	{
		return [
			'documentation'        => ['3fff::/19', ['3fff:1000::/20']],
			'discard-only'         => ['100::/63', ['100:0:0:1::/64']],
			'benchmarking'         => ['2001:2::/47', ['2001:2:1::/48']],
			'segment routing'      => ['5f00::/15', ['5f01::/16']],
			'site-local'           => ['fe00::/7', ['fe00::/9']],
			'IPv4-compatible'      => ['::2/126', []],
			'6to4 stays whole'     => ['2002::/15', ['2002::/15']],
			'Teredo stays whole'   => ['2001::/31', ['2001::/31']],
		];
	}

	/** @param list<string> $expected */
	#[DataProvider('wideProvider')]
	public function testAWideRowDropsTheReservedBlockAndKeepsTheRest(string $line, array $expected): void
	{
		$this->assertSame($expected, self::entries($line));
	}
}
