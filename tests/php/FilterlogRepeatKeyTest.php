<?php

declare(strict_types=1);

require_once __DIR__ . '/FilterlogDaemonTrait.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** A packet is a repeat of the one before it only when rule, action, source, destination and destination port are all the same. */
final class FilterlogRepeatKeyTest extends TestCase
{
	use FilterlogDaemonTrait;

	private const TRACKER = '5418101';

	/**
	 * Two packets of one rule that differ in two of the fields, while the digits of those fields, read one after the other, are the same.
	 *
	 * @return array<string, array{0: string, 1: list<array{0: string, 1: string, 2: string}>}>
	 */
	public static function differentPackets(): array
	{
		return [
			'IPv4, a digit moves from the port to the destination' => ['4', [
				['203.0.113.10', '192.0.2.1', '8443'],
				['203.0.113.10', '192.0.2.18', '443'],
			]],
			'IPv4, a digit moves from the destination to the source' => ['4', [
				['203.0.113.1', '110.0.0.9', '443'],
				['203.0.113.11', '10.0.0.9', '443'],
			]],
			'IPv6, a digit moves from the port to the destination' => ['6', [
				['2001:db8:ab::10', '2001:db8:5::1', '8443'],
				['2001:db8:ab::10', '2001:db8:5::18', '443'],
			]],
			'IPv6, a digit moves from the destination to the source' => ['6', [
				['2001:db8:ab::1', 'fd00::9', '443'],
				['2001:db8:ab::1f', 'd00::9', '443'],
			]],
		];
	}

	/** @param list<array{0: string, 1: string, 2: string}> $packets source, destination, destination port */
	#[DataProvider('differentPackets')]
	public function testTwoDifferentPacketsAreTwoEvents(string $ipver, array $packets): void
	{
		$run = $this->drive($ipver, $packets, ['40000', '40000']);
		$expect = [[...$packets[0], '+'], [...$packets[1], '+']];
		$this->assertRows($expect, $run['logs']['block'], 'ip_block.log names each packet, none as a repeat', $run);
		$this->assertRows($expect, $run['logs']['unified'], 'unified.log has both packets', $run, 1);
	}

	/** @return array<string, array{0: string, 1: array{0: string, 1: string, 2: string}}> */
	public static function samePacket(): array
	{
		return [
			'IPv4' => ['4', ['203.0.113.10', '192.0.2.18', '443']],
			'IPv6' => ['6', ['2001:db8:ab::10', '2001:db8:5::18', '443']],
		];
	}

	/** @param array{0: string, 1: string, 2: string} $packet source, destination, destination port */
	#[DataProvider('samePacket')]
	public function testAPacketThatDiffersOnlyInItsSourcePortIsStillARepeat(string $ipver, array $packet): void
	{
		$run = $this->drive($ipver, [$packet, $packet], ['40000', '40001']);
		$this->assertRows([[...$packet, '+'], [...$packet, '-']], $run['logs']['block'], 'the second packet is a repeat', $run);
		$this->assertRows([[...$packet, '+']], $run['logs']['unified'], 'unified.log has the first packet only', $run, 1);
	}

	/**
	 * @param list<array{0: string, 1: string, 2: string}> $packets
	 * @param list<string> $sports
	 * @return array{logs: array<string, string>, cache: string, stderr: string, root: string}
	 */
	private function drive(string $ipver, array $packets, array $sports): array
	{
		$rule = ['tracker' => self::TRACKER, 'action' => 'block', 'alias' => "pfB_Threats_v{$ipver}"];
		$lines = [];
		foreach ($packets as $i => [$src, $dst, $dport]) {
			$lines[] = $this->filterlogLine([
				'tracker' => self::TRACKER,
				'ipver' => $ipver,
				'stamp' => $this->bsdPrefix(time() - 60),
				'src' => $src,
				'dst' => $dst,
				'sport' => $sports[$i],
				'dport' => $dport,
			], 'block');
		}
		$listed = array_unique(array_column($packets, 0));
		return $this->runFilterlogLines([$rule], $lines, ["deny/Abuse_v{$ipver}.txt" => implode("\n", $listed) . "\n"]);
	}

	/**
	 * @param list<list<string>> $expect source, destination, destination port and repeat marker of each row
	 * @param array{logs: array<string, string>, stderr: string} $run
	 */
	private function assertRows(array $expect, string $log, string $intent, array $run, int $offset = 0): void
	{
		$actual = [];
		foreach (array_filter(explode("\n", $log), static fn (string $line): bool => $line !== '') as $line) {
			$f = str_getcsv($line, ',', '"', '');
			$actual[] = [$f[8 + $offset] ?? '', $f[9 + $offset] ?? '', $f[11 + $offset] ?? '', (string) end($f)];
		}
		$this->assertSame($expect, $actual, "{$intent}\nlog:\n{$log}" . ($run['stderr'] === '' ? '' : "\nchild stderr:\n{$run['stderr']}"));
	}
}
