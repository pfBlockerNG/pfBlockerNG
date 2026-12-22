<?php

declare(strict_types=1);

require_once __DIR__ . '/FilterlogDaemonTrait.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';

/** A repeat row keeps its own packet time; the marker and unified.log stay as they are. */
final class FilterlogRepeatRowTimeTest extends TestCase
{
	use FilterlogDaemonTrait;

	/**
	 * @return array<string, array{0: string, 1: string, 2: string}>
	 */
	public static function repeatShapes(): array
	{
		return [
			'IPv4 BSD lines minutes apart, one-digit day' => ['4', 'bsd', '203.0.113.10'],
			'syslog lines with an RFC3339 time' => ['4', 'syslog', '203.0.113.10'],
			'IPv6 BSD lines minutes apart' => ['6', 'bsd', '2001:db8:ab::10'],
		];
	}

	#[DataProvider('repeatShapes')]
	public function testRepeatRowKeepsItsOwnTime(string $ipver, string $format, string $src): void
	{
		$now = time();
		$first = $this->pastDay($now, 5, 12, 0, 0);
		$second = $this->pastDay($now, 5, 12, 5, 0);
		$stamps = [$this->wireStamp($first, $format), $this->wireStamp($second, $format)];
		$expect = [
			$this->parsedStamp($stamps[0], $format, $now),
			$this->parsedStamp($stamps[1], $format, $now),
		];
		$run = $this->drivePair($ipver, $format, $src, $stamps, ['80', '80']);
		$rows = $this->parseIpLog($run['logs']['block']);
		$this->assertSame(['+', '-'], $this->projectColumn($rows, 'dup'), $this->timeMessage('the repeat marker stays + then -', ['+', '-'], $rows, $run));
		$this->assertUnifiedFirstPackets($run);
		$this->assertSame(
			$expect,
			$this->projectColumn($rows, 'time'),
			$this->timeMessage('each row keeps its own packet time', $expect, $rows, $run)
		);
	}

	/** Five packets from before the window through now: the 24-hour bound keeps 4. */
	public function testWindowCountsEachPacketInTheLastDay(): void
	{
		$now = time();
		$offsets = [-26 * 3600, -23 * 3600, -3600, -1800, -60];
		$ports = ['80', '80', '81', '81', '82'];
		$packets = [];
		$expectTimes = [];
		foreach ($offsets as $i => $offset) {
			$ts = $now + $offset;
			$wire = $this->bsdPrefix($ts);
			$packets[] = $this->repeatPacket('4', 'bsd', '203.0.113.10', $ports[$i], $wire);
			$expectTimes[] = $this->parsedStamp($wire, 'bsd', $now);
		}
		$run = $this->drivePackets('4', $packets, '203.0.113.10');
		$rows = $this->parseIpLog($run['logs']['block']);
		$this->assertSame(
			['+', '-', '+', '-', '+'],
			$this->projectColumn($rows, 'dup'),
			$this->timeMessage('markers stay + - + - +', ['+', '-', '+', '-', '+'], $rows, $run)
		);
		$since = date('Y-m-d H:i:s', $now - 86400);
		$inWindow = [$expectTimes[1], $expectTimes[2], $expectTimes[3], $expectTimes[4]];
		$windowPath = pfb_stats_window_log($run['root'] . '/log/ip_block.log', $since);
		$this->assertIsString($windowPath, 'the 24-hour window of ip_block.log must be readable');
		$windowRows = $this->parseIpLog((string) file_get_contents($windowPath));
		unlink($windowPath);
		$this->assertSame(
			$inWindow,
			$this->projectColumn($windowRows, 'time'),
			$this->timeMessage(
				'pfb_stats_window_log from ' . $since . ' returns the 4 packets of the last 24 hours',
				$inWindow,
				$windowRows,
				$run
			)
		);
	}

	/** A repeat, a different packet, then the first flow again. */
	public function testRepeatThenOtherThenFirstAgainKeepsFourTimes(): void
	{
		$now = time();
		$times = [
			$this->pastDay($now, 5, 12, 0, 0),
			$this->pastDay($now, 5, 12, 5, 0),
			$this->pastDay($now, 5, 12, 10, 0),
			$this->pastDay($now, 5, 12, 15, 0),
		];
		$ports = ['80', '80', '81', '80'];
		$packets = [];
		$expect = [];
		foreach ($times as $i => $ts) {
			$wire = $this->bsdPrefix($ts);
			$packets[] = $this->repeatPacket('4', 'bsd', '203.0.113.10', $ports[$i], $wire);
			$expect[] = $this->parsedStamp($wire, 'bsd', $now);
		}
		$run = $this->drivePackets('4', $packets, '203.0.113.10');
		$rows = $this->parseIpLog($run['logs']['block']);
		$this->assertSame(
			['+', '-', '+', '+'],
			$this->projectColumn($rows, 'dup'),
			$this->timeMessage('markers stay + - + +', ['+', '-', '+', '+'], $rows, $run)
		);
		$this->assertUnifiedFirstPackets($run);
		$this->assertSame($expect, $this->projectColumn($rows, 'time'), $this->timeMessage('four packets keep four times', $expect, $rows, $run));
	}

	/**
	 * @param list<string> $stamps
	 * @param list<string> $ports
	 * @return array{logs: array<string, string>, cache: string, stderr: string, root: string}
	 */
	private function drivePair(string $ipver, string $format, string $src, array $stamps, array $ports): array
	{
		$packets = [];
		foreach ($stamps as $i => $stamp) {
			$packets[] = $this->repeatPacket($ipver, $format, $src, $ports[$i], $stamp);
		}
		return $this->drivePackets($ipver, $packets, $src);
	}

	/**
	 * @param list<array<string, string>> $packets
	 * @return array{logs: array<string, string>, cache: string, stderr: string, root: string}
	 */
	private function drivePackets(string $ipver, array $packets, string $src): array
	{
		$alias = $ipver === '6' ? 'pfB_Threats_v6' : 'pfB_Threats_v4';
		$feed = $ipver === '6' ? 'Abuse_v6' : 'Abuse_v4';
		$rule = ['tracker' => '5418001', 'action' => 'block', 'alias' => $alias];
		$lines = [];
		foreach ($packets as $packet) {
			$lines[] = $this->filterlogLine($packet, 'block');
		}
		return $this->runFilterlogLines(
			[$rule],
			$lines,
			['deny/' . $feed . '.txt' => $src . "\n"]
		);
	}

	/** @return array<string, string> */
	private function repeatPacket(string $ipver, string $format, string $src, string $dport, string $stamp): array
	{
		$packet = [
			'tracker' => '5418001',
			'src' => $src,
			'dport' => $dport,
			'ipver' => $ipver,
			'format' => $format,
			'stamp' => $stamp,
		];
		if ($ipver === '6') {
			$packet['dst'] = '2001:db8:ffff::1';
		}
		return $packet;
	}

	private function wireStamp(int $ts, string $format): string
	{
		if ($format === 'syslog') {
			return gmdate('Y-m-d\TH:i:s\Z', $ts);
		}
		return $this->bsdPrefix($ts);
	}

	/** unified.log keeps one row per first packet: type, that packet's time, '+'. */
	private function assertUnifiedFirstPackets(array $run): void
	{
		$block = $this->parseIpLog($run['logs']['block']);
		$expect = [];
		foreach ($block as $row) {
			if ($row['dup'] === '+') {
				$expect[] = 'Block,' . $row['line'];
			}
		}
		$actual = array_values(array_filter(explode("\n", rtrim($run['logs']['unified'], "\n")), static fn (string $line): bool => $line !== ''));
		$this->assertSame(
			$expect,
			$actual,
			"unified.log keeps the first packet of each flow\nexpected rows:\n"
			. ($expect === [] ? '(none)' : implode("\n", $expect))
			. "\nactual rows:\n"
			. ($actual === [] ? '(none)' : implode("\n", $actual))
			. ($run['stderr'] !== '' ? "\nchild stderr:\n" . $run['stderr'] : '')
		);
	}

	/**
	 * @param list<string> $expect
	 * @param list<array<string, string>> $rows
	 * @param array{logs: array<string, string>, stderr: string} $run
	 */
	private function timeMessage(string $intent, array $expect, array $rows, array $run): string
	{
		return $intent
			. "\nexpected:\n" . implode("\n", $expect)
			. "\nactual rows:\n" . $this->formatRows($rows)
			. "\nblock log:\n" . ($run['logs']['block'] === '' ? '(none)' : $run['logs']['block'])
			. "\nunified log:\n" . ($run['logs']['unified'] === '' ? '(none)' : $run['logs']['unified'])
			. ($run['stderr'] !== '' ? "\nchild stderr:\n" . $run['stderr'] : '');
	}

	/** @param list<array<string, string>> $rows
	 * @return list<string>
	 */
	private function projectColumn(array $rows, string $key): array
	{
		$out = [];
		foreach ($rows as $row) {
			$out[] = $row[$key] ?? '';
		}
		return $out;
	}
}
