<?php

declare(strict_types=1);

require_once __DIR__ . '/FilterlogDaemonTrait.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #5406: a log file another process keeps locked does not hold up the filter-log daemon.
 *
 * Scenario: another process holds an exclusive lock on one of the daemon's logs for the whole run.
 * Given lines that write to that log and to the other one,
 * When the daemon reads them and its input ends,
 * Then it ends on its own (the lock is still held), the other log has every row,
 * and the locked log is left as it was.
 */
final class FilterlogLogWriteLockTest extends TestCase
{
	use FilterlogDaemonTrait;

	private const TRACKER = '5406001';

	/** @return array<string, array{0: string, 1: list<string>, 2: int, 3: int}> */
	public static function lockedLogs(): array
	{
		return [
			'unified.log locked, two blocked packets' => ['unified.log', ['block', 'block'], 2, 0],
			'ip_block.log locked, two blocked packets' => ['ip_block.log', ['block', 'block'], 0, 2],
			'unified.log locked, a DNSBL row, a DNS reply row, then a blocked packet' => ['unified.log', ['dnsbl', 'reply', 'block'], 1, 0],
		];
	}

	/** @param list<string> $kinds */
	#[DataProvider('lockedLogs')]
	public function testTheDaemonGoesOnWhileALogStaysLocked(string $locked, array $kinds, int $blockRows, int $unifiedRows): void
	{
		$lines = [];
		$port = 8000;
		foreach ($kinds as $kind) {
			$lines[] = match ($kind) {
				'dnsbl' => 'DNSBL-python,' . date('M d H:i:s') . ',blocked.example,192.0.2.20,Unknown,DNSBL,DNSBL_Test,blocked.example,Test_Feed,+,A',
				'reply' => 'DNS-reply,' . date('M d H:i:s') . ',resolve,A,IN,192.0.2.20,ok.example,198.51.100.1,US,',
				default => $this->filterlogLine([
					'tracker' => self::TRACKER,
					'src' => '203.0.113.10',
					'dport' => (string) $port++,
					'stamp' => $this->bsdPrefix(time() - 60),
				], 'block'),
			};
		}

		$holder = NULL;
		$before = '';
		try {
			$run = $this->runFilterlogLines(
				[['tracker' => self::TRACKER, 'action' => 'block', 'alias' => 'pfB_Threats_v4']],
				$lines,
				['deny/Abuse_v4.txt' => "203.0.113.10\n"],
				[],
				function (string $root) use ($locked, &$holder, &$before): void {
					$path = $root . '/log/' . $locked;
					$before = "kept row\n";
					file_put_contents($path, $before);
					$holder = fopen($path, 'c');
					$this->assertIsResource($holder, 'fixture: open the log to lock it');
					$this->assertTrue(flock($holder, LOCK_EX | LOCK_NB), 'fixture: lock the log');
				}
			);
			$lockedNow = $run['root'] . '/log/' . $locked;
			$this->assertSame(
				$before,
				(string) file_get_contents($lockedNow),
				"the locked {$locked} is left as it was\nchild stderr:\n" . $run['stderr']
			);
		} finally {
			if (is_resource($holder)) {
				flock($holder, LOCK_UN);
				fclose($holder);
			}
		}

		$block = $locked === 'ip_block.log' ? [] : $this->parseIpLog($run['logs']['block']);
		$unified = $locked === 'unified.log' ? [] : array_values(array_filter(explode("\n", $run['logs']['unified']), static fn (string $line): bool => $line !== ''));
		$this->assertCount(
			$blockRows,
			$block,
			"ip_block.log has one row per blocked packet\nrows:\n" . $this->formatRows($block) . "\nchild stderr:\n" . $run['stderr']
		);
		$this->assertCount(
			$unifiedRows,
			$unified,
			"unified.log has one row per blocked packet\nrows:\n" . implode("\n", $unified) . "\nchild stderr:\n" . $run['stderr']
		);
		foreach ($block as $row) {
			$this->assertSame('pfB_Threats_v4', $row['alias'], 'each ip_block.log row names the alias: ' . $row['line']);
		}
		foreach ($unified as $row) {
			$this->assertStringStartsWith('Block,', $row, 'each unified.log row is a block row');
		}
	}
}
