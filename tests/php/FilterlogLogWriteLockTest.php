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

	private const ROW_WAIT_S = 20.0;

	private const KEPT = "kept row\n";

	/** @return array<string, array{0: string, 1: list<string>}> */
	public static function lockedLogs(): array
	{
		return [
			'unified.log locked, two blocked packets' => ['unified.log', ['block', 'block']],
			'ip_block.log locked, two blocked packets, then a DNS reply row' => ['ip_block.log', ['block', 'block', 'reply']],
			'unified.log locked, a DNSBL row, a DNS reply row, then a blocked packet' => ['unified.log', ['dnsbl', 'reply', 'block']],
		];
	}

	/** @param list<string> $kinds */
	#[DataProvider('lockedLogs')]
	public function testTheDaemonGoesOnWhileALogStaysLocked(string $locked, array $kinds): void
	{
		$lines = [];
		$port = 8000;
		foreach ($kinds as $kind) {
			$lines[] = match ($kind) {
				'dnsbl' => 'DNSBL-python,' . date('M d H:i:s') . ',blocked.example,192.0.2.20,Unknown,DNSBL,DNSBL_Test,blocked.example,Test_Feed,+,A',
				'reply' => 'DNS-reply,' . date('M d H:i:s') . ',resolve,A,IN,192.0.2.20,ok.example,198.51.100.1,US,',
				'block' => $this->blockLine((string) $port++),
			};
		}
		$blocked = count(array_keys($kinds, 'block', TRUE));

		$holder = NULL;
		try {
			$run = $this->runFilterlogLines(...$this->lockedRun($lines, $locked, $holder));
			$this->assertSame(
				self::KEPT,
				(string) file_get_contents($run['root'] . '/log/' . $locked),
				"the locked {$locked} is left as it was\nchild stderr:\n" . $run['stderr']
			);
		} finally {
			$this->release($holder);
		}

		if ($locked === 'unified.log') {
			$rows = $this->parseIpLog($run['logs']['block']);
			$this->assertCount($blocked, $rows, "ip_block.log has one row per blocked packet\nrows:\n" . $this->formatRows($rows) . "\nchild stderr:\n" . $run['stderr']);
			$this->assertSame(array_fill(0, $blocked, 'pfB_Threats_v4'), array_column($rows, 'alias'), 'each ip_block.log row names the alias');
			return;
		}
		// A blocked packet's unified.log copy follows its ip_block.log row, so only the DNS reply row is there.
		$rows = $this->unifiedRows($run['logs']['unified']);
		$this->assertSame(
			array_values(array_filter($lines, static fn (string $line): bool => str_starts_with($line, 'DNS-reply,'))),
			$rows,
			"unified.log has the DNS reply row and no copy of a skipped ip_block.log row\nrows:\n" . implode("\n", $rows) . "\nchild stderr:\n" . $run['stderr']
		);
	}

	/**
	 * Scenario: the first packet of a flow arrives while ip_block.log is locked, the next one after the lock is gone.
	 * Then the next packet's row starts the flow ('+'), as no row of the flow is in ip_block.log,
	 * and unified.log has one row for the flow, the next packet's.
	 */
	public function testThePacketAfterASkippedRowStartsTheFlowAgain(): void
	{
		$line = $this->blockLine('8000');
		$reply = 'DNS-reply,' . date('M d H:i:s') . ',resolve,A,IN,192.0.2.20,ok.example,198.51.100.1,US,';
		$holder = NULL;
		$args = $this->lockedRun([$line, $reply], 'ip_block.log', $holder);
		$args[] = function (string $root, $input) use ($line, $reply, &$holder): void {
			// The DNS reply row is written after the skipped ip_block.log row: the first packet is done.
			$this->awaitText($root . '/log/unified.log', $reply);
			$this->release($holder);
			fwrite($input, $line . "\n");
		};
		try {
			$run = $this->runFilterlogLines(...$args);
		} finally {
			$this->release($holder);
		}

		$this->assertStringStartsWith(self::KEPT, $run['logs']['block'], 'ip_block.log keeps its earlier row');
		$rows = $this->parseIpLog(substr($run['logs']['block'], strlen(self::KEPT)));
		$this->assertSame(
			[['alias' => 'pfB_Threats_v4', 'dup' => '+']],
			$this->projectRows($rows, ['alias', 'dup']),
			"the second packet is written as the first row of its flow\nrows:\n" . $this->formatRows($rows) . "\nchild stderr:\n" . $run['stderr']
		);
		$unified = array_values(array_filter($this->unifiedRows($run['logs']['unified']), static fn (string $row): bool => str_starts_with($row, 'Block,')));
		$this->assertSame(
			['Block,' . $rows[0]['line']],
			$unified,
			"unified.log has one row for the flow, the one ip_block.log has\nrows:\n" . implode("\n", $unified)
		);
	}

	/** A log locked only for a moment does not lose its row: the lock wait is longer than 0 s. */
	public function testTheLockWaitIsLongerThanZero(): void
	{
		$wait = (new ReflectionFunction('pfb_log_append'))->getParameters()[2];
		$this->assertTrue($wait->isDefaultValueAvailable(), 'pfb_log_append() has a default lock wait');
		$this->assertGreaterThan(0.0, $wait->getDefaultValue(), 'the default lock wait is longer than 0 s');
	}

	/**
	 * Scenario: a flow's first row is in ip_block.log, a repeat arrives while the log is locked, another after the lock is gone.
	 * Then the last packet is still a repeat ('-'), as the flow's first row is in the log.
	 */
	public function testARepeatAfterASkippedRepeatStaysARepeat(): void
	{
		$line = $this->blockLine('8000');
		$reply = 'DNS-reply,' . date('M d H:i:s') . ',resolve,A,IN,192.0.2.20,ok.example,198.51.100.1,US,';
		$holder = NULL;
		$args = [
			[['tracker' => self::TRACKER, 'action' => 'block', 'alias' => 'pfB_Threats_v4']],
			[$line],
			['deny/Abuse_v4.txt' => "203.0.113.10\n"],
			[],
			NULL,
			function (string $root, $input) use ($line, $reply, &$holder): void {
				$path = $root . '/log/ip_block.log';
				$this->awaitRow($path);
				$holder = fopen($path, 'c');
				$this->assertIsResource($holder, 'fixture: open the log to lock it');
				$this->assertTrue(flock($holder, LOCK_EX | LOCK_NB), 'fixture: lock the log');
				fwrite($input, $line . "\n" . $reply . "\n");
				fflush($input);
				// The DNS reply row is written after the repeat: the repeat is done.
				$this->awaitText($root . '/log/unified.log', $reply);
				$this->release($holder);
				fwrite($input, $line . "\n");
			},
		];
		try {
			$run = $this->runFilterlogLines(...$args);
		} finally {
			$this->release($holder);
		}

		$rows = $this->parseIpLog($run['logs']['block']);
		$this->assertSame(
			['+', '-'],
			array_column($rows, 'dup'),
			"the flow keeps its first row; the last packet is a repeat\nrows:\n" . $this->formatRows($rows) . "\nchild stderr:\n" . $run['stderr']
		);
	}

	private function blockLine(string $port): string
	{
		return $this->filterlogLine([
			'tracker' => self::TRACKER,
			'src' => '203.0.113.10',
			'dport' => $port,
			'stamp' => $this->bsdPrefix(time() - 60),
		], 'block');
	}

	/**
	 * Arguments for runFilterlogLines(): $locked holds KEPT and is locked by $holder before the daemon starts.
	 *
	 * @param list<string> $lines
	 * @param resource|null $holder
	 * @return list<mixed>
	 */
	private function lockedRun(array $lines, string $locked, &$holder): array
	{
		return [
			[['tracker' => self::TRACKER, 'action' => 'block', 'alias' => 'pfB_Threats_v4']],
			$lines,
			['deny/Abuse_v4.txt' => "203.0.113.10\n"],
			[],
			function (string $root) use ($locked, &$holder): void {
				$path = $root . '/log/' . $locked;
				file_put_contents($path, self::KEPT);
				$holder = fopen($path, 'c');
				$this->assertIsResource($holder, 'fixture: open the log to lock it');
				$this->assertTrue(flock($holder, LOCK_EX | LOCK_NB), 'fixture: lock the log');
			},
		];
	}

	/** @param resource|null $holder */
	private function release(&$holder): void
	{
		if (is_resource($holder)) {
			flock($holder, LOCK_UN);
			fclose($holder);
		}
		$holder = NULL;
	}

	/** Return once $path ends with a whole row. */
	private function awaitRow(string $path): void
	{
		$deadline = microtime(TRUE) + self::ROW_WAIT_S;
		do {
			clearstatcache(TRUE, $path);
			if (is_file($path) && str_ends_with((string) file_get_contents($path), "\n")) {
				return;
			}
			usleep(10000);
		} while (microtime(TRUE) < $deadline);
		$this->fail('fixture: the daemon wrote no row to ' . basename($path) . ' within ' . (int) self::ROW_WAIT_S . ' s');
	}

	/** Return once $path holds $text as a whole row. */
	private function awaitText(string $path, string $text): void
	{
		$deadline = microtime(TRUE) + self::ROW_WAIT_S;
		do {
			clearstatcache(TRUE, $path);
			if (is_file($path) && str_contains((string) file_get_contents($path), $text . "\n")) {
				return;
			}
			usleep(10000);
		} while (microtime(TRUE) < $deadline);
		$this->fail('fixture: the daemon wrote no "' . $text . '" row to ' . basename($path) . ' within ' . (int) self::ROW_WAIT_S . ' s');
	}

	/** @return list<string> */
	private function unifiedRows(string $text): array
	{
		return array_values(array_filter(explode("\n", $text), static fn (string $line): bool => $line !== ''));
	}
}
