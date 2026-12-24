<?php

declare(strict_types=1);

require_once __DIR__ . '/FilterlogDaemonTrait.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #5544: a database open error does not hold up the filter-log daemon while error.log stays locked.
 *
 * pfb_open_sqlite() writes its error messages to error.log; the daemon opens the IP cache for each new IP row.
 */
final class FilterlogErrorLogLockTest extends TestCase
{
	use FilterlogDaemonTrait;

	private const TRACKER = '5544001';

	private const KEPT = "kept row\n";

	/** @return array<string, array{0: string}> what is in the place of the IP cache database */
	public static function brokenCaches(): array
	{
		return [
			'a folder: both open attempts fail' => ['folder'],
			'a file that is not a database: the WAL setting fails' => ['not a database'],
		];
	}

	/**
	 * Scenario: the IP cache cannot be used and another process keeps error.log locked for the whole run.
	 * Given a blocked packet,
	 * When the daemon reads it and its input ends,
	 * Then it ends on its own (the lock is still held), ip_block.log has the packet's row,
	 * and the locked error.log is left as it was.
	 */
	#[DataProvider('brokenCaches')]
	public function testTheDaemonGoesOnWhileErrorLogStaysLockedAndTheCacheCannotBeUsed(string $cache): void
	{
		$holder = NULL;
		try {
			$run = $this->runFilterlogLines(
				[['tracker' => self::TRACKER, 'action' => 'block', 'alias' => 'pfB_Threats_v4']],
				[$this->blockLine()],
				['deny/Abuse_v4.txt' => "203.0.113.10\n"],
				[],
				function (string $root) use ($cache, &$holder): void {
					$this->brokenCache($root, $cache);
					$path = $root . '/log/error.log';
					file_put_contents($path, self::KEPT);
					$holder = fopen($path, 'c');
					$this->assertIsResource($holder, 'fixture: open error.log to lock it');
					$this->assertTrue(flock($holder, LOCK_EX | LOCK_NB), 'fixture: lock error.log');
				},
			);
			$this->assertSame(
				self::KEPT,
				(string) file_get_contents($run['root'] . '/log/error.log'),
				"the locked error.log is left as it was\nchild stderr:\n" . $run['stderr']
			);
		} finally {
			if (is_resource($holder)) {
				flock($holder, LOCK_UN);
				fclose($holder);
			}
		}

		$rows = $this->parseIpLog($run['logs']['block']);
		$this->assertSame(
			['pfB_Threats_v4'],
			array_column($rows, 'alias'),
			"ip_block.log has the blocked packet's row\nrows:\n" . $this->formatRows($rows) . "\nchild stderr:\n" . $run['stderr']
		);
	}

	/** @return array<string, array{0: string, 1: list<string>}> the broken cache and the messages error.log gets for it */
	public static function unlockedMessages(): array
	{
		return [
			'a folder' => ['folder', ['DNSBL_SQL: Failed to open DB - Query ip cache', 'DNSBL_SQL: Failed to open DB 2nd attempt - Query ip cache']],
			'a file that is not a database' => ['not a database', ['DNSBL_SQL: Failed to enable WAL (file is not a database) - Query ip cache', 'DNSBL_SQL: Database failure (file is not a database) - Query ip cache']],
		];
	}

	/**
	 * Scenario: the IP cache cannot be used and error.log is not locked.
	 * Then error.log gets the message of each failed step.
	 *
	 * @param list<string> $messages
	 */
	#[DataProvider('unlockedMessages')]
	public function testAnOpenErrorIsWrittenToAnUnlockedErrorLog(string $cache, array $messages): void
	{
		$run = $this->runFilterlogLines(
			[['tracker' => self::TRACKER, 'action' => 'block', 'alias' => 'pfB_Threats_v4']],
			[$this->blockLine()],
			['deny/Abuse_v4.txt' => "203.0.113.10\n"],
			[],
			function (string $root) use ($cache): void {
				$this->brokenCache($root, $cache);
			},
		);

		$errors = (string) @file_get_contents($run['root'] . '/log/error.log');
		foreach ($messages as $message) {
			$this->assertStringContainsString($message, $errors, "error.log has \"{$message}\"\nerror.log:\n{$errors}");
		}
	}

	private function brokenCache(string $root, string $kind): void
	{
		$path = $root . '/db/ip_cache.sqlite';
		if ($kind === 'folder') {
			// Every open of a folder fails.
			$this->assertTrue(mkdir($path), 'fixture: put a folder where the IP cache goes');
			return;
		}
		// Opens, but no statement on it runs.
		$this->assertSame(4096, file_put_contents($path, str_repeat('x', 4096)), 'fixture: put a file that is not a database where the IP cache goes');
	}

	private function blockLine(): string
	{
		return $this->filterlogLine([
			'tracker' => self::TRACKER,
			'src' => '203.0.113.10',
			'dport' => '8000',
			'stamp' => $this->bsdPrefix(time() - 60),
		], 'block');
	}
}
