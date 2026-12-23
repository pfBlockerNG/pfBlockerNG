<?php

declare(strict_types=1);

require_once __DIR__ . '/FilterlogDaemonTrait.php';

use PHPUnit\Framework\TestCase;

/**
 * issue #5478: an answer looked up while an update ends is not kept in the filter-log lookup cache.
 *
 * Scenario: the daemon looks up a blocked packet's feed in the lists; while it does, an update moves the address
 * to another feed and deletes the lookup cache (ipcache), as an update does when its lists changed.
 * Given a second packet of the same address and alias after the update,
 * Then the first packet's row names the feed it found, the second packet's row names the feed of the new lists,
 * and the cache holds the answer from the new lists only.
 */
final class FilterlogIpcacheChangedListsTest extends TestCase
{
	use FilterlogDaemonTrait;

	private const TRACKER = '5478001';

	private const HOST = '203.0.113.10';

	public function testAnAnswerFromListsThatChangedDuringTheLookupIsNotCached(): void
	{
		$run = $this->runFilterlogLines(
			[['tracker' => self::TRACKER, 'action' => 'block', 'alias' => 'pfB_Threats_v4']],
			[$this->blockLine('8000'), $this->blockLine('8001')],
			['deny/Abuse_v4.txt' => self::HOST . "\n"],
			[],
			function (string $root): void {
				$this->assertTrue(file_put_contents($root . '/grep', $this->updateDuringLookup($root)) !== FALSE, 'fixture: write the lookup step');
				$this->assertTrue(chmod($root . '/grep', 0755), 'fixture: make the lookup step runnable');
			},
			NULL,
			['grep' => '{root}/grep'],
		);

		$this->assertFileExists($run['root'] . '/update-done', "fixture: the update ran during the first lookup\nchild stderr:\n" . $run['stderr']);
		$rows = $this->projectRows($this->parseIpLog($run['logs']['block']), ['feed', 'entry']);
		$cache = $this->ipcacheFor($run['cache'], self::HOST);
		$this->assertSame(
			[
				'rows' => [
					['feed' => 'Abuse_v4', 'entry' => self::HOST],
					['feed' => 'Other_v4', 'entry' => self::HOST],
				],
				'cache' => [['host' => self::HOST, 'feed' => 'Other_v4', 'entry' => self::HOST]],
			],
			['rows' => $rows, 'cache' => $cache],
			"the first row names the feed it found, the next one the feed of the new lists; the cache holds the new answer only\n"
			. "rows:\n" . $this->formatRows($rows) . "\ncache:\n" . $this->formatRows($cache) . "\nchild stderr:\n" . $run['stderr']
		);
	}

	/**
	 * Scenario: as above, with a feed whose name has a character the log escapes.
	 * Then the first packet's row, whose answer is not cached, has the feed name escaped as every other row has.
	 */
	public function testTheRowOfAnAnswerThatIsNotCachedIsWrittenAsEveryOtherRow(): void
	{
		$run = $this->runFilterlogLines(
			[['tracker' => self::TRACKER, 'action' => 'block', 'alias' => 'pfB_Threats_v4']],
			[$this->blockLine('8000'), $this->blockLine('8001')],
			['deny/Abuse&Co_v4.txt' => self::HOST . "\n"],
			[],
			function (string $root): void {
				$this->assertTrue(file_put_contents($root . '/grep', $this->updateDuringLookup($root, 'Abuse&Co_v4')) !== FALSE, 'fixture: write the lookup step');
				$this->assertTrue(chmod($root . '/grep', 0755), 'fixture: make the lookup step runnable');
			},
			NULL,
			['grep' => '{root}/grep'],
		);

		$this->assertFileExists($run['root'] . '/update-done', "fixture: the update ran during the first lookup\nchild stderr:\n" . $run['stderr']);
		$rows = $this->projectRows($this->parseIpLog($run['logs']['block']), ['feed', 'entry']);
		$this->assertSame(
			[
				['feed' => 'Abuse&amp;Co_v4', 'entry' => self::HOST],
				['feed' => 'Other_v4', 'entry' => self::HOST],
			],
			$rows,
			"the first row has the feed name escaped\nrows:\n" . $this->formatRows($rows) . "\nchild stderr:\n" . $run['stderr']
		);
	}

	/**
	 * A grep that, on the first lookup in the lists, answers from the lists as they are and then does what an
	 * update ending does: the address moves from $feed to another feed and the lookup cache is deleted.
	 */
	private function updateDuringLookup(string $root, string $feed = 'Abuse_v4'): string
	{
		$old = escapeshellarg($root . '/deny/' . $feed . '.txt');
		$deny = escapeshellarg($root . '/deny');
		$done = escapeshellarg($root . '/update-done');
		$cache = escapeshellarg($root . '/db/ip_cache.sqlite');
		$host = escapeshellarg(self::HOST);
		return <<<SH
			#!/bin/sh
			case "\$*" in
			*{$root}/deny/*)
				if [ ! -e {$done} ]; then
					out=\$(/usr/bin/grep "\$@")
					rc=\$?
					true > {$old}
					echo {$host} > {$deny}/Other_v4.txt
					rm -f {$cache}
					true > {$done}
					[ -n "\$out" ] && printf '%s\\n' "\$out"
					exit \$rc
				fi
				;;
			esac
			exec /usr/bin/grep "\$@"
			SH;
	}

	private function blockLine(string $port): string
	{
		return $this->filterlogLine([
			'tracker' => self::TRACKER,
			'src' => self::HOST,
			'dport' => $port,
			'stamp' => $this->bsdPrefix(time() - 60),
		], 'block');
	}
}
