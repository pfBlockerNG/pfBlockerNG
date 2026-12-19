<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_cron.inc';

/**
 * Scenario: a feed reaches the Download Failure Threshold.
 *
 * Given a threshold of 1 and one download failure for the feed already logged today
 * When the scheduled detector evaluates the feed
 * Then it stops retrying for the day, and its log line says that the last good list stays in use,
 *      because a failed feed keeps its last good list at any failure count and this line is the
 *      only daily signal that the feed is being served from an older copy.
 */
#[CoversFunction('pfb_update_check')]
final class UpdateCheckRetryCapLogTest extends TestCase
{
	/** @var array<string,array{bool,mixed}> */
	private array $saved = [];

	private string $sandbox;

	protected function setUp(): void
	{
		foreach (['pfb', 'config'] as $name) {
			$this->saved[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$this->sandbox = sys_get_temp_dir() . '/pfb_retry_cap_log_' . getmypid() . '_' . uniqid();
		foreach (['txt', 'orig'] as $sub) {
			$this->assertTrue(mkdir("{$this->sandbox}/{$sub}", 0777, TRUE), "failed to create {$sub}");
		}
		$GLOBALS['pfb']['log']           = "{$this->sandbox}/pfblockerng.log";
		$GLOBALS['pfb']['errlog']        = "{$this->sandbox}/error.log";
		$GLOBALS['pfb']['runlog']        = '';
		$GLOBALS['pfb']['runlog_active'] = FALSE;
		$GLOBALS['pfb']['dbdir']         = $this->sandbox;
		$GLOBALS['pfb']['skipfeed']      = 1;
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->sandbox);
		foreach ($this->saved as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
	}

	public function testTheRetryCapLineSaysTheLastGoodListStaysInUse(): void
	{
		$today = date('Y-m-d H:i:s');
		$this->assertNotFalse(
			file_put_contents($GLOBALS['pfb']['errlog'], "{$today}  [ pfB_Capped_v4 - Capped_v4 ] Download FAIL\n"),
			'failed to seed the failure count'
		);

		$result = pfb_update_check('Capped_v4', 'http://203.0.113.10/list.txt',
			"{$this->sandbox}/txt", "{$this->sandbox}/orig", '', '', '_v4');

		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertSame(PfbScheduleTerminalResult::RetryCapReached, $result, "the threshold must stop retries; log:\n{$log}");
		$this->assertStringContainsString(
			'Max daily download failure attempts exceeded. The last good list, if any, stays in use.',
			$log,
			'the retry-cap line must say that the feed keeps its last good list'
		);
	}

	private function seedFailures(int $count): void
	{
		$line = date('Y-m-d H:i:s') . "  [ pfB_Capped_v4 - Capped_v4 ] Download FAIL\n";
		$this->assertNotFalse(file_put_contents($GLOBALS['pfb']['errlog'], str_repeat($line, $count)), 'failed to seed the failure count');
	}

	private function check(): ?PfbScheduleTerminalResult
	{
		return pfb_update_check('Capped_v4', 'http://203.0.113.10/list.txt',
			"{$this->sandbox}/txt", "{$this->sandbox}/orig", '', '', '_v4');
	}

	public function testTheRetryCapKeepsTheStagedListAndDropsOnlyTheRetryMarker(): void
	{
		$this->seedFailures(1);
		$staged = "{$this->sandbox}/txt/Capped_v4.txt";
		$marker = "{$this->sandbox}/txt/Capped_v4.fail";
		$this->assertNotFalse(file_put_contents($staged, "198.51.100.7\n"), 'failed to stage the last good list');
		$this->assertTrue(touch($marker), 'failed to write the retry marker');

		$this->assertSame(PfbScheduleTerminalResult::RetryCapReached, $this->check(), 'precondition: the threshold is reached');

		$this->assertFileExists($staged, 'the last good list stays staged at the threshold');
		$this->assertSame("198.51.100.7\n", (string) file_get_contents($staged), 'and unchanged');
		$this->assertFileDoesNotExist($marker, 'retries stop for the day: the retry marker goes');
	}

	public function testAFeedWithNoFailureTodayIsNotCapped(): void
	{
		$this->assertNotSame(PfbScheduleTerminalResult::RetryCapReached, $this->check());
		$this->assertStringNotContainsString('Max daily download failure attempts exceeded', (string) @file_get_contents($GLOBALS['pfb']['log']));
	}

	public function testNoLimitNeverCaps(): void
	{
		$GLOBALS['pfb']['skipfeed'] = 0;
		$this->seedFailures(3);
		$this->assertNotSame(PfbScheduleTerminalResult::RetryCapReached, $this->check(), "'0' (No Limit) never stops retries");
		$this->assertStringNotContainsString('Max daily download failure attempts exceeded', (string) @file_get_contents($GLOBALS['pfb']['log']));
	}
}
