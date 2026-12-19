<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * issue #3515 -- pfB-DNS saves its toggle and DNS General saves DNS Reply Logging, while write_config() writes the
 * whole copy of config.xml the request read when it started. An apply's Resolver move (snapshot, moved interface) that
 * landed in between would be overwritten with the values this request loaded.
 *
 * The page takes the config lock the apply's Resolver move takes, reads config.xml afresh under it, writes its own leaves
 * and holds the lock through write_config():
 *   - the move the apply made survives either page's save, and that page's posted toggle or preference is saved;
 *   - a lock that stays taken, or a failed fresh read, is an input error: nothing is written;
 *   - a config.xml write that throws still releases the lock.
 *   - a failed save re-displays the reply-logging preference the form submitted, not the stored one;
 *
 * The save runs in a child process (support/DnsSaveWorker.php: the page's real save code over the doubles), because the
 * page ends with exit().
 */
final class DnsSettingsSaveRaceTest extends TestCase
{
	private const DNS = 'installedpackages/pfblockerngdns/config/0';
	private const DNSBL = 'installedpackages/pfblockerngdnsblsettings/config/0';
	private const SAVED = 'installedpackages/pfblockerngdns/config/0/pfb_dns_saved';

	/** @return array{disk:array,events:list<list<string>>,lockHeld:bool,inputErrors:list<string>} */
	private function runScenario(string $scenario, bool $general = FALSE): array
	{
		$dir = sys_get_temp_dir() . '/pfb_dns_save_race_' . bin2hex(random_bytes(6));
		mkdir($dir, 0700, TRUE);
		$result = "{$dir}/result.json";
		try {
			$process = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/DnsSaveWorker.php', $scenario, $result, $general ? 'general' : 'dns'], 60.0);
			$this->assertFileExists($result, "the worker reported nothing (exit {$process['exit']}): {$process['stderr']}");
			return json_decode((string) file_get_contents($result), TRUE, 512, JSON_THROW_ON_ERROR);
		} finally {
			@unlink($result);
			@rmdir($dir);
		}
	}

	private static function at(array $config, string $path): mixed
	{
		foreach (explode('/', $path) as $key) {
			if (!is_array($config) || !array_key_exists($key, $config)) {
				return NULL;
			}
			$config = $config[$key];
		}
		return $config;
	}

	public function testPfbDnsSaveKeepsTheMoveAndItsSnapshotAndDoesNotChangeTheSharedPreference(): void
	{
		$result = $this->runScenario('interleave');

		$this->assertSame([], $result['inputErrors'], 'the posted form is valid');
		$this->assertSame('', self::at($result['disk'], self::DNS . '/pfb_dns'), 'the toggle is saved as posted: Off');
		$this->assertSame('on', self::at($result['disk'], self::DNSBL . '/pfb_py_reply'), 'pfB-DNS must not change the preference now owned by DNS General');
		$this->assertSame('lo0', self::at($result['disk'], 'unbound/active_interface'), 'the Resolver move the apply made is kept');
		$this->assertNotSame('', (string) self::at($result['disk'], self::SAVED), 'and so is its snapshot');
		$this->assertFalse($result['lockHeld'], 'the lock is released');
	}

	public function testGeneralSaveKeepsTheMoveAndItsSnapshotAndSavesThePreference(): void
	{
		$result = $this->runScenario('interleave', TRUE);
		$this->assertSame([], $result['inputErrors']);
		$this->assertSame('', self::at($result['disk'], self::DNSBL . '/pfb_py_reply'));
		$this->assertSame('on', self::at($result['disk'], self::DNS . '/pfb_dns'));
		$this->assertSame('lo0', self::at($result['disk'], 'unbound/active_interface'));
		$this->assertNotEmpty(self::at($result['disk'], self::SAVED));
		$this->assertFalse($result['lockHeld']);
	}

	public function testALockThatStaysTakenIsAnInputErrorThatSavesNothing(): void
	{
		$result = $this->runScenario('lock_taken');

		$this->assertCount(1, $result['inputErrors']);
		$this->assertSame('on', self::at($result['disk'], self::DNS . '/pfb_dns'), 'nothing posted was saved');
		$this->assertNotContains('write', array_map(static fn (array $event): string => $event[0], $result['events']));
		$this->assertFalse($result['lockHeld']);
	}

	public function testAFailedFreshReadIsAnInputErrorThatSavesNothingAndReleasesTheLock(): void
	{
		$result = $this->runScenario('read_fails');

		$this->assertCount(1, $result['inputErrors']);
		$this->assertSame('on', self::at($result['disk'], self::DNS . '/pfb_dns'), 'nothing posted was saved');
		$this->assertNotContains('write', array_map(static fn (array $event): string => $event[0], $result['events']));
		$this->assertFalse($result['lockHeld']);
	}

	public function testAWriteThatThrowsStillReleasesTheConfigLock(): void
	{
		$result = $this->runScenario('write_throws');

		$this->assertFalse($result['lockHeld'], 'the lock is released even when config.xml cannot be written');
	}

	/** @return array<string,array{string}> the failed saves: the lock stays taken, the fresh read fails, pfSense refuses the write */
	public static function failedSaves(): array
	{
		return [
			'the config lock stays taken'     => ['lock_taken'],
			'the fresh config.xml read fails' => ['read_fails'],
			'pfSense refuses the write'       => ['write_refused'],
			'config.xml file write fails'      => ['write_failed'],
		];
	}

	#[DataProvider('failedSaves')]
	public function testAFailedSaveRedisplaysTheSubmittedReplyLoggingPreferenceNotTheStoredOne(string $scenario): void
	{
		// Given the stored preference On, and a form that posts it Off (the checkbox absent)
		$result = $this->runScenario($scenario, TRUE);

		// Then the save is an input error, the form comes back with the submitted Off, and nothing was saved
		$this->assertNotSame([], $result['inputErrors'], 'before: the save failed');
		$this->assertSame('', $result['reply'], 'the form re-displays the preference it submitted, not the stored one');
		$this->assertSame('on', self::at($result['disk'], self::DNSBL . '/pfb_py_reply'), 'and config.xml keeps the stored preference');
		$this->assertFalse($result['pendingMarked'], 'a failed save marks no pending change');
		$this->assertTrue($result['returned'], 'a failed save renders its errors instead of exiting through a redirect');
	}

	private const GENERAL_SAVE = '[pfBlockerNG] save DNS General settings';
	private const GEN = 'installedpackages/pfblockerng/config/0';
	private const APPLY_ERROR = 'DNS General settings saved, but the Resolver VIP/advertisement could not be written; it is retried at the next Update or save.';
	private const GENERAL_WRITE_ERROR = 'DNS General: the configuration could not be written, so these settings were not saved. Save again in a moment.';

	/** @return array<string,array{string,string}> a Resolver apply write that fails after the page write, and that write */
	public static function failedApplyWrites(): array
	{
		return [
			'the listener VIP write is refused'    => ['vip_write_refused', 'pfBlockerNG: saving DNSBL auto-VIP changes'],
			'the advertisement write is refused'   => ['advert_write_fails', 'pfBlockerNG: saving DNS listener advertisements'],
		];
	}

	/**
	 * Given a DNS General save that selects a listener VIP, When the page's own write succeeds but a Resolver VIP or
	 * advertisement write is refused, Then the page write came first and config.xml holds the posted settings, the one
	 * error says they are saved and the apply is retried, and the change stays pending for the next Update.
	 */
	#[DataProvider('failedApplyWrites')]
	public function testAnApplyWriteThatFailsAfterTheGeneralPageWriteKeepsTheSettingsAndLeavesThemPending(string $scenario, string $failed): void
	{
		$result = $this->runScenario($scenario, TRUE);

		$this->assertSame(self::GENERAL_SAVE, $result['writes'][0] ?? NULL, 'the page write precedes every Resolver apply write');
		$this->assertSame($failed, $result['writes'][array_key_last($result['writes'])], 'nothing is written after the refused apply write');
		$this->assertSame('', self::at($result['disk'], self::DNSBL . '/pfb_py_reply'), 'config.xml holds the posted DNS Reply Logging');
		$this->assertSame('on', self::at($result['disk'], self::GEN . '/pfb_dns_listen_vip'), 'and the posted Resolver addresses');
		$this->assertSame([self::APPLY_ERROR], $result['inputErrors'], 'one error: saved, but the apply is retried');
		$this->assertTrue($result['pendingMarked'], 'the pending change stays marked: the next Update retries the apply');
		$this->assertTrue($result['returned'], 'the page renders its error instead of redirecting');
		$this->assertSame(0, $result['unboundCalls'], 'Unbound is not regenerated for an apply that was not written');
	}

	/** @return array<string,array{string}> a page write pfSense refuses (FALSE) or cannot write (-1) */
	public static function failedPageWrites(): array
	{
		return ['refused (FALSE)' => ['page_write_refused_with_vip'], 'not written (-1)' => ['page_write_failed_with_vip']];
	}

	/**
	 * Given a DNS General save that selects a listener VIP, When pfSense refuses the page's own write, Then the Resolver
	 * apply never runs: no VIP or advertisement write, no live VIP change, nothing marked pending.
	 */
	#[DataProvider('failedPageWrites')]
	public function testAGeneralPageWriteThatFailsNeverReachesTheListenerApplyAndMarksNothing(string $scenario): void
	{
		$result = $this->runScenario($scenario, TRUE);

		$this->assertSame([self::GENERAL_SAVE], $result['writes'], 'the apply never ran: no VIP write, no advertisement write');
		$this->assertSame([self::GENERAL_WRITE_ERROR], $result['inputErrors'], 'the save is an input error');
		$this->assertFalse($result['pendingMarked'], 'nothing is marked pending');
		$this->assertTrue($result['returned'], 'the page renders its error instead of redirecting');
		$this->assertSame('on', self::at($result['disk'], self::DNSBL . '/pfb_py_reply'), 'config.xml keeps the stored preference');
		$this->assertNull(self::at($result['disk'], self::GEN . '/pfb_dns_listen_added'), 'and records no advertisement');
	}
}
