<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/DnsblUpdatePassTrait.php';

/**
 * A change of the Whitelist, or the end of a temporary unlock, is written into the manifest the module reads. When that fails
 * once (the lock is taken, the disk is full), the next Update writes it: what counts is what the manifest holds.
 *
 * The lock is held by this process through a second open file, so each try in the pass runs into its own time limit.
 */
#[CoversFunction('pfb_unbound_python')]
#[CoversFunction('pfb_update_unbound')]
#[CoversFunction('pfb_unbound_py_manifest_behind')]
#[CoversFunction('pfb_dnsbl_unlock_pending')]
#[CoversFunction('pfb_unbound_python_sources_whitelist')]
#[CoversFunction('pfb_unbound_python_sources_patch_or_wait')]
#[CoversFunction('pfb_unbound_python_sources_unlock')]
final class DnsblWhitelistRetryPassTest extends TestCase
{
	use DnsblUpdatePassTrait;

	private function whitelist(string $lines): void
	{
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/whitelist', base64_encode($lines));
	}

	/** @return array{mixed, string} the Whitelist in the manifest, and in the text file */
	private function allowed(): array
	{
		return [$this->manifest()['config']['user_whitelist'] ?? NULL, (string) file_get_contents($GLOBALS['pfb']['unbound_py_wh'])];
	}

	/** Run $step while the manifest cannot be changed. */
	private function whileLocked(callable $step): mixed
	{
		$lock = fopen("{$this->dir}/pfb_py_sources.lock", 'c');
		$this->assertTrue(flock($lock, LOCK_EX));
		try {
			return $step();
		} finally {
			flock($lock, LOCK_UN);
			fclose($lock);
		}
	}

	public function testARemovedEntryIsRemovedByTheNextUpdateWhenTheFirstCouldNot(): void
	{
		$this->loadFeeds('Feed');
		$this->whitelist("old.feed.example\n");
		$this->pass();
		$this->assertSame([['old.feed.example'], "old.feed.example,0\n"], $this->allowed(), 'given: the name is allowed');

		$this->whitelist('');
		$log = $this->whileLocked(fn (): string => $this->pass());
		$this->assertStringContainsString('manifest patch skipped', $log, 'given: the manifest was not changed');
		$this->assertSame(['old.feed.example'], $this->allowed()[0]);
		$this->assertTrue(pfb_pending_changes(), 'the change still waits, and the page shows it');

		$log = $this->pass();
		$this->assertSame([[], ''], $this->allowed(), $log);
		$this->assertFalse(pfb_pending_changes());
	}

	/** The state an earlier failure left: the text file has the change, the manifest has not. */
	public function testAManifestThatFellBehindTheTextFileIsBroughtUpToDate(): void
	{
		$this->loadFeeds('Feed');
		$this->assertTrue(pfb_unbound_python_sources_patch('user_whitelist', ['old.feed.example']));
		$this->assertSame([['old.feed.example'], ''], $this->allowed(), 'given');

		$log = $this->pass();

		$this->assertSame([[], ''], $this->allowed(), $log);

		$this->assertFalse(pfb_unbound_python('enabled'), 'given: nothing asks for a restart of the Resolver');
		$this->assertTrue(pfb_unbound_python_sources_patch('user_whitelist', ['old.feed.example']));
		$this->assertTrue(pfb_unbound_python('enabled'), 'the Resolver has to take the corrected manifest');
		$this->assertSame([[], ''], $this->allowed());
	}

	/** The new lists do not fit in RAM: the published ones stay, and with them the Whitelist, until an Update can publish. */
	public function testAPassThatPublishesNothingLeavesTheWhitelistAlone(): void
	{
		$this->loadFeeds('Feed');
		$this->whitelist("old.feed.example\n");
		$this->source('Feed', 'new');
		touch("{$GLOBALS['pfb']['dnsdir']}/Feed.update");
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		try {
			$log = $this->pass();
		} finally {
			unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		}
		$this->assertStringContainsString('DNSBL update not published', $log, 'given');
		$this->assertSame('old.feed.example', $this->published('Feed'), 'given');
		$this->assertSame([[], ''], $this->allowed(), $log);

		$log = $this->pass();
		$this->assertSame('new.feed.example', $this->published('Feed'), $log);
		$this->assertSame([['old.feed.example'], "old.feed.example,0\n"], $this->allowed(), $log);
	}

	/** The Whitelist icons of the Alerts page write the text file, then the manifest. */
	public function testAFailedChangeFromTheAlertsPageWaitsForTheNextUpdate(): void
	{
		$this->loadFeeds('Feed');
		$this->whitelist("old.feed.example\n");
		$this->pass();
		$this->assertFalse(pfb_pending_changes(), 'given');

		$this->whitelist('');
		pfb_unbound_python_whitelist('alerts');
		$this->assertFalse($this->whileLocked(static fn (): bool => pfb_unbound_python_sources_whitelist()));
		$this->assertSame([['old.feed.example'], ''], $this->allowed(), 'given: only the text file has the change');
		$this->assertTrue(pfb_pending_changes());

		$log = $this->pass();
		$this->assertSame([[], ''], $this->allowed(), $log);
	}

	/** With nothing to change, an Update writes neither file, whatever kinds of entries the Whitelist holds. */
	public function testAnUpdateWithoutAChangeWritesNothing(): void
	{
		$this->loadFeeds('Feed');
		$this->whitelist("www.site.example\n.wild.example # note\nb\u{00FC}cher.example\n-bad-.example\n");
		$this->pass();
		$this->assertNotSame([], $this->allowed()[0], 'given');
		$state = function (): array {
			clearstatcache();
			return [stat($GLOBALS['pfb']['unbound_py_sources'])['ino'], stat($GLOBALS['pfb']['unbound_py_wh'])['ino']];
		};
		$before = $state();

		$log = $this->pass();

		$this->assertSame($before, $state(), $log);
	}

	private function unlocked(): mixed
	{
		return $this->manifest()['config']['user_unlock'] ?? NULL;
	}

	public function testATemporaryUnlockIsLockedByTheNextUpdateWhenTheFirstCouldNot(): void
	{
		$this->loadFeeds('Feed');
		$store = $GLOBALS['pfb']['dnsbl_unlock'];
		file_put_contents($store, "old.feed.example,DNSBL\n");
		$this->assertTrue(pfb_unbound_python_sources_unlock());
		$this->assertSame(['old.feed.example'], $this->unlocked(), 'given: the name is unlocked');

		$this->whileLocked(fn (): string => $this->pass());
		$this->assertSame(['old.feed.example'], $this->unlocked(), 'given: the manifest was not changed');
		$this->assertTrue(pfb_pending_changes());
		$this->assertTrue($GLOBALS['pfb']['dnsbl_data_failed'], 'the Update reports that it is not done');

		$log = $this->pass();
		$this->assertStringNotContainsString('Assembling DNSBL database', $log, 'given: no new manifest is published');
		$this->assertSame([], $this->unlocked(), $log);
		$this->assertFalse($GLOBALS['pfb']['dnsbl_data_failed'], 'and that it is');
		$this->assertFalse(pfb_unlock_pending($store));
		$this->assertFalse(pfb_pending_changes());
	}

	/** The Lock icon of the Alerts page takes the last name out of the store, but the manifest cannot be changed. */
	public function testAFailedLockFromTheAlertsPageIsDoneByTheNextUpdate(): void
	{
		$this->loadFeeds('Feed');
		$store = $GLOBALS['pfb']['dnsbl_unlock'];
		file_put_contents($store, "old.feed.example,DNSBL\n");
		$this->assertTrue(pfb_unbound_python_sources_unlock());

		unlink($store);
		$this->assertFalse($this->whileLocked(static fn (): bool => pfb_unbound_python_sources_unlock()));
		$this->assertSame(['old.feed.example'], $this->unlocked(), 'given: the store is empty, the manifest is not');
		$this->assertTrue(pfb_pending_changes());

		$log = $this->pass();
		$this->assertSame([], $this->unlocked(), $log);
	}

	/** DNSBL is off and its manifest gone, but an unlock was left: there is nothing to lock, so the Update has not failed. */
	public function testAnUnlockLeftFromBeforeDnsblWasTurnedOffIsNoFailure(): void
	{
		PfbConfig::write('dnsbl/pfb_dnsbl', '');
		$store = $GLOBALS['pfb']['dnsbl_unlock'];
		file_put_contents($store, "old.feed.example,DNSBL\n");
		$this->assertFileDoesNotExist($GLOBALS['pfb']['unbound_py_sources'], 'given');

		$log = $this->pass();

		$this->assertFalse(pfb_unlock_pending($store), $log);
		$this->assertFalse($GLOBALS['pfb']['dnsbl_data_failed'], $log);
		$this->assertFalse(pfb_pending_changes(), $log);
	}

	/** Without a manifest nothing is allowed, so nothing waits: DNSBL off must not reload at each Update. */
	public function testAnUnlockWithoutAManifestDoesNotWait(): void
	{
		$this->assertFileDoesNotExist($GLOBALS['pfb']['unbound_py_sources']);

		$this->assertFalse(pfb_unbound_python_sources_unlock());
		$this->assertFalse(pfb_unbound_python_sources_whitelist());

		$this->assertFalse(pfb_unlock_pending($GLOBALS['pfb']['dnsbl_unlock']));
		$this->assertFalse(pfb_pending_changes());
	}
}
