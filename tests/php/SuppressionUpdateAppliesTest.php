<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * An Update applies a change to the Suppression lists or to the Suppression setting wherever it was made.
 * The pass keeps the applied state in {dbdir}/pfb_supp_applied and compares the live state with the copy it read at
 * the start. {dbdir}/pfb_supp_maybe holds entries that may already have been carved into a list; one of those that
 * is no longer suppressed is built back. Entries only added are taken out of the current Deny member lists, including
 * a list that is not rebuilt. An entry removed, or the setting switched off, builds those Deny lists again from their
 * last download before the usual recompute. A Deny list with Advanced Invert lives in the native folder and is built
 * back the same way.
 *
 * Whole passes run on a temp tree. The pf tables are the files of "{dir}/kernel". The list script stands in for
 * iprange: `suppress` drops each exact host, `recompute` copies each snapshot back over the member list.
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_ip_row_unfinished')]
final class SuppressionUpdateAppliesTest extends TestCase
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
		tearDown as private updatePassTearDown;
	}

	private const HOST = '8.8.8.8';
	private const KEEP = '1.1.1.1';
	private const OTHER = '9.9.9.9';
	private const EXTRA = '4.2.2.1';
	private const PRIVATE_HOST = '10.1.1.1';
	private const V6 = '2606:4700:4700::1111';
	private const V6_KEEP = '2606:4700:4700::1001';
	private const V6_EXTRA = '2606:4700:4700::1112';

	protected function setUp(): void
	{
		$this->updatePassSetUp();
		$pfb = &$GLOBALS['pfb'];
		$pfb['snapdir']    = "{$this->dir}/snap";
		$pfb['supptxt']    = "{$this->dir}/pfbsuppression.txt";
		$pfb['supptxt_v6'] = "{$this->dir}/pfbsuppression_v6.txt";
		$pfb['script']     = "{$this->dir}/bin/script.sh";
		mkdir($pfb['snapdir']);
		mkdir("{$this->dir}/kernel");
		unset($pfb);
		$this->installDoubles();
		$this->suppression('on');
	}

	protected function tearDown(): void
	{
		$this->updatePassTearDown();
	}

	public function testAnAddedEntryIsSuppressedOnTheNextUpdate(): void
	{
		$deny   = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$permit = $this->ipGroup('Allow', 'Permit', self::HOST . "\n" . self::KEEP . "\n", 'Permit_Inbound');
		$this->downloaded([$deny, $permit]);
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Feed')), 'given: the Deny list holds the host');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Permit', 'v4', $GLOBALS['pfb']['permitdir'])), 'given: the Permit list holds it too');

		file_put_contents($this->origFile('Feed'), self::EXTRA . "\n", FILE_APPEND);
		$this->suppression('on', self::HOST . "/32\n");
		$this->pass();

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringNotContainsString(self::HOST, $feed, "an entry added since the last applied Update leaves the Deny list\n{$feed}");
		$this->assertStringContainsString(self::KEEP, $feed, 'a host that is not an added entry stays');
		$this->assertStringNotContainsString(self::EXTRA, $feed, 'the pass does not rebuild the list from its last download');
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->aliasFile('Probe')), 'the alias file agrees');
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->tableFile('Probe')), 'the table agrees');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Permit', 'v4', $GLOBALS['pfb']['permitdir'])), 'a Permit list is never suppressed');
		$this->assertSame($this->state('on', [self::HOST . '/32']), $this->fileText($this->recordPath()));
		$this->assertFileDoesNotExist("{$this->recordPath()}.new");
	}

	public function testAnAddedEntryDoesNotRebuildFromTheDownloadOrTheSnapshot(): void
	{
		$this->dedupAndReputation();
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->downloaded([$deny]);
		$snap = $this->snapFile('Feed');
		$this->assertFileExists($snap, 'given: De-Duplication kept the snapshot from before Suppression');
		$frozen = rtrim($this->fileText($snap)) . "\n" . self::OTHER . "\n";
		file_put_contents($snap, $frozen);
		file_put_contents($this->origFile('Feed'), self::EXTRA . "\n", FILE_APPEND);

		$this->suppression('on', self::HOST . "/32\n");
		$this->pass();

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringNotContainsString(self::HOST, $feed, "the added entry is taken out of the current member list\n{$feed}");
		$this->assertStringContainsString(self::KEEP, $feed);
		$this->assertStringNotContainsString(self::OTHER, $feed, 'recompute must not copy the snapshot back over the suppressed list');
		$this->assertStringNotContainsString(self::EXTRA, $feed, 'the pass does not parse the last download');
		$this->assertSame($frozen, $this->fileText($snap), 'the snapshot stays the one from before Suppression');
		$this->assertDoesNotMatchRegularExpression('/^recompute /m', $this->fileText("{$this->dir}/script.log"), 'an addition does not run recompute');
	}

	public function testARemovedEntryIsRebuiltFromTheLastDownload(): void
	{
		$v4 = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$v6 = $this->ipGroup('Six', 'Six', self::V6 . "\n" . self::V6_KEEP . "\n");
		$this->suppression('on', self::HOST . "/32\n");
		$this->downloaded([$v4], [$v6]);
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'given: the feed change already carved the host');
		$this->assertStringContainsString(self::V6, $this->fileText($this->member('Six', 'v6')), 'given: the IPv6 list was not carved');

		file_put_contents($this->origFile('Six', 'v6'), self::V6_EXTRA . "\n", FILE_APPEND);
		$this->suppression('on');
		$this->pass();

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringContainsString(self::HOST, $feed, "a removed entry comes back from the last download\n{$feed}");
		$this->assertStringContainsString(self::KEEP, $feed);
		$six = $this->fileText($this->member('Six', 'v6'));
		$this->assertStringContainsString(self::V6, $six, 'a v4 removal does not rebuild a v6 list');
		$this->assertStringNotContainsString(self::V6_EXTRA, $six, 'a v6 host that exists only in the last download stays out');
		$this->assertSame($this->state('on'), $this->fileText($this->recordPath()));
	}

	public function testSwitchingSuppressionOffRebuildsTheDeniedHosts(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::PRIVATE_HOST . "\n" . self::HOST . "\n");
		$this->downloaded([$deny]);
		$this->assertStringNotContainsString(self::PRIVATE_HOST, $this->fileText($this->member('Feed')), 'given: Suppression dropped the private host at parse');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Feed')), 'given: the public host was loaded');

		$this->suppression('off');
		$this->pass();

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringContainsString(self::PRIVATE_HOST, $feed, "switching Suppression off parses the last download again\n{$feed}");
		$this->assertStringContainsString(self::HOST, $feed);
		$this->assertSame($this->state('off'), $this->fileText($this->recordPath()));
	}

	public function testSwitchingSuppressionOnCarvesTheCurrentLists(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::PRIVATE_HOST . "\n" . self::HOST . "\n" . self::KEEP . "\n");
		$this->suppression('off');
		$this->downloaded([$deny]);
		$this->assertStringContainsString(self::PRIVATE_HOST, $this->fileText($this->member('Feed')), 'given: Suppression was off, so the private host was loaded');
		file_put_contents($this->origFile('Feed'), self::EXTRA . "\n", FILE_APPEND);

		$this->suppression('on', self::HOST . "/32\n");
		$this->pass();

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringNotContainsString(self::HOST, $feed, "switching Suppression on carves the current member list\n{$feed}");
		$this->assertStringContainsString(self::KEEP, $feed);
		$this->assertStringContainsString(self::PRIVATE_HOST, $feed, 'the pass does not parse the list again');
		$this->assertStringNotContainsString(self::EXTRA, $feed, 'a host that exists only in the last download stays out');
		$this->assertSame($this->state('on', [self::HOST . '/32']), $this->fileText($this->recordPath()));
	}

	public function testNoRecordYetAppliesTheCurrentListOnce(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n" . self::OTHER . "\n");
		$this->configure([$deny]);
		file_put_contents($this->origFile('Feed'), self::HOST . "\n" . self::KEEP . "\n" . self::OTHER . "\n");
		$this->plantList('Feed', 'Probe', self::HOST . "\n" . self::KEEP . "\n");
		$this->suppression('on', self::HOST . "/32\n" . self::OTHER . "/32\n");
		$this->assertFileDoesNotExist($this->recordPath(), 'given: an upgrade has no applied-state record');

		$this->pass();

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringNotContainsString(self::HOST, $feed, "with no record the current lists are suppressed once\n{$feed}");
		$this->assertStringContainsString(self::KEEP, $feed);
		$this->assertStringNotContainsString(self::OTHER, $feed, 'a host that is only in the last download is not pulled in');
		$this->assertSame($this->state('on', [self::HOST . '/32', self::OTHER . '/32']), $this->fileText($this->recordPath()));

		$this->pass();
		$this->assertSame($feed, $this->fileText($this->member('Feed')), 'the following pass finds the record and does it again no more');
		$this->assertDoesNotMatchRegularExpression('/^suppress /m', $this->fileText("{$this->dir}/script.log"));
	}

	public function testNothingChangedDoesNotSuppressOrReplace(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->downloaded([$deny]);
		$this->suppression('on', self::HOST . "/32\n");
		$this->pass();
		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringNotContainsString(self::HOST, $feed, "given: the added entry was applied\n{$feed}");
		$record = $this->fileText($this->recordPath());
		$this->assertSame($this->state('on', [self::HOST . '/32']), $record);
		clearstatcache(TRUE, $this->recordPath());
		$inode = fileinode($this->recordPath());

		$log = $this->pass();

		clearstatcache(TRUE, $this->recordPath());
		$this->assertSame($inode, fileinode($this->recordPath()), 'an unchanged state is not written again');
		$this->assertSame($record, $this->fileText($this->recordPath()));
		$this->assertDoesNotMatchRegularExpression('/^suppress /m', $this->fileText("{$this->dir}/script.log"), 'nothing is suppressed');
		$this->assertStringNotContainsString('Updating [', $log, 'no table is replaced');
		$this->assertDoesNotMatchRegularExpression('/ -T (replace|add|delete)/', $this->fileText("{$this->dir}/pfctl.log"));
	}

	public function testOnlyTheTableWhoseSetChangedIsReplaced(): void
	{
		$one   = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$other = $this->ipGroup('Other', 'Other', self::KEEP . "\n" . self::EXTRA . "\n");
		$this->downloaded([$one, $other]);
		$this->suppression('on', self::HOST . "/32\n");
		$log = $this->pass();

		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'the list that holds the added entry changes');
		$this->assertStringContainsString(self::EXTRA, $this->fileText($this->member('Other')), 'the other Deny list has nothing to remove');
		$this->assertStringContainsString('Updating [ pfB_Probe_v4 ]', $log);
		$this->assertStringNotContainsString('Updating [ pfB_Other_v4 ]', $log);
		$this->assertDoesNotMatchRegularExpression('/pfB_Other_v4 -T (replace|add|delete)/', $this->fileText("{$this->dir}/pfctl.log"));
	}

	public function testAListWithNoLastDownloadStaysAndIsLoggedOnce(): void
	{
		$keep = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$gone = $this->ipGroup('Other', 'Other', self::HOST . "\n" . self::KEEP . "\n");
		$this->suppression('on', self::HOST . "/32\n");
		$this->downloaded([$keep, $gone]);
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'given: the entry was applied');
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Other')), 'given: it was applied to the other list too');
		$this->assertFileExists($this->origFile('Other'), 'given: that list had a download');

		unlink($this->origFile('Other'));
		$this->suppression('on');
		$log = $this->pass();

		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Feed')), "the list that still has a download is built again\n{$log}");
		$other = $this->fileText($this->member('Other'));
		$this->assertStringNotContainsString(self::HOST, $other, "a list with no last download stays as it is\n{$other}");
		$this->assertStringContainsString(self::KEEP, $other);
		$this->assertSame(1, substr_count($log, 'No last download'), $log);
		$this->assertStringContainsString('[ Other_v4 ]', $log);
		$this->assertDoesNotMatchRegularExpression('/\[ Other_v4 \].*exists\./', $log);
	}

	public function testATypedCustomListIsNeverSuppressed(): void
	{
		$group = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$group['custom'] = base64_encode(self::HOST . "\n" . self::KEEP . "\n");
		$this->downloaded([$group]);
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Feed')), 'given: the feed holds the host');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Probe_custom')), 'given: the typed Custom List holds it too');

		$this->suppression('on', self::HOST . "/32\n");
		$this->pass();

		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'the Deny feed loses the added entry');
		$custom = $this->fileText($this->member('Probe_custom'));
		$this->assertStringContainsString(self::HOST, $custom, "a typed Custom List is never suppressed\n{$custom}");
		$this->assertStringContainsString(self::KEEP, $custom);
	}

	public function testAResolvedCustomListIsNotResolvedAgain(): void
	{
		$group = self::group('Probe', 'Deny_Inbound');
		$group['whois_convert'] = 'on';
		$group['custom']        = base64_encode("example.com\n");
		$this->configure([$group]);
		file_put_contents($this->origFile('Probe_custom'), self::HOST . "\n" . self::KEEP . "\n");
		$this->plantList('Probe_custom', 'Probe', self::KEEP . "\n");
		file_put_contents($this->snapFile('Probe_custom'), self::KEEP . "\n");
		file_put_contents($this->recordPath(), $this->state('on', [self::HOST . '/32']));
		$this->suppression('on');

		$this->pass();

		$custom = $this->fileText($this->member('Probe_custom'));
		$this->assertStringContainsString(self::HOST, $custom, "the removed entry comes back from the last resolution\n{$custom}");
		$this->assertStringContainsString(self::KEEP, $custom);
		$this->assertDoesNotMatchRegularExpression('/whoisconvert/', $this->fileText("{$this->dir}/script.log"), 'that resolution is not run again');
	}

	public function testAnIpv6EntryAddedAndRemoved(): void
	{
		$v6 = $this->ipGroup('Six', 'Six', self::V6 . "\n" . self::V6_KEEP . "\n");
		$this->downloaded([], [$v6]);
		$this->assertStringContainsString(self::V6, $this->fileText($this->member('Six', 'v6')), 'given: the list holds the host');

		$this->suppression('on', '', self::V6 . "/128\n");
		$this->pass();
		$carved = $this->fileText($this->member('Six', 'v6'));
		$this->assertStringNotContainsString(self::V6, $carved, "an added IPv6 entry leaves the current list\n{$carved}");
		$this->assertStringContainsString(self::V6_KEEP, $carved);
		$this->assertStringNotContainsString(self::V6, $this->fileText($this->aliasFile('Six', 'v6')));
		$this->assertSame($this->state('on', [], [self::V6 . '/128']), $this->fileText($this->recordPath()));

		$this->suppression('on');
		$this->pass();
		$restored = $this->fileText($this->member('Six', 'v6'));
		$this->assertStringContainsString(self::V6, $restored, "removing the entry builds the list from its last download\n{$restored}");
		$this->assertStringContainsString(self::V6_KEEP, $restored);
		$this->assertSame($this->state('on'), $this->fileText($this->recordPath()));
	}

	public function testAScheduledPassAppliesAnAdditionAndRecordsTheStateItReadAtTheStart(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->downloaded([$deny]);
		$this->suppression('on', self::HOST . "/32\n");
		file_put_contents("{$this->dir}/mutate", '');
		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		$GLOBALS['pfb']['scheduled_selected_ids'] = [];

		$this->pass('cron');

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringNotContainsString(self::HOST, $feed, "a scheduled pass this feed is not due in still applies the addition\n{$feed}");
		$this->assertStringContainsString(self::KEEP, $feed);
		$record = $this->fileText($this->recordPath());
		$this->assertSame($this->state('on', [self::HOST . '/32']), $record, "the record is the state read at the start\n{$record}");
		$this->assertStringNotContainsString('GARBAGE', $record);
		$this->assertFileDoesNotExist("{$this->recordPath()}.new");
	}

	public function testAPassThatStopsKeepsTheOldRecord(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->downloaded([$deny]);
		$before = $this->state('on');
		file_put_contents($this->recordPath(), $before);
		$this->suppression('on', self::HOST . "/32\n");

		$this->stopAt('pfB_Probe_v4 -T show');

		$this->assertSame($before, $this->fileText($this->recordPath()), 'a pass that stops keeps the record it had');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Feed')), 'given: the stopped pass did not apply the addition');

		$this->pass();

		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'the next pass applies the addition');
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->tableFile('Probe')));
		$this->assertSame($this->state('on', [self::HOST . '/32']), $this->fileText($this->recordPath()));
	}

	public function testAListEditedWhileSuppressionIsOffOnlyUpdatesTheRecord(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->suppression('off');
		$this->downloaded([$deny]);
		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringContainsString(self::HOST, $feed, 'given: the list is loaded');

		$this->suppression('off', self::HOST . "/32\n");
		$this->pass();

		$this->assertSame($this->state('off', [self::HOST . '/32']), $this->fileText($this->recordPath()), 'the record follows the lists while Suppression stays off');
		$this->assertSame($feed, $this->fileText($this->member('Feed')), 'the Deny list is not rebuilt and not carved');
		$this->assertDoesNotMatchRegularExpression('/^suppress /m', $this->fileText("{$this->dir}/script.log"));
	}

	/**
	 * An entry carved into a list before any Update recorded it comes back once it is no longer suppressed.
	 * The maybe-set is what that carve left behind; the applied record still has no entries.
	 */
	public function testAnEntryCarvedBeforeItWasRecordedComesBackWhenItIsRemoved(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->downloaded([$deny]);
		$this->assertSame($this->state('on'), $this->fileText($this->recordPath()), 'given: the record has no entries');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Feed')), 'given: the list still holds the host');

		$carved = str_replace(self::HOST . "\n", '', $this->fileText($this->member('Feed')));
		file_put_contents($this->member('Feed'), $carved);
		file_put_contents($this->aliasFile('Probe'), $carved);
		file_put_contents($this->tableFile('Probe'), $carved);
		file_put_contents($this->maybePath(), $this->state('on', [self::HOST . '/32']));

		$this->pass();

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringContainsString(self::HOST, $feed, "a carve the record does not know about is built back when the entry is gone\n{$feed}");
		$this->assertStringContainsString(self::KEEP, $feed);
		$this->assertFileDoesNotExist($this->maybePath(), 'a finished pass clears the maybe-set');
		$this->assertSame($this->state('on'), $this->fileText($this->recordPath()));

		$this->pass();
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Feed')), 'the following pass leaves the restored host in place');
	}

	/**
	 * An adds-only pass that dies at the table replace has already carved the list and written the maybe-set.
	 * Removing the entry after that still builds the list back.
	 */
	public function testAnAdditionKilledAtTheTableReplaceIsRestoredWhenTheEntryIsRemoved(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->downloaded([$deny]);
		$before = $this->fileText($this->recordPath());
		$this->assertSame($this->state('on'), $before, 'given: nothing has been applied yet');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Feed')));
		$this->suppression('on', self::HOST . "/32\n");

		$this->stopAt('pfB_Probe_v4 -T replace');

		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'given: the killed pass carved the list before the table replace');
		$this->assertSame($before, $this->fileText($this->recordPath()), 'a pass that dies keeps the record it had');
		$maybe = $this->fileText($this->maybePath());
		$this->assertStringContainsString('v4 ' . self::HOST . '/32', $maybe, "the carve was recorded before it changed the list\n{$maybe}");

		$this->suppression('on');
		$this->pass();

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringContainsString(self::HOST, $feed, "removing the entry builds the list back from its last download\n{$feed}");
		$this->assertStringContainsString(self::KEEP, $feed);
		$this->assertFileDoesNotExist($this->maybePath());
		$this->assertSame($this->state('on'), $this->fileText($this->recordPath()));
	}

	/** One entry removed and another added: the added one is carved out of a list that has no last download. */
	public function testAnEntryAddedBesideARemovalReachesAListThatIsNotRebuilt(): void
	{
		$body = self::HOST . "\n" . self::KEEP . "\n" . self::OTHER . "\n";
		$rebuilt = $this->ipGroup('Probe', 'Feed', $body);
		$stuck = $this->ipGroup('Other', 'Other', $body);
		$this->suppression('on', self::HOST . "/32\n");
		$this->downloaded([$rebuilt, $stuck]);
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Other')), 'given: the removed entry is already out of the list that cannot be rebuilt');
		$this->assertStringContainsString(self::OTHER, $this->fileText($this->member('Other')), 'given: the added entry is still in that list');
		unlink($this->origFile('Other'));

		$this->suppression('on', self::OTHER . "/32\n");
		$this->pass();

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringContainsString(self::HOST, $feed, "the removed entry comes back on the list that has a download\n{$feed}");
		$this->assertStringNotContainsString(self::OTHER, $feed, 'the added entry is not parsed back in');
		$other = $this->fileText($this->member('Other'));
		$this->assertStringNotContainsString(self::HOST, $other, "a list with no last download stays without the removed entry\n{$other}");
		$this->assertStringNotContainsString(self::OTHER, $other, "the added entry is still taken out of a list that is not rebuilt\n{$other}");
		$this->assertStringContainsString(self::KEEP, $other);
	}

	/** A line that is the old separator stays in the record, and the next pass does not carve again. */
	public function testASeparatorLineInASuppressionListDoesNotMakeTheRecordUnreadable(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->downloaded([$deny]);
		$this->suppression('on', "--\n" . self::HOST . "/32\n", "--\n");

		$this->pass();

		$record = $this->fileText($this->recordPath());
		$this->assertSame($this->state('on', ['--', self::HOST . '/32'], ['--']), $record, "the record keeps a \"--\" entry in each family\n{$record}");
		clearstatcache(TRUE, $this->recordPath());
		$inode = fileinode($this->recordPath());

		$this->pass();

		clearstatcache(TRUE, $this->recordPath());
		$this->assertSame($inode, fileinode($this->recordPath()), 'the next pass can read the record and does not write it again');
		$this->assertDoesNotMatchRegularExpression('/^suppress /m', $this->fileText("{$this->dir}/script.log"), 'an unreadable record must not make every pass carve again');
	}

	/** A Hold row with no last download says it is left as it is, the same line as any other such list. */
	public function testAHoldListWithNoLastDownloadLogsThatItIsLeftAsItIs(): void
	{
		$hold = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$hold['row'][0]['state'] = 'Hold';
		$this->suppression('on', self::HOST . "/32\n");
		$this->downloaded([$hold]);
		$this->assertFileExists($this->origFile('Feed'), 'given: the Hold row had a download');
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'given: the entry was applied');

		unlink($this->origFile('Feed'));
		$this->suppression('on');
		$log = $this->pass();

		$this->assertStringContainsString('No last download', $log, $log);
		$this->assertStringContainsString('[ Feed_v4 ]', $log);
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'the list stays as it is');
	}

	/** A list that cannot be written whole is built again on the next pass, and the record waits. */
	public function testAListThatCannotBeWrittenIsTriedAgainOnTheNextUpdate(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->suppression('on', self::HOST . "/32\n");
		$this->downloaded([$deny]);
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'given: the entry is out of the list');
		$before = $this->fileText($this->recordPath());
		$this->assertSame($this->state('on', [self::HOST . '/32']), $before);

		$this->blockListWrite('Feed');
		$this->suppression('on');
		$this->pass();

		$this->assertSame($before, $this->fileText($this->recordPath()), 'a list that could not be rebuilt does not advance the record');
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'the last good list stays');

		$this->unblockListWrite('Feed');
		$this->pass();

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringContainsString(self::HOST, $feed, "the next Update builds that list again\n{$feed}");
		$this->assertSame($this->state('on'), $this->fileText($this->recordPath()));
	}

	/** IPv6 suppression that does not land leaves the record, and the next pass carves the list. */
	public function testAFailedIpv6SuppressionIsTriedAgainOnTheNextUpdate(): void
	{
		$v6 = $this->ipGroup('Six', 'Six', self::V6 . "\n" . self::V6_KEEP . "\n");
		$this->downloaded([], [$v6]);
		$before = $this->fileText($this->recordPath());
		$this->assertSame($this->state('on'), $before, 'given: no IPv6 entry is applied');
		$this->assertStringContainsString(self::V6, $this->fileText($this->member('Six', 'v6')));
		$this->suppression('on', '', self::V6 . "/128\n");
		mkdir($GLOBALS['pfb']['supptxt_v6']);

		$this->pass();

		$this->assertSame($before, $this->fileText($this->recordPath()), 'a suppression that did not land does not advance the record');
		$this->assertStringContainsString(self::V6, $this->fileText($this->member('Six', 'v6')), 'the list is left as it is');

		rmdir($GLOBALS['pfb']['supptxt_v6']);
		$this->pass();

		$this->assertStringNotContainsString(self::V6, $this->fileText($this->member('Six', 'v6')), 'the next Update carves the entry');
		$this->assertStringContainsString(self::V6_KEEP, $this->fileText($this->member('Six', 'v6')));
		$this->assertSame($this->state('on', [], [self::V6 . '/128']), $this->fileText($this->recordPath()));
	}

	/** The record is the state read at the start, even when the live config changes before the pass writes. */
	public function testTheRecordIsTheStateReadAtTheStartNotTheConfigLeftAtTheEnd(): void
	{
		if (!function_exists('pcntl_async_signals') || !function_exists('pcntl_signal') || !defined('SIGUSR1')) {
			$this->markTestSkipped('pcntl signals are not available');
		}
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n" . self::EXTRA . "\n");
		$this->downloaded([$deny]);
		$this->suppression('on', self::HOST . "/32\n");
		file_put_contents("{$this->dir}/php.pid", (string) getmypid());
		file_put_contents("{$this->dir}/flip-config", '');
		$GLOBALS['pfb_flip_seen'] = FALSE;
		$previous = pcntl_async_signals(TRUE);
		pcntl_signal(SIGUSR1, static function (): void {
			$GLOBALS['pfb_flip_seen'] = TRUE;
			$encoded = base64_encode(self::EXTRA . "/32\n");
			config_set_path('installedpackages/pfblockerngipsettings/config/0/v4suppression', $encoded);
			$GLOBALS['pfb']['ipconfig']['v4suppression'] = $encoded;
		});
		$seen = FALSE;
		try {
			$this->pass();
		} finally {
			$seen = $GLOBALS['pfb_flip_seen'] === TRUE;
			pcntl_signal(SIGUSR1, SIG_DFL);
			pcntl_async_signals($previous);
			unset($GLOBALS['pfb_flip_seen']);
		}

		$this->assertTrue($seen, 'given: the live config changed after the pass read it');
		$record = $this->fileText($this->recordPath());
		$this->assertSame($this->state('on', [self::HOST . '/32']), $record, "the record is the state read at the start\n{$record}");
		$this->assertStringNotContainsString(self::EXTRA, $record);
		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringNotContainsString(self::HOST, $feed, "the carve is the one read at the start\n{$feed}");
		$this->assertStringContainsString(self::EXTRA, $feed, 'the entry added only in memory is not carved');
	}

	/** A save pass does not carve and does not write the record. */
	public function testASavePassDoesNotApplyOrRecordASuppressionChange(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->downloaded([$deny]);
		$before = $this->fileText($this->recordPath());
		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringContainsString(self::HOST, $feed, 'given: the list holds the host');
		$this->suppression('on', self::HOST . "/32\n");

		@unlink($GLOBALS['pfb']['log']);
		@unlink("{$this->dir}/script.log");
		$this->assertTrue(sync_package_pfblockerng('noupdates'), $this->fileText($GLOBALS['pfb']['log']));

		$this->assertSame($before, $this->fileText($this->recordPath()), 'a save pass does not record a Suppression change');
		$this->assertSame($feed, $this->fileText($this->member('Feed')), 'a save pass does not carve the list');
		$this->assertDoesNotMatchRegularExpression('/suppress/', $this->fileText("{$this->dir}/script.log"));
	}

	/** An addition with no feed change still opens the suppression pass (the stats header). */
	public function testAnAdditionRunsTheSuppressionHeader(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->downloaded([$deny]);
		$this->suppression('on', self::HOST . "/32\n");

		$this->pass();

		$script = $this->fileText("{$this->dir}/script.log");
		$this->assertMatchesRegularExpression('/suppress suppressheader/', $script, "an addition runs the suppression pass\n{$script}");
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')));
	}

	/** An added entry is taken out of a resolved Custom List without resolving it again. */
	public function testAnAddedEntryIsTakenOutOfAResolvedCustomList(): void
	{
		$group = self::group('Probe', 'Deny_Inbound');
		$group['whois_convert'] = 'on';
		$group['custom'] = base64_encode("example.com\n");
		$this->configure([$group]);
		$this->plantList('Probe_custom', 'Probe', self::HOST . "\n" . self::KEEP . "\n");
		file_put_contents($this->recordPath(), $this->state('on'));
		$this->suppression('on', self::HOST . "/32\n");

		$this->pass();

		$custom = $this->fileText($this->member('Probe_custom'));
		$this->assertStringNotContainsString(self::HOST, $custom, "an added entry leaves a resolved Custom List\n{$custom}");
		$this->assertStringContainsString(self::KEEP, $custom);
		$this->assertDoesNotMatchRegularExpression('/whoisconvert/', $this->fileText("{$this->dir}/script.log"), 'the list is not resolved again');
	}

	/** A resolved Custom List that already has its own update is resolved again when an entry is removed. */
	public function testAResolvedCustomListThatHasItsOwnUpdateIsResolvedAgain(): void
	{
		$group = self::group('Probe', 'Deny_Inbound');
		$group['whois_convert'] = 'on';
		$group['custom'] = base64_encode("example.com\n");
		$this->configure([$group]);
		file_put_contents($this->origFile('Probe_custom'), self::HOST . "\n" . self::KEEP . "\n");
		$this->plantList('Probe_custom', 'Probe', self::KEEP . "\n");
		file_put_contents($this->recordPath(), $this->state('on', [self::HOST . '/32']));
		$this->due('Probe_custom');
		$this->suppression('on');

		$this->pass();

		$script = $this->fileText("{$this->dir}/script.log");
		$this->assertMatchesRegularExpression('/whoisconvert/', $script, "the list's own update is resolved again\n{$script}");
	}

	/** An alias file that cannot be written does not advance the record. */
	public function testAnAliasFileThatCannotBeWrittenDoesNotAdvanceTheRecord(): void
	{
		if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
			$this->markTestSkipped('root writes into a folder of mode 0555; the ci image runs as root');
		}
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->suppression('on', self::HOST . "/32\n");
		$this->downloaded([$deny]);
		$before = $this->fileText($this->recordPath());
		$this->assertSame($this->state('on', [self::HOST . '/32']), $before, 'given: the entry is applied');
		$this->suppression('on');
		chmod($GLOBALS['pfb']['aliasdir'], 0555);
		try {
			$this->pass();
		} finally {
			chmod($GLOBALS['pfb']['aliasdir'], 0755);
		}

		$this->assertSame($before, $this->fileText($this->recordPath()), 'an alias file that could not be written does not advance the record');
	}

	/**
	 * Suppress on Alerts, then an Update, then the entry removed, then an Update: the host is out, then back,
	 * in the member list, the alias file and the table. The same again with the entry removed before that first Update.
	 */
	public function testAnAlertsSuppressAndAnUpdateTakeTheHostOutAndBringItBack(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->suppression('on');
		$this->downloaded([$deny]);
		$this->assertHostListed(TRUE, 'given: the download left the host in place');

		$clicked = $this->alertsSuppress(self::HOST);
		$this->assertStringContainsString('Removed 1 entry', $clicked['savemsg'], $clicked['savemsg']);
		$this->assertHostListed(FALSE, 'Suppress takes the host out of the member list, the alias file and the table');
		$this->assertSame($this->state('on', [self::HOST . '/32']), $this->fileText($this->maybePath()), 'the click notes that host');

		$this->pass();
		$this->assertHostListed(FALSE, 'the Update leaves the host out');
		$this->assertFileDoesNotExist($this->maybePath(), 'a finished Update clears the maybe-set');

		$this->suppression('on');
		$this->pass();
		$this->assertHostListed(TRUE, 'removing the entry and Updating puts the host back');

		$this->suppression('on');
		$this->downloaded([$deny]);
		$this->assertHostListed(TRUE, 'given: the host is listed again');
		$clicked = $this->alertsSuppress(self::HOST);
		$this->assertStringContainsString('Removed 1 entry', $clicked['savemsg'], $clicked['savemsg']);
		$this->assertHostListed(FALSE, 'Suppress takes the host out before any Update of that entry');
		$this->assertStringContainsString("v4 " . self::HOST . "/32\n", $this->fileText($this->maybePath()));
		$this->suppression('on');
		$this->pass();
		$this->assertHostListed(TRUE, 'the entry removed before the first Update still comes back');
	}

	/**
	 * An addition still runs Suppression once on a typed Custom List (#5746): a typed row stays, a row that was not
	 * typed leaves, and the applied record does not yet hold the new entry while that runs.
	 */
	public function testAnAddedEntryLeavesATypedRowAndDropsTheRestOfThatCustomList(): void
	{
		$group = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$group['custom'] = base64_encode(self::HOST . "\n" . self::KEEP . "\n");
		$this->downloaded([$group]);
		$typed = "{$GLOBALS['pfb']['snapdir']}/Probe_custom_v4.typed";
		$this->assertStringContainsString(self::HOST . "\n", $this->fileText($typed), 'given: the typed rows were kept for Suppression');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['denydir']}/Probe_custom_v4.update");
		file_put_contents($this->member('Probe_custom'), self::EXTRA . "\n", FILE_APPEND);

		$this->suppression('on', self::HOST . "/32\n" . self::EXTRA . "/32\n");
		$this->pass();

		$custom = $this->fileText($this->member('Probe_custom'));
		$this->assertStringContainsString(self::HOST, $custom, "a typed row stays\n{$custom}");
		$this->assertStringContainsString(self::KEEP, $custom);
		$this->assertStringNotContainsString(self::EXTRA, $custom, "a row that was not typed leaves\n{$custom}");
		$script = $this->fileText("{$this->dir}/script.log");
		$this->assertSame(1, preg_match_all('/^suppress Probe_custom_v4 /m', $script), "Suppression runs once on that list\n{$script}");
		$this->assertSame(1, preg_match_all('/^suppress Feed_v4 /m', $script), "the feed is suppressed once\n{$script}");
		$this->assertStringContainsString('supp-maybe:v4 ' . self::EXTRA . '/32', $script, "the maybe-set is written before the carve\n{$script}");
		$this->assertDoesNotMatchRegularExpression('/^supp-record:.*' . preg_quote(self::EXTRA, '/') . '/m', $script, "the applied record is not written yet\n{$script}");
	}

	/** Advanced Invert keeps the list in the native folder. Removing the entry builds that folder, the alias file and the table again. */
	public function testAnInvertedDenyListIsBuiltBackWhenTheEntryIsRemoved(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$deny['autoaddrnot_in'] = 'on';
		$this->suppression('on');
		$this->downloaded([$deny]);
		$native = $this->member('Feed', 'v4', $GLOBALS['pfb']['nativedir']);
		$this->assertStringContainsString(self::HOST, $this->fileText($native), 'given: Advanced Invert keeps the list in the native folder');
		$this->assertFileDoesNotExist($this->member('Feed'), 'given: the deny folder is not this list');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->aliasFile('Probe')), 'given: the alias file holds the host');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->tableFile('Probe')), 'given: the table holds the host');

		$clicked = $this->alertsSuppress(self::HOST);
		$this->assertStringContainsString('Removed 1 entry', $clicked['savemsg'], $clicked['savemsg']);
		$this->assertStringNotContainsString(self::HOST, $this->fileText($native), 'Suppress takes the host out of the native list');
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->aliasFile('Probe')));
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->tableFile('Probe')));

		$this->pass();
		$this->assertStringNotContainsString(self::HOST, $this->fileText($native), 'the entry still suppressed stays out of the native list');
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->aliasFile('Probe')));
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->tableFile('Probe')));

		$this->suppression('on');
		$this->pass();

		$nativeText = $this->fileText($native);
		$this->assertStringContainsString(self::HOST, $nativeText, "removing the entry builds the native list again\n{$nativeText}");
		$this->assertStringContainsString(self::KEEP, $nativeText);
		$this->assertStringContainsString(self::HOST, $this->fileText($this->aliasFile('Probe')), 'the alias file agrees');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->tableFile('Probe')), 'the table agrees');
	}

	/**
	 * Removing one entry builds an Advanced Invert Deny list again from its download. A host that is still
	 * suppressed leaves that list, the alias file and the table, the way the Alerts click carved it.
	 */
	public function testARemovedEntryLeavesTheStillSuppressedHostOutOfAnInvertedDenyList(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n" . self::OTHER . "\n");
		$deny['autoaddrnot_in'] = 'on';
		$this->suppression('on', self::HOST . "/32\n" . self::OTHER . "/32\n");
		$this->downloaded([$deny]);
		$native = $this->member('Feed', 'v4', $GLOBALS['pfb']['nativedir']);
		$this->assertStringContainsString(self::HOST, $this->fileText($native), 'given: an inverted list is not carved by the download');
		$this->assertStringContainsString(self::OTHER, $this->fileText($native));
		$this->assertFileDoesNotExist($this->member('Feed'), 'given: the deny folder is not this list');

		$clicked = $this->alertsSuppress(self::HOST, 'pfB_Probe_v4', [self::HOST . '/32', self::OTHER . '/32']);
		$this->assertStringContainsString('already exists', $clicked['savemsg'], $clicked['savemsg']);
		$this->assertStringNotContainsString(self::HOST, $this->fileText($native), 'given: the click took the still-suppressed host out');
		$this->assertStringContainsString(self::OTHER, $this->fileText($native), 'given: the other host stays until its entry is removed');
		$this->assertStringContainsString(self::KEEP, $this->fileText($native));

		$this->suppression('on', self::HOST . "/32\n");
		$this->pass();

		$nativeText = $this->fileText($native);
		$this->assertStringNotContainsString(self::HOST, $nativeText, "the host that stays suppressed leaves the rebuilt list\n{$nativeText}");
		$this->assertStringContainsString(self::KEEP, $nativeText);
		$this->assertStringContainsString(self::OTHER, $nativeText, "the entry that was removed comes back\n{$nativeText}");
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->aliasFile('Probe')), 'the alias file agrees');
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->tableFile('Probe')), 'the table agrees');
		$this->assertStringContainsString(self::OTHER, $this->fileText($this->aliasFile('Probe')));
		$this->assertStringContainsString(self::OTHER, $this->fileText($this->tableFile('Probe')));
	}

	/** A changed download of an inverted Deny list still publishes a host that stays suppressed. */
	public function testAFeedChangeOnAnInvertedDenyListPublishesTheSuppressedHost(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$deny['autoaddrnot_in'] = 'on';
		$this->suppression('on', self::HOST . "/32\n");
		$this->downloaded([$deny]);
		$native = $this->member('Feed', 'v4', $GLOBALS['pfb']['nativedir']);
		$clicked = $this->alertsSuppress(self::HOST);
		$this->assertStringContainsString('Removed 1 entry', $clicked['savemsg'], $clicked['savemsg']);
		$this->assertStringNotContainsString(self::HOST, $this->fileText($native), 'given: the click took the host out');

		file_put_contents("{$this->dir}/Feed.src", self::HOST . "\n" . self::KEEP . "\n" . self::EXTRA . "\n");
		touch("{$GLOBALS['pfb']['nativedir']}/Feed_v4.update");
		$this->pass();

		$nativeText = $this->fileText($native);
		$this->assertStringContainsString(self::EXTRA, $nativeText, "a changed download is published\n{$nativeText}");
		$this->assertStringContainsString(self::HOST, $nativeText, "a feed change on an inverted list publishes the host again\n{$nativeText}");
		$this->assertStringContainsString(self::KEEP, $nativeText);
		$this->assertStringContainsString(self::HOST, $this->fileText($this->aliasFile('Probe')), 'the alias file agrees');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->tableFile('Probe')), 'the table agrees');
	}

	/** A held entry that is still listed is not a removal. A failed suppress fails the pass only when it would write the record. */
	public function testAStillListedEntryIsNotARemovalAndAFailedSuppressWritesNothing(): void
	{
		$host = self::HOST . '/32';
		$this->assertFalse(pfb_supp_removed([$host], [$host], []), 'an entry that is still listed is not a removal');
		$this->assertTrue(pfb_supp_removed([$host, self::OTHER . '/32'], [$host], []), 'a later entry that is gone is a removal');

		$pfb = &$GLOBALS['pfb'];
		$pfb['supp'] = PfbToggle::On;
		$pfb['supp_update'] = TRUE;
		$pfb['dup'] = PfbToggle::Off;
		file_put_contents($pfb['supptxt'], "{$host}\n");
		file_put_contents("{$this->dir}/suppress-fail", '');
		$once = FALSE;
		$pfb['supp_apply_failed'] = FALSE;
		$pfb['supp_state_write'] = FALSE;
		pfb_ip_suppress_member('Feed_v4', '_v4', $pfb['denydir'], TRUE, $once);
		$this->assertFalse($pfb['supp_apply_failed'], 'a failed suppress does not fail a pass that writes no record');
		$pfb['supp_state_write'] = TRUE;
		pfb_ip_suppress_member('Feed_v4', '_v4', $pfb['denydir'], TRUE, $once);
		$this->assertTrue($pfb['supp_apply_failed'], 'a failed suppress fails a pass that would write the record');
		unset($pfb);
	}

	/** The applied record that cannot be replaced keeps the maybe-set, so a later removal still builds the list again. */
	public function testAFailedRecordWriteKeepsTheMaybeSetUntilTheEntryCanBeRemoved(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->suppression('on');
		$this->downloaded([$deny]);
		$before = $this->fileText($this->recordPath());
		$this->assertSame($this->state('on'), $before, 'given: no entry is applied');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Feed')));

		$this->suppression('on', self::HOST . "/32\n");
		$this->blockRecordWrite();
		$this->pass();

		$this->assertSame($before, $this->fileText($this->recordPath()), 'a record that could not be written stays the previous one');
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'the carve still took the host out');
		$maybe = $this->fileText($this->maybePath());
		$this->assertStringContainsString('v4 ' . self::HOST . "/32\n", $maybe, "the maybe-set stays when the record does not\n{$maybe}");

		$this->unblockRecordWrite();
		$this->suppression('on');
		$this->pass();

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringContainsString(self::HOST, $feed, "the entry removed later still comes back\n{$feed}");
		$this->assertStringContainsString(self::KEEP, $feed);
		$this->assertSame($this->state('on'), $this->fileText($this->recordPath()));
	}

	/** A click while an Update holds the lock saves the entry and leaves the shared suppression file for the next Update. */
	public function testAClickDuringAnUpdateSavesTheEntryAndLeavesTheSuppressionFile(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->suppression('on');
		$this->downloaded([$deny]);
		$prior = "203.0.113.9/32\n";
		file_put_contents($GLOBALS['pfb']['supptxt'], $prior);
		$feed = $this->fileText($this->member('Feed'));
		$holder = $this->holdFeedPassLock();
		try {
			$clicked = $this->alertsSuppress(self::HOST);
		} finally {
			proc_terminate($holder);
			proc_close($holder);
		}

		$this->assertStringContainsString('in progress', $clicked['savemsg'], $clicked['savemsg']);
		$this->assertSame(self::HOST . "/32\n", base64_decode((string) PfbConfig::read('ip/v4suppression')), 'the entry is saved');
		$this->assertSame($prior, $this->fileText($GLOBALS['pfb']['supptxt']), 'the running Update owns the suppression file');
		$this->assertSame($feed, $this->fileText($this->member('Feed')), 'the running Update owns the member list');
		$this->assertFileDoesNotExist($this->maybePath());

		$this->pass();
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'the next Update applies the saved entry');
		$this->assertStringContainsString(self::KEEP, $this->fileText($this->member('Feed')));
	}

	/** A maybe-set that cannot be written does not carve and does not advance the record. The next pass does both. */
	public function testAMaybeSetThatCannotBeWrittenDoesNotCarveOrAdvanceTheRecord(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->suppression('on');
		$this->downloaded([$deny]);
		$before = $this->fileText($this->recordPath());
		$this->assertSame($this->state('on'), $before, 'given: no entry is applied');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Feed')));

		$this->suppression('on', self::HOST . "/32\n");
		mkdir($this->maybePath());
		$this->pass();

		$this->assertSame($before, $this->fileText($this->recordPath()), 'a maybe-set that could not be written does not advance the record');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Feed')), 'the list is not carved');
		$this->assertDirectoryExists($this->maybePath());

		rmdir($this->maybePath());
		$this->pass();

		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'the next Update carves the entry');
		$this->assertStringContainsString(self::KEEP, $this->fileText($this->member('Feed')));
		$this->assertSame($this->state('on', [self::HOST . '/32']), $this->fileText($this->recordPath()));
	}

	/** The suppression script that does not finish leaves the record, and the next pass carves the list. */
	public function testAFailedSuppressionScriptDoesNotAdvanceTheRecord(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->suppression('on');
		$this->downloaded([$deny]);
		$before = $this->fileText($this->recordPath());
		$this->assertSame($this->state('on'), $before, 'given: no entry is applied');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Feed')));

		$this->suppression('on', self::HOST . "/32\n");
		file_put_contents("{$this->dir}/suppress-fail", '');
		$this->pass();

		$this->assertSame($before, $this->fileText($this->recordPath()), 'a suppression that did not finish does not advance the record');
		$this->assertStringContainsString(self::HOST, $this->fileText($this->member('Feed')), 'the list is left as it is');

		unlink("{$this->dir}/suppress-fail");
		$this->pass();

		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'the next Update carves the entry');
		$this->assertStringContainsString(self::KEEP, $this->fileText($this->member('Feed')));
		$this->assertSame($this->state('on', [self::HOST . '/32']), $this->fileText($this->recordPath()));
	}

	/** A click already covered by the Suppression list does not build the member list again from the last download. */
	public function testACoveredClickDoesNotRebuildTheList(): void
	{
		$deny = $this->ipGroup('Probe', 'Feed', self::HOST . "\n" . self::KEEP . "\n");
		$this->suppression('on');
		$this->downloaded([$deny]);
		file_put_contents($this->origFile('Feed'), self::EXTRA . "\n", FILE_APPEND);
		$this->suppression('on', '8.8.8.0/24' . "\n");
		$this->pass();

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringContainsString(self::HOST, $feed, "given: the covering entry did not take the host out of the current list\n{$feed}");
		$this->assertStringNotContainsString(self::EXTRA, $feed, 'given: the pass did not rebuild from the last download');
		$this->assertSame($this->state('on', ['8.8.8.0/24']), $this->fileText($this->recordPath()));
		clearstatcache(TRUE, $this->recordPath());
		$inode = fileinode($this->recordPath());

		$clicked = $this->alertsSuppress(self::HOST, 'pfB_Probe_v4', ['8.8.8.0/24']);
		$this->assertStringContainsString('already covered', $clicked['savemsg'], $clicked['savemsg']);
		$this->assertStringNotContainsString(self::HOST, $this->fileText($this->member('Feed')), 'the click takes the host out');
		$this->assertStringContainsString('v4 ' . self::HOST . "/32\n", $this->fileText($this->maybePath()));

		$this->pass();

		$feed = $this->fileText($this->member('Feed'));
		$this->assertStringNotContainsString(self::EXTRA, $feed, "a covered click does not rebuild the list\n{$feed}");
		$this->assertStringNotContainsString(self::HOST, $feed, "the host stays out\n{$feed}");
		$this->assertStringContainsString(self::KEEP, $feed);
		$this->assertStringNotContainsString(self::EXTRA, $this->fileText($this->aliasFile('Probe')));
		$this->assertStringNotContainsString(self::EXTRA, $this->fileText($this->tableFile('Probe')));
		clearstatcache(TRUE, $this->recordPath());
		$this->assertSame($inode, fileinode($this->recordPath()), 'the applied record is not written again');
		$this->assertSame($this->state('on', ['8.8.8.0/24']), $this->fileText($this->recordPath()));
	}

	/**
	 * @param list<string> $existing Suppression entries the page already shows. A host inside one is covered, not appended.
	 * @return array{redirect: bool, savemsg: string}
	 */
	private function alertsSuppress(string $ip, string $table = 'pfB_Probe_v4', array $existing = []): array
	{
		$data = [];
		foreach ($existing as $entry) {
			$data[$entry] = "{$entry}\r\n";
		}
		$clists = ['ipsuppression' => ['data' => $data]];
		if ($existing !== []) {
			$clists['ipsuppression']['base64'] = base64_encode(implode("\r\n", $existing) . "\r\n");
		}

		return pfb_alerts_ip_action('addsuppress', $ip, $table, '', $clists, []);
	}

	private function assertHostListed(bool $present, string $why): void
	{
		foreach ([$this->member('Feed'), $this->aliasFile('Probe'), $this->tableFile('Probe')] as $path) {
			$text = $this->fileText($path);
			if ($present) {
				$this->assertStringContainsString(self::HOST, $text, "{$why}\n{$path}\n{$text}");
			} else {
				$this->assertStringNotContainsString(self::HOST, $text, "{$why}\n{$path}\n{$text}");
			}
			$this->assertStringContainsString(self::KEEP, $text, "{$path}\n{$text}");
		}
	}

	/** The applied state: the setting, then each entry prefixed by its family. */
	private function state(string $setting, array $v4 = [], array $v6 = []): string
	{
		sort($v4, SORT_STRING);
		sort($v6, SORT_STRING);
		$body = '';
		foreach ($v4 as $entry) {
			$body .= "v4 {$entry}\n";
		}
		foreach ($v6 as $entry) {
			$body .= "v6 {$entry}\n";
		}

		return "setting={$setting}\n{$body}";
	}

	private function maybePath(): string
	{
		return "{$this->dir}/pfb_supp_maybe";
	}

	/** Make the next whole-list write of this header fail, and leave the previous list in place. */
	private function blockListWrite(string $header, string $family = 'v4'): void
	{
		$bk = "{$GLOBALS['pfb']['denydir']}/{$header}_{$family}.bk";
		mkdir($bk);
		file_put_contents("{$bk}/held", "x\n");
	}

	private function unblockListWrite(string $header, string $family = 'v4'): void
	{
		$bk = "{$GLOBALS['pfb']['denydir']}/{$header}_{$family}.bk";
		unlink("{$bk}/held");
		rmdir($bk);
	}

	/** The next replacement of the applied record cannot land. */
	private function blockRecordWrite(): void
	{
		$path = $this->recordPath() . '.new';
		mkdir($path);
		file_put_contents("{$path}/held", "x\n");
	}

	private function unblockRecordWrite(): void
	{
		$path = $this->recordPath() . '.new';
		unlink("{$path}/held");
		rmdir($path);
	}

	/** A second process that holds the feed-pass lock until it is ended, as a running Update does. */
	private function holdFeedPassLock()
	{
		$path = "{$GLOBALS['pfb']['dbdir']}/pfb_feed_pass.lock";
		$code = '$h = fopen(' . var_export($path, TRUE) . ', "c"); flock($h, LOCK_EX); echo "held\n"; fflush(STDOUT); sleep(30);';
		$proc = proc_open([PHP_BINARY, '-r', $code], [1 => ['pipe', 'w']], $pipes);
		$this->assertNotFalse($proc);
		$this->assertSame("held\n", fgets($pipes[1]), 'given: another process holds the feed-pass lock');

		return $proc;
	}

	private function recordPath(): string
	{
		return "{$this->dir}/pfb_supp_applied";
	}

	private function suppression(string $setting, string $v4 = '', string $v6 = ''): void
	{
		$ip = 'installedpackages/pfblockerngipsettings/config/0';
		config_set_path("{$ip}/suppression", $setting === 'on' ? 'on' : '');
		config_set_path("{$ip}/v4suppression", $v4 === '' ? '' : base64_encode($v4));
		config_set_path("{$ip}/v6suppression", $v6 === '' ? '' : base64_encode($v6));
	}

	private function dedupAndReputation(): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_dup', 'on');
		config_set_path('installedpackages/pfblockerngreputation/config/0/enable_dedup', 'on');
		config_set_path('installedpackages/pfblockerngreputation/config/0/enable_rep', 'on');
	}

	/** @return array<string, mixed> */
	private function ipGroup(string $name, string $header, string $body, string $action = 'Deny_Inbound'): array
	{
		$url = "{$this->dir}/{$header}.src";
		file_put_contents($url, $body);
		$group = self::group($name, $action);
		$group['custom'] = '';
		$group['row']    = [['format' => 'auto', 'state' => 'Enabled', 'url' => $url, 'header' => $header]];

		return $group;
	}

	/**
	 * @param list<array<string, mixed>> $v4
	 * @param list<array<string, mixed>> $v6
	 */
	private function configure(array $v4, array $v6 = []): void
	{
		config_set_path('installedpackages/pfblockernglistsv4/config', $v4);
		config_set_path('installedpackages/pfblockernglistsv6/config', $v6);
	}

	private function due(string $header, string $family = 'v4'): void
	{
		touch("{$GLOBALS['pfb']['denydir']}/{$header}_{$family}.update");
	}

	/**
	 * One download of each configured feed, marked due the way a changed file is.
	 *
	 * @param list<array<string, mixed>> $v4
	 * @param list<array<string, mixed>> $v6
	 */
	private function downloaded(array $v4, array $v6 = []): void
	{
		foreach ([['v4', $v4], ['v6', $v6]] as [$family, $groups]) {
			foreach ($groups as $group) {
				foreach ($group['row'] ?? [] as $row) {
					if (($row['header'] ?? '') !== '') {
						$this->due((string) $row['header'], $family);
					}
				}
			}
		}
		$this->configure($v4, $v6);
		$this->pass();
	}

	/** The member list, the alias file and the pf table, as a pass that already applied $rows would leave them. */
	private function plantList(string $header, string $alias, string $rows, string $family = 'v4'): void
	{
		$body = str_ends_with($rows, "\n") || $rows === '' ? $rows : "{$rows}\n";
		file_put_contents($this->member($header, $family), $body);
		$set = pfb_canonical_alias_set($body);
		$canonical = $set === [] ? '' : implode("\n", $set) . "\n";
		file_put_contents($this->aliasFile($alias, $family), $canonical);
		file_put_contents($this->tableFile($alias, $family), $canonical);
	}

	private function member(string $header, string $family = 'v4', ?string $folder = NULL): string
	{
		$folder ??= $GLOBALS['pfb']['denydir'];

		return "{$folder}/{$header}_{$family}.txt";
	}

	private function origFile(string $header, string $family = 'v4'): string
	{
		return "{$GLOBALS['pfb']['origdir']}/{$header}_{$family}.orig";
	}

	private function snapFile(string $header, string $family = 'v4'): string
	{
		return "{$GLOBALS['pfb']['snapdir']}/{$header}_{$family}.snap";
	}

	private function aliasFile(string $name, string $family = 'v4'): string
	{
		return "{$GLOBALS['pfb']['aliasdir']}/pfB_{$name}_{$family}.txt";
	}

	private function tableFile(string $name, string $family = 'v4'): string
	{
		return "{$this->dir}/kernel/pfB_{$name}_{$family}";
	}

	private function fileText(string $path): string
	{
		return (string) @file_get_contents($path);
	}

	/** One Update. $cron 'cron' is a scheduled pass. */
	private function pass(string $cron = ''): string
	{
		@unlink($GLOBALS['pfb']['log']);
		@unlink("{$this->dir}/pfctl.log");
		@unlink("{$this->dir}/script.log");
		@unlink("{$this->dir}/reload.log");
		$GLOBALS['pfb']['filter_configure_sync'] = "{$this->dir}/bin/reload.sh";
		pfb_mark_pending_changes();
		$ok  = sync_package_pfblockerng($cron);
		$log = $this->fileText($GLOBALS['pfb']['log']);
		if (str_contains($log, 'applying Filter Reload')) {
			$reload = "{$this->dir}/reload.log";
			for ($i = 0; $i < 300 && !is_file($reload); $i++) {
				usleep(100000);
			}
		}
		$this->assertTrue($ok, $log);
		$this->assertStringContainsString('UPDATE PROCESS ENDED', $log, $log);

		return $log;
	}

	/** End the Update at the first pfctl call that holds $call. */
	private function stopAt(string $call): void
	{
		$pid = pcntl_fork();
		if ($pid === 0) {
			ob_start();
			file_put_contents("{$this->dir}/pid", (string) getmypid());
			file_put_contents("{$this->dir}/kill_at", $call);
			pfb_mark_pending_changes();
			sync_package_pfblockerng();
			posix_kill(getmypid(), SIGTERM);
		}
		pcntl_waitpid($pid, $status);
		@unlink("{$this->dir}/kill_at");
		$signal = pcntl_wifsignaled($status) ? pcntl_wtermsig($status) : 0;
		$this->assertSame(SIGKILL, $signal, 'given: the Update ended at the first table read; log: ' . $this->fileText($GLOBALS['pfb']['log']));
	}

	private function installDoubles(): void
	{
		$d = escapeshellarg($this->dir);
		file_put_contents("{$this->dir}/bin/pfctl.sh", <<<SH
			#!/bin/sh
			d={$d}
			echo "\$*" >> "\$d/pfctl.log"
			[ "\$1" = -s ] && { ls "\$d/kernel"; exit 0; }
			case "\$*" in *"\$(cat "\$d/kill_at" 2>/dev/null || echo ' never ')"*) kill -9 "\$(cat "\$d/pid")"; exit 1 ;; esac
			t="\$d/kernel/\$2"
			case "\$4" in
			show) cat "\$t" 2>/dev/null ;;
			replace) cp "\$6" "\$t" ;;
			add)
				if [ -f "\$6" ]; then cat "\$6" >> "\$t"
				else printf '%s\n' "\$5" >> "\$t"; echo '1/1 addresses added.'
				fi ;;
			delete)
				if [ -f "\$6" ]; then grep -vxFf "\$6" "\$t" > "\$t.new" || true; mv "\$t.new" "\$t"
				else grep -vxF "\$5" "\$t" > "\$t.new" || true; mv "\$t.new" "\$t"; echo '1/1 addresses deleted.'
				fi ;;
			kill) rm -f "\$t" ;;
			esac
			exit 0
			SH);
		file_put_contents("{$this->dir}/bin/reload.sh", "#!/bin/sh\nd={$d}\nfor f in \"\$d\"/aliastables/*.txt; do cp \"\$f\" \"\$d/kernel/\$(basename \"\$f\" .txt)\"; done\necho launched >> \"\$d/reload.log\"\n");
		file_put_contents("{$this->dir}/bin/script.sh", <<<SH
			#!/bin/sh
			d={$d}
			echo "\$*" >> "\$d/script.log"
			if [ "\$1" = recompute ]; then
				while IFS= read -r snap || [ -n "\$snap" ]; do
					[ -f "\$snap" ] || continue
					cp "\$snap" "\$d/deny/\$(basename "\$snap" .snap).txt"
				done < "\$3"
				w=end; [ "\$6" != dmax ] || w='dmax end'; [ "\$5" != on ] || w="dedup \$w"
				echo "\$w" > "\$d/snap/recompute_\$2.state"
				exit 0
			fi
			if [ "\$1" != suppress ] || [ "\$2" = suppressheader ]; then
				exit 0
			fi
			# A failed suppression, the way a missing iprange returns. Absent, the double still exits 0.
			if [ -f "\$d/suppress-fail" ]; then
				exit 1
			fi
			echo "supp-record:\$(grep -F 'v4 ' "\$d/pfb_supp_applied" 2>/dev/null | awk '{printf "%s,", \$0}')" >> "\$d/script.log"
			echo "supp-maybe:\$(grep -F 'v4 ' "\$d/pfb_supp_maybe" 2>/dev/null | awk '{printf "%s,", \$0}')" >> "\$d/script.log"
			f="\$3/\$2.txt"
			# \$5 typed: a row listed in snap/<header>.typed stays. Anything else in the list still goes.
			if [ -f "\$d/pfbsuppression.txt" ] && [ -f "\$f" ]; then
				cp "\$f" "\$f.work"
				while IFS= read -r line || [ -n "\$line" ]; do
					host=\${line%%#*}
					host=\${host%%/*}
					host=\$(printf '%s' "\$host" | tr -d '[:space:]')
					[ -n "\$host" ] || continue
					if [ "\$5" = typed ] && [ -f "\$d/snap/\$2.typed" ] && grep -qxF "\$host" "\$d/snap/\$2.typed"; then
						continue
					fi
					grep -vxF "\$host" "\$f.work" > "\$f.work2" || true
					mv "\$f.work2" "\$f.work"
				done < "\$d/pfbsuppression.txt"
				mv "\$f.work" "\$f"
			fi
			if [ -f "\$d/mutate" ]; then
				printf 'GARBAGE\\n' >> "\$d/pfbsuppression.txt"
				printf 'setting=off\\n' > "\$d/pfb_supp_applied"
			fi
			if [ -f "\$d/flip-config" ]; then
				kill -USR1 "\$(cat "\$d/php.pid")" 2>/dev/null || true
			fi
			exit 0
			SH);
		chmod("{$this->dir}/bin/pfctl.sh", 0755);
		chmod("{$this->dir}/bin/reload.sh", 0755);
		chmod("{$this->dir}/bin/script.sh", 0755);
	}
}
