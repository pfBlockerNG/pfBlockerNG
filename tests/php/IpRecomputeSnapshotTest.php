<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #1084 — the recompute snapshot store's path/seed/write/forget helpers:
 *   pfb_ip_recompute_snapshot_path()  path convention (basename strip-at-first-'.' round-trip)
 *   pfb_ip_recompute_seed_snapshot()  memberlist entry: existing snapshot, or seed from the
 *                                     live deny .txt (upgrade/first-run fallback -- load-bearing)
 *   pfb_ip_recompute_write_snapshot() persist a fresh snapshot + its .aggcount sidecar
 *   pfb_ip_recompute_forget_header()  drop a header's snapshot + sidecar on removal
 *
 * Feature: snapshot store lifecycle
 *   Branch coverage: snapshot present (no seed) vs missing+live-present (seeded) vs
 *   missing+live-missing (stays missing, benign); write skips a nonexistent source; aggcount
 *   counts every line (parity with duplicate()'s `grep -c ^`, including blank lines); forget
 *   is idempotent on an absent pair.
 */
#[CoversFunction('pfb_ip_recompute_snapshot_path')]
#[CoversFunction('pfb_ip_recompute_seed_snapshot')]
#[CoversFunction('pfb_ip_recompute_write_snapshot')]
#[CoversFunction('pfb_ip_recompute_forget_header')]
final class IpRecomputeSnapshotTest extends TestCase
{
	private string $root;
	private string $snapdir;
	private string $denydir;
	private string $origdir;

	protected function setUp(): void
	{
		$this->root    = sys_get_temp_dir() . '/pfb_rec_snap_' . getmypid() . '_' . uniqid();
		$this->snapdir = "{$this->root}/snapshot";
		$this->denydir = "{$this->root}/deny";
		$this->origdir = "{$this->root}/original";
		foreach ([$this->snapdir, $this->denydir, $this->origdir] as $d) {
			$this->assertTrue(@mkdir($d, 0777, true), "could not create {$d}");
		}
	}

	protected function tearDown(): void
	{
		if (in_array('pfbtrunc', stream_get_wrappers(), TRUE)) {
			stream_wrapper_unregister('pfbtrunc');
		}
		rmdir_recursive($this->root);
	}

	public function testSnapshotPathIsBasenameDotSnapAndRoundTripsTheHeader(): void
	{
		$path = pfb_ip_recompute_snapshot_path($this->snapdir, 'FeedA_v4');
		$this->assertSame("{$this->snapdir}/FeedA_v4.snap", $path);

		// pfb_recompute()'s own derivation: strip dir, then strip from the first '.' onward.
		$base  = basename($path);
		$alias = substr($base, 0, (int) strpos($base, '.'));
		$this->assertSame('FeedA_v4', $alias, 'basename strip-at-first-dot must recover the header');
	}

	public function testSeedSnapshotReturnsExistingSnapshotUnchanged(): void
	{
		$snap = "{$this->snapdir}/FeedA_v4.snap";
		file_put_contents($snap, "198.51.100.1\n");

		$got = pfb_ip_recompute_seed_snapshot('FeedA_v4', $this->snapdir, $this->denydir);

		$this->assertSame($snap, $got);
		$this->assertSame("198.51.100.1\n", file_get_contents($snap), 'an existing snapshot must not be overwritten by the seed fallback');
	}

	public function testSeedSnapshotFallsBackToLiveDenyFileWhenSnapshotMissing(): void
	{
		file_put_contents("{$this->denydir}/FeedB_v4.txt", "203.0.113.9\n");

		$got = pfb_ip_recompute_seed_snapshot('FeedB_v4', $this->snapdir, $this->denydir);

		$this->assertSame("{$this->snapdir}/FeedB_v4.snap", $got);
		$this->assertFileExists($got, 'upgrade fallback: a never-snapshotted header seeds from the live deny .txt');
		$this->assertSame("203.0.113.9\n", file_get_contents($got));
	}

	public function testSeedSnapshotStaysMissingWhenNeitherSnapshotNorLiveFileExist(): void
	{
		$got = pfb_ip_recompute_seed_snapshot('Ghost_v4', $this->snapdir, $this->denydir);

		$this->assertSame("{$this->snapdir}/Ghost_v4.snap", $got, 'the path is still returned (Stage A silently skips a missing file)');
		$this->assertFileDoesNotExist($got);
	}

	public function testWriteSnapshotCopiesSourceAndWritesAggcountSidecar(): void
	{
		$src = "{$this->denydir}/FeedC_v4.txt";
		file_put_contents($src, "198.51.100.1\n198.51.100.2\n198.51.100.3\n");

		pfb_ip_recompute_write_snapshot($src, 'FeedC_v4', $this->snapdir, $this->origdir);

		$this->assertFileEquals($src, "{$this->snapdir}/FeedC_v4.snap");
		$this->assertSame("3\n", file_get_contents("{$this->origdir}/FeedC_v4.aggcount"));
	}

	public function testWriteSnapshotAggcountCountsBlankLinesLikeGrepCAnchor(): void
	{
		// duplicate()'s original `grep -c ^` counts every line, blank ones included --
		// the sidecar must match that count, not a "non-empty lines" count.
		$src = "{$this->denydir}/FeedD_v4.txt";
		file_put_contents($src, "198.51.100.1\n\n198.51.100.2\n");

		pfb_ip_recompute_write_snapshot($src, 'FeedD_v4', $this->snapdir, $this->origdir);

		$this->assertSame("3\n", file_get_contents("{$this->origdir}/FeedD_v4.aggcount"), 'blank line counted, matching grep -c ^');
	}

	public function testWriteSnapshotAggcountCountsAnUnterminatedFinalLineLikeGrepCAnchor(): void
	{
		// grep -c ^ counts a final line with no trailing newline (wc -l undercounts it) --
		// the streamed counter must preserve that, not just the old @file()-array count.
		$src = "{$this->denydir}/FeedU_v4.txt";
		file_put_contents($src, "198.51.100.1\n198.51.100.2\n198.51.100.3");

		pfb_ip_recompute_write_snapshot($src, 'FeedU_v4', $this->snapdir, $this->origdir);

		$this->assertSame("3\n", file_get_contents("{$this->origdir}/FeedU_v4.aggcount"));
	}

	public function testWriteSnapshotAggcountMatchesLineCountOnALargeFixture(): void
	{
		// Behaviour-preserving oracle: pins the count on a fixture large enough that the
		// OLD @file()-array implementation would materialize a real memory cost (issue
		// #1084 review: ~68MB peak observed at 1M lines) -- the streamed counter must
		// return the exact same total.
		$src = "{$this->denydir}/FeedLarge_v4.txt";
		$fh  = fopen($src, 'wb');
		$n   = 50000;
		for ($i = 0; $i < $n; $i++) {
			fwrite($fh, sprintf("10.%d.%d.%d\n", ($i >> 16) & 0xFF, ($i >> 8) & 0xFF, $i & 0xFF));
		}
		fclose($fh);

		pfb_ip_recompute_write_snapshot($src, 'FeedLarge_v4', $this->snapdir, $this->origdir);

		$this->assertSame($n . "\n", file_get_contents("{$this->origdir}/FeedLarge_v4.aggcount"));
	}

	public function testSeedSnapshotLogsAWarningWhenTheCopyFails(): void
	{

		file_put_contents("{$this->denydir}/FeedF_v4.txt", "198.51.100.5\n");

		$saved = [];
		foreach (['log', 'errlog', 'pnow', 'runlog', 'runlog_active'] as $k) {
			$saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : false;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['log']    = "{$this->root}/pfb.log";
		$GLOBALS['pfb']['errlog'] = "{$this->root}/pfb_error.log";

		chmod($this->snapdir, 0555);
		try {
			$got = pfb_test_as_unprivileged(
				fn () => pfb_ip_recompute_seed_snapshot('FeedF_v4', $this->snapdir, $this->denydir),
				[$this->root]
			);

			$this->assertSame("{$this->snapdir}/FeedF_v4.snap", $got, 'the path contract is unchanged even when the seed copy fails');
			$this->assertFileDoesNotExist($got);
			$this->assertFileExists($GLOBALS['pfb']['errlog'], 'a failed seed copy must be logged, never silent');
			$this->assertStringContainsString('FeedF_v4', file_get_contents($GLOBALS['pfb']['errlog']));
		} finally {
			chmod($this->snapdir, 0777);
			foreach ($saved as $k => $prev) {
				if ($prev === false) {
					unset($GLOBALS['pfb'][$k]);
				} else {
					$GLOBALS['pfb'][$k] = $prev;
				}
			}
		}
	}

	public function testWriteSnapshotIsANoOpWhenSourceMissing(): void
	{
		pfb_ip_recompute_write_snapshot("{$this->denydir}/DoesNotExist_v4.txt", 'DoesNotExist_v4', $this->snapdir, $this->origdir);

		$this->assertFileDoesNotExist("{$this->snapdir}/DoesNotExist_v4.snap");
		$this->assertFileDoesNotExist("{$this->origdir}/DoesNotExist_v4.aggcount");
	}

	public function testForgetHeaderRemovesSnapshotAndAggcount(): void
	{
		file_put_contents("{$this->snapdir}/FeedE_v4.snap", "198.51.100.1\n");
		file_put_contents("{$this->origdir}/FeedE_v4.aggcount", "1\n");
		file_put_contents("{$this->snapdir}/FeedE_v4.rec", "checksum\n");

		pfb_ip_recompute_forget_header('FeedE_v4', $this->snapdir, $this->origdir);

		$this->assertFileDoesNotExist("{$this->snapdir}/FeedE_v4.snap");
		$this->assertFileDoesNotExist("{$this->origdir}/FeedE_v4.aggcount");
		$this->assertFileDoesNotExist("{$this->snapdir}/FeedE_v4.rec");
	}

	// issue #5292: the rows pMAX/dMAX count for a Custom List go with the list when it is removed.
	public function testForgetHeaderRemovesTheCustomListCountFile(): void
	{
		file_put_contents("{$this->snapdir}/Own_custom_v4.counted", "192.0.2.9\n");

		pfb_ip_recompute_forget_header('Own_custom_v4', $this->snapdir, $this->origdir);

		$this->assertFileDoesNotExist("{$this->snapdir}/Own_custom_v4.counted");
	}

	// issue #5746: the rows typed into a Custom List go with the list when it is removed.
	public function testForgetHeaderRemovesTheTypedRows(): void
	{
		file_put_contents("{$this->snapdir}/Own_custom_v4.typed", "192.0.2.9\n");

		pfb_ip_recompute_forget_header('Own_custom_v4', $this->snapdir, $this->origdir);

		$this->assertFileDoesNotExist("{$this->snapdir}/Own_custom_v4.typed");
	}

	public function testForgetHeaderIsIdempotentWhenNothingExists(): void
	{
		// Must not warn/throw on an absent pair (the download-failure call site calls this
		// unconditionally whenever a header is removed, snapshotted or not).
		pfb_ip_recompute_forget_header('NeverSnapshotted_v4', $this->snapdir, $this->origdir);
		$this->assertFileDoesNotExist("{$this->snapdir}/NeverSnapshotted_v4.snap");
	}

	public function testWriteSnapshotAggcountIsZeroWhenSourceReadNeverReachesEof(): void
	{
		// issue #1257 B2: a read that stalls/aborts mid-file (never a clean EOF) must not
		// leave a plausible-looking PARTIAL count in the sidecar -- it must fail to 0.
		require_once __DIR__ . '/PfbTruncatedReadStreamWrapper.php';
		stream_wrapper_register('pfbtrunc', PfbTruncatedReadStreamWrapper::class);
		PfbTruncatedReadStreamWrapper::setData("198.51.100.1\n198.51.100.2\n198.51.100.3\n");
		$src = 'pfbtrunc://short-read-source';

		pfb_ip_recompute_write_snapshot($src, 'FeedTrunc_v4', $this->snapdir, $this->origdir);

		$this->assertSame(
			"0\n",
			file_get_contents("{$this->origdir}/FeedTrunc_v4.aggcount"),
			'a read that never reaches EOF must fail to 0, never a silent partial count'
		);
	}

	// issue #5774: De-Duplication is off now, but .res is from a pass with it on. It is not the snapshot.
	public function testAMissingSnapshotWithDeDuplicationOffIsNotSeededFromTheResult(): void
	{
		$live = "{$this->denydir}/FeedB_v4.txt";
		$res  = "{$this->snapdir}/FeedB_v4.res";
		file_put_contents($live, "192.0.2.21\n198.51.100.9\n");
		file_put_contents($res, '');
		$saved = $GLOBALS['pfb']['dup'] ?? NULL;
		$GLOBALS['pfb']['dup'] = PfbToggle::Off;
		try {
			$got = pfb_ip_recompute_seed_snapshot('FeedB_v4', $this->snapdir, $this->denydir);
		} finally {
			if ($saved === NULL) {
				unset($GLOBALS['pfb']['dup']);
			} else {
				$GLOBALS['pfb']['dup'] = $saved;
			}
		}

		$this->assertSame("{$this->snapdir}/FeedB_v4.snap", $got);
		$this->assertFileDoesNotExist($got);
		$this->assertSame('', file_get_contents($res));
		$this->assertSame("192.0.2.21\n198.51.100.9\n", file_get_contents($live));
	}

	// issue #5774: a .rec stamp means recompute already published this list. The live file is not its snapshot.
	public function testAMissingSnapshotIsNotSeededFromALiveFileRecomputeAlreadyPublished(): void
	{
		file_put_contents("{$this->denydir}/FeedR_v4.txt", "192.0.2.0/24\n");
		file_put_contents("{$this->snapdir}/FeedR_v4.rec", "2 0 abc\n");
		$this->bindSeedLog();
		try {
			pfb_ip_recompute_seed_snapshot('FeedR_v4', $this->snapdir, $this->denydir);
			$this->assertFileDoesNotExist("{$this->snapdir}/FeedR_v4.snap");
			$this->assertStringNotContainsString(
				'stays as it is until its feed is loaded again',
				(string) @file_get_contents($GLOBALS['pfb']['log'])
			);
		} finally {
			$this->unbindSeedLog();
		}
	}

	// issue #5774: pmax.applied names the list whose rows were taken out. Same refusal, with no stamp and no .res.
	public function testAMissingSnapshotIsNotSeededFromALiveFilePmaxRecorded(): void
	{
		file_put_contents("{$this->denydir}/FeedP_v4.txt", "192.0.2.0/24\n");
		file_put_contents("{$this->snapdir}/pmax.applied", "192.0.2 FeedP_v4\nend\n");
		$this->bindSeedLog();
		try {
			pfb_ip_recompute_seed_snapshot('FeedP_v4', $this->snapdir, $this->denydir);
			$this->assertFileDoesNotExist("{$this->snapdir}/FeedP_v4.snap");
			$this->assertStringNotContainsString(
				'stays as it is until its feed is loaded again',
				(string) @file_get_contents($GLOBALS['pfb']['log'])
			);
		} finally {
			$this->unbindSeedLog();
		}
	}

	// issue #5774: with De-Duplication on, .res is already past dedup, so it is not a snapshot either.
	public function testAMissingSnapshotWithDeDuplicationOnIsNotSeededFromTheResult(): void
	{
		file_put_contents("{$this->denydir}/FeedD_v4.txt", "192.0.2.0/24\n");
		file_put_contents("{$this->snapdir}/FeedD_v4.res", "192.0.2.21\n198.51.100.9\n");
		$saved = $GLOBALS['pfb']['dup'] ?? NULL;
		$GLOBALS['pfb']['dup'] = PfbToggle::On;
		$this->bindSeedLog();
		try {
			pfb_ip_recompute_seed_snapshot('FeedD_v4', $this->snapdir, $this->denydir);
			$this->assertFileDoesNotExist("{$this->snapdir}/FeedD_v4.snap");
			$this->assertSame("192.0.2.21\n198.51.100.9\n", file_get_contents("{$this->snapdir}/FeedD_v4.res"));
		} finally {
			$this->unbindSeedLog();
			if ($saved === NULL) {
				unset($GLOBALS['pfb']['dup']);
			} else {
				$GLOBALS['pfb']['dup'] = $saved;
			}
		}
	}

	// A snapshot that is already there is the source. A later pass does not open the result or the live file to replace it.
	public function testAnExistingSnapshotIsLeftAloneWhenLaterFilesDiffer(): void
	{
		$snap = "{$this->snapdir}/FeedA_v4.snap";
		file_put_contents($snap, "192.0.2.21\n");
		file_put_contents("{$this->denydir}/FeedA_v4.txt", "192.0.2.0/24\n");
		file_put_contents("{$this->snapdir}/FeedA_v4.res", "203.0.113.5\n");
		file_put_contents("{$this->snapdir}/pmax.applied", "192.0.2 FeedA_v4\nend\n");
		$saved = $GLOBALS['pfb']['dup'] ?? NULL;
		$GLOBALS['pfb']['dup'] = PfbToggle::Off;
		try {
			$got = pfb_ip_recompute_seed_snapshot('FeedA_v4', $this->snapdir, $this->denydir);
		} finally {
			if ($saved === NULL) {
				unset($GLOBALS['pfb']['dup']);
			} else {
				$GLOBALS['pfb']['dup'] = $saved;
			}
		}

		$this->assertSame($snap, $got);
		$this->assertSame("192.0.2.21\n", file_get_contents($snap));
	}

	/** @var array<string, mixed> */
	private array $seedLogSaved = [];

	private function bindSeedLog(): void
	{
		$this->seedLogSaved = [];
		foreach (['log', 'errlog', 'runlog', 'runlog_active'] as $k) {
			$this->seedLogSaved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : false;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['log']    = "{$this->root}/pfb.log";
		$GLOBALS['pfb']['errlog'] = "{$this->root}/pfb_error.log";
	}

	private function unbindSeedLog(): void
	{
		foreach ($this->seedLogSaved as $k => $prev) {
			if ($prev === false) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
	}

	public function testWriteSnapshotAggcountIsZeroWhenSourceUnreadable(): void
	{
		$src = "{$this->denydir}/FeedUnreadable_v4.txt";
		file_put_contents($src, "198.51.100.1\n198.51.100.2\n");
		chmod($src, 0000);
		try {
			pfb_test_as_unprivileged(
				fn () => pfb_ip_recompute_write_snapshot($src, 'FeedUnreadable_v4', $this->snapdir, $this->origdir),
				[$this->root]
			);
			$this->assertSame(
				"0\n",
				file_get_contents("{$this->origdir}/FeedUnreadable_v4.aggcount"),
				'an unopenable source must fail to 0, matching the sidecar default (issue #1257 C2)'
			);
		} finally {
			chmod($src, 0644);
		}
	}
}
