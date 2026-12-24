<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issue #4191 (CodeRabbit on PR #4207): an alias mirror that cannot be published must not pass for one that was. The GeoIP
 * branch keeps its change detectable for the next pass, the ADR-40 branch does not queue the alias for a reload, and a stage
 * that tempnam() could not create beside its target is refused before anything is written to it.
 */
final class AliasMirrorPublishFailureTest extends TestCase
{
	private const APPLY = 'src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc';

	private string $dir;

	/** New GeoIP data staged outside $dir, removed at tearDown. */
	private ?string $staged_elsewhere = NULL;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_alias_publish_' . bin2hex(random_bytes(6));
		foreach (['orig', 'folder', 'alias'] as $sub) {
			$this->assertTrue(mkdir("{$this->dir}/{$sub}", 0777, TRUE));
		}
	}

	protected function tearDown(): void
	{
		if ($this->staged_elsewhere !== NULL) {
			@unlink($this->staged_elsewhere);
		}
		rmdir_recursive($this->dir);
	}

	/** Runs the GeoIP branch that publishes changed continent data, with new data staged at geoip_tmp. @return array<string, mixed> */
	private function publishGeoip(): array
	{
		$tmp = "{$this->dir}/geoip_tmp";
		file_put_contents($tmp, "192.0.2.0/24\n");
		file_put_contents("{$this->dir}/orig/pfB_Europe_v4.orig", "198.51.100.0/24\n");
		return pfb_test_page_eval(
			pfb_test_page_region(self::APPLY, "if (\$continent != 'md5_0') {", '// Check if file exists and is > 0 in size and save alias file'),
			[
				'continent' => 'new md5', 'cc_alias' => 'pfB_Europe_v4', 'vtype' => '_v4', 'elog' => '', 'pfbadv' => FALSE,
				'pfborig' => "{$this->dir}/orig", 'pfbfolder' => "{$this->dir}/folder",
				'pfb' => ['geoip_tmp' => $tmp, 'aliasdir' => "{$this->dir}/alias", 'agg' => PfbToggle::Off, 'script' => '/nonexistent'],
			]
		);
	}

	public function testAGeoipMirrorPublishedKeepsTheNewBaseline(): void
	{
		$this->publishGeoip();

		$this->assertSame("192.0.2.0/24\n", file_get_contents("{$this->dir}/orig/pfB_Europe_v4.orig"));
		$this->assertSame("192.0.2.0/24\n", file_get_contents("{$this->dir}/alias/pfB_Europe_v4.txt"));
	}

	/**
	 * The baseline the next pass compares the GeoIP data with must not vouch for data the alias mirror never received: it is
	 * dropped, so the next pass finds the data changed and publishes again.
	 */
	public function testAGeoipMirrorThatCannotBePublishedLeavesItsChangeDetectable(): void
	{
		$this->assertTrue(mkdir("{$this->dir}/alias/pfB_Europe_v4.txt"), 'setup: a folder in the mirror\'s place makes its publication fail');

		$this->publishGeoip();

		$this->assertFileDoesNotExist("{$this->dir}/orig/pfB_Europe_v4.orig", 'a baseline for unpublished data hides the change from the next pass');
	}

	/**
	 * Run $call in a forked child whose file writes stop after $bytes (RLIMIT_FSIZE, SIGXFSZ ignored), as a full disk cuts
	 * them short; the child dies without running shutdown handlers.
	 */
	private static function cutShort(int $bytes, callable $call): void
	{
		$pid = pcntl_fork();
		if ($pid === -1) {
			throw new RuntimeException('fork failed');
		}
		if ($pid === 0) {
			pcntl_alarm(30);
			pcntl_signal(SIGXFSZ, SIG_IGN);
			posix_setrlimit(POSIX_RLIMIT_FSIZE, $bytes, $bytes);
			try {
				$call();
			} finally {
				// the child must never return into the runner, even when $call throws
				posix_kill(posix_getpid(), SIGKILL);
			}
		}
		pcntl_waitpid($pid, $status);
	}

	/** About 3,000 bytes of new continent data, one network per line. */
	private static function geoipData(): string
	{
		$data = '';
		for ($i = 0; strlen($data) < 3000; $i++) {
			$data .= '10.' . intdiv($i, 256) . '.' . ($i % 256) . ".0/24\n";
		}
		return $data;
	}

	/**
	 * Runs the GeoIP update of a continent whose last good alias holds one network, with $data staged as the new data, through
	 * the "no unique IPs" placeholder when $through_placeholder. With $cut_at, every file write stops after that many bytes.
	 * With $tmp_dir, the new data is staged there instead of beside the baseline.
	 * @return string the last good alias content
	 */
	private function updateGeoip(string $data, bool $through_placeholder, ?int $cut_at = NULL, ?string $tmp_dir = NULL): string
	{
		if ($cut_at !== NULL && (!function_exists('pcntl_fork') || !function_exists('posix_setrlimit'))) {
			$this->markTestSkipped('pcntl and posix are required to cut a write short.');
		}
		$good = "198.51.100.0/24\n";
		file_put_contents("{$this->dir}/alias/pfB_Europe_v4.txt", $good);
		file_put_contents("{$this->dir}/folder/pfB_Europe_v4.txt", $good);
		file_put_contents("{$this->dir}/orig/pfB_Europe_v4.orig", $good);
		$tmp = ($tmp_dir ?? $this->dir) . '/geoip_tmp_' . bin2hex(random_bytes(6));
		if ($tmp_dir !== NULL) {
			$this->staged_elsewhere = $tmp;
		}
		file_put_contents($tmp, $data);
		$region = $through_placeholder
			? pfb_test_page_region(self::APPLY, "if (\$continent != 'md5_0') {",
				"\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\n\t\t\t\t\t\tif (file_exists(\"{\$pfbfolder}/{\$cc_alias}.txt\")) {")
			: pfb_test_page_region(self::APPLY, "if (\$continent != 'md5_0') {", '// Check if file exists and is > 0 in size and save alias file');
		$vars = [
			'continent' => 'new md5', 'cc_alias' => 'pfB_Europe_v4', 'vtype' => '_v4', 'elog' => '', 'pfbadv' => FALSE, 'geoip_published' => FALSE,
			'pfborig' => "{$this->dir}/orig", 'pfbfolder' => "{$this->dir}/folder",
			'pfb' => [
				'geoip_tmp' => $tmp, 'aliasdir' => "{$this->dir}/alias", 'agg' => PfbToggle::Off, 'script' => '/nonexistent',
				'grep' => 'grep', 'ip_ph' => '127.1.7.7',
			],
		];
		if ($cut_at === NULL) {
			pfb_test_page_eval($region, $vars);
		} else {
			self::cutShort($cut_at, static fn () => pfb_test_page_eval($region, $vars));
		}
		return $good;
	}

	/**
	 * Scenario: a full disk cuts the GeoIP update's copy into the deny folder short.
	 * Given  a continent alias whose last good mirror holds one network
	 * When   the update's write of about 3,000 bytes of new data stops after 1,024
	 * Then   the alias mirror keeps the last good data and the new baseline is dropped, so the next pass publishes again.
	 */
	public function testAGeoipUpdateCutShortKeepsTheLastGoodAliasAndDropsTheNewBaseline(): void
	{
		$good = $this->updateGeoip(self::geoipData(), FALSE, 1024);

		$this->assertSame(1024, filesize("{$this->dir}/folder/pfB_Europe_v4.txt"), 'setup: the folder copy is cut short');
		$this->assertSame($good, file_get_contents("{$this->dir}/alias/pfB_Europe_v4.txt"), 'a partial copy replaced the last good alias');
		$this->assertFileDoesNotExist("{$this->dir}/orig/pfB_Europe_v4.orig", 'a baseline for data the alias never received hides the change from the next pass');
	}

	/** A write that fails at its first byte leaves an empty folder copy; neither it nor the placeholder replaces the last good alias. */
	public function testAGeoipUpdateWithNoByteWrittenKeepsTheLastGoodAlias(): void
	{
		$good = $this->updateGeoip(self::geoipData(), TRUE, 0);

		$this->assertSame(0, filesize("{$this->dir}/folder/pfB_Europe_v4.txt"), 'setup: nothing reached the folder copy');
		$this->assertSame($good, file_get_contents("{$this->dir}/alias/pfB_Europe_v4.txt"), 'an empty copy or the placeholder replaced the last good alias');
		$this->assertFileDoesNotExist("{$this->dir}/orig/pfB_Europe_v4.orig", 'a baseline for data the alias never received hides the change from the next pass');
	}

	/** New data that is empty is no short write: the continent gets the placeholder, and its empty baseline stays. */
	public function testAGeoipUpdateWithEmptyDataPublishesThePlaceholder(): void
	{
		$this->updateGeoip('', TRUE);

		$this->assertSame("127.1.7.7\n", file_get_contents("{$this->dir}/alias/pfB_Europe_v4.txt"));
		$this->assertSame('', file_get_contents("{$this->dir}/orig/pfB_Europe_v4.orig"));
	}

	/**
	 * Scenario: the new GeoIP data is staged on another filesystem than the baseline (/tmp and /var/db on separate RAM disks or
	 * datasets), so its rename into the baseline is a copy, and a full disk stops that copy at its first byte.
	 * Given  a continent alias whose last good mirror holds one network
	 * When   the update's rename of about 3,000 bytes of new data leaves a zero-byte baseline behind
	 * Then   that baseline is not taken for empty data: the alias mirror keeps the last good data and the baseline is dropped.
	 */
	public function testAGeoipUpdateWhoseRenameAcrossFilesystemsWritesNothingKeepsTheLastGoodAlias(): void
	{
		$elsewhere = '/dev/shm';
		$here = @stat($this->dir);
		$there = @stat($elsewhere);
		if (!is_dir($elsewhere) || !is_writable($elsewhere) || $here === FALSE || $there === FALSE || $here['dev'] === $there['dev']) {
			$this->markTestSkipped('a writable folder on another filesystem (/dev/shm) is required to make the rename a copy.');
		}

		$good = $this->updateGeoip(self::geoipData(), TRUE, 0, $elsewhere);

		$this->assertSame(0, filesize("{$this->dir}/folder/pfB_Europe_v4.txt"), 'setup: nothing reached the folder copy');
		$this->assertSame($good, file_get_contents("{$this->dir}/alias/pfB_Europe_v4.txt"), 'an empty copy or the placeholder replaced the last good alias');
		$this->assertFileDoesNotExist("{$this->dir}/orig/pfB_Europe_v4.orig", 'a baseline for data the alias never received hides the change from the next pass');
	}

	/** A continent with no new GeoIP data and an empty deny-folder list still gets the placeholder: the data counts as saved. */
	public function testAContinentWithNoNewDataAndAnEmptyListGetsThePlaceholder(): void
	{
		file_put_contents("{$this->dir}/folder/pfB_Europe_v4.txt", '');
		pfb_test_page_eval(
			pfb_test_page_region(self::APPLY, '$geoip_saved = TRUE;',
				"\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\n\t\t\t\t\t\tif (file_exists(\"{\$pfbfolder}/{\$cc_alias}.txt\")) {"),
			[
				'continent' => 'md5_0', 'vtype' => '_v4', 'cc_alias' => 'pfB_Europe_v4',
				'pfborig' => "{$this->dir}/orig", 'pfbfolder' => "{$this->dir}/folder",
				'pfb' => ['ip_ph' => '127.1.7.7', 'aliasdir' => "{$this->dir}/alias", 'grep' => 'grep'],
			]
		);

		$this->assertSame("127.1.7.7\n", file_get_contents("{$this->dir}/alias/pfB_Europe_v4.txt"));
	}

	/** Runs the GeoIP branch that publishes the placeholder for a continent with no unique IP left, its baseline advanced. */
	private function publishGeoipPlaceholder(): void
	{
		file_put_contents("{$this->dir}/orig/pfB_Europe_v4.orig", "192.0.2.0/24\n");
		pfb_test_page_eval(
			pfb_test_page_region(self::APPLY, 'if ($file_chk == 0',
				"\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\n\t\t\t\t\t\tif (file_exists(\"{\$pfbfolder}/{\$cc_alias}.txt\")) {"),
			[
				'file_chk' => 0, 'geoip_saved' => TRUE, 'geoip_published' => FALSE, 'vtype' => '_v4', 'cc_alias' => 'pfB_Europe_v4',
				'pfborig' => "{$this->dir}/orig", 'pfbfolder' => "{$this->dir}/folder",
				'pfb' => ['ip_ph' => '127.1.7.7', 'aliasdir' => "{$this->dir}/alias"],
			]
		);
	}

	public function testAGeoipPlaceholderPublishedKeepsTheBaseline(): void
	{
		$this->publishGeoipPlaceholder();

		$this->assertSame("127.1.7.7\n", file_get_contents("{$this->dir}/alias/pfB_Europe_v4.txt"));
		$this->assertSame("192.0.2.0/24\n", file_get_contents("{$this->dir}/orig/pfB_Europe_v4.orig"));
	}

	/** The placeholder's own publication keeps a failure detectable too: the next pass retries it. */
	public function testAGeoipPlaceholderThatCannotBePublishedLeavesItsChangeDetectable(): void
	{
		$this->assertTrue(mkdir("{$this->dir}/alias/pfB_Europe_v4.txt"), 'setup: a folder in the mirror\'s place makes its publication fail');

		$this->publishGeoipPlaceholder();

		$this->assertFileDoesNotExist("{$this->dir}/orig/pfB_Europe_v4.orig", 'a baseline for an unpublished placeholder hides the change from the next pass');
	}

	/** Runs the GeoIP branch that republishes a continent's list into an empty kernel table, its baseline current. */
	private function republishGeoipIntoAnEmptyTable(): void
	{
		file_put_contents("{$this->dir}/folder/pfB_Europe_v4.txt", "192.0.2.0/24\n");
		file_put_contents("{$this->dir}/orig/pfB_Europe_v4.orig", "192.0.2.0/24\n");
		pfb_test_page_eval(
			pfb_test_page_region(self::APPLY, 'if (empty($pfctlck) && file_exists("{$pfbfolder}/{$cc_alias}.txt")) {', '// Collect active alias lists (Used for pfctl update'),
			[
				'pfctlck' => 0, 'cc_alias' => 'pfB_Europe_v4', 'pfb_alias_lists' => [],
				'pfborig' => "{$this->dir}/orig", 'pfbfolder' => "{$this->dir}/folder", 'pfb' => ['aliasdir' => "{$this->dir}/alias"],
				// issue #5952: the alias file path is set above this branch
				'pfb_alias_file' => "{$this->dir}/alias/pfB_Europe_v4.txt",
			]
		);
	}

	public function testAGeoipListRepublishedIntoAnEmptyTableKeepsTheBaseline(): void
	{
		$this->republishGeoipIntoAnEmptyTable();

		$this->assertSame("192.0.2.0/24\n", file_get_contents("{$this->dir}/alias/pfB_Europe_v4.txt"));
		$this->assertSame("192.0.2.0/24\n", file_get_contents("{$this->dir}/orig/pfB_Europe_v4.orig"));
	}

	/**
	 * A republication into an empty table that fails drops the baseline as the other GeoIP copies do: the next pass then
	 * finds the data changed and publishes again, whether or not anything loaded the table in between.
	 */
	public function testAGeoipListThatCannotBeRepublishedIntoAnEmptyTableLeavesItsChangeDetectable(): void
	{
		$this->assertTrue(mkdir("{$this->dir}/alias/pfB_Europe_v4.txt"), 'setup: a folder in the mirror\'s place makes its publication fail');

		$this->republishGeoipIntoAnEmptyTable();

		$this->assertFileDoesNotExist("{$this->dir}/orig/pfB_Europe_v4.orig");
	}

	/** Runs the ADR-40 branch for one alias whose set differs from its mirror. @return array<string, mixed> */
	private function applyCanonicalSet(string $mirror): array
	{
		return pfb_test_page_eval(
			pfb_test_page_region(self::APPLY, '$canonical_set = pfb_canonical_alias_set($alias_ips);', '// When set is unchanged: aliasdir file is already correct; no reload needed.'),
			[
				'alias_ips' => "192.0.2.1\n192.0.2.2\n", 'alias_mirror' => $mirror, 'pfctlck' => '2', 'alias' => 'pfB_Test_v4',
				'pfb_alias_prev_sets' => [], 'pfb_alias_lists' => [], 'pfb_members_changed' => FALSE, 'pfb_alias_members_now' => [], 'pfb_alias_member_files_now' => [],
			]
		);
	}

	public function testAnAliasWhoseMirrorIsWrittenIsQueuedForReload(): void
	{
		$mirror = "{$this->dir}/alias/pfB_Test_v4.txt";
		file_put_contents($mirror, "192.0.2.1\n");

		$scope = $this->applyCanonicalSet($mirror);

		$this->assertSame(['pfB_Test_v4'], $scope['pfb_alias_lists']);
		$this->assertSame("192.0.2.1\n192.0.2.2\n", file_get_contents($mirror));
	}

	/** An alias whose mirror still holds the previous set is not reported as updated. */
	public function testAnAliasWhoseMirrorCannotBeWrittenIsNotQueuedForReload(): void
	{
		$mirror = "{$this->dir}/alias/pfB_Test_v4.txt";
		$this->assertTrue(mkdir($mirror), 'setup: a folder in the mirror\'s place makes its write fail');

		$scope = $this->applyCanonicalSet($mirror);

		$this->assertSame([], $scope['pfb_alias_lists']);
	}

	/**
	 * tempnam() falls back to the system temporary folder when it cannot create the stage beside the target (a missing or
	 * inode-exhausted folder); a rename from there would be a copy over the target. Such a stage is refused before the
	 * extractor writes to it, as pfb_stage_publish_dir_merge() refuses one.
	 */
	public function testAStageOutsideTheTargetsFolderIsRefusedBeforeAnythingIsWrittenToIt(): void
	{
		$written = [];

		$ok = pfb_stage_publish("{$this->dir}/missing/pfB_Test_v4.txt", static function (string $staged) use (&$written): int {
			$written[] = $staged;
			return 0;
		});

		$this->assertFalse($ok);
		$this->assertSame([], $written, 'the extractor ran on a stage outside the target\'s folder');
	}
}
