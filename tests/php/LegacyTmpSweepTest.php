<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Earlier versions kept root's work files under fixed names in /tmp, which may already exist.
 * The upgrade removes what they left without following a link.
 */
final class LegacyTmpSweepTest extends TestCase
{
	/** The stores whose pending entries keep their meaning across the move; only the ones this line still has. */
	private const MOVED_STORES = ['ip_unlock', 'dnsbl_unlock'];
	private const FILES = ['ip_unlock', 'dnsbl_unlock', 'dnsbl_unlock.data', 'pfb_debug', 'pfb_continent', 'pfb_states'];

	private string $tmp;
	private string $outside;
	private string $stores;
	/** @var array<string,mixed> */
	private array $priorPfb;

	protected function setUp(): void
	{
		$base = sys_get_temp_dir() . '/pfb_legacy_tmp_' . bin2hex(random_bytes(8));
		$this->tmp = "{$base}/tmp";
		$this->outside = "{$base}/outside";
		mkdir($this->tmp, 0700, TRUE);
		mkdir($this->outside, 0700);
		global $pfb;
		$this->priorPfb = $pfb;
		$this->stores = "{$base}/stores";
		mkdir($this->stores, 0700);
		foreach (self::MOVED_STORES as $store) {
			if (isset($pfb[$store])) {
				$pfb[$store] = "{$this->stores}/{$store}";
			}
		}
		$pfb['log'] = "{$this->stores}/log.txt";
		$pfb['errlog'] = "{$this->stores}/errlog.txt";
		file_put_contents("{$this->outside}/target", "root's file\n");
		file_put_contents("{$this->outside}/target_dir_file", "root's file\n");
	}

	protected function tearDown(): void
	{
		global $pfb;
		$pfb = $this->priorPfb;
		@chmod($this->stores, 0700);
		rmdir_recursive(dirname($this->tmp));
	}

	private function assertTargetIntact(): void
	{
		$this->assertSame("root's file\n", file_get_contents("{$this->outside}/target"), 'the sweep wrote through or removed a link target');
		$this->assertSame("root's file\n", file_get_contents("{$this->outside}/target_dir_file"), 'the sweep emptied the directory a link points at');
	}

	public function testRemovesTheFilesOldVersionsLeftInTmpAndNothingElse(): void
	{
		foreach (self::FILES as $name) {
			file_put_contents("{$this->tmp}/{$name}", "left behind\n");
		}
		file_put_contents("{$this->tmp}/ip_unlock_other", "keep\n");
		file_put_contents("{$this->tmp}/pfb_debug.log", "keep\n");

		pfb_sweep_legacy_tmp($this->tmp);

		foreach (self::FILES as $name) {
			$this->assertFileDoesNotExist("{$this->tmp}/{$name}", "{$name} was left in /tmp");
		}
		$this->assertFileExists("{$this->tmp}/ip_unlock_other", 'a file that is not one of ours was removed');
		$this->assertFileExists("{$this->tmp}/pfb_debug.log", 'a file that is not one of ours was removed');
	}

	public function testRemovesALinkAtEachNameWithoutFollowingIt(): void
	{
		foreach (self::FILES as $name) {
			symlink("{$this->outside}/target", "{$this->tmp}/{$name}");
		}
		symlink($this->outside, "{$this->tmp}/geoip_cc");

		pfb_sweep_legacy_tmp($this->tmp);

		foreach (array_merge(self::FILES, ['geoip_cc']) as $name) {
			$this->assertFalse(is_link("{$this->tmp}/{$name}") || file_exists("{$this->tmp}/{$name}"), "the link at {$name} was left in /tmp");
		}
		$this->assertTargetIntact();
		$this->assertDirectoryExists($this->outside);
	}

	public function testRemovesTheOldCountryDirectoryAndItsContents(): void
	{
		mkdir("{$this->tmp}/geoip_cc/sub", 0755, TRUE);
		file_put_contents("{$this->tmp}/geoip_cc/sub/US.txt", "1.2.3.4\n");
		symlink("{$this->outside}/target", "{$this->tmp}/geoip_cc/sub/linked");
		symlink($this->outside, "{$this->tmp}/geoip_cc/linked_dir");

		pfb_sweep_legacy_tmp($this->tmp);

		$this->assertDirectoryDoesNotExist("{$this->tmp}/geoip_cc");
		$this->assertTargetIntact();
	}

	/** @return array<string,array{int}> */
	public static function writableByOthers(): array
	{
		return ['group and others' => [0777], 'group only' => [0775], 'others only' => [0757]];
	}

	// A directory that others can write to may change while it is emptied, so it is left alone.
	#[DataProvider('writableByOthers')]
	public function testLeavesAnOldCountryDirectoryThatOthersCanWrite(int $mode): void
	{
		mkdir("{$this->tmp}/geoip_cc", 0755);
		file_put_contents("{$this->tmp}/geoip_cc/US.txt", "1.2.3.4\n");
		chmod("{$this->tmp}/geoip_cc", $mode);

		pfb_sweep_legacy_tmp($this->tmp);

		$this->assertFileExists("{$this->tmp}/geoip_cc/US.txt");
	}

	/** @return array<string,array{string}> */
	public static function movedStores(): array
	{
		$cases = [];
		foreach (self::MOVED_STORES as $store) {
			if (isset($GLOBALS['pfb'][$store])) {
				$cases[$store] = [$store];
			}
		}
		return $cases;
	}

	/** What the package's error log holds. */
	private function errorLog(): string
	{
		return is_file("{$this->stores}/errlog.txt") ? (string) file_get_contents("{$this->stores}/errlog.txt") : '';
	}

	// An unlock pending at the upgrade keeps behaving as before it: the Alerts page still lists it, and the next Update
	// blocks it again. Root's own store (a regular file with one name) is carried over with its rows.
	#[DataProvider('movedStores')]
	public function testRootsOwnPendingStoreIsCarriedOverWithItsRows(string $store): void
	{
		global $pfb;
		file_put_contents("{$this->tmp}/{$store}", "198.51.100.20,pfB_Deny_v4\n203.0.113.5,pfB_Deny_v4\n");

		pfb_sweep_legacy_tmp($this->tmp);

		$this->assertFileDoesNotExist("{$this->tmp}/{$store}");
		$this->assertSame(['198.51.100.20,pfB_Deny_v4', '203.0.113.5,pfB_Deny_v4'], @file($pfb[$store], FILE_IGNORE_NEW_LINES),
			'the pending unlocks were not carried over');
		$this->assertFileDoesNotExist("{$pfb[$store]}.reblock", 'a store whose rows were carried over needs no re-block marker');
	}

	#[DataProvider('movedStores')]
	public function testRowsAlreadyInTheNewStoreAreKeptOnce(string $store): void
	{
		global $pfb;
		file_put_contents($pfb[$store], "192.0.2.1,pfB_Deny_v4\n198.51.100.20,pfB_Deny_v4\n");
		file_put_contents("{$this->tmp}/{$store}", "198.51.100.20,pfB_Deny_v4\n203.0.113.5,pfB_Deny_v4\n");

		pfb_sweep_legacy_tmp($this->tmp);

		$this->assertSame(['192.0.2.1,pfB_Deny_v4', '198.51.100.20,pfB_Deny_v4', '203.0.113.5,pfB_Deny_v4'],
			file($pfb[$store], FILE_IGNORE_NEW_LINES));
	}

	/** @return array<string,array{string,string}> an old store that is not root's own regular file with one name */
	public static function otherOldStores(): array
	{
		$cases = [];
		foreach (self::movedStores() as $store => [$name]) {
			foreach (['a link' => 'symlink', 'a second name of another file' => 'hardlink', 'a file of another owner' => 'owner',
				'a folder' => 'folder'] as $label => $kind) {
				$cases["{$store}, {$label}"] = [$name, $kind];
			}
		}
		return $cases;
	}

	// Anything else is not read: no row of it reaches the new store, and the re-block marker beside the new store makes
	// the next Update block again whatever the old store held.
	#[DataProvider('otherOldStores')]
	public function testAnOldStoreThatIsNotRootsOwnIsNotReadAndLeavesTheReblockMarker(string $store, string $kind): void
	{
		global $pfb;
		$target = "{$this->outside}/target";
		$old = "{$this->tmp}/{$store}";
		$owner = NULL;
		match ($kind) {
			'symlink' => symlink($target, $old),
			'hardlink' => link($target, $old),
			'owner' => copy($target, $old) && ($owner = posix_geteuid() + 1),
			'folder' => mkdir($old),
		};

		pfb_sweep_legacy_tmp($this->tmp, $owner);

		$this->assertFileDoesNotExist($pfb[$store], 'a row of a store that is not root\'s own was carried over');
		$this->assertFileExists("{$pfb[$store]}.reblock", 'the next Update was not told to block again');
		$this->assertTargetIntact();
		if ($kind !== 'folder') {
			$this->assertFalse(is_link($old) || file_exists($old), 'the old name was left in /tmp');
		}
	}

	/** @return array<string,array{string,string}> a new place the store cannot be written to, for a store to carry or not */
	public static function unwritableNewPlaces(): array
	{
		$cases = [];
		foreach (self::movedStores() as $store => [$name]) {
			foreach (['a folder others can write to' => 'writable', 'a file where the folder should be' => 'file'] as $label => $kind) {
				$cases["{$store}, rows, {$label}"] = [$name, $kind, 'rows'];
				$cases["{$store}, marker, {$label}"] = [$name, $kind, 'marker'];
			}
		}
		return $cases;
	}

	// The old store goes only once the new file is written. When it cannot be, the old store is the only record left, so it
	// stays for the next install, and the error log says so.
	#[DataProvider('unwritableNewPlaces')]
	public function testAnOldStoreStaysAndIsLoggedWhenItsNewPlaceCannotBeWritten(string $store, string $kind, string $what): void
	{
		global $pfb;
		$old = "{$this->tmp}/{$store}";
		file_put_contents($old, "198.51.100.20,pfB_Deny_v4\n");
		if ($what === 'marker') {
			link($old, "{$this->tmp}/{$store}.second");
		}
		if ($kind === 'writable') {
			chmod($this->stores, 0777);
		} else {
			file_put_contents("{$this->stores}/notadir", '');
			$pfb[$store] = "{$this->stores}/notadir/{$store}";
		}

		pfb_sweep_legacy_tmp($this->tmp);

		$this->assertSame("198.51.100.20,pfB_Deny_v4\n", @file_get_contents($old), 'the old store went although nothing replaced it');
		$this->assertFalse(is_file($pfb[$store]) || is_file("{$pfb[$store]}.reblock"), 'a store was written where others can change it');
		$this->assertSame([], glob("{$this->stores}/.ip_unlock.*") ?: [], 'a half-written file was left behind');
		$this->assertStringContainsString($old, $this->errorLog(), 'the store that could not be moved was not logged');
	}

	#[DataProvider('movedStores')]
	public function testNoOldStoreCreatesNoNewStore(string $store): void
	{
		global $pfb;

		pfb_sweep_legacy_tmp($this->tmp);

		$this->assertFileDoesNotExist($pfb[$store]);
		$this->assertFileDoesNotExist("{$pfb[$store]}.reblock");
		$this->assertSame('', $this->errorLog());
	}

	public function testNothingToRemoveIsNotAnError(): void
	{
		pfb_sweep_legacy_tmp($this->tmp);
		pfb_sweep_legacy_tmp("{$this->tmp}/missing");

		$this->assertSame([], array_values(array_diff(scandir($this->tmp), ['.', '..'])));
	}

	// A pipe at the old name is not a regular file, so it is never opened: opening it would wait for its writer and stall the
	// install. The writer here holds a row and closes after two seconds, which bounds the test if the pipe is read.
	#[DataProvider('movedStores')]
	public function testAPipeAtAnOldStoreIsNotOpened(string $store): void
	{
		global $pfb;
		$old = "{$this->tmp}/{$store}";
		posix_mkfifo($old, 0600);
		$writer = proc_open([PHP_BINARY, '-r', '$f = fopen($argv[1], "r+"); fwrite($f, $argv[2]); echo "ready\n"; sleep(2);',
			$old, "198.51.100.20,pfB_Deny_v4\n"], [1 => ['pipe', 'w']], $pipes);
		$this->assertIsResource($writer);
		$this->assertSame("ready\n", fgets($pipes[1]), 'the writer did not open the pipe');

		try {
			$start = microtime(TRUE);
			pfb_sweep_legacy_tmp($this->tmp);
			$elapsed = microtime(TRUE) - $start;
		} finally {
			fclose($pipes[1]);
			proc_close($writer);
		}

		$this->assertLessThan(1.5, $elapsed, 'the sweep waited on the pipe');
		$this->assertFileDoesNotExist($pfb[$store], 'a row from the pipe was carried over');
		$this->assertFileExists("{$pfb[$store]}.reblock");
	}

	// The new store is written beside its name and renamed over it, so a link already at that name is replaced, never
	// written through.
	#[DataProvider('movedStores')]
	public function testALinkAtTheNewStoreIsReplacedNotWrittenThrough(string $store): void
	{
		global $pfb;
		symlink("{$this->outside}/target", $pfb[$store]);
		file_put_contents("{$this->tmp}/{$store}", "198.51.100.20,pfB_Deny_v4\n");

		pfb_sweep_legacy_tmp($this->tmp);

		$this->assertTargetIntact();
		$this->assertFalse(is_link($pfb[$store]), 'the link at the new store is still there');
		$this->assertSame(['198.51.100.20,pfB_Deny_v4'], file($pfb[$store], FILE_IGNORE_NEW_LINES));
		$this->assertSame([], glob("{$this->stores}/.ip_unlock.*") ?: [], 'a temp file was left beside the store');
	}

	// The old store is read only when the file opened is the one lstat() checked: a name changed between the two is not
	// read. A stream wrapper reports the checked and the opened file, so the change needs no race.
	public function testAStoreReplacedBetweenTheCheckAndTheOpenIsNotRead(): void
	{
		stream_wrapper_register('pfbswap', SweptStoreStream::class);
		try {
			SweptStoreStream::$openedIno = 1;
			$this->assertSame(['198.51.100.20,pfB_Deny_v4'], pfb_ip_unlock_store_rows('pfbswap://store'), 'given: the same file is read');
			SweptStoreStream::$openedIno = 2;
			$this->assertSame([], pfb_ip_unlock_store_rows('pfbswap://store'));
		} finally {
			stream_wrapper_unregister('pfbswap');
		}
	}

	public function testInstallRunsTheSweepOnUpgrade(): void
	{
		$install = file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');

		$this->assertSame(1, preg_match('/^pfb_sweep_legacy_tmp\(\);$/m', (string) $install), 'the install block no longer sweeps the old /tmp work files');
	}
}

/** A store whose name checks as root's own single regular file (inode 1), while the file opened has inode $openedIno. */
final class SweptStoreStream
{
	public static int $openedIno = 1;

	/** @var resource|null */
	public $context;

	private bool $read = FALSE;

	/** @return array<string,int> */
	private static function stat(int $ino): array
	{
		return ['dev' => 7, 'ino' => $ino, 'mode' => 0100600, 'nlink' => 1, 'uid' => posix_geteuid(), 'gid' => 0, 'rdev' => 0,
			'size' => 26, 'atime' => 0, 'mtime' => 0, 'ctime' => 0, 'blksize' => -1, 'blocks' => -1];
	}

	/** @return array<string,int> */
	public function url_stat(string $path, int $flags): array
	{
		return self::stat(1);
	}

	public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
	{
		return TRUE;
	}

	public function stream_read(int $count): string
	{
		if ($this->read) {
			return '';
		}
		$this->read = TRUE;
		return "198.51.100.20,pfB_Deny_v4\n";
	}

	public function stream_eof(): bool
	{
		return $this->read;
	}

	/** @return array<string,int> */
	public function stream_stat(): array
	{
		return self::stat(self::$openedIno);
	}
}
