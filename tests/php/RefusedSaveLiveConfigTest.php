<?php

declare(strict_types=1);

require_once __DIR__ . '/ConfigXmlDiskTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5148 -- on pfSense 26.10 config_set_path() and config_del_path() change the configuration every process reads, at once and
 * with no write_config(), and config_read_file() does not take that back, unless the process asked for a copy of its own. So every
 * process that writes asks for one first.
 */
#[CoversFunction('pfb_config_own_copy')]
#[CoversFunction('pfb_dns_config_lock')]
#[CoversFunction('pfb_dns_config_write_failed')]
final class RefusedSaveLiveConfigTest extends TestCase
{
	use ConfigXmlDiskTrait;

	private const SRC = __DIR__ . '/../../src/usr/local';

	/** @return array<string, array{string}> the reads of a process that writes, or that runs beside one */
	public static function reads(): array
	{
		return ['pfb_global()' => ['global'], 'the config lock' => ['lock'], 'a refused write' => ['refused']];
	}

	/**
	 * Given  another process on pfSense 26.10 stored one value and set a second it has not written yet
	 * When   this process set a value it never wrote and reads the configuration again
	 * Then   its own value is gone, it sees both of the other's, and the other's unwritten value is still live, so its write stores it
	 */
	#[RunInSeparateProcess]
	#[PreserveGlobalState(FALSE)]
	#[DataProvider('reads')]
	public function testOn2610AReadDropsThisProcesssSetAndNoOneElses(string $read): void
	{
		require_once __DIR__ . '/support/Pfsense2610Config.php';
		$GLOBALS['config'] = [];
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		config_set_path('installedpackages/pfblockerng/config/0/skipfeed', '0');
		pfb_test_config_2610();
		$GLOBALS['pfb_test_config_disk']['theirs'] = ['stored' => 'yes'];
		$GLOBALS['pfb_test_config_live']['theirs'] = ['stored' => 'yes', 'unwritten' => 'yes'];
		$again = match ($read) {
			'global' => static function (): void {
				$GLOBALS['g']['unbound_chroot_path'] ??= '/var/unbound';
				pfb_global();
			},
			'lock' => function (): void {
				$GLOBALS['pfb_test_dns_config_lock'] = static fn() => fopen('php://memory', 'r');
				$lock = pfb_dns_config_lock();
				$this->assertIsResource($lock, 'before-state: the lock was free');
				unlock($lock);
			},
			'refused' => static fn() => pfb_dns_config_write_failed(FALSE),
		};

		$again(); // asks for the own copy, or the model throws: only from here on is a set this process's alone
		config_set_path('mine/unwritten', 'yes');
		$again();

		$this->assertNull(config_get_path('mine/unwritten'), 'before-state: it did read again');
		$this->assertSame(['stored' => 'yes', 'unwritten' => 'yes'], config_get_path('theirs'));
		$this->assertSame(['stored' => 'yes', 'unwritten' => 'yes'], $GLOBALS['pfb_test_config_live']['theirs']);
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(FALSE)]
	#[DataProvider('refusedWrites')]
	public function testOn2610ARefusedSaveChangesNothing(mixed $answer): void
	{
		require_once __DIR__ . '/support/Pfsense2610Config.php';
		$GLOBALS['config'] = $before = ['installedpackages' => ['pfblockerng' => ['config' => [['pfb_keep' => 'on']]]]];
		pfb_test_config_2610($answer);
		$this->assertTrue(pfb_config_own_copy(), 'before-state: this is 26.10');
		config_set_path('installedpackages/pfblockerng/config/0/pfb_keep', '');

		$this->assertTrue(pfb_dns_config_write_failed(write_config('a refused save')));

		$this->assertSame([$before, $before, $before], [$GLOBALS['config'], $GLOBALS['pfb_test_config_live'], $GLOBALS['pfb_test_config_disk']]);
	}

	/** On 26.10 a fresh read takes back what another process set and has not written yet: pfb_config_own_copy() picks the read. */
	public function testThePackageNeverReadsConfigXmlAfreshOn2610(): void
	{
		$fresh = [];
		foreach ($this->sources(self::SRC) as $path => $code) {
			if (preg_match('/config_read_file\(\s*\w+\s*,\s*FALSE\s*\)/i', $code) === 1) {
				$fresh[] = basename($path);
			}
		}
		$this->assertSame([], $fresh);
	}

	/** A page that sets before it asked would be live on 26.10 at once: each file that writes asks first. */
	public function testEveryPageThatWritesAsksForItsOwnCopyFirst(): void
	{
		$writers = 0;
		foreach ($this->sources(self::SRC . '/www') as $path => $code) {
			if (preg_match('/\b(write_config\(|config_set_path\(|config_del_path\(|PfbConfig::write)/', $code, $set, PREG_OFFSET_CAPTURE) === 1) {
				$writers++;
				$asked = strpos($code, 'pfb_global();');
				$this->assertNotFalse($asked, $path);
				$this->assertLessThan($set[0][1], $asked, "{$path} sets before pfb_global()");
			}
		}
		$this->assertGreaterThan(10, $writers);
	}

	/** @return array<string, string> path => code without comments, of each PHP file below $dir */
	private function sources(string $dir): array
	{
		$sources = [];
		foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)) as $file) {
			if (in_array($file->getExtension(), ['php', 'inc'], TRUE)) {
				$sources[$file->getPathname()] = php_strip_whitespace($file->getPathname());
			}
		}
		return $sources;
	}
}
