<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The patched unbound.conf and the backup for the rollback wait in the package's own folder, and unbound.conf is replaced by a new
 * file.
 */
#[CoversFunction('pfb_own_file')]
#[CoversFunction('pfb_unbound_conf_publish')]
#[CoversFunction('pfb_unbound_conf_read')]
#[CoversFunction('pfb_unbound_conf_ensure')]
final class UnboundFolderFilesTest extends TestCase
{
	private const LIVE = "server:\n\tmodule-config: \"validator iterator\"\n";
	private const HELD = "# pfSense writes this file.\ninclude: /nonexistent/unbound.conf\n";
	private const PATCH = "server:\n\tmodule-config: \"python validator iterator\"\n";

	private string $dir;
	/** @var array<string,mixed> */
	private array $savedPfb;
	private mixed $savedConfig;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_unbound_files_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700);
		file_put_contents("{$this->dir}/unbound.conf", self::LIVE);
		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
		$GLOBALS['pfb']['dbdir'] = "{$this->dir}/db";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		$GLOBALS['config'] = $this->savedConfig;
		unset($GLOBALS['pfb_test_platform_booting'], $GLOBALS['pfb_test_process_running']['unbound'], $GLOBALS['pfb_test_unbound_configure_hook'], $GLOBALS['pfb_test_unbound_configure_calls']);
		rmdir_recursive($this->dir);
	}

	/** A regular file of the user of this process with one name: no link, no folder, no missing file, no other owner, no second name. */
	public function testAnOwnFileIsARegularFileWithOneNameAndThisOwner(): void
	{
		file_put_contents("{$this->dir}/own", 'x');
		symlink("{$this->dir}/own", "{$this->dir}/link");

		$this->assertTrue(pfb_own_file("{$this->dir}/own"));
		$this->assertFalse(pfb_own_file("{$this->dir}/link"));
		$this->assertFalse(pfb_own_file($this->dir));
		$this->assertFalse(pfb_own_file("{$this->dir}/missing"));
		link("{$this->dir}/own", "{$this->dir}/second");
		$this->assertFalse(pfb_own_file("{$this->dir}/second"));
		$this->assertFalse(pfb_own_file("{$this->dir}/own"));
		$other = '/etc/passwd';
		if (fileowner($other) === posix_geteuid()) {	// CI runs as root
			$other = "{$this->dir}/other";
			file_put_contents($other, 'x');
			$this->assertTrue(chown($other, 1));
		}
		$this->assertFalse(pfb_own_file($other), 'a file with another owner');
	}

	/** @return array<string, array{string}> */
	public static function noConfigurations(): array
	{
		return ['an empty file' => [''], 'the file that keeps the name' => [self::HELD]];
	}

	/** What pfSense writes has a server section. Unbound would start with an empty file, on its defaults. */
	#[DataProvider('noConfigurations')]
	public function testOnlyAFileWithAServerSectionIsAConfiguration(string $content): void
	{
		$conf = "{$this->dir}/unbound.conf";
		$this->assertSame(self::LIVE, pfb_unbound_conf_read($conf));

		file_put_contents($conf, $content);
		$this->assertFalse(pfb_unbound_conf_read($conf));

		unlink($conf);
		$this->assertFalse(pfb_unbound_conf_read($conf), 'a missing file');
		file_put_contents("{$this->dir}/other", self::LIVE);
		symlink("{$this->dir}/other", $conf);
		$this->assertFalse(pfb_unbound_conf_read($conf), 'a link');
	}

	/** An old backup is not left either: it is older than what pfSense writes next. */
	#[DataProvider('noConfigurations')]
	public function testAFileThatIsNoConfigurationIsNoBackup(string $content): void
	{
		file_put_contents("{$this->dir}/unbound.conf", $content);
		$this->stage('unbound.bk', 'OLDER');
		$this->stage('unbound.tmp', self::PATCH);

		$this->assertTrue(pfb_unbound_conf_publish());

		$this->assertSame(self::PATCH, file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertFileDoesNotExist("{$this->dir}/db/resolver/unbound.bk");
	}

	/** @return array<string, array{string, bool, bool, bool, int}> the file, the Resolver is on, pfSense can write; the result, pfSense's calls */
	public static function ensured(): array
	{
		return [
			'a configuration stays'              => [self::LIVE, TRUE, TRUE, TRUE, 0],
			'an empty file is written again'     => ['', TRUE, TRUE, TRUE, 1],
			'a held name is written again'       => [self::HELD, TRUE, TRUE, TRUE, 1],
			'pfSense cannot write, a full disk'  => [self::HELD, TRUE, FALSE, FALSE, 1],
			'the Resolver is off'                => [self::HELD, FALSE, TRUE, FALSE, 0],
		];
	}

	#[DataProvider('ensured')]
	public function testPfSenseWritesAConfigurationThatIsNotThere(string $content, bool $enabled, bool $writes, bool $there, int $calls): void
	{
		$conf = "{$this->dir}/unbound.conf";
		file_put_contents($conf, $content);
		$GLOBALS['config'] = ['unbound' => $enabled ? ['enable' => ''] : []];
		$GLOBALS['pfb']['log'] = $GLOBALS['pfb']['errlog'] = "{$this->dir}/log";
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_hook'] = static function () use ($conf, $writes): void {
			if ($writes) {
				file_put_contents($conf, self::LIVE);
			}
		};

		$this->assertSame($there, pfb_unbound_conf_ensure());

		$this->assertSame(array_fill(0, $calls, FALSE), $GLOBALS['pfb_test_unbound_configure_calls'], 'without the DHCP server');
		$this->assertSame($calls > 0, str_contains((string) @file_get_contents("{$this->dir}/log"), 'pfSense writes it again'));
	}

	/** pfSense installs a waiting package early in the boot, before it has set up the interfaces. It writes its files later in the boot. */
	public function testABootIsLeftToPfSense(): void
	{
		file_put_contents("{$this->dir}/unbound.conf", self::HELD);
		$GLOBALS['config'] = ['unbound' => ['enable' => '']];
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_platform_booting'] = TRUE;

		$this->assertFalse(pfb_unbound_conf_ensure());

		$this->assertSame([], $GLOBALS['pfb_test_unbound_configure_calls']);
	}

	/** Late in a boot, once pfSense has started Unbound, nothing writes the files again but this. */
	public function testABootThatHasStartedUnboundIsRepaired(): void
	{
		file_put_contents("{$this->dir}/unbound.conf", self::HELD);
		$GLOBALS['config'] = ['unbound' => ['enable' => '']];
		$GLOBALS['pfb']['log'] = $GLOBALS['pfb']['errlog'] = "{$this->dir}/log";
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_hook'] = fn () => file_put_contents("{$this->dir}/unbound.conf", self::LIVE);
		$GLOBALS['pfb_test_platform_booting'] = TRUE;
		$GLOBALS['pfb_test_process_running']['unbound'] = TRUE;

		$this->assertTrue(pfb_unbound_conf_ensure());

		$this->assertSame([FALSE], $GLOBALS['pfb_test_unbound_configure_calls']);
	}

	/** @return array<string, array{bool}> */
	public static function pfSenseAnswers(): array
	{
		return ['pfSense wrote its files' => [TRUE], 'pfSense could not write' => [FALSE]];
	}

	/**
	 * pfSense runs the hook of our script while it writes its files, and the hook reads config.xml again. Settings this process has
	 * changed and not saved yet stay; the Resolver's own are pfSense's, which turns the Python module off when it cannot mount it.
	 */
	#[DataProvider('pfSenseAnswers')]
	public function testSettingsThatAreNotSavedYetStay(bool $writes): void
	{
		file_put_contents("{$this->dir}/unbound.conf", self::HELD);
		$GLOBALS['pfb']['log'] = $GLOBALS['pfb']['errlog'] = "{$this->dir}/log";
		$stored = ['unbound' => ['enable' => '', 'python' => '', 'python_script' => 'pfb_unbound'], 'cron' => ['item' => ['old', 'other']]];
		$GLOBALS['config'] = ['cron' => ['item' => ['other']], 'installedpackages' => ['new' => 'on']] + $stored;
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_hook'] = function () use ($stored, $writes): void {
			unset($stored['unbound']['python']);
			$GLOBALS['config'] = $stored;
			if ($writes) {
				file_put_contents("{$this->dir}/unbound.conf", self::LIVE);
			}
		};

		$this->assertSame($writes, pfb_unbound_conf_ensure());

		$this->assertEquals([
			'cron' => ['item' => ['other']],
			'installedpackages' => ['new' => 'on'],
			'unbound' => ['enable' => '', 'python_script' => 'pfb_unbound'],
		], $GLOBALS['config']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'nothing is saved early');
	}

	public function testAPatchGoesLiveAndTheConfItReplacesIsKeptForTheRollback(): void
	{
		$this->stage('unbound.tmp', self::PATCH);

		$this->assertTrue(pfb_unbound_conf_publish());

		$this->assertSame(self::PATCH, file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertSame(self::LIVE, file_get_contents("{$this->dir}/db/resolver/unbound.bk"));
		$this->assertFileDoesNotExist("{$this->dir}/db/resolver/unbound.tmp");
		$this->assertSame(0640, fileperms("{$this->dir}/unbound.conf") & 07777);
		$this->assertSame(['db', 'unbound.conf'], $this->names(), 'nothing is left beside the conf');
	}

	/** Issue #6235: a backup that is there is an interrupted Update's, and a failed start of this one must not put it back. */
	public function testNoPatchLeavesTheConfAloneAndDropsAnOlderBackup(): void
	{
		$this->stage('unbound.bk', 'OLDER');

		$this->assertTrue(pfb_unbound_conf_publish());

		$this->assertSame(self::LIVE, file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertFileDoesNotExist("{$this->dir}/db/resolver/unbound.bk");
	}

	public function testTheConfGoesLiveAsANewFile(): void
	{
		link("{$this->dir}/unbound.conf", "{$this->dir}/second");
		$this->stage('unbound.tmp', self::PATCH);

		pfb_unbound_conf_publish();

		$this->assertSame(self::LIVE, file_get_contents("{$this->dir}/second"));
		$this->assertTrue(pfb_own_file("{$this->dir}/unbound.conf"));
	}

	/** Without a whole backup a failed start could not go back: the conf stays, and the patch waits for the next pass. */
	public function testAPatchWhoseBackupCannotBeWrittenWaits(): void
	{
		$live = self::LIVE . str_repeat("# a line of the live configuration\n", 100);
		file_put_contents("{$this->dir}/unbound.conf", $live);
		$this->stage('unbound.tmp', self::PATCH);
		$this->stage('unbound.bk', 'OLDER');
		$limits  = posix_getrlimit(POSIX_RLIMIT_FSIZE);
		$hard    = $limits[1] === 'unlimited' ? POSIX_RLIMIT_INFINITY : $limits[1];
		$soft    = $limits[0] === 'unlimited' ? POSIX_RLIMIT_INFINITY : $limits[0];
		$handler = pcntl_signal_get_handler(SIGXFSZ);
		$logs    = [$GLOBALS['pfb']['log'] ?? NULL, $GLOBALS['pfb']['errlog'] ?? NULL];
		$GLOBALS['pfb']['log'] = $GLOBALS['pfb']['errlog'] = '/dev/null';
		pcntl_signal(SIGXFSZ, SIG_IGN);
		$this->assertTrue(posix_setrlimit(POSIX_RLIMIT_FSIZE, 1000, $hard));	// as on a full disk; root too

		try {
			$this->assertFalse(pfb_unbound_conf_publish());
		} finally {
			posix_setrlimit(POSIX_RLIMIT_FSIZE, $soft, $hard);
			pcntl_signal(SIGXFSZ, $handler);
			[$GLOBALS['pfb']['log'], $GLOBALS['pfb']['errlog']] = $logs;
		}

		$this->assertSame($live, file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertSame(self::PATCH, file_get_contents("{$this->dir}/db/resolver/unbound.tmp"));
		$this->assertFileDoesNotExist("{$this->dir}/db/resolver/unbound.bk");
	}

	/** A folder of that name cannot be replaced by a file. */
	public function testAPatchThatCannotReplaceTheConfWaits(): void
	{
		unlink("{$this->dir}/unbound.conf");
		mkdir("{$this->dir}/unbound.conf/in", 0700, TRUE);
		$this->stage('unbound.tmp', self::PATCH);

		$this->assertFalse(pfb_unbound_conf_publish());

		$this->assertSame(self::PATCH, file_get_contents("{$this->dir}/db/resolver/unbound.tmp"));
		$this->assertSame(['db', 'unbound.conf'], $this->names());
	}

	/** A link or a file with a second name is not the conf Unbound was started from, so it is no backup. */
	public function testAnotherKindOfFileIsNoBackup(): void
	{
		foreach (['symlink', 'link'] as $make) {
			unlink("{$this->dir}/unbound.conf");
			file_put_contents("{$this->dir}/other", 'OTHER');
			$make("{$this->dir}/other", "{$this->dir}/unbound.conf");
			$this->stage('unbound.tmp', self::PATCH);

			$this->assertTrue(pfb_unbound_conf_publish(), $make);

			$this->assertFileDoesNotExist("{$this->dir}/db/resolver/unbound.bk", $make);
			$this->assertSame(self::PATCH, file_get_contents("{$this->dir}/unbound.conf"), $make);
			$this->assertSame('OTHER', file_get_contents("{$this->dir}/other"), $make);
		}
	}

	/** Without a conf there is nothing to go back to: an older backup is not left either. */
	public function testWithoutAConfThePatchGoesLiveAndNoBackupIsLeft(): void
	{
		unlink("{$this->dir}/unbound.conf");
		$this->stage('unbound.bk', 'OLDER');
		$this->stage('unbound.tmp', self::PATCH);

		pfb_unbound_conf_publish();

		$this->assertSame(self::PATCH, file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertFileDoesNotExist("{$this->dir}/db/resolver/unbound.bk");
	}

	private function stage(string $name, string $content): void
	{
		@mkdir("{$this->dir}/db/resolver", 0700, TRUE);
		file_put_contents("{$this->dir}/db/resolver/{$name}", $content);
	}

	/** @return list<string> */
	private function names(): array
	{
		return array_values(array_diff((array) scandir($this->dir), ['.', '..']));
	}
}
