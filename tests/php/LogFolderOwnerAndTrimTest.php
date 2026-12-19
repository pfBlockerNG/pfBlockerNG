<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The log folder is root's, the Unbound account owns only the logs it writes, and the trim works
 * on the host path with its scratch files in the temp folder.
 *
 * On release/4.0 the Unbound mount hook used to hand /var/log/pfblockerng to the unbound account,
 * and root's log writers, trim and Clear then opened names in a folder root did not own. With root
 * owning the folder no name can be placed there at all.
 * Intent pinned here: a folder found owned by another account is moved aside whole, once, to
 * <folder>.old.<timestamp> (0700), and nothing in it is read, copied or re-owned; a fresh folder takes
 * its place; every pass makes the module's three logs regular files and moves anything else at those
 * names aside; a link at the folder itself is never followed; uninstall removes the old folders; the
 * trim cuts a log in place, only after every step succeeded; the age scan reads a huge row in pieces.
 */
final class LogFolderOwnerAndTrimTest extends TestCase
{
	private const HOOK = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfb_unbound_include.inc';

	private const OBSERVER = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/dns_proxy/pfb_upstream_observer_include.inc';

	private string $dir;

	/** @var list<array{int, string}> the system-log lines the folder reset wrote */
	private array $syslog = [];

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_logfolder_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir($this->dir, 0700, TRUE);
		if (filegroup($this->dir) === 0) {
			chgrp($this->dir, 1);	// run as root (CI): give it a group other than wheel, as an account's own folder has
		}
		$this->syslog = [];
		$GLOBALS['pfb']['log_folder_syslog'] = function (int $priority, string $message): void {
			$this->syslog[] = [$priority, $message];
		};
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb']['chflags'], $GLOBALS['pfb']['mount'], $GLOBALS['pfb']['umount'], $GLOBALS['pfb']['log_folder_syslog']);
		foreach (array_merge([$this->dir], glob("{$this->dir}*") ?: []) as $path) {
			@chmod($path, 0755);
			exec('rm -rf ' . escapeshellarg($path));
		}
	}

	/** The old folders a move-aside made beside $dir. @return list<string> */
	private static function oldFolders(string $dir): array
	{
		return array_values(array_filter(glob("{$dir}.old.*") ?: [], 'is_dir'));
	}

	/** A uid that is not this process's: the owner of a folder an older release handed to another account. */
	private static function otherAccount(): int
	{
		return posix_geteuid() + 1;
	}

	/** The names in $dir, sorted, without . and .. @return list<string> */
	private static function names(string $dir): array
	{
		$names = array_values(array_diff(scandir($dir) ?: [], ['.', '..']));
		sort($names);
		return $names;
	}

	private static function mode(string $path): string
	{
		clearstatcache();
		return substr(sprintf('%o', lstat($path)['mode']), -4);
	}

	public function testAFolderOfAnotherAccountIsMovedAsideWholeAndAFreshFolderMade(): void
	{
		// Given a folder an older release handed to the account, holding history, a link, a hard link and a folder
		$unrelated = "{$this->dir}.unrelated";
		file_put_contents($unrelated, "unrelated\n");
		file_put_contents("{$this->dir}/pfblockerng.log", "history\n");
		file_put_contents("{$this->dir}/dnsbl.log", "row\n");
		symlink($unrelated, "{$this->dir}/error.log");
		link($unrelated, "{$this->dir}/extras.log");
		mkdir("{$this->dir}/dns_reply.log");
		$inode = fileinode($this->dir);

		// When the reset runs
		$clean = pfb_log_folder_reset($this->dir, self::otherAccount());

		// Then the folder is moved aside whole: one old folder, 0700, with every entry as it was
		$this->assertTrue($clean, 'a folder moved aside is clean');
		$old = self::oldFolders($this->dir);
		$this->assertCount(1, $old, 'one old folder');
		$this->assertMatchesRegularExpression('/\.old\.\d{14}$/', $old[0], 'named <folder>.old.<timestamp>');
		$this->assertSame($inode, fileinode($old[0]), 'the old folder is the folder itself, renamed');
		$this->assertSame('0700', self::mode($old[0]), 'and closed to every other account');
		$this->assertSame(['dns_reply.log', 'dnsbl.log', 'error.log', 'extras.log', 'pfblockerng.log'], self::names($old[0]), 'nothing is taken out of it');
		$this->assertSame($unrelated, readlink("{$old[0]}/error.log"), 'a link stays a link: nothing in it is read or followed');
		$this->assertSame("history\n", file_get_contents("{$old[0]}/pfblockerng.log"));
		$this->assertSame("unrelated\n", file_get_contents($unrelated), 'nothing is written through what the account left');
		// And a fresh folder, 0755, holds only the three module logs, empty
		$this->assertNotSame($inode, fileinode($this->dir), 'a new folder takes its place');
		$this->assertSame('0755', self::mode($this->dir));
		$this->assertSame(['dns_reply.log', 'dnsbl.log', 'py_error.log'], self::names($this->dir));
		foreach (PFB_UNBOUND_LOGS as $name) {
			$this->assertTrue(is_file("{$this->dir}/{$name}") && !is_link("{$this->dir}/{$name}"), "{$name} is a regular file");
			$this->assertSame(0, filesize("{$this->dir}/{$name}"), "{$name} starts empty");
		}
		// And one system-log line names the old folder
		$this->assertCount(1, $this->syslog, 'one system-log line');
		$this->assertStringContainsString($old[0], $this->syslog[0][1], 'naming the old folder');
	}

	public function testAFolderMovedAsideOnceIsNotMovedAgain(): void
	{
		pfb_log_folder_reset($this->dir, self::otherAccount());
		file_put_contents("{$this->dir}/dnsbl.log", "row\n");
		$inode = fileinode($this->dir);
		$this->syslog = [];

		// When the next pass finds the folder root's
		$clean = pfb_log_folder_reset($this->dir);

		$this->assertTrue($clean);
		$this->assertCount(1, self::oldFolders($this->dir), 'no second old folder');
		$this->assertSame($inode, fileinode($this->dir), 'the folder stays');
		$this->assertSame("row\n", file_get_contents("{$this->dir}/dnsbl.log"), 'a module log keeps its rows');
		$this->assertSame([], $this->syslog, 'nothing to report');
	}

	public function testTheMoveAsideClearsTheFlagsOfTheFolderAloneBeforeItRenamesIt(): void
	{
		// The account may set a user flag on the folder it owns (uappnd, uunlnk, uchg on UFS and tmpfs):
		// rename(2) refuses a flagged inode. Only the folder's own flags are cleared; nothing inside it is touched.
		file_put_contents("{$this->dir}/unified.log", "row\n");
		$calls = $this->chflagsDouble('[ -d ' . escapeshellarg($this->dir) . ' ] && echo "still in place" >> ' . escapeshellarg("{$this->dir}.chflags.calls"));

		pfb_log_folder_reset($this->dir, self::otherAccount());

		$recorded = file($calls, FILE_IGNORE_NEW_LINES);
		$this->assertNotEmpty($recorded, 'the flags are cleared');
		$this->assertSame('-h nouchg,nouappnd,nouunlnk ' . $this->dir, $recorded[0], 'on the folder itself, never through a link');
		$this->assertSame('still in place', $recorded[1] ?? '', 'before it is renamed');
		foreach ($recorded as $line) {
			$this->assertStringNotContainsString("{$this->dir}/", $line, 'and on nothing inside it');
		}
	}

	public function testAFolderThatCannotBeMovedAsideIsReportedAndLeftAsItIs(): void
	{
		if (posix_geteuid() === 0) {
			$this->markTestSkipped('a parent that refuses the rename needs a user that is not root');
		}
		$folder = "{$this->dir}/log";
		mkdir($folder, 0755);
		file_put_contents("{$folder}/pfblockerng.log", "history\n");
		chmod($this->dir, 0555);	// the rename is refused

		try {
			$clean = pfb_log_folder_reset($folder, self::otherAccount());
		} finally {
			chmod($this->dir, 0755);
		}

		$this->assertFalse($clean, 'a folder still of another account is not clean');
		$this->assertSame(['pfblockerng.log'], self::names($folder), 'it is left as it was: no log is made in it');
		$this->assertSame([], self::oldFolders($folder));
		$this->assertCount(1, $this->syslog, 'the system log is told');
		$this->assertSame(LOG_ERR, $this->syslog[0][0]);
		$this->assertStringContainsString($folder, $this->syslog[0][1]);
	}

	public function testAFolderMovedAsideWithNoNewFolderMadeSaysSo(): void
	{
		// The rename works, then the new folder cannot be made: here something takes the name between the two
		// steps. The log line says the folder was moved aside and names the old folder; it does not say the
		// folder could not be moved aside.
		$this->chflagsDouble('case "$3" in *.old.*) echo taken > ' . escapeshellarg($this->dir) . ' ;; esac');

		$clean = pfb_log_folder_reset($this->dir, self::otherAccount());

		$old = self::oldFolders($this->dir);
		$this->assertFalse($clean, 'no new folder: not clean');
		$this->assertCount(1, $old, 'the folder was moved aside');
		$this->assertSame("taken\n", file_get_contents($this->dir), 'what took the name is left alone');
		$this->assertCount(1, $this->syslog, 'one line');
		$this->assertSame(LOG_ERR, $this->syslog[0][0]);
		$this->assertStringContainsString("moved aside to {$old[0]}", $this->syslog[0][1]);
		$this->assertStringContainsString('a new folder could not be made', $this->syslog[0][1]);
		$this->assertStringNotContainsString('could not be moved aside', $this->syslog[0][1]);
	}

	public function testInAFolderOfRootOnlyTheModuleLogNamesAreChecked(): void
	{
		$unrelated = "{$this->dir}.unrelated";
		file_put_contents($unrelated, "unrelated\n");
		link($unrelated, "{$this->dir}/error.log");	// root's own: the account can place no name in root's folder
		file_put_contents("{$this->dir}/dnsbl.log", "row\n");
		$inode = fileinode("{$this->dir}/dnsbl.log");

		$clean = pfb_log_folder_reset($this->dir);

		$this->assertTrue($clean);
		$this->assertSame([], self::oldFolders($this->dir), 'a folder of root is never moved aside');
		$this->assertSame(['dns_reply.log', 'dnsbl.log', 'error.log', 'py_error.log'], self::names($this->dir), 'the missing module logs are made, and nothing else changes');
		$this->assertSame(fileinode($unrelated), fileinode("{$this->dir}/error.log"), 'another name is not checked');
		$this->assertSame($inode, fileinode("{$this->dir}/dnsbl.log"), 'a module log that is a regular file is kept');
		$this->assertSame("row\n", file_get_contents("{$this->dir}/dnsbl.log"));
		$this->assertSame([], $this->syslog, 'nothing to report');
	}

	public function testWhatIsNotARegularFileAtAModuleLogNameIsMovedIntoAnOldFolderAndTheLogMade(): void
	{
		$unrelated = "{$this->dir}.unrelated";
		file_put_contents($unrelated, "unrelated\n");
		symlink($unrelated, "{$this->dir}/dnsbl.log");
		mkdir("{$this->dir}/dns_reply.log/inner", 0700, TRUE);
		file_put_contents("{$this->dir}/dns_reply.log/inner/kept", "x\n");
		posix_mkfifo("{$this->dir}/py_error.log", 0600);
		file_put_contents("{$this->dir}/pfblockerng.log", "history\n");

		$clean = pfb_log_folder_reset($this->dir);

		$this->assertTrue($clean);
		foreach (PFB_UNBOUND_LOGS as $name) {
			$this->assertSame('file', filetype("{$this->dir}/{$name}"), "{$name} is made a regular file");
			$this->assertSame(0, filesize("{$this->dir}/{$name}"));
		}
		$old = self::oldFolders($this->dir);
		$this->assertCount(1, $old, 'what stood at those names goes into one old folder');
		$this->assertSame('0700', self::mode($old[0]));
		$this->assertSame(['dns_reply.log', 'dnsbl.log', 'py_error.log'], self::names($old[0]));
		$this->assertSame($unrelated, readlink("{$old[0]}/dnsbl.log"), 'moved, never followed');
		$this->assertSame("x\n", file_get_contents("{$old[0]}/dns_reply.log/inner/kept"), 'a folder is moved whole, never walked');
		$this->assertSame('fifo', filetype("{$old[0]}/py_error.log"));
		$this->assertSame("unrelated\n", file_get_contents($unrelated));
		$this->assertSame("history\n", file_get_contents("{$this->dir}/pfblockerng.log"), 'the folder itself stays');
		$this->assertNotEmpty($this->syslog, 'the system log is told');
		foreach ($this->syslog as [, $line]) {
			$this->assertStringContainsString($old[0], $line, 'and names the old folder');
		}
	}

	public function testALinkAtTheFolderIsReportedNotCleanAndNeverFollowed(): void
	{
		$target = "{$this->dir}.target";
		mkdir($target, 0755);
		$link = "{$this->dir}/log";
		symlink($target, $link);

		$clean = pfb_log_folder_reset($link, self::otherAccount());

		$this->assertFalse($clean, 'a link is not a clean folder');
		$this->assertTrue(is_link($link), 'it is not moved or replaced');
		$this->assertSame([], self::names($target), 'nothing is made through it');
		$this->assertSame([], self::oldFolders($link));
		$this->assertCount(1, $this->syslog, 'the system log is told');
		$this->assertSame(LOG_ERR, $this->syslog[0][0]);
		$this->assertStringContainsString($link, $this->syslog[0][1]);
	}

	public function testAMissingFolderIsMadeWithTheModuleLogs(): void
	{
		$folder = "{$this->dir}/log";

		$this->assertTrue(pfb_log_folder_reset($folder));

		$this->assertSame('0755', self::mode($folder));
		$this->assertSame(['dns_reply.log', 'dnsbl.log', 'py_error.log'], self::names($folder));
	}

	public function testUninstallRemovesTheOldFoldersAndNothingElse(): void
	{
		$unrelated = "{$this->dir}.unrelated";
		mkdir($unrelated);
		file_put_contents("{$unrelated}/kept", "x\n");
		foreach (["{$this->dir}.old.20261216003000", "{$this->dir}.old.20261216003000.1"] as $old) {
			mkdir("{$old}/sub", 0700, TRUE);
			file_put_contents("{$old}/sub/row", "x\n");
			symlink($unrelated, "{$old}/link");
		}
		symlink($unrelated, "{$this->dir}.old.20261216003001");	// a link at an old folder's name: never followed
		mkdir("{$this->dir}.older");	// not a name the move-aside makes

		$this->assertSame(2, pfb_log_folder_remove_old($this->dir));

		$this->assertFileDoesNotExist("{$this->dir}.old.20261216003000");
		$this->assertFileDoesNotExist("{$this->dir}.old.20261216003000.1");
		$this->assertTrue(is_link("{$this->dir}.old.20261216003001"));
		$this->assertDirectoryExists("{$this->dir}.older");
		$this->assertSame("x\n", file_get_contents("{$unrelated}/kept"), 'nothing is removed through a link');
	}

	public function testTheOldFolderIsClosedToEveryOtherAccount(): void
	{
		chmod($this->dir, 0755);	// the folder an older release left open to every account

		pfb_log_folder_reset($this->dir, self::otherAccount());

		$old = self::oldFolders($this->dir);
		$this->assertCount(1, $old);
		$this->assertSame('0700', self::mode($old[0]), 'what the account left there is closed to it');
	}

	public function testUninstallLeavesAFolderWhoseNameTheMoveAsideNeverMakes(): void
	{
		mkdir("{$this->dir}.old.keep");	// not <folder>.old.<timestamp>

		$this->assertSame(0, pfb_log_folder_remove_old($this->dir));

		$this->assertDirectoryExists("{$this->dir}.old.keep");
	}

	public function testUninstallRemovesTheOldFoldersWhereItRemovesTheLogFolder(): void
	{
		$source = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$start = strpos($source, 'function pfblockerng_php_pre_deinstall_command');
		$this->assertNotFalse($start);
		$body = substr($source, $start, strpos($source, "\n}\n", $start) - $start);
		$this->assertMatchesRegularExpression(
			'/rmdir_recursive\("\{\$pfb\[\'logdir\'\]\}"\);\s*\n\s*pfb_log_folder_remove_old\(\$pfb\[\'logdir\'\]\);/',
			$body,
			'the old folders go with the log folder (only when the data is not kept)'
		);
	}

	/**
	 * Stand-ins for mount(8) and umount(8): mount lists the lines of a state file; umount records its arguments, one a line,
	 * and then runs $effect (by default it takes the first mount off the list). @return array{0: string, 1: string} state, calls
	 */
	private function mountDoubles(array $mounted, string $effect = ''): array
	{
		$state = "{$this->dir}.mounts";
		$calls = "{$this->dir}.umount.calls";
		file_put_contents($state, $mounted === [] ? '' : implode("\n", $mounted) . "\n");
		@unlink($calls);
		file_put_contents("{$this->dir}.mount.sh", "#!/bin/sh\ncat " . escapeshellarg($state) . "\n");
		$effect = $effect !== '' ? $effect : 'sed -i 1d ' . escapeshellarg($state);
		file_put_contents("{$this->dir}.umount.sh", "#!/bin/sh\nprintf '%s\\n' \"\$@\" >> " . escapeshellarg($calls) . "\n{$effect}\n");
		chmod("{$this->dir}.mount.sh", 0755);
		chmod("{$this->dir}.umount.sh", 0755);
		$GLOBALS['pfb']['mount'] = "{$this->dir}.mount.sh";
		$GLOBALS['pfb']['umount'] = "{$this->dir}.umount.sh";
		return [$state, $calls];
	}

	public function testAMountLeftOnTheMovedFolderIsStale(): void
	{
		$other = "{$this->dir}.other";
		mkdir($other);
		$this->mountDoubles(["{$this->dir} on {$other} (nullfs, local)"]);

		$this->assertTrue(pfb_log_folder_mount_stale($this->dir, $other), 'the mount shows another folder than the one at the name');
		$this->assertFalse(pfb_log_folder_mount_stale($this->dir, $this->dir), 'the same folder (and no mount there)');
		$this->assertFalse(pfb_log_folder_mount_stale($this->dir, "{$this->dir}.missing"), 'no mount point');
	}

	public function testALiveMountOfTheFolderIsNotStale(): void
	{
		// nullfs keeps the lower folder's inode number: a mount of the folder at the name shows that same inode
		$mirror = "{$this->dir}.mirror";
		symlink($this->dir, $mirror);	// stat() of it shows the folder's own inode, as the mount does
		[, $calls] = $this->mountDoubles(["{$this->dir} on {$mirror} (nullfs, local)"]);

		$this->assertFalse(pfb_log_folder_mount_stale($this->dir, $mirror), 'the mount shows the folder at the name');
		$this->assertTrue(pfb_log_folder_unmount_stale($this->dir, $mirror));
		$this->assertFileDoesNotExist($calls, 'a live mount is left alone');
	}

	public function testAFolderWithNoMountOnItIsNeverStale(): void
	{
		// The mount point stays a plain folder of the chroot while nothing is mounted on it: another folder, never stale
		$other = "{$this->dir}.other";
		mkdir($other);
		$this->mountDoubles(["/var/log/x on {$other}x (nullfs, local)", "{$this->dir} on {$other} (ufs, local)"]);

		$this->assertFalse(pfb_log_folder_mount_stale($this->dir, $other));
	}

	public function testALinkAtTheFolderIsNeverFollowedByTheMountCheck(): void
	{
		$target = "{$this->dir}.target";
		$mirror = "{$this->dir}.mirror";
		mkdir($target);
		mkdir($mirror);
		$link = "{$this->dir}/log";
		symlink($target, $link);
		[, $calls] = $this->mountDoubles(["{$link} on {$mirror} (nullfs, local)"]);

		$this->assertFalse(pfb_log_folder_mount_stale($link, $mirror), 'a link at the folder is no folder: its mount is left alone');
		$this->assertTrue(pfb_log_folder_unmount_stale($link, $mirror));
		$this->assertFileDoesNotExist($calls, 'nothing is unmounted');
	}

	public function testEveryStaleMountIsUnmountedBeforeTheMountStep(): void
	{
		// Given two stale mounts stacked on a mount point whose name has a space
		$mirror = "{$this->dir}.chroot log";
		mkdir($mirror);
		[$state, $calls] = $this->mountDoubles(["{$this->dir}.a on {$mirror} (nullfs, local)", "{$this->dir}.b on {$mirror} (nullfs, local)"]);

		$this->assertTrue(pfb_log_folder_unmount_stale($this->dir, $mirror));

		$this->assertSame(['-t', 'nullfs', $mirror, '-t', 'nullfs', $mirror], file($calls, FILE_IGNORE_NEW_LINES), 'each one, the mount point passed whole');
		$this->assertSame('', file_get_contents($state));
		$this->assertSame([], $this->syslog);
	}

	public function testNoUnmountWhenNothingIsMounted(): void
	{
		$mirror = "{$this->dir}.mirror";
		mkdir($mirror);
		[, $calls] = $this->mountDoubles([]);

		$this->assertTrue(pfb_log_folder_unmount_stale($this->dir, $mirror));
		$this->assertFileDoesNotExist($calls);
	}

	public function testAStaleMountThatCannotBeUnmountedIsReported(): void
	{
		$mirror = "{$this->dir}.mirror";
		mkdir($mirror);
		[, $calls] = $this->mountDoubles(["{$this->dir}.a on {$mirror} (nullfs, local)"], 'exit 1');

		$this->assertFalse(pfb_log_folder_unmount_stale($this->dir, $mirror));

		$this->assertSame(['-t', 'nullfs', $mirror], file($calls, FILE_IGNORE_NEW_LINES), 'one try, then the report');
		$this->assertCount(1, $this->syslog);
		$this->assertSame(LOG_ERR, $this->syslog[0][0]);
		$this->assertStringContainsString($mirror, $this->syslog[0][1]);
	}

	public function testTheBootHookResetsTheFolderThenUnmountsAStaleMountBeforeTheMountStep(): void
	{
		// The chroot's nullfs mount holds the folder it was made on: after a move-aside it shows the old folder,
		// so the module would write nowhere until a reboot. The boot hook unmounts it before the mount step,
		// which then mounts the new folder.
		$tokens = token_get_all((string) file_get_contents(self::HOOK));
		$reset = self::callsInFunctionBody($tokens, 'pfb_unbound_log_folder_boot', 'pfb_log_folder_reset');
		$unmount = self::callsInFunctionBody($tokens, 'pfb_unbound_log_folder_boot', 'pfb_log_folder_unmount_stale');
		$this->assertSame(["'/var/log/pfblockerng'"], array_column($reset, 'args'), 'the hook resets the log folder');
		$this->assertSame(["'/var/log/pfblockerng','/var/unbound/var/log/pfblockerng'"], array_column($unmount, 'args'), 'and checks the chroot mount of it');
		$this->assertLessThan($unmount[0]['pos'], $reset[0]['pos'], 'once the folder is reset (a move-aside makes the mount stale)');
		$this->assertLessThan(self::firstToken($tokens, '$f3'), self::topLevelCalls($tokens, 'pfb_unbound_log_folder_boot')[0]['pos'], 'before the mount step');
		$source = (string) file_get_contents(self::HOOK);
		$this->assertMatchesRegularExpression(
			'/\$lib = \'\/usr\/local\/pkg\/pfblockerng\/pfb_log_folder\.inc\';\s*if \(!file_exists\(\$lib\)\) \{\s*return;\s*\}\s*require_once\(\$lib\);/',
			$source,
			'the library is loaded from where the package installs it, and a box without it keeps booting'
		);
	}

	public function testTheDnsProxyHookResetsTheFolderBeforeItStartsTheProxy(): void
	{
		$tokens = token_get_all((string) file_get_contents(self::OBSERVER));
		$reset = self::firstToken($tokens, 'pfb_log_folder_reset');
		$this->assertNotSame(PHP_INT_MAX, $reset, 'the DNS-proxy hook runs the reset');
		$this->assertLessThan(self::firstToken($tokens, 'is_executable'), $reset, 'before the proxy start, outside its condition');
		$this->assertStringContainsString("'/usr/local/pkg/pfblockerng/pfb_log_folder.inc'", (string) file_get_contents(self::OBSERVER), 'loaded from where the package installs it');

		// When the hook runs as pfSense runs it, inside a function, with the library and the folder at test paths
		$folder = "{$this->dir}/log";
		$driver = 'function isvalidpid($p) { return TRUE; } function mwexec_bg($c, $s = FALSE) {}'
			. 'define("PFB_LOG_FOLDER_LIB", ' . var_export(realpath(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfb_log_folder.inc'), TRUE) . ');'
			. 'define("PFB_LOG_FOLDER", ' . var_export($folder, TRUE) . ');'
			. 'echo json_encode((function () { $before = array_keys(get_defined_vars()); require_once ' . var_export(self::OBSERVER, TRUE) . ';'
			. ' return array_values(array_diff(array_keys(get_defined_vars()), $before, ["before"])); })());';
		exec(escapeshellarg(PHP_BINARY) . ' -d display_errors=stderr -r ' . escapeshellarg($driver) . ' 2>&1', $out, $rc);

		// Then the folder is made with the three module logs, and no variable of the hook survives
		$this->assertSame(0, $rc, implode("\n", $out));
		$this->assertSame(['[]'], $out, 'no warning, and no variable left in the including function');
		$this->assertSame(['dns_reply.log', 'dnsbl.log', 'py_error.log'], self::names($folder));
	}

	public function testTheResolverSetupRunsTheResetAsAStatementOfItsBody(): void
	{
		$tokens = token_get_all((string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc'));
		$this->assertSame(["\$pfb['logdir']"], array_column(self::callsInFunctionBody($tokens, 'pfb_unbound_python', 'pfb_log_folder_reset'), 'args'),
			'pfb_unbound_python() takes the folder back on every pass, unconditionally');
	}

	/**
	 * The statements directly in the body of function $function that call $name (never inside a nested block).
	 *
	 * @return list<array{pos: int, args: string}>
	 */
	private static function callsInFunctionBody(array $tokens, string $function, string $name): array
	{
		$count = count($tokens);
		for ($i = 0; $i < $count; $i++) {
			if (is_array($tokens[$i]) && $tokens[$i][0] === T_FUNCTION) {
				$j = $i + 1;
				while (is_array($tokens[$j]) && $tokens[$j][0] === T_WHITESPACE) {
					$j++;
				}
				if (is_array($tokens[$j]) && $tokens[$j][1] === $function) {
					break;
				}
			}
		}
		while ($i < $count && $tokens[$i] !== '{') {
			$i++;
		}
		$found = [];
		$depth = 0;
		$previous = '{';
		for (; $i < $count; $i++) {
			$token = $tokens[$i];
			if (is_array($token) && in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], TRUE)) {
				continue;
			}
			$text = is_array($token) ? $token[1] : $token;
			if ($depth === 1 && is_array($token) && $token[0] === T_STRING && $text === $name && in_array($previous, [';', '{', '}'], TRUE)) {
				$args = '';
				for ($j = $i + 2; $tokens[$j] !== ')'; $j++) {
					$args .= is_array($tokens[$j]) ? $tokens[$j][1] : $tokens[$j];
				}
				$found[] = ['pos' => $i, 'args' => preg_replace('/\s+/', '', $args)];
			}
			if ($text === '{' || (is_array($token) && in_array($token[0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], TRUE))) {
				$depth++;
			} elseif ($text === '}') {
				$depth--;
				if ($depth === 0) {
					break;
				}
			}
			$previous = $text;
		}
		return $found;
	}

	public function testTrimKeepsTheLastLinesAndTheInode(): void
	{
		$file = "{$this->dir}/pfblockerng.log";
		file_put_contents($file, implode("\n", range(1, 30)) . "\n");
		$inode = fileinode($file);

		pfb_log_trim_one($file, 10, 0, 'log', 0);

		clearstatcache();
		$this->assertSame(array_map(static fn(int $n): string => "{$n}\n", range(21, 30)), file($file));
		$this->assertSame($inode, fileinode($file), 'the log is truncated in place (a syslog shipper keys on the inode)');
	}

	/** Run $fn with the trim's temp folder at a folder of this test's own. Returns that folder. */
	private function withOwnTempFolder(callable $fn): string
	{
		global $g;
		$tmp = "{$this->dir}.tmp";
		mkdir($tmp, 0700);
		$saved = $g['tmp_path'];
		$g['tmp_path'] = $tmp;
		try {
			$fn();
		} finally {
			$g['tmp_path'] = $saved;
		}
		return $tmp;
	}

	public function testAFailedAgeStepLeavesTheLogByteIdentical(): void
	{
		// Given a log past its line cap, and an age step that fails (a full temp folder, say)
		$file = "{$this->dir}/pfblockerng.log";
		file_put_contents($file, implode("\n", range(1, 30)) . "\n");
		$before = hash_file('sha256', $file);

		$tmp = $this->withOwnTempFolder(static function () use ($file): void {
			pfb_log_trim_one($file, 10, 5, 'log', 0, static fn(string $temp, int $days, string $logtype): bool => FALSE);
		});

		// Then the line-capped candidate never reaches the log, and no scratch file is left
		clearstatcache();
		$this->assertSame($before, hash_file('sha256', $file), 'a failed age step must never let a candidate replace the log');
		$this->assertSame([], self::names($tmp));
	}

	public function testAFailedCopyBackKeepsTheTrimmedCandidateAndNamesIt(): void
	{
		global $pfb;
		if (posix_geteuid() === 0) {
			$this->markTestSkipped('a log that refuses the copy-back needs a user that is not root');
		}
		$file = "{$this->dir}/pfblockerng.log";
		file_put_contents($file, implode("\n", range(1, 30)) . "\n");
		chmod($file, 0444);	// the copy-back is refused
		$saved = $pfb['log'] ?? NULL;
		$pfb['log'] = "{$this->dir}.run.log";

		try {
			$tmp = $this->withOwnTempFolder(static function () use ($file): void {
				pfb_log_trim_one($file, 10, 0, 'log', 0);
			});
		} finally {
			$pfb['log'] = $saved;
			chmod($file, 0644);
		}

		$kept = self::names($tmp);
		$this->assertCount(1, $kept, 'the trimmed candidate is kept');
		$this->assertSame(implode("\n", range(21, 30)) . "\n", file_get_contents("{$tmp}/{$kept[0]}"), 'with the kept rows');
		$this->assertStringContainsString("{$tmp}/{$kept[0]}", (string) file_get_contents("{$this->dir}.run.log"), 'and the error names it');
	}

	public function testTrimLeavesNoScratchFileInTheLogFolder(): void
	{
		$file = "{$this->dir}/pfblockerng.log";
		file_put_contents($file, implode("\n", range(1, 30)) . "\n");

		pfb_log_trim_one($file, 10, 0, 'log', 0);

		$this->assertSame([$file], glob("{$this->dir}/*"), 'the candidate lives in the temp folder, not beside the log');
	}

	public function testStaleScratchFilesAreSweptAndRecentOnesKept(): void
	{
		$old = "{$this->dir}/pfb_log_AbC123";
		$trim = "{$this->dir}/pfb_logtrim_xYz789";
		$new = "{$this->dir}/pfb_log_QwE456";
		$long = "{$this->dir}/pfb_log_rhtndspvtttjfEbrqsE";	// the random tail is longer on a newer PHP
		$other = "{$this->dir}/pfb_log_notours.txt";
		foreach ([$old, $trim, $new, $long, $other] as $f) {
			file_put_contents($f, 'x');
		}
		touch($old, time() - 7200);
		touch($trim, time() - 7200);
		touch($long, time() - 7200);
		touch($other, time() - 7200);
		$keep = "{$this->dir}/kept-target";
		file_put_contents($keep, 'keep');
		$placed = "{$this->dir}/pfb_log_LnK123";
		symlink($keep, $placed);
		// the link itself is old, and its target is fresh: the sweep must read the link's own age
		exec('/usr/bin/touch -h -d "2 hours ago" ' . escapeshellarg($placed));
		$dangling = "{$this->dir}/pfb_log_DgL123";
		symlink("{$this->dir}/never-created", $dangling);
		exec('/usr/bin/touch -h -d "2 hours ago" ' . escapeshellarg($dangling));

		$this->assertSame(5, pfb_log_sweep_stale_temps($this->dir));

		$this->assertFileDoesNotExist($old);
		$this->assertFileDoesNotExist($trim);
		$this->assertFileDoesNotExist($long);
		$this->assertFileExists($new, 'a pass in progress keeps its scratch file');
		$this->assertFileExists($other, 'only the scratch names the trim creates are swept');
		$this->assertFileDoesNotExist($placed);
		$this->assertFalse(is_link($dangling), 'a dangling link at a scratch name is removed too');
		$this->assertSame('keep', file_get_contents($keep), 'a link at a scratch name is removed, never followed');
	}

	public function testAgeTrimDropsAHugeExpiredRowWithoutReadingItWhole(): void
	{
		$old = date('Y-m-d H:i:s', time() - 10 * 86400);
		$fresh = date('Y-m-d H:i:s', time());
		// A fresh-looking stamp inside the expired row, exactly where the second piece of the
		// scan (fgets reads 65535 bytes at a time) starts: only the mid-line flag keeps it from being read as the start of a fresh row.
		$prefix = $old . ' ';
		$row = $prefix . str_repeat('A', 65535 - strlen($prefix)) . $fresh . ' ' . str_repeat('B', 70000);
		$temp = "{$this->dir}/candidate";
		file_put_contents($temp, "{$row}\n{$fresh} keep me\n");

		$this->assertTrue(pfb_log_age_trim_temp($temp, 5, 'log'));

		$this->assertSame("{$fresh} keep me\n", file_get_contents($temp));
	}

	public function testTheTrimOfALogWhoseFirstRowIsHugeRunsInBoundedMemory(): void
	{
		// Given a log of two rows, under its line cap, whose first row is expired and 48 MiB long.
		// The age check reads the first row to decide whether a trim is needed at all, and that
		// read ran before the streamed scan, so it was the one that ran out of memory.
		$old = date('Y-m-d H:i:s', time() - 10 * 86400);
		$fresh = date('Y-m-d H:i:s', time());
		$log = "{$this->dir}/pfblockerng.log";
		$fh = fopen($log, 'wb');
		fwrite($fh, $old . ' ');
		for ($i = 0; $i < 48; $i++) {
			fwrite($fh, str_repeat('A', 1048576));
		}
		fwrite($fh, "\n{$fresh} keep me\n");
		fclose($fh);

		// When the trim runs for the log, through the entry point the scheduled pass uses
		$code = 'require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ';'
			. 'pfb_log_trim_one(' . var_export($log, TRUE) . ", 1000, 5, 'log', 0);";
		exec(escapeshellarg(PHP_BINARY) . ' -d memory_limit=40M -r ' . escapeshellarg($code) . ' 2>&1', $out, $rc);

		// Then it ends cleanly and only the fresh row is left
		$this->assertSame(0, $rc, 'a 48 MiB first row must not exhaust a 40 MiB limit: ' . implode("\n", array_slice($out, -3)));
		$this->assertSame("{$fresh} keep me\n", file_get_contents($log));
	}

	/**
	 * The statements of the token list that call $name at the top level of the file (never inside a
	 * block, a function or a condition): token position and the argument text. A dead-code revert such as
	 * `if (FALSE) { ... }`, a call moved into a function or a call with another argument leaves no match.
	 *
	 * @return list<array{pos: int, args: string}>
	 */
	private static function topLevelCalls(array $tokens, string $name): array
	{
		$found = [];
		$depth = 0;
		$previous = ';';
		foreach ($tokens as $i => $token) {
			if (is_array($token) && in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], TRUE)) {
				continue;
			}
			$text = is_array($token) ? $token[1] : $token;
			if (is_array($token) && $token[0] === T_STRING && $text === $name && $depth === 0 && in_array($previous, [';', '}', T_OPEN_TAG], TRUE)) {
				$next = $i + 1;
				while (is_array($tokens[$next]) && $tokens[$next][0] === T_WHITESPACE) {
					$next++;
				}
				if ($tokens[$next] === '(') {
					$args = '';
					for ($j = $next + 1; $tokens[$j] !== ')'; $j++) {
						$args .= is_array($tokens[$j]) ? $tokens[$j][1] : $tokens[$j];
					}
					$found[] = ['pos' => $i, 'args' => preg_replace('/\s+/', '', $args)];
				}
			}
			if ($text === '{' || (is_array($token) && in_array($token[0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], TRUE))) {
				$depth++;
			} elseif ($text === '}') {
				$depth--;
			}
			$previous = is_array($token) && $token[0] === T_OPEN_TAG ? T_OPEN_TAG : (is_array($token) ? $token[0] : $text);
		}
		return $found;
	}

	private static function firstToken(array $tokens, string $text): int
	{
		foreach ($tokens as $i => $token) {
			if (is_array($token) && !in_array($token[0], [T_COMMENT, T_DOC_COMMENT], TRUE) && str_contains($token[1], $text)) {
				return $i;
			}
		}
		return PHP_INT_MAX;
	}

	public function testTheInstallerTakesTheFolderBackBeforeAndAfterThePassHoldAndBeforeAnythingElse(): void
	{
		// pfblockerng_install.inc performs appliance-only changes and cannot be run off the appliance,
		// so its tokens are read: the call must be a top-level statement of the script, with the log folder
		// as its argument. The pass hold logs by name before it has the lock, so the folder is taken back
		// before it, and again after it (a pass of an older release that was still running may have handed a
		// log back to unbound). The install-path smoke case covers the behaviour on the appliance.
		$tokens = token_get_all((string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_install.inc'));
		$calls = self::topLevelCalls($tokens, 'pfb_log_folder_reset');
		$hold = self::firstToken($tokens, 'pfb_install_feed_pass_hold');
		$this->assertCount(2, $calls, 'the install takes the folder back twice, as statements of the script');
		$this->assertSame(["\$pfb['logdir']", "\$pfb['logdir']"], array_column($calls, 'args'), 'and the folder it takes back is the log folder');
		$this->assertLessThan($hold, $calls[0]['pos'], 'the folder is taken back before the pass hold writes its first line');
		$this->assertGreaterThan($hold, $calls[1]['pos'], 'and again once the hold is taken');
		foreach (['pfb_logger', 'pfb_dns_proxy_restart', 'dnsbl_cache stage', 'pfb_run_migrations'] as $later) {
			$this->assertLessThan(self::firstToken($tokens, $later), $calls[1]['pos'], "the folder is taken back before {$later}");
		}
	}

	public function testTheBootHookRunsTheSharedResetOnTheLogFolderAsAStatementOfTheFile(): void
	{
		$tokens = token_get_all((string) file_get_contents(self::HOOK));
		$this->assertSame([''], array_column(self::topLevelCalls($tokens, 'pfb_unbound_log_folder_boot'), 'args'), 'the hook runs the reset itself, as a statement of the file');
		$inside = array_filter($tokens, static fn($t): bool => is_array($t) && $t[0] === T_STRING && $t[1] === 'pfb_log_folder_reset');
		$this->assertCount(1, $inside, 'the hook calls the shared reset');
		$source = (string) file_get_contents(self::HOOK);
		$this->assertStringContainsString("pfb_log_folder_reset('/var/log/pfblockerng')", $source, 'on the log folder');
		$this->assertStringContainsString("'/usr/local/pkg/pfblockerng/pfb_log_folder.inc'", $source, 'loaded from where the package installs it');
	}

	/** A stand-in for chflags(1): it records what it was asked, and then runs $effect (what the flags would do or undo). */
	private function chflagsDouble(string $effect = ''): string
	{
		$calls = "{$this->dir}.chflags.calls";
		file_put_contents("{$this->dir}.chflags.sh", "#!/bin/sh\necho \"\$*\" >> " . escapeshellarg($calls) . "\n{$effect}\n");
		chmod("{$this->dir}.chflags.sh", 0755);
		$GLOBALS['pfb']['chflags'] = "{$this->dir}.chflags.sh";
		@unlink($calls);
		return $calls;
	}

	public function testTheMountHookHandsNothingToTheAccount(): void
	{
		// The hook's rw nullfs mount used to be followed by a chown of the mount point, which changes the owner of
		// the real log folder. Ownership is root's reset's to give, so the hook changes no owner by itself.
		$tokens = token_get_all((string) file_get_contents(self::HOOK));
		$owners = array_filter($tokens, static fn($t): bool => is_array($t) && $t[0] === T_STRING
		    && in_array(strtolower($t[1]), ['chown', 'chgrp', 'lchown', 'lchgrp'], TRUE));
		$this->assertSame([], array_values(array_map(static fn($t): string => "{$t[1]} at line {$t[2]}", $owners)), 'the mount hook calls no chown or chgrp');
		$this->assertDoesNotMatchRegularExpression('/\b(chown|chgrp)\b[^\n]*unbound/', (string) file_get_contents(self::HOOK), 'and runs none through a shell');
	}

	public function testAgeTrimOfAHugeRowRunsInBoundedMemory(): void
	{
		$old = date('Y-m-d H:i:s', time() - 10 * 86400);
		$fresh = date('Y-m-d H:i:s', time());
		$temp = "{$this->dir}/candidate";
		$fh = fopen($temp, 'wb');
		fwrite($fh, $old . ' ');
		for ($i = 0; $i < 48; $i++) {
			fwrite($fh, str_repeat('A', 1048576));	// one 48 MiB row
		}
		fwrite($fh, "\n{$fresh} keep me\n");
		fclose($fh);

		$code = 'require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ';'
			. 'exit(pfb_log_age_trim_temp(' . var_export($temp, TRUE) . ", 5, 'log') ? 0 : 1);";
		exec(escapeshellarg(PHP_BINARY) . ' -d memory_limit=40M -r ' . escapeshellarg($code) . ' 2>&1', $out, $rc);

		$this->assertSame(0, $rc, 'a 48 MiB row must not exhaust a 40 MiB limit: ' . implode("\n", array_slice($out, -3)));
		$this->assertSame("{$fresh} keep me\n", file_get_contents($temp));
	}

	public function testTheOldFolderIsRootsBeforeItsModeIsSet(): void
	{
		// Until root owns the old folder, the account may still change its mode (through the chroot's mount, or a
		// descriptor it holds): the mode is set once the owner is root's, so it stays as set.
		$source = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfb_log_folder.inc');
		$this->assertMatchesRegularExpression(
			'/function pfb_log_folder_close\(string \$old\): void \{\s*(?:\/\/[^\n]*\n\s*)*pfb_log_folder_clear_flags\(\$old\);[^\n]*\n\s*@chown\(\$old, \'root\'\);[^\n]*\n\s*@chgrp\(\$old, \'wheel\'\);[^\n]*\n\s*@chmod\(\$old, 0700\);/',
			$source,
			'flags, then owner and group, then mode'
		);
	}

	public function testTheOldFolderHasItsFlagsClearedOnceItIsRenamed(): void
	{
		$calls = $this->chflagsDouble();

		pfb_log_folder_reset($this->dir, self::otherAccount());

		$old = self::oldFolders($this->dir);
		$this->assertCount(1, $old);
		$this->assertContains('-h nouchg,nouappnd,nouunlnk ' . $old[0], file($calls, FILE_IGNORE_NEW_LINES), 'the account may flag it before root owns it');
	}

	public function testAModuleLogNameThatCannotBeMovedAsideIsReportedOnceAndLeavesNoOldFolder(): void
	{
		if (posix_geteuid() === 0) {
			$this->markTestSkipped('a folder that refuses the rename needs a user that is not root');
		}
		$folder = "{$this->dir}/log";
		mkdir("{$folder}/dnsbl.log", 0755, TRUE);
		file_put_contents("{$folder}/dns_reply.log", '');
		file_put_contents("{$folder}/py_error.log", '');
		chmod($folder, 0555);	// the rename out of it is refused

		try {
			$first = pfb_log_folder_reset($folder);
			$second = pfb_log_folder_reset($folder);
		} finally {
			chmod($folder, 0755);
		}

		$this->assertFalse($first, 'a module log name that stays no regular file is not clean');
		$this->assertFalse($second);
		$this->assertSame([], self::oldFolders($folder), 'no empty old folder is left behind, pass after pass');
		$this->assertTrue(is_dir("{$folder}/dnsbl.log"), 'it is left as it was');
		$this->assertCount(2, $this->syslog, 'one line a pass');
		foreach ($this->syslog as [$priority, $line]) {
			$this->assertSame(LOG_ERR, $priority);
			$this->assertStringContainsString("{$folder}/dnsbl.log is not a regular file", $line);
		}
	}

	public function testTheModuleLogsAreHandedToTheUnboundAccount(): void
	{
		// Off the appliance there is no unbound account (lchown fails); the smoke case pins the owner on the appliance.
		$source = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfb_log_folder.inc');
		$this->assertMatchesRegularExpression('/\n\t\t@lchown\(\$path, \'unbound\'\);\n\t\t@lchgrp\(\$path, \'unbound\'\);\n\t\}\n\treturn \$ok;/', $source);
	}

	/** @return array<string, array{int}> */
	public static function openFolderModes(): array
	{
		return ['open to every account' => [0777], 'open to every account but its group' => [0757], 'open to a group that is not wheel' => [0775]];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('openFolderModes')]
	public function testAFolderOfRootOpenToAnotherAccountIsMovedAside(int $mode): void
	{
		$this->assertNotSame(0, filegroup($this->dir), 'the test folder\'s group is not wheel');
		chmod($this->dir, $mode);
		$inode = fileinode($this->dir);

		$this->assertTrue(pfb_log_folder_reset($this->dir));

		$old = self::oldFolders($this->dir);
		$this->assertCount(1, $old, 'another account could place a name in it');
		$this->assertSame($inode, fileinode($old[0]));
		$this->assertSame('0755', self::mode($this->dir));
	}

	public function testATrailingSlashStillMovesTheFolderAsideBesideIt(): void
	{
		$this->assertTrue(pfb_log_folder_reset("{$this->dir}/", self::otherAccount()));

		$this->assertCount(1, self::oldFolders($this->dir));
		$this->assertSame(['dns_reply.log', 'dnsbl.log', 'py_error.log'], self::names($this->dir));
	}

	public function testUninstallLeavesAFolderThatOnlyEndsLikeAnOldFolder(): void
	{
		mkdir("{$this->dir}.old.keep.old.20261216003000");

		$this->assertSame(0, pfb_log_folder_remove_old($this->dir));

		$this->assertDirectoryExists("{$this->dir}.old.keep.old.20261216003000");
	}

	public function testUninstallClearsTheFlagsOfTheAccountsInodesOnlyNeverRoots(): void
	{
		// An old folder may hold a hard link to a file of root's elsewhere: its flags are root's and stay.
		$old = "{$this->dir}.old.20261216003000";
		mkdir("{$old}/sub", 0700, TRUE);
		file_put_contents("{$old}/sub/row", "x\n");
		$unrelated = "{$this->dir}.unrelated";
		file_put_contents($unrelated, "unrelated\n");
		link($unrelated, "{$old}/hard");
		$calls = $this->chflagsDouble();

		// When root's uid is this process's, every inode in it is root's
		$this->assertSame(1, pfb_log_folder_remove_old($this->dir));
		$this->assertFileDoesNotExist($calls, 'no inode of root\'s gets its flags changed');
		$this->assertSame("unrelated\n", file_get_contents($unrelated));

		// When they are another account's, their user flags are cleared, on each inode itself
		mkdir("{$old}/sub", 0700, TRUE);
		file_put_contents("{$old}/sub/row", "x\n");
		$this->assertSame(1, pfb_log_folder_remove_old($this->dir, self::otherAccount()));
		$recorded = implode(' ', file($calls, FILE_IGNORE_NEW_LINES));
		$this->assertStringStartsWith('-h nouchg,nouappnd,nouunlnk ', $recorded);
		foreach ([$old, "{$old}/sub", "{$old}/sub/row"] as $path) {
			$this->assertStringContainsString(" {$path}", $recorded);
		}
	}

	public function testTheResolverSetupRestartsTheResolverWhenItsMountOfTheFolderIsStale(): void
	{
		// The boot hook unmounts a stale mount only when Unbound starts: the pass that moved the folder aside makes it start.
		$source = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$start = strpos($source, "\nfunction pfb_unbound_python(");
		$body = substr($source, $start, strpos($source, "\n}\n", $start) - $start);
		$this->assertMatchesRegularExpression(
			'/\n\tif \(\$script !== NULL && pfb_log_folder_mount_stale\(\$pfb\[\'logdir\'\], "\{\$pfb\[\'dnsbldir\'\]\}\/var\/log\/pfblockerng"\)\) \{\n\t\t\$pfbpython = TRUE;/',
			$body
		);
		$this->assertGreaterThan(strpos($body, 'pfb_log_folder_reset('), strpos($body, 'pfb_log_folder_mount_stale('), 'after the reset');
	}

	public function testTheInstallerResetsTheFolderOnceThePathsAreKnown(): void
	{
		$tokens = token_get_all((string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_install.inc'));
		$calls = self::topLevelCalls($tokens, 'pfb_log_folder_reset');
		$this->assertGreaterThan(self::topLevelCalls($tokens, 'pfb_global')[0]['pos'], $calls[0]['pos'], 'pfb_global() sets the log folder path');
	}

	public function testAgeTrimDropsAnExpiredRowOfThreePiecesWhole(): void
	{
		// The mid-line flag carries over every piece of a row, not only the first: a stamp at the start of the
		// third piece is still inside the expired row.
		$old = date('Y-m-d H:i:s', time() - 10 * 86400);
		$fresh = date('Y-m-d H:i:s', time());
		$prefix = $old . ' ';
		$row = $prefix . str_repeat('A', 65535 - strlen($prefix)) . str_repeat('B', 65535) . $fresh . ' ' . str_repeat('C', 1000);
		$temp = "{$this->dir}/candidate";
		file_put_contents($temp, "{$row}\n{$fresh} keep me\n");

		$this->assertTrue(pfb_log_age_trim_temp($temp, 5, 'log'));

		$this->assertSame("{$fresh} keep me\n", file_get_contents($temp));
	}

	public function testAgeTrimKeepsARowInsideItsWindow(): void
	{
		$inside = date('Y-m-d H:i:s', time() - 3 * 86400);
		$outside = date('Y-m-d H:i:s', time() - 5 * 86400);
		$temp = "{$this->dir}/candidate";
		file_put_contents($temp, "{$outside} drop me\n{$inside} keep me\n");

		$this->assertTrue(pfb_log_age_trim_temp($temp, 4, 'log'));

		$this->assertSame("{$inside} keep me\n", file_get_contents($temp), 'a window of four days keeps a row three days old');
	}

	public function testANewFolderIsOpenToReadingWhateverTheUmask(): void
	{
		$old = umask(0077);
		try {
			pfb_log_folder_reset($this->dir, self::otherAccount());
			pfb_log_folder_reset("{$this->dir}/missing");
		} finally {
			umask($old);
		}

		$this->assertSame('0755', self::mode($this->dir), 'the folder made after the move-aside');
		$this->assertSame('0755', self::mode("{$this->dir}/missing"), 'a folder that was missing');
	}

	public function testAModuleLogThatCannotBeMadeLeavesTheFolderNotClean(): void
	{
		if (posix_geteuid() === 0) {
			$this->markTestSkipped('a folder that refuses a new name needs a user that is not root');
		}
		chmod($this->dir, 0555);

		$clean = pfb_log_folder_reset($this->dir);

		$this->assertFalse($clean, 'a module log that could not be made is reported');
		$errors = array_values(array_filter($this->syslog, static fn (array $line): bool => $line[0] === LOG_ERR));
		$this->assertCount(3, $errors);
		$this->assertStringContainsString("{$this->dir}/dnsbl.log could not be made", $errors[0][1]);
	}

	public function testTheResolverSetupSaysWhyItRestartsTheResolver(): void
	{
		$source = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$start = strpos($source, "\nfunction pfb_unbound_python(");
		$body = substr($source, $start, strpos($source, "\n}\n", $start) - $start);
		$this->assertMatchesRegularExpression(
			'/pfb_log_folder_mount_stale\([^\n]*\) \{\n\t\t\$pfbpython = TRUE;\n\t\tpfb_logger\("\\\\nThe DNS Resolver\'s mount of the log folder shows the folder moved aside: the Resolver is restarted", 1\);/',
			$body,
			'the restart a stale mount forces is logged'
		);
	}

	/**
	 * Run the DNS-proxy hook as pfSense runs it, inside a function, after $prelude (PHP defining the test doubles and constants).
	 *
	 * @return array{int, list<string>} the exit status, and the output: the hook's variables left in the function, as JSON
	 */
	private static function runObserverHook(string $prelude): array
	{
		$driver = $prelude
			. 'echo json_encode((function () { $before = array_keys(get_defined_vars()); require_once ' . var_export(self::OBSERVER, TRUE) . ';'
			. ' return array_values(array_diff(array_keys(get_defined_vars()), $before, ["before"])); })());';
		exec(escapeshellarg(PHP_BINARY) . ' -d display_errors=stderr -r ' . escapeshellarg($driver) . ' 2>&1', $out, $rc);
		return [$rc, $out];
	}

	public function testTheDnsProxyHookKeepsBootingWithoutTheLibrary(): void
	{
		$folder = "{$this->dir}/log";
		$doubles = 'function isvalidpid($p) { return TRUE; } function mwexec_bg($c, $s = FALSE) {}'
			. 'define("PFB_LOG_FOLDER", ' . var_export($folder, TRUE) . ');';

		// The library where the package installs it (absent here), and at a test path that does not exist
		foreach (['', 'define("PFB_LOG_FOLDER_LIB", ' . var_export("{$this->dir}/missing.inc", TRUE) . ');'] as $lib) {
			$this->assertSame([0, ['[]']], self::runObserverHook($doubles . $lib), 'no error, no warning, no variable left');
		}
		$this->assertDirectoryDoesNotExist($folder, 'no library, no reset');
	}

	public function testTheDnsProxyHookRunsWhenTheLibraryIsAlreadyLoaded(): void
	{
		$lib = realpath(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfb_log_folder.inc');
		$folder = "{$this->dir}/log";
		[$rc, $out] = self::runObserverHook('function isvalidpid($p) { return TRUE; } function mwexec_bg($c, $s = FALSE) {}'
			. 'define("PFB_LOG_FOLDER_LIB", ' . var_export($lib, TRUE) . '); define("PFB_LOG_FOLDER", ' . var_export($folder, TRUE) . ');'
			. 'require_once ' . var_export($lib, TRUE) . ';');

		$this->assertSame([0, ['[]']], [$rc, $out], implode("\n", $out));
		$this->assertSame(['dns_reply.log', 'dnsbl.log', 'py_error.log'], self::names($folder));
	}

	public function testTheDnsProxyHookThatStartsTheProxyLeavesNoVariableBehind(): void
	{
		$lib = realpath(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfb_log_folder.inc');
		$folder = "{$this->dir}/log";
		file_put_contents("{$this->dir}/rc.sh", "#!/bin/sh\n");
		chmod("{$this->dir}/rc.sh", 0755);
		[$rc, $out] = self::runObserverHook('function isvalidpid($p) { return FALSE; }'
			. ' function mwexec_bg($c, $s = FALSE) { file_put_contents(' . var_export("{$this->dir}/started", TRUE) . ', "$c\n", FILE_APPEND); }'
			. 'define("PFB_LOG_FOLDER_LIB", ' . var_export($lib, TRUE) . '); define("PFB_LOG_FOLDER", ' . var_export($folder, TRUE) . ');'
			. 'define("PFB_DNS_PROXY_RCFILE", ' . var_export("{$this->dir}/rc.sh", TRUE) . ');'
			. 'define("PFB_DNS_PROXY_LOG", ' . var_export("{$folder}/dns_proxy.log", TRUE) . ');');

		$this->assertSame([0, ['[]']], [$rc, $out], 'the proxy start leaves no variable in the including function');
		$this->assertStringContainsString("{$this->dir}/rc.sh start", (string) file_get_contents("{$this->dir}/started"));
	}

	public function testTheDnsProxyHookResetsTheFolderTheBootHookResets(): void
	{
		$hook = (string) file_get_contents(self::HOOK);
		$this->assertStringContainsString("pfb_log_folder_reset('/var/log/pfblockerng');", $hook);
		$this->assertStringContainsString("pfb_log_folder_reset(defined('PFB_LOG_FOLDER') ? PFB_LOG_FOLDER : '/var/log/pfblockerng');",
			(string) file_get_contents(self::OBSERVER), 'the same folder, where no test path is given');
	}
}
