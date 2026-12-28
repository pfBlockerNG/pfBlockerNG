<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * The mounts of the DNS Resolver go on folders at their own places below its folder.
 *
 * The two steps that mount are run from their source: the hook pfSense loads before it starts the Resolver, and the step of an
 * Update that mounts what the Resolver needs to start. Their /sbin and /var/unbound are a folder of the test, with stand-ins that write down
 * what they are asked to mount.
 */
final class UnboundMountFoldersTest extends TestCase
{
	private const PKG = __DIR__ . '/../../src/usr/local/pkg/pfblockerng';
	private const HOOK_FOLDERS = ['lib', 'dev', 'var/log/pfblockerng', 'usr/local/share/GeoIP'];
	private const REQUIRED = ['mount usr/local/bin', 'mount usr/local/lib', 'mount lib'];

	private string $dir = '';
	private string $chroot = '';

	protected function setUp(): void
	{
		$this->dir = (string) realpath(sys_get_temp_dir()) . '/pfb_mounts_' . bin2hex(random_bytes(6));
		$this->chroot = "{$this->dir}/unbound";
		mkdir("{$this->dir}/sbin", 0755, TRUE);
		mkdir("{$this->dir}/include");
		mkdir("{$this->dir}/outside");
		mkdir($this->chroot);
		touch("{$this->dir}/include/config.inc");
		touch("{$this->dir}/include/globals.inc");
		touch("{$this->dir}/table");
		touch("{$this->dir}/calls");
		$this->tool('mount', "if [ \$# = 0 ]; then cat {$this->dir}/table; else for a; do :; done; echo \"mount \$a\" >> {$this->dir}/calls; fi");
		$this->tool('mount_nullfs', "for a; do :; done; echo \"mount \$a\" >> {$this->dir}/calls");
		$this->tool('umount', "echo \"umount \$*\" >> {$this->dir}/calls");
		$this->tool('script', "echo \"script \$*\" >> {$this->dir}/calls");
	}

	protected function tearDown(): void
	{
		exec('/bin/rm -rf ' . escapeshellarg($this->dir));
	}

	private function tool(string $name, string $body): void
	{
		file_put_contents("{$this->dir}/sbin/{$name}", "#!/bin/sh\n{$body}\n");
		chmod("{$this->dir}/sbin/{$name}", 0755);
	}

	private function makeFolders(): void
	{
		foreach ([...self::HOOK_FOLDERS, 'usr/local/bin', 'usr/local/lib'] as $folder) {
			mkdir("{$this->chroot}/{$folder}", 0755, TRUE);
		}
	}

	/** @return list<string> what the stand-ins were asked, with the folder of the test left out */
	private function calls(): array
	{
		return str_replace("{$this->chroot}/", '', file("{$this->dir}/calls", FILE_IGNORE_NEW_LINES) ?: []);
	}

	/** @return list<string> the lines the hook sent to the system log */
	private function runHook(): array
	{
		$hook = str_replace(['/var/unbound', '/sbin/'], [$this->chroot, "{$this->dir}/sbin/"], (string) file_get_contents(self::PKG . '/pfb_unbound_include.inc'));
		$this->assertStringNotContainsString('/var/unbound', $hook);
		file_put_contents("{$this->dir}/hook.inc", $hook);
		file_put_contents("{$this->dir}/run.php", '<?php
			require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ';
			set_include_path(' . var_export("{$this->dir}/include", TRUE) . ');
			function log_error($line) { file_put_contents(' . var_export("{$this->dir}/syslog", TRUE) . ', "{$line}\n", FILE_APPEND); }
			$GLOBALS["g"]["pfblockerng_include_verbose"] = FALSE;
			$GLOBALS["config"] = ["unbound" => ["enable" => "", "python" => "", "python_script" => "pfb_unbound"]];
			require ' . var_export("{$this->dir}/hook.inc", TRUE) . ';
			echo "ran";');
		exec(escapeshellarg(PHP_BINARY) . ' -d display_errors=stderr ' . escapeshellarg("{$this->dir}/run.php") . ' 2>&1', $out, $status);
		$this->assertSame([0, 'ran'], [$status, implode("\n", $out)]);
		return is_file("{$this->dir}/syslog") ? file("{$this->dir}/syslog", FILE_IGNORE_NEW_LINES) : [];
	}

	/**
	 * The step of pfb_unbound_python() that mounts what the Resolver needs, up to where pfSense starts the Resolver again when
	 * its settings were moved.
	 *
	 * @return array{bool, string} whether it asks for a restart of the Resolver, and what it logs
	 */
	private function runUpdateStep(bool $module = TRUE, ?string $dnsbldir = NULL, bool $observer = FALSE, bool $moved = FALSE): array
	{
		$region = pfb_test_page_region('src/usr/local/pkg/pfblockerng/pfblockerng.inc', "	// Mount lib and bin folders\n", "	// Set flag to unmount python folders");
		$region = str_replace(['/sbin/', 'services_unbound_configure(FALSE)'], ["{$this->dir}/sbin/", '$configure()'], $region, $count);
		$this->assertGreaterThanOrEqual(3, $count);
		$run = eval('return static function (array $pfb, bool $module, bool $observer, bool $pfbpython, bool $moved, bool $owned, Closure $configure): array {'
			. $region . 'return [$pfbpython, $log]; };');
		return $run(['dnsbldir' => $dnsbldir ?? $this->chroot, 'grep' => '/usr/bin/grep', 'script' => "{$this->dir}/sbin/script"], $module, $observer, FALSE, $moved, $observer,
			fn () => file_put_contents("{$this->dir}/calls", "configure\n", FILE_APPEND));
	}

	/** The script's own functions in place of its stand-in, with the folders of the test. $first: commands before they run. */
	private function useTheScript(string $first = ''): void
	{
		$this->tool('script', "echo \"script \$*\" >> {$this->dir}/calls\n{$first}\nmkdir -p {$this->dir}/pkg\n"
			. "PFB_SOURCED=1\n. " . escapeshellarg((string) realpath(self::PKG . '/pfblockerng.sh')) . "\n"
			. 'pfbowner=' . posix_geteuid() . " pfbunbound=unbound pfbgroup=unbound pathtar=/usr/bin/tar errorlog={$this->dir}/error.log\n"
			. "pfbchroot={$this->chroot} pfbpkgdir={$this->dir}/pkg pfbdb={$this->dir}/db dnsblarchive={$this->dir}/cache.tar\n"
			. 'dnsbl_cache "$2"');
	}

	/** nullfs in place of its stand-in: the mount table gets the real path, and the calls whether that is the folder's own place. */
	private function useAMountTable(): void
	{
		$this->tool('mount_nullfs', "for a; do from=\$to; to=\$a; done; real=\$(realpath \"\$to\") || exit 1\n"
			. "echo \"\$from on \$real (nullfs, local)\" >> {$this->dir}/table\n"
			. "if [ \"\$real\" = \"\$to\" ]; then echo \"mount \$to\"; else echo \"elsewhere \$to\"; fi >> {$this->dir}/calls");
	}

	public function testTheHookMountsOnFoldersAtTheirOwnPlaces(): void
	{
		$this->makeFolders();

		$this->assertSame([], $this->runHook());
		$this->assertSame(array_map(static fn (string $f): string => "mount {$f}", self::HOOK_FOLDERS), $this->calls());
	}

	/** @return array<string, array{string, string}> the name that is a link, and the mount that is on it or below it */
	public static function linkedFolders(): array
	{
		return [
			'dev'      => ['dev', 'dev'],
			'a parent' => ['var', 'var/log/pfblockerng'],
			'GeoIP'    => ['usr/local/share/GeoIP', 'usr/local/share/GeoIP'],
		];
	}

	/** Without these three the Resolver starts. A mount somewhere else would cover the folder that is there. */
	#[DataProvider('linkedFolders')]
	public function testTheHookDoesNotMountOnAFolderSomewhereElse(string $link, string $folder): void
	{
		$this->makeFolders();
		rename("{$this->chroot}/{$link}", "{$this->dir}/outside/moved");
		symlink("{$this->dir}/outside/moved", "{$this->chroot}/{$link}");

		$log = $this->runHook();

		$others = array_values(array_diff(self::HOOK_FOLDERS, [$folder]));
		$this->assertSame(array_map(static fn (string $f): string => "mount {$f}", $others), $this->calls(), 'the others are mounted');
		$this->assertCount(1, $log);
		$this->assertStringContainsString("/{$folder}", $log[0]);
		$this->assertStringContainsString('not at its own place', $log[0]);
	}

	/** The DNSBL module does not load without lib, and then the Resolver does not start. */
	public function testTheHookMountsLibWhereverItsFolderIs(): void
	{
		$this->makeFolders();
		rmdir("{$this->chroot}/lib");
		symlink("{$this->dir}/outside", "{$this->chroot}/lib");

		$log = $this->runHook();

		$this->assertSame(array_map(static fn (string $f): string => "mount {$f}", self::HOOK_FOLDERS), $this->calls());
		$this->assertCount(1, $log);
		$this->assertStringContainsString("{$this->chroot}/lib is not at its own place", $log[0]);
		$this->assertStringNotContainsString('Not mounted', $log[0]);
	}

	public function testTheHookMountsWhenAParentOfTheResolversFolderIsALink(): void
	{
		$this->makeFolders();
		rename($this->chroot, "{$this->dir}/real");
		symlink("{$this->dir}/real", $this->chroot);

		$this->assertSame([], $this->runHook());
		$this->assertCount(4, $this->calls());
	}

	/** What is no folder cannot be compared: mount(8) is asked, and refuses it, as before. */
	public function testTheHookLeavesAFolderThatCannotBeMadeToMount(): void
	{
		$this->makeFolders();
		rmdir("{$this->chroot}/dev");
		symlink("{$this->dir}/none", "{$this->chroot}/dev");

		$this->assertSame([], $this->runHook());
		$this->assertSame(array_map(static fn (string $f): string => "mount {$f}", self::HOOK_FOLDERS), $this->calls());
	}

	public function testAnUpdateHasTheFoldersMadeOnceBeforeItMountsThem(): void
	{
		[$restart, $log] = $this->runUpdateStep();

		$this->assertTrue($restart);
		$this->assertSame(['script dnsbl_cache mounts', ...self::REQUIRED], $this->calls());
		$this->assertStringNotContainsString('own place', $log);
	}

	/** pfB-DNS alone gives Unbound the observer, which starts without lib. */
	public function testAnUpdateWithPfbDnsMountsOnlyThePythonFolders(): void
	{
		$this->runUpdateStep(module: FALSE, observer: TRUE);

		$this->assertSame(['script dnsbl_cache mounts', 'mount usr/local/bin', 'mount usr/local/lib'], $this->calls());
	}

	/** As on a box that was only upgraded, or where DNSBL was switched on: the second Update has nothing to do, and the hook leaves lib. */
	public function testLibIsMountedOnce(): void
	{
		$this->useTheScript();
		$this->useAMountTable();

		$this->assertTrue($this->runUpdateStep()[0]);
		$this->assertSame(['script dnsbl_cache mounts', ...self::REQUIRED], $this->calls());
		$this->assertSame([], $this->runHook());
		$this->assertSame([FALSE, ''], $this->runUpdateStep());
		$this->assertSame(['mount dev', 'mount var/log/pfblockerng', 'mount usr/local/share/GeoIP'], array_slice($this->calls(), 4));
	}

	/** Only lib is a link. The folders are at their own places before pfSense starts the Resolver again, and the stage keeps them. */
	public function testALinkAtLibIsReplacedBeforeTheMountsAndTheNextStart(): void
	{
		$this->makeFolders();
		rmdir("{$this->chroot}/lib");
		symlink("{$this->dir}/outside", "{$this->chroot}/lib");
		$this->useTheScript();
		$this->useAMountTable();
		file_put_contents("{$this->dir}/table", "/usr/local/bin on {$this->chroot}/usr/local/bin (nullfs)\n"
			. "/usr/local/lib on {$this->chroot}/usr/local/lib (nullfs)\n/lib on {$this->dir}/outside (nullfs)\n");

		[$restart, $log] = $this->runUpdateStep(moved: TRUE);

		$this->assertTrue($restart);
		$this->assertStringNotContainsString('own place', $log);
		$this->assertSame(['script dnsbl_cache mounts', 'mount lib', 'configure'], $this->calls());
		$inode = fileinode("{$this->chroot}/lib");
		exec("{$this->dir}/sbin/script dnsbl_cache stage 2>&1");
		clearstatcache();
		$this->assertFalse(is_link("{$this->chroot}/lib"));
		$this->assertSame($inode, fileinode("{$this->chroot}/lib"));
	}

	/** The links stay when no folder can be made, so the mounts go through them. The stage after that keeps the links. */
	public function testWhatWasMountedThroughALinkStaysReachable(): void
	{
		foreach (['usr', 'lib'] as $name) {
			mkdir("{$this->dir}/outside/{$name}");
			symlink("{$this->dir}/outside/{$name}", "{$this->chroot}/{$name}");
		}
		mkdir("{$this->dir}/full");
		file_put_contents("{$this->dir}/full/mkdir", "#!/bin/sh\nexit 1\n");
		chmod("{$this->dir}/full/mkdir", 0755);
		$this->useTheScript("[ -e {$this->dir}/works ] || PATH={$this->dir}/full:\$PATH");
		$this->useAMountTable();

		$this->runUpdateStep(moved: TRUE);

		$this->assertSame(['script dnsbl_cache mounts', 'elsewhere usr/local/bin', 'elsewhere usr/local/lib', 'elsewhere lib', 'configure'], $this->calls());
		touch("{$this->dir}/works");
		exec("{$this->dir}/sbin/script dnsbl_cache stage 2>&1");
		$this->assertTrue(is_link("{$this->chroot}/usr") && is_link("{$this->chroot}/lib"));
	}

	public function testAnUpdateDoesNothingWhileTheFoldersAreMounted(): void
	{
		$this->makeFolders();
		file_put_contents("{$this->dir}/table", "/usr/local/bin on {$this->chroot}/usr/local/bin (nullfs)\n"
			. "/usr/local/lib on {$this->chroot}/usr/local/lib (nullfs)\n/lib on {$this->chroot}/lib (nullfs)\n");

		$this->assertSame([FALSE, ''], $this->runUpdateStep());
		$this->assertSame([], $this->calls());
	}

	public function testAnUpdateDoesNothingWithoutAPythonScript(): void
	{
		$this->assertSame([FALSE, ''], $this->runUpdateStep(module: FALSE));
		$this->assertSame([], $this->calls());
	}

	/** @return array<string, array{callable(string, string): mixed, bool}> how the folder is left, and whether it is somewhere else */
	public static function foldersThatStayWrong(): array
	{
		return [
			'usr is a link'                => [static fn (string $chroot, string $outside) => symlink($outside, "{$chroot}/usr"), TRUE],
			'usr is a link to nothing'     => [static fn (string $chroot, string $outside) => symlink("{$outside}/none", "{$chroot}/usr"), FALSE],
			'the script cannot run'        => [static fn (string $chroot, string $outside) => unlink(dirname($chroot) . '/sbin/script'), FALSE],
			'the mount table has no lines' => [static fn (string $chroot, string $outside) => unlink(dirname($chroot) . '/table'), FALSE],
		];
	}

	/** The Resolver does not start without the Python library and lib, so these are mounted in every case. */
	#[DataProvider('foldersThatStayWrong')]
	public function testAnUpdateMountsWhatTheResolverNeedsWhateverTheState(callable $make, bool $elsewhere): void
	{
		$make($this->chroot, "{$this->dir}/outside");

		[$restart, $log] = $this->runUpdateStep();

		$this->assertTrue($restart);
		$mounts = array_values(array_filter($this->calls(), static fn (string $call): bool => str_starts_with($call, 'mount ')));
		$this->assertSame(self::REQUIRED, $mounts);
		$this->assertSame($elsewhere ? 2 : 0, substr_count($log, 'not at its own place'));
	}

	public function testAnUpdateSaysNothingWhenAParentOfTheResolversFolderIsALink(): void
	{
		symlink($this->chroot, "{$this->dir}/linked");

		[, $log] = $this->runUpdateStep(dnsbldir: "{$this->dir}/linked");

		$this->assertStringNotContainsString('own place', $log);
		$this->assertCount(4, $this->calls());
	}
}
