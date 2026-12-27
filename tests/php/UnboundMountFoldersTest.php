<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * The mounts of the DNS Resolver go on folders at their own places below its folder.
 *
 * The two steps that mount are run from their source: the hook pfSense loads before it starts the Resolver, and the step of an
 * Update that mounts the Python folders. Their /sbin and /var/unbound are a folder of the test, with stand-ins that write down
 * what they are asked to mount.
 */
final class UnboundMountFoldersTest extends TestCase
{
	private const PKG = __DIR__ . '/../../src/usr/local/pkg/pfblockerng';
	private const HOOK_FOLDERS = ['lib', 'dev', 'var/log/pfblockerng', 'usr/local/share/GeoIP'];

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
	 * The step of pfb_unbound_python() that mounts bin and lib.
	 *
	 * @return array{bool, string} whether it asks for a restart of the Resolver, and what it logs
	 */
	private function runUpdateStep(bool $module = TRUE, ?string $dnsbldir = NULL): array
	{
		$region = pfb_test_page_region('src/usr/local/pkg/pfblockerng/pfblockerng.inc', "	// Mount lib and bin folders\n", "	if (!empty(\$log)) {\n		pfb_logger(\"\\nAdding DNSBL Unbound python mounts:");
		$run = eval('return static function (array $pfb, bool $module, bool $observer, bool $pfbpython): array {'
			. str_replace('/sbin/', "{$this->dir}/sbin/", $region) . 'return [$pfbpython, $log]; };');
		return $run(['dnsbldir' => $dnsbldir ?? $this->chroot, 'grep' => '/usr/bin/grep', 'script' => "{$this->dir}/sbin/script"], $module, FALSE, FALSE);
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
		$this->assertSame(['script dnsbl_cache mounts', 'mount usr/local/bin', 'mount usr/local/lib'], $this->calls());
		$this->assertStringNotContainsString('own place', $log);
	}

	public function testAnUpdateDoesNothingWhileBothFoldersAreMounted(): void
	{
		$this->makeFolders();
		file_put_contents("{$this->dir}/table", "/usr/local/bin on {$this->chroot}/usr/local/bin (nullfs)\n/usr/local/lib on {$this->chroot}/usr/local/lib (nullfs)\n");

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

	/** The Resolver does not start without the Python library, so these two are mounted in every case. */
	#[DataProvider('foldersThatStayWrong')]
	public function testAnUpdateMountsThePythonFoldersWhateverTheirState(callable $make, bool $elsewhere): void
	{
		$make($this->chroot, "{$this->dir}/outside");

		[$restart, $log] = $this->runUpdateStep();

		$this->assertTrue($restart);
		$mounts = array_values(array_filter($this->calls(), static fn (string $call): bool => str_starts_with($call, 'mount ')));
		$this->assertSame(['mount usr/local/bin', 'mount usr/local/lib'], $mounts);
		$this->assertSame($elsewhere ? 2 : 0, substr_count($log, 'not at its own place'));
	}

	public function testAnUpdateSaysNothingWhenAParentOfTheResolversFolderIsALink(): void
	{
		symlink($this->chroot, "{$this->dir}/linked");

		[, $log] = $this->runUpdateStep(dnsbldir: "{$this->dir}/linked");

		$this->assertStringNotContainsString('own place', $log);
		$this->assertCount(3, $this->calls());
	}
}
