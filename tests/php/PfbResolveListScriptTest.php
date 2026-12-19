<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * pfb_resolve_list_script() — per-feed list pre/post transform script resolver.
 *
 * Policy: a config-stored name is resolved to an absolute path only when the
 * Groups editor's script picker lists it for the caller's group type and slot
 * (pfb_list_scripts(): {ip|dnsbl}_{pre|post}_*.{sh,py}), and its canonical path
 * (via realpath) is a regular file directly inside one of the allowed dirs.
 * Executable bit is NOT required. $dirs is injectable for off-appliance tests.
 *
 * Branch coverage: contained file (primary dir), legacy fallback dir, non-exec
 * file, symlink escaping dir, symlink-to-dir, directory, traversal input, empty
 * name, package files, other type, other slot, other extension, shipped scripts.
 */
#[CoversFunction('pfb_resolve_list_script')]
#[CoversFunction('pfb_list_scripts')]
final class PfbResolveListScriptTest extends TestCase
{
	/** @var string primary temp dir */
	private string $dir1;
	/** @var string secondary (legacy fallback) temp dir */
	private string $dir2;
	/** @var list<string> files/links to clean up */
	private array $temps = [];

	protected function setUp(): void
	{
		$base = sys_get_temp_dir() . '/pfb_rls_' . getmypid() . '_' . bin2hex(random_bytes(8));
		$this->dir1 = "{$base}_1";
		$this->dir2 = "{$base}_2";
		$ownerPid = getmypid();
		foreach ([$this->dir1, $this->dir2] as $dir) {
			$this->assertTrue(mkdir($dir, 0755, TRUE), "resolve list script directory creation failed: {$dir}");
			register_shutdown_function(static function () use ($dir, $ownerPid): void {
				if (getmypid() === $ownerPid) {
					rmdir_recursive($dir);
				}
			});
		}
	}

	protected function tearDown(): void
	{
		foreach ($this->temps as $f) {
			if (is_link($f) || is_file($f)) {
				unlink($f);
			}
		}
		foreach ([$this->dir1, $this->dir2] as $d) {
			foreach (glob("{$d}/*") ?: [] as $f) {
				if (is_link($f) || is_file($f)) {
					unlink($f);
				} elseif (is_dir($f)) {
					rmdir($f);
				}
			}
			if (is_dir($d)) {
				rmdir($d);
			}
		}
	}

	private function makeFile(string $dir, string $name, int $mode = 0755): string
	{
		$path = "{$dir}/{$name}";
		file_put_contents($path, "#!/bin/sh\n");
		chmod($path, $mode);
		return $path;
	}

	private function dirs(): array
	{
		return [$this->dir1, $this->dir2];
	}

	/**
	 * Given: a regular 0755 file in the primary dir.
	 * When:  pfb_resolve_list_script is called with its basename.
	 * Then:  returns the path inside the primary dir.
	 */
	public function testContainedFileResolvesToPrimaryDir(): void
	{
		$this->makeFile($this->dir1, 'ip_pre_test.sh');
		$result = pfb_resolve_list_script('ip_pre_test.sh', $this->dirs(), 'ip', 'pre');
		$this->assertSame("{$this->dir1}/ip_pre_test.sh", $result);
	}

	/**
	 * Given: a regular file with mode 0644 (no execute bit).
	 * When:  pfb_resolve_list_script is called.
	 * Then:  returns the path — exec bit is NOT a gate.
	 *
	 * Red→green: adding an is_executable($real) check to the resolver would make
	 * this test fail — proving the exec bit is deliberately NOT a gate. With
	 * containment + is_file only, a 0644 file in the dir resolves.
	 */
	public function testNonExecutableFileResolves(): void
	{
		$this->makeFile($this->dir1, 'ip_pre_noexec.sh', 0644);
		$result = pfb_resolve_list_script('ip_pre_noexec.sh', $this->dirs(), 'ip', 'pre');
		$this->assertSame("{$this->dir1}/ip_pre_noexec.sh", $result,
			'A non-executable regular file must resolve — exec bit is not required');
	}

	/**
	 * Given: file exists only in the legacy fallback (second) dir, not the primary.
	 * When:  pfb_resolve_list_script is called.
	 * Then:  resolves via the fallback dir (upgrade compatibility).
	 */
	public function testLegacyFallbackDirIsHonored(): void
	{
		$this->makeFile($this->dir2, 'ip_pre_legacy.sh');
		$result = pfb_resolve_list_script('ip_pre_legacy.sh', $this->dirs(), 'ip', 'pre');
		$this->assertSame("{$this->dir2}/ip_pre_legacy.sh", $result,
			'Legacy fallback dir must be checked when file absent from primary');
	}

	/**
	 * Given: a symlink inside the dir whose TARGET is a file OUTSIDE the dir.
	 * When:  pfb_resolve_list_script is called with the symlink's basename.
	 * Then:  returns FALSE — realpath resolves to outside; dirname check rejects it.
	 */
	public function testSymlinkEscapingDirReturnsFalse(): void
	{
		$outside = tempnam(sys_get_temp_dir(), 'pfb_out_');
		$this->temps[] = $outside;
		file_put_contents($outside, "#!/bin/sh\n");
		chmod($outside, 0755);
		symlink($outside, "{$this->dir1}/ip_pre_escape.sh");

		$result = pfb_resolve_list_script('ip_pre_escape.sh', $this->dirs(), 'ip', 'pre');
		$this->assertFalse($result,
			'Symlink whose target is outside the dir must return FALSE (containment check)');
	}

	/**
	 * Given: a symlink to a DIRECTORY inside the dir.
	 * When:  pfb_resolve_list_script is called.
	 * Then:  returns FALSE — the target dir2 sits outside dir1, so containment rejects it.
	 */
	public function testSymlinkToDirReturnsFalse(): void
	{
		symlink($this->dir2, "{$this->dir1}/ip_pre_todir.sh");
		$result = pfb_resolve_list_script('ip_pre_todir.sh', $this->dirs(), 'ip', 'pre');
		$this->assertFalse($result, 'Symlink to a directory outside the dir must return FALSE (containment rejects)');
	}

	/**
	 * Given: a DIRECTORY named like a picker script, directly inside the dir (glob lists it).
	 * When:  pfb_resolve_list_script is called.
	 * Then:  returns FALSE — only a regular file is a script (is_file rejects).
	 */
	public function testDirectoryNamedLikeAScriptReturnsFalse(): void
	{
		$this->assertTrue(mkdir("{$this->dir1}/ip_pre_dir.sh"));
		$this->assertFalse(pfb_resolve_list_script('ip_pre_dir.sh', $this->dirs(), 'ip', 'pre'),
			'A directory is not a script, even when the picker glob lists its name');
	}

	/**
	 * Given: a picker script in each dir.
	 * When:  pfb_resolve_list_script is called with a name that carries a path
	 *        (traversal to the other dir, a sub-path, or "./").
	 * Then:  FALSE — only a bare listed name resolves; a path is never reduced to one.
	 */
	public function testANameCarryingAPathNeverResolves(): void
	{
		$this->makeFile($this->dir1, 'ip_pre_test.sh');
		$this->makeFile($this->dir2, 'ip_pre_other.sh');
		foreach (['../' . basename($this->dir2) . '/ip_pre_other.sh', 'subdir/ip_pre_test.sh', './ip_pre_test.sh'] as $name) {
			$this->assertFalse(pfb_resolve_list_script($name, $this->dirs(), 'ip', 'pre'),
				"{$name} carries a path, so it must not resolve to a listed script");
		}
	}

	/**
	 * Given: an empty name string.
	 * When:  pfb_resolve_list_script is called.
	 * Then:  returns FALSE (no listed script has an empty name).
	 */
	public function testEmptyNameReturnsFalse(): void
	{
		$this->assertFalse(pfb_resolve_list_script('', $this->dirs(), 'ip', 'pre'));
		$this->assertFalse(pfb_resolve_list_script('/', $this->dirs(), 'ip', 'pre'),
			'"/" is not a listed script name');
	}

	/**
	 * @return array<string, array{string, string, string, bool}> file name, type, slot, resolves
	 */
	public static function typeAndSlotProvider(): array
	{
		return [
			'ip pre .sh in its own slot'       => ['ip_pre_t.sh', 'ip', 'pre', TRUE],
			'ip pre .py in its own slot'       => ['ip_pre_t.py', 'ip', 'pre', TRUE],
			'ip pre with an empty name stem'   => ['ip_pre_.sh', 'ip', 'pre', TRUE],
			'ip post in its own slot'          => ['ip_post_t.sh', 'ip', 'post', TRUE],
			'dnsbl pre in its own slot'        => ['dnsbl_pre_t.sh', 'dnsbl', 'pre', TRUE],
			'dnsbl post .py in its own slot'   => ['dnsbl_post_t.py', 'dnsbl', 'post', TRUE],
			'ip post in the pre slot'          => ['ip_post_t.sh', 'ip', 'pre', FALSE],
			'ip pre in the post slot'          => ['ip_pre_t.sh', 'ip', 'post', FALSE],
			'dnsbl pre for an ip group'        => ['dnsbl_pre_t.sh', 'ip', 'pre', FALSE],
			'ip pre for a dnsbl group'         => ['ip_pre_t.sh', 'dnsbl', 'pre', FALSE],
			'dnsbl post in the dnsbl pre slot' => ['dnsbl_post_t.sh', 'dnsbl', 'pre', FALSE],
			'ip pre with a .txt extension'     => ['ip_pre_t.txt', 'ip', 'pre', FALSE],
			'ip pre with a .sh.bak extension'  => ['ip_pre_t.sh.bak', 'ip', 'pre', FALSE],
			'upper-case type prefix'           => ['IP_pre_t.sh', 'ip', 'pre', FALSE],
		];
	}

	/**
	 * Given: one file in the legacy fallback dir.
	 * When:  pfb_resolve_list_script is asked for it as a given group type and slot.
	 * Then:  it resolves only when the picker lists it for that type and slot.
	 */
	#[DataProvider('typeAndSlotProvider')]
	public function testScriptResolvesOnlyForTheTypeAndSlotThePickerListsItFor(
		string $file, string $prefix, string $when, bool $resolves
	): void {
		$this->makeFile($this->dir2, $file);
		$result = pfb_resolve_list_script($file, $this->dirs(), $prefix, $when);
		if ($resolves) {
			$this->assertSame("{$this->dir2}/{$file}", $result, "{$file} must resolve as a {$prefix}/{$when} script");
		} else {
			$this->assertFalse($result, "{$file} is not offered as a {$prefix}/{$when} script, so it must not resolve");
		}
	}

	/**
	 * @return array<string, array{string}>
	 */
	public static function packageFileProvider(): array
	{
		return [
			'python wrapper'       => ['pfb_python.sh'],
			'main package script'  => ['pfblockerng.sh'],
			'list-script helper'   => ['aws_region_prefixes.sh'],
			'unbound module'       => ['pfb_unbound.py'],
		];
	}

	/**
	 * Given: a package file (not a list script) in the package root and in list_scripts/.
	 * When:  it is named as an ip or dnsbl pre- or post-script.
	 * Then:  it never resolves: the picker never offers it.
	 */
	#[DataProvider('packageFileProvider')]
	public function testPackageFilesNeverResolveAsAListScript(string $file): void
	{
		$this->makeFile($this->dir1, $file);
		$this->makeFile($this->dir2, $file);
		foreach ([['ip', 'pre'], ['ip', 'post'], ['dnsbl', 'pre'], ['dnsbl', 'post']] as [$prefix, $when]) {
			$this->assertFalse(pfb_resolve_list_script($file, $this->dirs(), $prefix, $when),
				"{$file} must not resolve as a {$prefix}/{$when} list script");
		}
	}

	/**
	 * Given: the list scripts the package ships in list_scripts/.
	 * When:  each is resolved for every group type and slot.
	 * Then:  each resolves only for the type and slot its name carries.
	 */
	public function testShippedScriptsResolveOnlyForTheirOwnTypeAndSlot(): void
	{
		$dir     = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/list_scripts';
		$shipped = glob("{$dir}/*_*_*.{sh,py}", GLOB_BRACE) ?: [];
		$this->assertNotEmpty(glob("{$dir}/ip_pre_*.sh") ?: [], 'the package ships ip_pre_*.sh scripts');
		foreach ($shipped as $path) {
			$file = basename($path);
			foreach ([['ip', 'pre'], ['ip', 'post'], ['dnsbl', 'pre'], ['dnsbl', 'post']] as [$prefix, $when]) {
				$own = str_starts_with($file, "{$prefix}_{$when}_");
				$this->assertSame($own ? $path : FALSE, pfb_resolve_list_script($file, [$dir], $prefix, $when),
					"{$file} as a {$prefix}/{$when} script");
			}
		}
	}

	/**
	 * Given: picker-shaped and other files spread over both dirs.
	 * When:  pfb_list_scripts() lists the ip pre-scripts.
	 * Then:  it lists exactly the {ip}_{pre}_*.{sh,py} names of both dirs, keyed and valued by name.
	 */
	public function testPickerListingIsTheTypeAndSlotNamesOfBothDirs(): void
	{
		foreach (['ip_pre_a.sh', 'ip_pre_b.py', 'ip_post_c.sh', 'dnsbl_pre_d.sh', 'ip_pre_e.txt', 'pfb_python.sh'] as $file) {
			$this->makeFile($this->dir1, $file);
		}
		$this->makeFile($this->dir2, 'ip_pre_.sh');
		$this->makeFile($this->dir2, 'ip_pre_a.sh');
		$listing = pfb_list_scripts('ip', 'pre', $this->dirs());
		ksort($listing);
		$this->assertSame(
			['ip_pre_.sh' => 'ip_pre_.sh', 'ip_pre_a.sh' => 'ip_pre_a.sh', 'ip_pre_b.py' => 'ip_pre_b.py'],
			$listing
		);
	}

	/**
	 * Given: the production folder list.
	 * Then:  list_scripts/ is searched first, then the legacy package root (upgrade fallback).
	 */
	public function testDefaultFoldersAreListScriptsThenThePackageRoot(): void
	{
		$this->assertSame(
			['/usr/local/pkg/pfblockerng/list_scripts', '/usr/local/pkg/pfblockerng'],
			PFB_LIST_SCRIPT_DIRS
		);
	}

	/**
	 * Given: a caller that does not say which group type and slot it resolves for.
	 * Then:  the call fails loudly instead of quietly resolving nothing.
	 */
	public function testTypeAndSlotAreRequired(): void
	{
		$this->makeFile($this->dir1, 'ip_pre_test.sh');
		$this->expectException(ArgumentCountError::class);
		pfb_resolve_list_script('ip_pre_test.sh', $this->dirs());
	}
}
