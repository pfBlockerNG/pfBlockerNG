<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * pfb_remove_nofollow() does not go into a mount: FreeBSD's rm has -x for that. GNU's has no -x and fails with it.
 *
 * The function is run from its source with a stand-in for /bin/rm, because which options rm has is asked only once a process.
 */
final class RemoveWithoutMountsTest extends TestCase
{
	private string $dir = '';

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_rm_' . bin2hex(random_bytes(6));
		mkdir($this->dir);
	}

	protected function tearDown(): void
	{
		exec('/bin/rm -rf ' . escapeshellarg($this->dir));
	}

	/** @return list<string> the options rm got for each of two paths, the questions about its options left out */
	private function optionsUsed(bool $has_x): array
	{
		$rm = "{$this->dir}/rm";
		$refuse = $has_x ? '' : 'case "$1" in -*x*) exit 1 ;; esac';
		file_put_contents($rm, "#!/bin/sh\n{$refuse}\n[ \$# = 1 ] || echo \"\$*\" >> {$this->dir}/calls\n");
		chmod($rm, 0755);
		$source = pfb_test_page_region('src/usr/local/pkg/pfblockerng/pfblockerng.inc', 'function pfb_remove_nofollow(', "\nfunction ");
		$remove = eval('return static ' . str_replace(['function pfb_remove_nofollow', '/bin/rm'], ['function ', $rm], $source) . ';');
		$remove('/one path');
		$remove('/two');
		return file("{$this->dir}/calls", FILE_IGNORE_NEW_LINES) ?: [];
	}

	public function testRmIsToldToStayOutOfMountsWhereItCan(): void
	{
		$this->assertSame(['-rfx /one path', '-rfx /two'], $this->optionsUsed(TRUE));
	}

	public function testAnRmWithoutThatOptionStillRemoves(): void
	{
		$this->assertSame(['-rf /one path', '-rf /two'], $this->optionsUsed(FALSE));
	}

	/**
	 * The function from its source, with devices from the test: a folder is mounted when its device is not that of the folder it is in.
	 *
	 * @param array{dev: int}|false $of  what lstat() gives for the path
	 * @param array{dev: int}|false $in  what stat() gives for the folder it is in
	 */
	private function removes(array|false $of, array|false $in): bool
	{
		mkdir("{$this->dir}/folder");
		touch("{$this->dir}/folder/file");
		$source = pfb_test_page_region('src/usr/local/pkg/pfblockerng/pfblockerng.inc', 'function pfb_remove_nofollow(', "\nfunction ");
		$source = (string) preg_replace(['/\blstat\(/', '/\bstat\(/', '/function pfb_remove_nofollow\(string \$path\)/'],
			['$of(', '$in(', 'function (string $path) use ($of, $in)'], $source);
		$remove = (static function (Closure $of, Closure $in) use ($source): Closure {
			return eval("return static {$source};");
		})(
			fn (string $path): array|false => $path === "{$this->dir}/folder" ? $of : FALSE,
			fn (string $path): array|false => $path === $this->dir ? $in : FALSE
		);
		$remove("{$this->dir}/folder");
		return !file_exists("{$this->dir}/folder/file");
	}

	public function testWhatIsMountedAtThePathItselfStays(): void
	{
		$this->assertFalse($this->removes(['dev' => 7], ['dev' => 5]));
	}

	public function testAFolderOnTheDeviceOfItsParentIsRemoved(): void
	{
		$this->assertTrue($this->removes(['dev' => 5], ['dev' => 5]));
	}

	public function testAFolderIsRemovedWhenItsDeviceCannotBeRead(): void
	{
		$this->assertTrue($this->removes(FALSE, ['dev' => 5]));
	}

	public function testAFolderIsRemovedWhenTheDeviceOfItsParentCannotBeRead(): void
	{
		$this->assertTrue($this->removes(['dev' => 7], FALSE));
	}

	public function testAFolderIsRemovedWholeAndALinkOnlyAsALink(): void
	{
		mkdir("{$this->dir}/folder/in", 0755, TRUE);
		touch("{$this->dir}/folder/in/file");
		mkdir("{$this->dir}/kept");
		touch("{$this->dir}/kept/file");
		symlink("{$this->dir}/kept", "{$this->dir}/link");

		pfb_remove_nofollow("{$this->dir}/folder");
		pfb_remove_nofollow("{$this->dir}/link");

		$this->assertDirectoryDoesNotExist("{$this->dir}/folder");
		$this->assertFalse(is_link("{$this->dir}/link"));
		$this->assertFileExists("{$this->dir}/kept/file");
	}
}
