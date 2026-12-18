<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4843 — 3.x wrote pfb_py_count as root, and the Python module, which runs as unbound, cannot
 * write a root-owned file: the "loaded entries" of every DNSBL update stayed at the count 3.x left.
 * The installer gives the file to unbound.
 */
final class InstallLoadedCountOwnerTest extends TestCase
{
	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb-count-owner-' . bin2hex(random_bytes(8));
		mkdir($this->dir, 0700);
	}

	protected function tearDown(): void
	{
		@unlink("{$this->dir}/pfb_py_count");
		rmdir($this->dir);
	}

	/**
	 * Run the installer's real cleanup block in its own process, its fixed path rebased to the test folder, and return
	 * what it printed: one line per ownership change. Only root may change an owner, so a double of lchown() (the
	 * namespace resolves the call to it) records the call. A call to chown() is refused: it would follow a link that
	 * the unbound user can plant in its own folder.
	 */
	private function runCleanup(): string
	{
		$source = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$start = strpos($source, '// Remove cache databases');
		$this->assertIsInt($start);
		$end = strpos($source, 'update_status(', $start);
		$this->assertIsInt($end);
		$block = str_replace('/var/unbound/', "{$this->dir}/", substr($source, $start, $end - $start));
		$script = '<?php namespace PfbInstallBlock;'
			. ' function unlink_if_exists($file) {} function rmdir_recursive($path) {}'
			. ' function chown($file, $owner) { throw new \Exception("chown() follows links"); }'
			. ' function lchown($file, $owner) { echo basename($file), " -> ", $owner, "\n"; return TRUE; }'
			. ' $pfb = ' . var_export(['asn_cache' => '', 'ip_cache' => '', 'dnsbl_cache' => '', 'dbdir' => ''], TRUE) . '; '
			. $block;
		$process = proc_open([PHP_BINARY, '-d', 'display_errors=stderr'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
		$this->assertIsResource($process);
		fwrite($pipes[0], $script);
		fclose($pipes[0]);
		$output = (string) stream_get_contents($pipes[1]);
		$error = (string) stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		$this->assertSame(0, proc_close($process), $output . $error);
		$this->assertSame('', $error);
		return $output;
	}

	public function testTheCountLeftBy3xIsGivenToUnboundWithItsValueKept(): void
	{
		file_put_contents("{$this->dir}/pfb_py_count", "26813\n");
		$this->assertSame("pfb_py_count -> unbound\n", $this->runCleanup());
		$this->assertSame("26813\n", file_get_contents("{$this->dir}/pfb_py_count"));
	}

	public function testAMissingCountIsLeftAlone(): void
	{
		$this->assertSame('', $this->runCleanup());
		$this->assertFileDoesNotExist("{$this->dir}/pfb_py_count");
	}
}
