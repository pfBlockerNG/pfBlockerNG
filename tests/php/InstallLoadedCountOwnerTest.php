<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4843 — 3.x wrote pfb_py_count as root, and the Python module, which runs as unbound, cannot
 * write a root-owned file: the "loaded entries" of every DNSBL update stayed at the count 3.x left.
 * The installer gives the file to unbound. It leaves the boot archive alone: its restore corrects the owner itself.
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
		array_map('unlink', glob("{$this->dir}/*") ?: []);
		rmdir($this->dir);
	}

	/** Earlier versions kept both files in the Resolver's folder. */
	public function testTheWebServersFormerFilesAreRemoved(): void
	{
		file_put_contents("{$this->dir}/pfb_dnsbl_lighty.conf", 'old');
		file_put_contents("{$this->dir}/dnsbl_cert.pem", 'old');

		$output = $this->runCleanup(0);

		$this->assertStringContainsString("removed pfb_dnsbl_lighty.conf
", $output);
		$this->assertStringContainsString("removed dnsbl_cert.pem
", $output);
	}

	/**
	 * Run the installer's real cleanup block in its own process, its fixed path rebased to the test folder, and return
	 * what its doubles printed: one line per ownership change and per file removed from the test folder. Only root may
	 * change an owner, so the owner is a double too (the namespace resolves the calls to the doubles). A call to chown()
	 * is refused: it would follow a link that the unbound user can plant in its own folder.
	 */
	private function runCleanup(int $owner): string
	{
		$source = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$start = strpos($source, '// Remove cache databases');
		$this->assertIsInt($start);
		$end = strpos($source, 'update_status(', $start);
		$this->assertIsInt($end);
		$block = str_replace('/var/unbound/', "{$this->dir}/", substr($source, $start, $end - $start));
		$script = '<?php namespace PfbInstallBlock;'
			. ' function unlink_if_exists($file) { if (dirname($file) === ' . var_export($this->dir, TRUE) . ' && \file_exists($file)) {'
			. ' \unlink($file); echo "removed ", basename($file), "\n"; } }'
			. ' function rmdir_recursive($path) {}'
			. ' function fileowner($file) { return \file_exists($file) ? ' . $owner . ' : \fileowner($file); }'
			. ' function chown($file, $owner) { throw new \Exception("chown() follows links"); }'
			. ' function lchown($file, $owner) { echo basename($file), " -> ", $owner, "\n"; return TRUE; }'
			. ' $pfb = ' . var_export(['asn_cache' => '', 'ip_cache' => '', 'dnsbl_cache' => '', 'dbdir' => '',
				'dnsblarchive' => "{$this->dir}/pfb_dnsbl_cache.tar"], TRUE) . '; '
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
		$this->assertSame("pfb_py_count -> unbound\n", $this->runCleanup(0));
		$this->assertSame("26813\n", file_get_contents("{$this->dir}/pfb_py_count"));
	}

	/** With /var on a RAM disk the archive is the only copy that survives a power loss. */
	public function testTheBootArchiveIsKept(): void
	{
		file_put_contents("{$this->dir}/pfb_py_count", "26813\n");
		touch("{$this->dir}/pfb_dnsbl_cache.tar.zst");
		touch("{$this->dir}/pfb_dnsbl_cache.tar.bz2");
		$this->assertSame("pfb_py_count -> unbound\n", $this->runCleanup(0));
	}

	public function testACountThatUnboundOwnsIsLeftAlone(): void
	{
		file_put_contents("{$this->dir}/pfb_py_count", "994182\n");
		$this->assertSame('', $this->runCleanup(59));
	}

	public function testAMissingCountIsLeftAlone(): void
	{
		$this->assertSame('', $this->runCleanup(0));
		$this->assertFileDoesNotExist("{$this->dir}/pfb_py_count");
	}
}
