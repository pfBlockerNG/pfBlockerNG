<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;

/**
 * The temporary DNSBL unlock store sits in /tmp, and the Alerts page reads it on every load. Only a regular file at its
 * path is read: a FIFO, a link or anything else there reads as an empty store, and never blocks the page (a FIFO with no
 * writer would hold a plain open forever). An unlock with such a path still finishes, and leaves a regular store holding
 * its row.
 *
 * The FIFO cases run pfb_unlock() in a child process under a hard deadline (support/DnsblUnlockStoreWorker.php).
 */
#[CoversFunction('pfb_unlock')]
final class DnsblUnlockStorePathTest extends TestCase
{
	private const DEADLINE = 20.0;

	private string $tmp;

	private string $store;

	/** @var array<string, mixed> */
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/support/ProcessRunner.php';
	}

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_dnsbl_unlock_path_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		$this->store = "{$this->tmp}/dnsbl_unlock";
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$GLOBALS['pfb']['dnsbl_unlock'] = $this->store;
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/pfblockerng.errlog";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->tmp);
	}

	/** @return array<string, string> the store the worker read last */
	private function worker(string ...$args): array
	{
		try {
			$run = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/DnsblUnlockStoreWorker.php', $this->store, ...$args], self::DEADLINE);
		} catch (RuntimeException $e) {
			$this->fail('pfb_unlock() did not finish with a FIFO at the store path: ' . $e->getMessage());
		}
		$this->assertSame(0, $run['exit'], "worker failed: {$run['stderr']}");
		return json_decode(trim($run['stdout']), TRUE, 4, JSON_THROW_ON_ERROR);
	}

	#[RequiresPhpExtension('posix')]
	public function testFifoAtTheStorePathReadsAsAnEmptyStore(): void
	{
		$this->assertTrue(posix_mkfifo($this->store, 0600));

		$this->assertSame([], $this->worker('read'));
	}

	#[RequiresPhpExtension('posix')]
	public function testUnlockWithAFifoAtTheStorePathWritesARegularStore(): void
	{
		$this->assertTrue(posix_mkfifo($this->store, 0600));

		$this->assertSame(['ads.example' => 'python'], $this->worker('unlock', 'ads.example', 'python'));
		$this->assertTrue(is_file($this->store) && !is_link($this->store), 'the unlock left a regular store');
	}

	public function testLinkAtTheStorePathReadsAsAnEmptyStore(): void
	{
		$target = "{$this->tmp}/elsewhere";
		file_put_contents($target, "ads.example,python\n");
		symlink($target, $this->store);

		$this->assertSame([], pfb_unlock('read', 'dnsbl', '', '', ''));
		$this->assertSame("ads.example,python\n", file_get_contents($target), 'the link target is left alone');
	}

	public function testDirectoryAtTheStorePathReadsAsAnEmptyStore(): void
	{
		mkdir($this->store);

		$this->assertSame([], pfb_unlock('read', 'dnsbl', '', '', ''));
	}

	public function testRegularStoreStillReads(): void
	{
		file_put_contents($this->store, "ads.example,python\n");

		$this->assertSame(['ads.example' => 'python'], pfb_unlock('read', 'dnsbl', '', '', ''));
	}
}
