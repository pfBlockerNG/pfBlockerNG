<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4450: the install keeps the driver files 4.0 left in Core's database folder once per box. A file the driver later
 * deletes in its own folder (a cleared receive state, an admin's removed off switch) never comes back from the 4.0 copy, which
 * stays in Core's folder because root writes nothing there. A feed pass 4.0 started before the upgrade holds 4.0's lock in
 * Core's folder, not the driver's, so the first install waits for it to end before it copies the ledgers that pass writes.
 */
#[CoversFunction('pfb_outpost_adopt_once')]
final class OutpostAdoptOnceTest extends TestCase
{
	private string $base = '';

	private string $core = '';

	private string $driver = '';

	private int $me = 0;

	protected function setUp(): void
	{
		$this->base = sys_get_temp_dir() . '/pfbadoptonce' . bin2hex(random_bytes(4));
		$this->core = "{$this->base}/core";
		$this->driver = "{$this->base}/driver";
		$this->assertTrue(mkdir($this->core, 0755, TRUE) && mkdir($this->driver, 0755, TRUE));
		$this->me = posix_geteuid();
		file_put_contents("{$this->core}/pfb_sync_copied.json", '{"from":"4.0"}');
		file_put_contents("{$this->core}/.pfb_cron_disable", '');
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->base);
	}

	/** @return list<string> the entries of $dir */
	private static function names(string $dir): array
	{
		$names = array_values(array_diff(scandir($dir), ['.', '..']));
		sort($names);
		return $names;
	}

	public function testAFileTheDriverDeletedAfterTheFirstInstallIsNotCopiedAgain(): void
	{
		$never = static fn (): bool => FALSE;
		$this->assertSame(['.pfb_cron_disable', 'pfb_sync_copied.json'], pfb_outpost_adopt_once($this->core, $this->driver, 0.0, $never, $this->me));
		unlink("{$this->driver}/pfb_sync_copied.json");
		unlink("{$this->driver}/.pfb_cron_disable");
		$core = self::names($this->core);

		$this->assertSame([], pfb_outpost_adopt_once($this->core, $this->driver, 0.0, $never, $this->me), 'a later install copies nothing');
		$this->assertFileDoesNotExist("{$this->driver}/pfb_sync_copied.json");
		$this->assertFileDoesNotExist("{$this->driver}/.pfb_cron_disable");
		$this->assertSame($core, self::names($this->core), "Core's folder changed");
	}

	public function testTheFirstInstallWaitsForA40FeedPassBeforeItCopies(): void
	{
		touch("{$this->core}/pfb_feed_pass.lock");
		$seen = [];
		$running = function () use (&$seen): bool {
			$seen[] = is_file("{$this->driver}/pfb_sync_copied.json");
			return count($seen) < 3;
		};

		$this->assertSame(['.pfb_cron_disable', 'pfb_sync_copied.json'], pfb_outpost_adopt_once($this->core, $this->driver, 30.0, $running, $this->me));
		$this->assertSame([FALSE, FALSE, FALSE], $seen, 'asked until the pass ended, and nothing was copied before');
	}

	public function testAPassThatOutlastsTheWaitStillLetsTheInstallCopy(): void
	{
		touch("{$this->core}/pfb_feed_pass.lock");
		$always = static fn (): bool => TRUE;

		$this->assertSame(['.pfb_cron_disable', 'pfb_sync_copied.json'], pfb_outpost_adopt_once($this->core, $this->driver, 0.2, $always, $this->me));
	}

	public function testWithout40sLockNoPassIsWaitedFor(): void
	{
		$asked = 0;
		$running = static function () use (&$asked): bool {
			$asked++;
			return TRUE;
		};

		pfb_outpost_adopt_once($this->core, $this->driver, 30.0, $running, $this->me);
		$this->assertSame(0, $asked);
	}
}
