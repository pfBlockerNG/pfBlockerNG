<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4599: the install lifecycle a package resync could not hand Core (#3977, pfb_resync_lifecycle.json) reaches Core
 * through the settings adapter's read, as `platform.lifecycle` beside `pendingApply`, which the record makes TRUE: Core's
 * scheduler starts the apply that carries it, as the PHP tick did before. A record Core would refuse is dropped and never
 * reported (it would keep every apply from carrying a lifecycle), and without a record the reply is as before.
 */
#[CoversFunction('pfb_core_settings_backend')]
final class CoreSettingsLifecycleRecordTest extends TestCase
{
	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	/** The read's platform member without the settings of the apply (CoreApplySettingsTest). */
	private static function pending(array $reply): array
	{
		return array_diff_key($reply['platform'] ?? ['no platform member'], ['applySettings' => TRUE]);
	}

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_core_lifecycle_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pending";
		$GLOBALS['pfb']['dbdir'] = $this->dir;
		$GLOBALS['pfb']['outpostdir'] = $this->dir;
		$GLOBALS['pfb']['core_revision_key'] = "{$this->dir}/core_revision.key";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog'] = '';
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		rmdir_recursive($this->dir);
	}

	/** @return array<string, mixed> the adapter's read reply */
	private function read(): array
	{
		return pfb_core_settings_backend(['version' => 1, 'op' => 'read'], "{$this->dir}/node_exporter", static fn(): array => []);
	}

	public function testARecordedLifecycleIsReportedAndCountsAsPending(): void
	{
		pfb_resync_lifecycle_record(['lifecycle' => 'install', 'pkgOp' => 'upgrade']);

		$reply = $this->read();

		$this->assertSame(['pendingToken' => NULL, 'pendingApply' => TRUE, 'lifecycle' => ['lifecycle' => 'install', 'pkgOp' => 'upgrade']],
			self::pending($reply), 'the record is reported, and it waits for an apply');
		$this->assertFileExists(pfb_resync_lifecycle_file(), 'a read leaves the record: only the apply that carries it drops it');
	}

	public function testARecordCoreWouldRefuseIsDroppedAndNotReported(): void
	{
		file_put_contents(pfb_resync_lifecycle_file(), '{"lifecycle":"remove"}');

		$reply = $this->read();

		$this->assertSame(['pendingToken' => NULL, 'pendingApply' => FALSE], self::pending($reply));
		$this->assertFileDoesNotExist(pfb_resync_lifecycle_file(), 'an unreadable record is discarded');
	}

	public function testWithoutARecordTheReplyIsAsBefore(): void
	{
		$this->assertSame(['pendingToken' => NULL, 'pendingApply' => FALSE], self::pending($this->read()));
	}
}
