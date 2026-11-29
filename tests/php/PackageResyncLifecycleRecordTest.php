<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * #3977: the package resync never blocks `pkg` for minutes. Its retry is short, enough for a Core that is still starting; a
 * Core whose own Update runs longer answers `conflict` past it. Then the install lifecycle (`lifecycle: install` and the
 * package operation) is recorded in the database folder, written through a temporary file and a rename, so the tick's next
 * pending `apply` Update carries it and the hooks still fire once with PFB_POST_INSTALL=1. The change itself is marked pending
 * before Core is asked: an admitted Update that dies before its apply leaves it for the next one.
 */
#[CoversFunction('pfb_resync_update_start')]
final class PackageResyncLifecycleRecordTest extends TestCase
{
	private const OK = ['status' => 200, 'body' => [], 'error' => NULL];
	private const CONFLICT = ['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'an Update is running']], 'error' => NULL];
	private const DOWN = ['status' => 0, 'body' => NULL, 'error' => 'the Core API is not running'];

	private string $dir;
	private mixed $originalPfb;

	protected function setUp(): void
	{
		$this->originalPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_resync_record_' . bin2hex(random_bytes(6));
		mkdir($this->dir);
		$GLOBALS['pfb']['dbdir'] = $this->dir;
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pfb_pending_changes";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->originalPfb;
		rmdir_recursive($this->dir);
	}

	private function record(): string
	{
		return "{$this->dir}/pfb_resync_lifecycle.json";
	}

	/** @return callable(string, array): array{status: int, body: ?array, error: ?string} answering $answer every time */
	private static function core(array $answer, ?callable $seen = NULL): callable
	{
		return static function (string $method, array $params) use ($answer, $seen): array {
			if ($seen !== NULL) {
				$seen($params);
			}
			return $answer;
		};
	}

	/** @return array<string, mixed> the record's lifecycle fields, without the pending change it names */
	private function lifecycle(): array
	{
		return array_intersect_key((array) json_decode((string) file_get_contents($this->record()), TRUE), ['lifecycle' => TRUE, 'pkgOp' => TRUE]);
	}

	/** @return list<string> the names in the database folder, sorted */
	private function files(): array
	{
		$names = array_values(array_diff((array) scandir($this->dir), ['.', '..']));
		sort($names);
		return $names;
	}

	public function testTheChangeIsMarkedPendingBeforeCoreIsAsked(): void
	{
		$marked = [];
		$call = self::core(self::OK, function () use (&$marked): void {
			$marked[] = is_file($GLOBALS['pfb']['pending_marker']);
		});
		$this->assertNull(pfb_resync_update_start($call, static function (): void {}, 'install', 'upgrade'));
		$this->assertSame([TRUE], $marked, 'the pending mark exists when Core is asked for the Update');
	}

	public function testAnInstallThatCoreKeepsRefusingWithConflictLeavesItsLifecycleForTheNextApply(): void
	{
		$error = pfb_resync_update_start(self::core(self::CONFLICT), static function (): void {}, 'install', 'upgrade');
		$this->assertStringContainsString('an Update is running', (string) $error);
		$this->assertFileExists($this->record());
		$this->assertSame(['lifecycle' => 'install', 'pkgOp' => 'upgrade'], $this->lifecycle());
		$this->assertSame(['pfb_pending_changes', 'pfb_resync_lifecycle.json'], $this->files(), 'no temporary file is left beside the record');
	}

	public function testAnInstallWithNoPackageOperationRecordsTheLifecycleAlone(): void
	{
		pfb_resync_update_start(self::core(self::DOWN), static function (): void {}, 'install', '');
		$this->assertSame(['lifecycle' => 'install'], $this->lifecycle());
	}

	public function testAResyncOutsideAnInstallRecordsNoLifecycle(): void
	{
		pfb_resync_update_start(self::core(self::CONFLICT), static function (): void {}, NULL, '');
		$this->assertFileDoesNotExist($this->record());
	}

	public function testAnAdmittedInstallLeavesNoRecordAndDropsAnEarlierOne(): void
	{
		file_put_contents($this->record(), '{"lifecycle":"install","pkgOp":"install"}');
		$this->assertNull(pfb_resync_update_start(self::core(self::OK), static function (): void {}, 'install', 'upgrade'));
		$this->assertFileDoesNotExist($this->record(), 'the admitted Update carries the lifecycle: the hooks fire once');
	}

	/** #3977: the record names the pending change it waits for, by the pending-changes token current when it was written. */
	public function testTheRecordCarriesThePendingTokenItWasWrittenWith(): void
	{
		pfb_resync_update_start(self::core(self::CONFLICT), static function (): void {}, 'install', 'upgrade');
		$this->assertSame(pfb_pending_changes_token(), json_decode((string) file_get_contents($this->record()), TRUE)['token'] ?? NULL);
	}

	/** #3977: an admitted resync removes the earlier record only: one another resync wrote while it asked Core stays. */
	public function testAnAdmittedResyncKeepsARecordWrittenWhileItAskedCore(): void
	{
		file_put_contents($this->record(), '{"lifecycle":"install","pkgOp":"install"}');
		$newer = '{"lifecycle":"install","pkgOp":"reinstall"}';
		$call = self::core(self::OK, function () use ($newer): void {
			file_put_contents($this->record(), $newer);
		});

		$this->assertNull(pfb_resync_update_start($call, static function (): void {}, 'install', 'upgrade'));

		$this->assertFileExists($this->record());
		$this->assertSame($newer, file_get_contents($this->record()));
		$this->assertSame(['pfb_pending_changes', 'pfb_resync_lifecycle.json'], $this->files(), 'no claimed copy is left beside the record');
	}
}
