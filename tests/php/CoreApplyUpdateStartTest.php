<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * #3977 (owner, 2026-11-27): a page save that changes what the Outpost applies at once (the switches of pfBlockerNG and pfB-DNS) asks Core for an `apply` Update instead of running a PHP pass. An Update already running answers
 * `conflict`: the change is then marked pending, which the next Update applies, and the person is told so. A Core that does
 * not answer is said too, and the change stays pending as well.
 */
#[CoversFunction('pfb_apply_update_start')]
final class CoreApplyUpdateStartTest extends TestCase
{
	private string $marker;

	protected function setUp(): void
	{
		$this->marker = (string) tempnam(sys_get_temp_dir(), 'pfb_pending_');
		@unlink($this->marker);
		$GLOBALS['pfb']['pending_marker'] = $this->marker;
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb']['pending_marker']);
		@unlink($this->marker);
	}

	/** @return array{0: callable, 1: ArrayObject<int, array{string, array}>} */
	private static function core(array $answer): array
	{
		$calls = new ArrayObject();
		return [function (string $method, array $params) use ($answer, $calls): array {
			$calls[] = [$method, $params];
			return $answer;
		}, $calls];
	}

	public function testItStartsAnApplyUpdate(): void
	{
		[$call, $calls] = self::core(['status' => 200, 'body' => [], 'error' => NULL]);
		$this->assertNull(pfb_apply_update_start($call));
		$this->assertSame('StartUpdate', $calls[0][0]);
		$this->assertSame('apply', $calls[0][1]['trigger']);
		$this->assertArrayNotHasKey('scope', $calls[0][1]);
	}

	/**
	 * Scenario: Core admits the apply Update, but its apply never runs (it fails before the Outpost apply, or defers).
	 *   Given no pending mark,
	 *   When the page asks Core for the `apply` Update and Core admits it,
	 *   Then the change is already marked pending: only the apply that takes the mark's token settles it, so an Update that
	 *   never reaches the apply leaves the save for the next one instead of losing it.
	 */
	public function testAnAdmittedUpdateLeavesTheChangePendingUntilItsApplySettlesIt(): void
	{
		$this->assertFileDoesNotExist($this->marker, 'before-state: nothing is pending');
		[$call] = self::core(['status' => 200, 'body' => [], 'error' => NULL]);
		$this->assertNull(pfb_apply_update_start($call));
		$this->assertFileExists($this->marker, 'an admitted Update whose apply never runs must leave the save pending');
	}

	/** The mark is taken before the call, so the Update's settings read (after its admission) carries its token. */
	public function testTheChangeIsMarkedBeforeCoreIsAsked(): void
	{
		$seen = NULL;
		$call = function () use (&$seen): array {
			$seen = file_exists($this->marker);
			return ['status' => 200, 'body' => [], 'error' => NULL];
		};
		pfb_apply_update_start($call);
		$this->assertTrue($seen, 'the mark exists when Core is asked');
	}

	public function testAConflictMarksTheChangePendingAndSaysSo(): void
	{
		[$call] = self::core(['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'an Update is running', 'reasonCode' => 'update_running']], 'error' => NULL]);
		$this->assertStringContainsString('the next one applies the change', (string) pfb_apply_update_start($call));
		$this->assertFileExists($this->marker);
	}

	/** Issue #6328: Core also refuses an Update while it finishes long work of its own: no Update runs, so no page may say so. */
	public function testARefusalForCoresOwnWorkIsNotReportedAsARunningUpdate(): void
	{
		[$call] = self::core(['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'Core is still finishing a change of its own']], 'error' => NULL]);
		$this->assertSame('The change is saved, but the Update that applies it did not start: conflict: Core is still finishing a change of its own. The next Update applies it.',
			pfb_apply_update_start($call));
	}

	public function testACoreThatDoesNotAnswerMarksTheChangePendingAndSaysWhy(): void
	{
		[$call] = self::core(['status' => 0, 'body' => NULL, 'error' => 'the Core API is not running']);
		$this->assertStringContainsString('the Core API is not running', (string) pfb_apply_update_start($call));
		$this->assertFileExists($this->marker);
	}
}
