<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Scenario: an admin saves while a scheduled change check marks a feed update pending.
 *
 * Given nothing pending and a limited scheduled pass on its way
 * When the admin's save lands right after ANY filesystem step of the change check's own mark,
 *      before its write as well as after it
 * Then the limited pass (which reuses the staged rows the save sits in) leaves the save pending:
 *      the save's version stays in the GUI marker and is not recorded as applied, and the GUI
 *      marker never holds the change check's version.
 *
 * The scheduler and the GUI write separate markers, so no interleaving of the two writers can put
 * the change check's version in place of the admin's.
 */
final class ScheduledMarkGuiSaveRaceTest extends TestCase
{
	private string $dir = '';
	private string $marker = '';
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_sched_mark_race_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0755, TRUE);
		$this->marker = "{$this->dir}/pfb_pending_changes";
		stream_wrapper_register('pfbschedrace', ScheduledMarkRaceStream::class);
	}

	protected function tearDown(): void
	{
		stream_wrapper_unregister('pfbschedrace');
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	public function testAGuiSaveLandingAtAnyStepOfTheScheduledMarkStaysPending(): void
	{
		for ($step = 1; ; $step++) {
			array_map('unlink', glob("{$this->dir}/*") ?: []);
			$GLOBALS['pfb']['pending_marker'] = $this->marker;
			$GLOBALS['pfb']['scheduled_runtime_cron'] = FALSE;
				// A change applied by an earlier full pass: nothing pending.
			pfb_mark_pending_changes();
			pfb_settle_pending_changes(pfb_pending_changes_token());
			$this->assertFalse(pfb_pending_changes(), 'precondition: nothing pending');

			// The scheduled change check marks its update while the admin saves.
			$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
			$GLOBALS['pfb']['pending_marker'] = 'pfbschedrace://' . $this->marker;
			ScheduledMarkRaceStream::arm($step, $this->marker);
			pfb_mark_scheduled_pending_changes();
			$fired = ScheduledMarkRaceStream::disarm();
			$scheduled = (string) @file_get_contents("{$this->marker}.scheduled");
			$GLOBALS['pfb']['pending_marker'] = $this->marker;
			if (!$fired) {
				break;
			}
			// The limited pass reads what is pending at its start and settles at its tail.
			pfb_settle_pending_changes(pfb_pending_changes_token(), pfb_scheduled_changes_token());

			$this->assertNotSame('', $scheduled, "the change check marked its own update (step {$step})");
			$this->assertSame('admin-save', (string) @file_get_contents($this->marker),
				"a save landing after step {$step} of the scheduled mark must keep its version in the GUI marker");
			$this->assertNotSame('admin-save', (string) @file_get_contents("{$this->marker}.applied"),
				"a save landing after step {$step} of the scheduled mark must not be recorded as applied by a limited pass");
			$this->assertTrue(pfb_pending_changes(), "a save landing after step {$step} must stay pending");
		}
		$this->assertGreaterThan(1, $step, 'before-state check: the scheduled mark took at least one filesystem step');
	}
}

/** Passes pfbschedrace://<path> through to <path>; when armed, an admin save writes the GUI marker right after the Nth step (open, write, close, unlink). */
final class ScheduledMarkRaceStream
{
	/** @var resource|null */
	public $context;
	/** @var resource|null */
	private $fp;
	private static int $fireAt = 0;
	private static int $steps = 0;
	private static bool $fired = FALSE;
	private static string $marker = '';

	public static function arm(int $step, string $marker): void
	{
		[self::$fireAt, self::$steps, self::$fired, self::$marker] = [$step, 0, FALSE, $marker];
	}

	public static function disarm(): bool
	{
		self::$fireAt = 0;
		return self::$fired;
	}

	private static function step(): void
	{
		if (self::$fireAt > 0 && ++self::$steps === self::$fireAt) {
			self::$fired = TRUE;
			file_put_contents(self::$marker, 'admin-save');
		}
	}

	private static function real(string $url): string
	{
		return substr($url, strlen('pfbschedrace://'));
	}

	public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
	{
		$this->fp = @fopen(self::real($path), $mode) ?: NULL;
		self::step();
		return $this->fp !== NULL;
	}

	public function stream_read(int $count): string|false
	{
		return fread($this->fp, $count);
	}

	public function stream_write(string $data): int
	{
		$written = (int) fwrite($this->fp, $data);
		self::step();
		return $written;
	}

	public function stream_eof(): bool
	{
		return feof($this->fp);
	}

	public function stream_stat(): array|false
	{
		return fstat($this->fp);
	}

	public function stream_lock(int $operation): bool
	{
		return flock($this->fp, $operation);
	}

	public function stream_close(): void
	{
		fclose($this->fp);
		self::step();
	}

	public function url_stat(string $path, int $flags): array|false
	{
		$stat = @stat(self::real($path));
		return $stat === FALSE ? FALSE : $stat;
	}

	public function unlink(string $path): bool
	{
		self::step();
		return @unlink(self::real($path));
	}
}
