<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * An alias delta batch reaches pfctl only when its temp file holds the whole batch.
 *
 * Each delta batch is written to a temp file that `pfctl -T add|delete -f` reads. When the temp file cannot be created
 * (tempnam() fails) or the write is short (a full /tmp), pfctl must not run on an empty or partial file, and the
 * ip/<table>/apply entry must stay open, so the tick retry replaces the table from its mirror.
 *
 * The two filesystem calls are injected (tempnam, then the write), the way a full /tmp would fail them. The pfctl mock
 * records each op and the file it was given.
 */
#[CoversFunction('pfb_apply_alias_delta')]
final class AliasDeltaBatchWriteTest extends TestCase
{
	private const TABLE = 'pfB_BatchProbe_v4';

	private string $tmp;
	private string $mock;
	private string $record;

	/** @var array<string, mixed> */
	private array $saved = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_delta_batch_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($this->tmp, 0777, TRUE));
		foreach (['dbdir', 'runlog', 'runlog_active'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['dbdir'] = $this->tmp;
		@mkdir($GLOBALS['pfb']['logdir'], 0777, TRUE);

		// A pfctl that records "<op> <entries of the -f file, comma-joined>" and succeeds.
		$this->record = "{$this->tmp}/pfctl_ops.txt";
		$this->mock = "{$this->tmp}/pfctl_mock.sh";
		file_put_contents($this->mock, <<<SH
#!/bin/sh
action=""
file=""
while [ "\$#" -gt 0 ]; do
    case "\$1" in
        -T) action="\$2"; shift 2 ;;
        -f) file="\$2"; shift 2 ;;
        *)  shift ;;
    esac
done
printf '%s %s\\n' "\$action" "\$(tr '\\n' ',' < "\$file")" >> '{$this->record}'
exit 0
SH
		);
		$this->assertTrue(chmod($this->mock, 0755));
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $k => $prev) {
			if ($prev === FALSE) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		foreach (glob("{$this->tmp}/{,.}*", GLOB_BRACE) ?: [] as $f) {
			if (is_file($f)) {
				unlink($f);
			}
		}
		@rmdir($this->tmp);
	}

	private function applyOpen(): bool
	{
		foreach (pfb_sync_status_list_open($this->tmp, 'ip') as $entry) {
			if ($entry['item'] === self::TABLE && $entry['stage'] === 'apply') {
				return TRUE;
			}
		}
		return FALSE;
	}

	/** @return list<string> */
	private function ops(): array
	{
		return file_exists($this->record) ? (file($this->record, FILE_IGNORE_NEW_LINES) ?: []) : [];
	}

	/**
	 * One delta: adds 192.0.2.3, deletes 192.0.2.2; the batch named by $failing goes through the injected calls.
	 *
	 * @return list<string> the temp paths the injected tempnam handed out
	 */
	private function delta(string $failing, string $how): array
	{
		$mirror = "{$this->tmp}/" . self::TABLE . '.txt';
		file_put_contents($mirror, "192.0.2.1\n192.0.2.3\n");
		$paths = [];
		$batch = "pfb_{$failing}_";
		$tempnam = function (string $dir, string $prefix) use ($batch, $how, &$paths): string|false {
			if ($how === 'tempnam' && str_starts_with($prefix, $batch)) {
				return FALSE;
			}
			// The suffix holds del so a match on the whole name, not the prefix, picks the wrong batch.
			$path = $this->tmp . '/' . $prefix . 'XdelYZ';
			$handle = fopen($path, 'x');
			if ($handle === FALSE) {
				return FALSE;
			}
			fclose($handle);
			$paths[] = $path;
			return $path;
		};
		$write = static function (string $path, string $data) use ($batch, $how): int|false {
			if ($how === 'short' && str_starts_with(basename($path), $batch)) {
				// A full /tmp: only part of the batch lands.
				return file_put_contents($path, substr($data, 0, 3));
			}
			if ($how === 'false' && str_starts_with(basename($path), $batch)) {
				return FALSE;
			}
			return file_put_contents($path, $data);
		};
		pfb_apply_alias_delta(
			$this->mock,
			self::TABLE,
			$mirror,
			['192.0.2.1', '192.0.2.3'],
			['192.0.2.1', '192.0.2.2'],
			'delta',
			512,
			FALSE,
			$tempnam,
			$write
		);
		return $paths;
	}

	/**
	 * An add batch that is not written whole also stops the deletes: the table keeps its old entries until the retry's
	 * replace, instead of losing them without the new ones.
	 *
	 * @return array<string, array{string, string, list<string>}>
	 */
	public static function failedBatchProvider(): array
	{
		return [
			'add batch: tempnam fails'      => ['add', 'tempnam', []],
			'add batch: short write'        => ['add', 'short', []],
			'add batch: write fails'        => ['add', 'false', []],
			'delete batch: tempnam fails'   => ['del', 'tempnam', ['add 192.0.2.3,']],
			'delete batch: short write'     => ['del', 'short', ['add 192.0.2.3,']],
			'delete batch: write fails'     => ['del', 'false', ['add 192.0.2.3,']],
		];
	}

	/** @param list<string> $otherOps */
	#[DataProvider('failedBatchProvider')]
	public function testABatchThatCannotBeWrittenWholeSkipsPfctlAndKeepsTheEntryOpen(string $failing, string $how, array $otherOps): void
	{
		$paths = $this->delta($failing, $how);

		$this->assertSame($otherOps, $this->ops(), 'only a batch written whole may reach pfctl, and no delete after an add that was not');
		$this->assertTrue($this->applyOpen(), 'the table is not equal to its mirror: the apply entry must stay open for the retry');
		foreach ($paths as $path) {
			$this->assertFileDoesNotExist($path, 'every batch temp file is removed');
		}
	}

	/** @return array<string, array{string, string}> */
	public static function droppedBatchLogProvider(): array
	{
		return [
			'short write'    => ['short', 'could not write add batch'],
			'tempnam fails'  => ['tempnam', 'tempnam failed'],
		];
	}

	/** A dropped batch is a failure: it lands in the package log and in the error log, whatever dropped it. */
	#[DataProvider('droppedBatchLogProvider')]
	public function testADroppedBatchIsLoggedAsAnError(string $how, string $message): void
	{
		$sizes = [];
		foreach (['log', 'errlog'] as $k) {
			$sizes[$k] = file_exists($GLOBALS['pfb'][$k]) ? (int) filesize($GLOBALS['pfb'][$k]) : 0;
		}

		$this->delta('add', $how);

		foreach (['log', 'errlog'] as $k) {
			$logged = (string) substr((string) @file_get_contents($GLOBALS['pfb'][$k]), $sizes[$k]);
			$this->assertStringContainsString($message, $logged, "{$k} must name the dropped batch");
			$this->assertStringContainsString(self::TABLE, $logged);
		}
	}

	public function testBatchesWrittenWholeReachPfctlAndOpenNothing(): void
	{
		$paths = $this->delta('none', 'none');

		$this->assertSame(['add 192.0.2.3,', 'delete 192.0.2.2,'], $this->ops());
		$this->assertFalse($this->applyOpen(), 'a clean delta opens no entry');
		$this->assertCount(2, $paths);
		foreach ($paths as $path) {
			$this->assertFileDoesNotExist($path, 'every batch temp file is removed');
		}
	}
}
