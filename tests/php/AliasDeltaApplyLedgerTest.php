<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The sync-status ledger after an alias delta: a delta batch that fails leaves the table short of its mirror, so the
 * ip/<table>/apply entry it opens must stay open (and the tick retry replace the table from the mirror) until a full-state
 * replace succeeds. A later batch of the same delta that succeeds must not close it.
 *
 * Scenarios:
 *   - a failed add batch followed by a clean delete batch leaves the entry open;
 *   - a failed delete batch followed by nothing else leaves it open;
 *   - a clean delta never closes an entry an earlier pass opened;
 *   - a clean replace closes it.
 */
#[CoversFunction('pfb_apply_alias_delta')]
#[CoversFunction('pfb_pfctl_table_op')]
final class AliasDeltaApplyLedgerTest extends TestCase
{
	private const TABLE = 'pfB_LedgerProbe_v4';

	private string $tmp;
	private string $mock;

	/** @var array<string, mixed> */
	private array $saved = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_delta_ledger_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($this->tmp, 0777, TRUE));
		foreach (['dbdir', 'runlog', 'runlog_active'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['dbdir'] = $this->tmp;
		@mkdir($GLOBALS['pfb']['logdir'], 0777, TRUE);

		// A pfctl that fails the op named by its first argument and succeeds every other op.
		$this->mock = "{$this->tmp}/pfctl_mock.sh";
		file_put_contents($this->mock, <<<'SH'
#!/bin/sh
FAIL="$1"
shift
action=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -T) action="$2"; shift 2 ;;
        *)  shift ;;
    esac
done
if [ "$action" = "$FAIL" ]; then
    echo "pfctl: Cannot allocate memory." >&2
    exit 1
fi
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

	private function delta(string $failOp, array $desired, array $last, string $mode = 'delta'): void
	{
		$mirror = "{$this->tmp}/" . self::TABLE . '.txt';
		file_put_contents($mirror, implode("\n", $desired) . "\n");
		pfb_apply_alias_delta("{$this->mock} {$failOp}", self::TABLE, $mirror, $desired, $last, $mode, 512);
	}

	/** @return array<string, array{string, list<string>, list<string>}> */
	public static function failedBatchProvider(): array
	{
		return [
			'failed add, then a clean delete' => ['add', ['192.0.2.1', '192.0.2.3'], ['192.0.2.1', '192.0.2.2']],
			'failed add only'                 => ['add', ['192.0.2.1', '192.0.2.3'], ['192.0.2.1']],
			'clean add, then a failed delete' => ['delete', ['192.0.2.1', '192.0.2.3'], ['192.0.2.1', '192.0.2.2']],
		];
	}

	/**
	 * @param list<string> $desired
	 * @param list<string> $last
	 */
	#[DataProvider('failedBatchProvider')]
	public function testAFailedDeltaBatchLeavesTheApplyEntryOpen(string $failOp, array $desired, array $last): void
	{
		$this->delta($failOp, $desired, $last);

		$this->assertTrue($this->applyOpen(), 'the table is short of its mirror: the apply entry must stay open for the retry');
	}

	public function testACleanDeltaDoesNotCloseAnEarlierOpenEntry(): void
	{
		pfb_sync_status_open('ip', self::TABLE, 'apply', 'earlier pass failed', $this->tmp);

		$this->delta('none', ['192.0.2.1', '192.0.2.3'], ['192.0.2.1', '192.0.2.2']);

		$this->assertTrue($this->applyOpen(), 'a delta changes only its own entries; it does not prove the table equals the mirror');
	}

	public function testACleanReplaceClosesTheEntry(): void
	{
		pfb_sync_status_open('ip', self::TABLE, 'apply', 'earlier pass failed', $this->tmp);

		$this->delta('none', ['192.0.2.1', '192.0.2.3'], ['192.0.2.1', '192.0.2.2'], 'replace');

		$this->assertFalse($this->applyOpen(), 'a replace from the mirror leaves the table equal to it');
	}
}
