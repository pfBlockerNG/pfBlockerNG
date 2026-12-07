<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * ADR-65 — pfb_dnsbl_manifest_failure_notice(): surfaces a still-open DNSBL
 * snapshot parse-stage ledger entry (Core's GetDNSStatus dnsbl.ledger) as a GUI
 * file_notice, mirroring the MaxMind/VIP credential-notice pattern (issue #331).
 * Read-only -- never writes the ledger.
 *
 * Hostile-input coverage (CLAUDE.md "Hostile-input rows"): Core not answering,
 * an open entry for a DIFFERENT item, an open entry with the
 * wrong stage, an empty message, a message carrying HTML/quotes/shell
 * metacharacters/newlines and an oversized (10 KB) message, and an
 * absolute-path item (basename-only match).
 */
#[CoversFunction('pfb_dnsbl_manifest_failure_notice')]
final class DnsblManifestFailureNoticeTest extends TestCase
{
	private string $tmp;
	private bool $hadPfb = false;
	private array $originalPfb = [];

	protected function setUp(): void
	{
		$this->hadPfb = array_key_exists('pfb', $GLOBALS);
		$this->originalPfb = $GLOBALS['pfb'] ?? [];
		$GLOBALS['pfb_test_file_notices'] = [];

		$this->tmp = sys_get_temp_dir() . '/pfb_manifest_failure_notice_' . uniqid('', true);
		mkdir($this->tmp, 0777, true);

		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], [
			'log'                => "{$this->tmp}/pfblockerng.log",
			'errlog'             => "{$this->tmp}/error.log",
			'dnsbldir'           => $this->tmp,
			'dnsbl_snapshot'     => '/usr/local/etc/pfb_core/dnsbl.snapshot',
		]);
	}

	protected function tearDown(): void
	{
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->originalPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
		unset($GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_core_call']);

		rmdir_recursive($this->tmp);
	}

	/** Core reports $entries as the decider's open ledger entries (GetDNSStatus's dnsbl.ledger, issue #4459). */
	private function writeLedger(array $entries): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn (string $method): array => $method === 'GetDNSStatus'
		    ? ['status' => 200, 'error' => NULL, 'body' => ['instance' => str_repeat('a', 32), 'generation' => 1,
		        'outcome' => ['state' => 'serving', 'generation' => 1], 'status' => NULL,
		        'dnsbl' => ['entries' => 0, 'regex' => 0, 'rejects' => [], 'ledger' => $entries]]]
		    : ['status' => 0, 'body' => NULL, 'error' => 'not this method'];
	}

	public function testOpenManifestParseEntryFiresExactlyOneNotice(): void
	{
		$this->writeLedger([
			['facility' => 'dnsbl', 'item' => 'dnsbl.snapshot', 'stage' => 'parse',
				'message' => 'DNSBL manifest absent', 'first_seen' => 1, 'last_seen' => 2],
		]);

		$fired = pfb_dnsbl_manifest_failure_notice();

		$this->assertTrue($fired);
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices']);
		$this->assertSame('pfBlockerNG DNSBL', $GLOBALS['pfb_test_file_notices'][0]['id']);
		$this->assertStringContainsString('DNSBL manifest absent', $GLOBALS['pfb_test_file_notices'][0]['notice']);
	}

	public function testCoreNotAnsweringFiresNoNotice(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn (): array => ['status' => 503, 'error' => NULL,
		    'body' => ['error' => ['code' => 'unavailable', 'message' => 'Core not connected']]];
		$fired = pfb_dnsbl_manifest_failure_notice();

		$this->assertFalse($fired);
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}

	public function testOpenEntryForADifferentItemFiresNoNotice(): void
	{
		$this->writeLedger([
			['facility' => 'dnsbl', 'item' => 'pfb_unbound.ini', 'stage' => 'parse',
				'message' => 'boom', 'first_seen' => 1, 'last_seen' => 2],
		]);

		$fired = pfb_dnsbl_manifest_failure_notice();

		$this->assertFalse($fired);
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}

	public function testManifestItemWithWrongStageFiresNoNotice(): void
	{
		$this->writeLedger([
			['facility' => 'dnsbl', 'item' => 'dnsbl.snapshot', 'stage' => 'apply',
				'message' => 'boom', 'first_seen' => 1, 'last_seen' => 2],
		]);

		$fired = pfb_dnsbl_manifest_failure_notice();

		$this->assertFalse($fired);
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}

	public function testEmptyMessageStillFiresANoticeWithoutWarning(): void
	{
		$this->writeLedger([
			['facility' => 'dnsbl', 'item' => 'dnsbl.snapshot', 'stage' => 'parse',
				'message' => '', 'first_seen' => 1, 'last_seen' => 2],
		]);

		$fired = pfb_dnsbl_manifest_failure_notice();

		$this->assertTrue($fired);
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices']);
	}

	public function testHostileMessageContentPassesThroughUnharmed(): void
	{
		$hostile = "<b>x</b> \"quoted\" \$(rm -rf /) \n" . str_repeat('A', 10_000);
		$this->writeLedger([
			['facility' => 'dnsbl', 'item' => 'dnsbl.snapshot', 'stage' => 'parse',
				'message' => $hostile, 'first_seen' => 1, 'last_seen' => 2],
		]);

		$fired = pfb_dnsbl_manifest_failure_notice();

		$this->assertTrue($fired);
		$this->assertStringContainsString($hostile, $GLOBALS['pfb_test_file_notices'][0]['notice']);
	}

	public function testAbsolutePathItemMatchesOnBasename(): void
	{
		$this->writeLedger([
			// A DIFFERENT directory than the configured dnsbl_snapshot: only a
			// basename comparison (not exact-string) can match this item.
			['facility' => 'dnsbl', 'item' => '/some/other/dir/dnsbl.snapshot', 'stage' => 'parse',
				'message' => 'boom', 'first_seen' => 1, 'last_seen' => 2],
		]);

		$fired = pfb_dnsbl_manifest_failure_notice();

		$this->assertTrue($fired);
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices']);
	}
}
