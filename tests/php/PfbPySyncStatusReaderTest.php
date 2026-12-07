<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * ADR-61 Phase 4 — PHP reader for the decider's OWN status ledger, which Core
 * reports in GetDNSStatus's dnsbl.ledger (issue #4459). This reader degrades every
 * hostile input to "no open decider-side entries", never a warning/exception,
 * so a merge with the PHP-owned ledger (pfb_sync_status_list_open()) is safe
 * regardless of the Python module's version/health.
 *
 * Function under test:
 *   pfb_py_sync_status_list_open(mixed $ledger): array
 *
 * Hostile-input coverage mandate (CLAUDE.md "Hostile-input rows"):
 *   absent file, empty file, truncated/corrupt JSON, wrong top-level JSON
 *   type (object, scalar), well-formed-but-wrong-shape JSON (missing keys) --
 *   every case asserts the ACTUAL returned value ([]), not merely "no throw".
 */
#[CoversFunction('pfb_py_sync_status_list_open')]
final class PfbPySyncStatusReaderTest extends TestCase
{
	/** GetDNSStatus's dnsbl.ledger as pfb_core_call() decodes it; NULL: Core sent none. */
	private mixed $ledger = NULL;

	private function writeStatusFile(string $contents): void
	{
		$this->ledger = json_decode($contents, TRUE);
	}

	// -----------------------------------------------------------------------
	// Happy path -- the shape Python actually writes.
	// -----------------------------------------------------------------------

	public function testWellFormedEntriesAreReturnedInTheSameShapeAsThePhpLedger(): void
	{
		$this->writeStatusFile(json_encode([
			[
				'facility'   => 'dnsbl',
				'item'       => 'pfb_py_zone.txt',
				'stage'      => 'parse',
				'message'    => 'Failed to load: pfb_py_zone.txt: boom',
				'first_seen' => 1000,
				'last_seen'  => 2000,
			],
		]));

		$open = pfb_py_sync_status_list_open($this->ledger);

		$this->assertCount(1, $open);
		$this->assertSame('dnsbl', $open[0]['facility']);
		$this->assertSame('pfb_py_zone.txt', $open[0]['item']);
		$this->assertSame('parse', $open[0]['stage']);
		$this->assertSame('Failed to load: pfb_py_zone.txt: boom', $open[0]['message']);
		$this->assertSame(1000, $open[0]['first_seen']);
		$this->assertSame(2000, $open[0]['last_seen']);
	}

	public function testMultipleEntriesAreAllReturned(): void
	{
		$this->writeStatusFile(json_encode([
			['facility' => 'dnsbl', 'item' => 'pfb_py_zone.txt', 'stage' => 'parse', 'message' => 'a', 'first_seen' => 1, 'last_seen' => 1],
			['facility' => 'dnsbl', 'item' => 'pfb_py_data.txt', 'stage' => 'parse', 'message' => 'b', 'first_seen' => 2, 'last_seen' => 2],
		]));

		$this->assertCount(2, pfb_py_sync_status_list_open($this->ledger));
	}

	// -----------------------------------------------------------------------
	// Hostile input -- every case degrades to [], never a warning/exception.
	// -----------------------------------------------------------------------

	public function testAbsentFileReadsAsEmpty(): void
	{
		$this->assertSame([], pfb_py_sync_status_list_open($this->ledger));
	}

	public function testEmptyFileReadsAsEmpty(): void
	{
		$this->writeStatusFile('');

		$this->assertSame([], pfb_py_sync_status_list_open($this->ledger));
	}

	public function testTruncatedCorruptJsonReadsAsEmpty(): void
	{
		$this->writeStatusFile('[{"facility": "dnsbl", "item": "x", "stage": "parse"');	// truncated mid-object

		$this->assertSame([], pfb_py_sync_status_list_open($this->ledger));
	}

	public function testWrongTopLevelTypeObjectReadsAsEmpty(): void
	{
		// A JSON OBJECT (associative array in PHP) is not the list-of-entries
		// shape Python writes -- array_is_list() must reject it.
		$this->writeStatusFile(json_encode(['facility' => 'dnsbl', 'item' => 'x', 'stage' => 'parse']));

		$this->assertSame([], pfb_py_sync_status_list_open($this->ledger));
	}

	public function testWrongTopLevelTypeScalarReadsAsEmpty(): void
	{
		$this->writeStatusFile(json_encode('just a string'));

		$this->assertSame([], pfb_py_sync_status_list_open($this->ledger));
	}

	public function testWellFormedButWrongShapeEntriesAreSkipped(): void
	{
		// A JSON array (top-level shape correct), but its entries are scalars /
		// missing the required keys -- every entry must be dropped, never crash.
		$this->writeStatusFile(json_encode([
			'not-an-object',
			['message' => 'no facility/item/stage keys at all'],
			42,
		]));

		$this->assertSame([], pfb_py_sync_status_list_open($this->ledger));
	}

	public function testMalformedEntryAmongValidOnesIsSkippedNotFatal(): void
	{
		$this->writeStatusFile(json_encode([
			['facility' => 'dnsbl', 'item' => 'pfb_py_zone.txt', 'stage' => 'parse', 'message' => 'ok', 'first_seen' => 1, 'last_seen' => 1],
			['message' => 'missing facility/item/stage'],
		]));

		$open = pfb_py_sync_status_list_open($this->ledger);

		$this->assertCount(1, $open, 'the malformed entry must be dropped, the valid one kept');
		$this->assertSame('pfb_py_zone.txt', $open[0]['item']);
	}

	public function testMissingOptionalFieldsDefaultSafely(): void
	{
		// message/first_seen/last_seen are OPTIONAL from the reader's point of view
		// (only facility/item/stage are load-bearing) -- absent ones default rather
		// than raising an undefined-index warning.
		$this->writeStatusFile(json_encode([
			['facility' => 'dnsbl', 'item' => 'pfb_py_zone.txt', 'stage' => 'parse'],
		]));

		$open = pfb_py_sync_status_list_open($this->ledger);

		$this->assertCount(1, $open);
		$this->assertSame('', $open[0]['message']);
		$this->assertSame(0, $open[0]['first_seen']);
		$this->assertSame(0, $open[0]['last_seen']);
	}
}
