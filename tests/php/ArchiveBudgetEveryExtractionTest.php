<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Every extraction that writes members to disk checks the archive budget first.
 *
 * The per-file ceiling (`ulimit -f`) bounds each file, never the archive's total, so an
 * extraction that writes several members must check the budget before it runs. The
 * first wiring check found the budget sites through the member-name check that precedes
 * them; the xlsx arm has no such check -- its helper extracts every top-level workbook
 * itself -- so it was missed. This check starts from the extractions instead: every
 * `tar -xf` and every run of the xlsx helper, wherever it sits.
 *
 * pfb_download() is not off-appliance unit-testable (ADR §5), so the wiring is pinned
 * here by source inspection; the budget's behaviour is ArchiveBudgetTest's.
 */
final class ArchiveBudgetEveryExtractionTest extends TestCase
{
	private const INC = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc';

	/**
	 * Scenario: no disk-writing extraction runs without a budget check before it
	 *
	 * Given  every extraction command pfblockerng.inc runs (exec(pfb_extract_cmd(...)))
	 * When   one writes archive members to disk: a `-xf` extraction, or the xlsx helper
	 * Then   a pfb_archive_budget_gate() call stands between it and the extraction
	 *        command before it, so no earlier extraction's check is counted for it.
	 */
	public function test_every_disk_writing_extraction_checks_the_budget_first(): void
	{
		$source = (string) file_get_contents(self::INC);
		$count = preg_match_all('/exec\(pfb_extract_cmd\(/', $source, $m, PREG_OFFSET_CAPTURE);
		$this->assertGreaterThan(0, $count);

		$writers = 0;
		$previous = 0;
		foreach ($m[0] as [, $offset]) {
			$line_end = strpos($source, "\n", $offset);
			$command = substr($source, $offset, ($line_end === FALSE ? strlen($source) : $line_end) - $offset);
			if (preg_match('/ -xf |\} xlsx \{/', $command) === 1) {
				$writers++;
				$between = substr($source, $previous, $offset - $previous);
				$line = substr_count(substr($source, 0, $offset), "\n") + 1;
				$this->assertStringContainsString('pfb_archive_budget_gate(', $between,
					"the disk-writing extraction at pfblockerng.inc:{$line} must check the archive budget before it runs");
			}
			$previous = $offset;
		}
		// The GeoIP tar helper, both UT1 arms, the GeoIP zip arm, the TOP1M tar arm and
		// the xlsx helper.
		$this->assertGreaterThanOrEqual(6, $writers, 'the six disk-writing extractions must all be found');
	}
}
