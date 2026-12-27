<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Category-edit auto-sort golden oracle (ADR-63 Phase 1).
 *
 * Pins the row-reorder transform applied when 'sort' is absent/empty or
 * literally 'sort': enabled rows first, then disabled ones, each by header in
 * natural case-insensitive order. Every row stays (issue #5823): the save
 * deletes a stored row that the form did not post.
 *
 * Like CategoryEditRowMoveTest, the page carries top-level execution and
 * cannot be require()d off-appliance: the sort block is eval-extracted
 * from the REAL source using its executable if/assignment boundaries, as a
 * pure array transform.
 */
final class CategoryEditAutoSortTest extends TestCase
{
	public static function setUpBeforeClass(): void
	{
		$src = php_strip_whitespace(
			dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_category_edit.php'
		);
		if ($src === '') {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_category_edit.php');
		}

		if (!function_exists('pfb_category_oracle_auto_sort')) {
			if (!preg_match(
				'/(if \(empty\(\$input_errors\).*?\$rowdata\[\$rowid\]\[\'row\'\] = \$final;)'
				. '\s*\}\s*\$pfb_credential_options/s',
				$src,
				$m
			)) {
				throw new RuntimeException('test bootstrap: auto-sort block not found');
			}
			if (strpos($m[1], '$rowdata[$rowid][\'row\'] = $final;') === FALSE) {
				throw new RuntimeException('test bootstrap: auto-sort executable boundary lost its assignment');
			}
			eval(
				'function pfb_category_oracle_auto_sort(array $rowdata, $rowid): array {'
				. $m[1]
				. '}'
				. ' return $rowdata[$rowid][\'row\']; }'
			);
		}
	}

	private function row(string $header, string $state): array
	{
		return ['format' => 'Auto', 'state' => $state, 'url' => '', 'header' => $header];
	}

	private function rowdata(array $rows, $sort): array
	{
		return [0 => ['row' => $rows, 'sort' => $sort]];
	}

	// --- Row 1: sort absent/empty -- auto-sorts (the empty(...) arm) -----------

	public function testEmptySortFieldTriggersAutoSort(): void
	{
		// Given: two enabled rows out of alphabetical header order, sort field empty.
		$rowdata = $this->rowdata([$this->row('Bravo', 'Enabled'), $this->row('Alpha', 'Enabled')], '');

		// When: the auto-sort block runs.
		$result = pfb_category_oracle_auto_sort($rowdata, 0);

		// Then: rows are re-ordered alphabetically by header -- proves the
		// empty(...) arm of the guard fires, not a no-op passthrough.
		$this->assertSame(
			['Alpha', 'Bravo'],
			array_column($result, 'header'),
			'an empty sort field must trigger auto-sort (alphabetical by header)'
		);
	}

	// --- Row 2: sort=='sort' -- auto-sorts identically (the equality arm) ------

	public function testSortEqualsSortTriggersAutoSort(): void
	{
		// Given: same out-of-order rows, sort explicitly set to 'sort'.
		$rowdata = $this->rowdata([$this->row('Bravo', 'Enabled'), $this->row('Alpha', 'Enabled')], 'sort');

		// When: the auto-sort block runs.
		$result = pfb_category_oracle_auto_sort($rowdata, 0);

		// Then: identical outcome to the empty-sort case -- pins the equality arm.
		$this->assertSame(
			['Alpha', 'Bravo'],
			array_column($result, 'header'),
			"sort=='sort' must trigger auto-sort identically to an empty sort field"
		);
	}

	// --- Row 3: sort=='no-sort' -- row order returned byte-unchanged -----------

	public function testNoSortSkipsAutoSortLeavingOrderUnchanged(): void
	{
		// Given: out-of-order rows, sort explicitly set to 'no-sort'.
		$original = [$this->row('Bravo', 'Enabled'), $this->row('Alpha', 'Enabled')];
		$rowdata = $this->rowdata($original, 'no-sort');

		// When: the auto-sort block runs.
		$result = pfb_category_oracle_auto_sort($rowdata, 0);

		// Then: the block is skipped entirely -- order (and every field) is unchanged.
		$this->assertSame($original, $result, "sort=='no-sort' must skip the auto-sort block, leaving row order byte-unchanged");
	}

	// --- Row 4: ordering semantics -- enabled-first, natural+case-insensitive ---

	public function testEnabledFirstThenNaturalCaseInsensitiveOrderWithinEachState(): void
	{
		// Given: a mixed set -- enabled/disabled, out-of-alphabetical, case-mixed,
		// and natural-numbered headers (Feed10 sorts after Feed2 under SORT_NATURAL).
		$rows = [
			$this->row('feed10', 'Enabled'),
			$this->row('Feed2', 'Enabled'),
			$this->row('zulu', 'Disabled'),
			$this->row('Alpha', 'Disabled'),
			$this->row('bravo', 'Enabled'),
		];
		$rowdata = $this->rowdata($rows, '');

		// When: the auto-sort block runs.
		$result = pfb_category_oracle_auto_sort($rowdata, 0);

		// Then: ALL enabled rows first (natural, case-insensitive: bravo, Feed2,
		// feed10), THEN all disabled rows (Alpha, zulu) -- expected order computed
		// by hand, not by re-implementing ksort here.
		$this->assertSame(
			['bravo', 'Feed2', 'feed10', 'Alpha', 'zulu'],
			array_column($result, 'header'),
			'enabled rows must sort naturally/case-insensitively first, then disabled rows the same way'
		);
	}

	// --- Row 5: rows that share a header -- every one stays (issue #5823) ------

	/** @return array<string, array{0: list<array{0: string, 1: string, 2: string}>, 1: list<string>}> stored rows as header, state, url; the urls shown */
	public static function sharedHeaders(): array
	{
		return [
			'both enabled'          => [[['dup', 'Enabled', 'first'], ['dup', 'Enabled', 'second']], ['first', 'second']],
			'both disabled'         => [[['dup', 'Disabled', 'first'], ['dup', 'Disabled', 'second']], ['first', 'second']],
			'a disabled copy first' => [[['dup', 'Disabled', 'copy'], ['dup', 'Enabled', 'used']], ['used', 'copy']],
			'every state'           => [[['dup', 'Disabled', 'off'], ['dup', 'Hold', 'held'], ['dup', 'Flex', 'flex']], ['held', 'flex', 'off']],
			'disabled, no header'   => [[['', 'Disabled', 'first'], ['Alpha', 'Enabled', 'used'], ['', 'Disabled', 'second']], ['used', 'first', 'second']],
		];
	}

	#[DataProvider('sharedHeaders')]
	public function testRowsThatShareAHeaderAllStay(array $stored, array $want): void
	{
		$rows = array_map(fn(array $r): array => ['url' => $r[2]] + $this->row($r[0], $r[1]), $stored);

		$this->assertSame($want, array_column(pfb_category_oracle_auto_sort($this->rowdata($rows, 'sort'), 0), 'url'));
	}
}
