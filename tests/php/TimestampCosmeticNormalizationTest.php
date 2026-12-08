<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * ADR-60 §1.8's remaining lower-priority sites -- cosmetic ISO-8601 normalization
 * outside the two genuine wrong-year bugs (DnsblAliasUpdateTimestampFormatTest /
 * go/pfb_core/dns_stats_test.go cover those). Each site here already carried a
 * year; the changes are
 * pure format polish.
 */
final class TimestampCosmeticNormalizationTest extends TestCase
{
	private string $savedTz;

	protected function setUp(): void
	{
		require_once __DIR__ . '/UpdatePageLoader.php';
		pfb_test_load_update_page_functions();
		$this->savedTz = date_default_timezone_get();
		date_default_timezone_set('UTC');
	}

	protected function tearDown(): void
	{
		date_default_timezone_set($this->savedTz);
	}

	// -----------------------------------------------------------------------
	// pfblockerng_update.php:291-292 -- Schedule Last/Next display (add seconds)
	// -----------------------------------------------------------------------

	/**
	 * Red -> green proof (real function call): a ledger entry with a deliberately
	 * non-zero seconds component (':45') must render those seconds. Pre-fix (the
	 * OLD 'Y-m-d H:i' format) truncated them; post-fix they show.
	 */
	public function testScheduleDisplayIncludesSecondsForBothLastAndNext(): void
	{
		$lastRun = mktime(9, 0, 45, 1, 1, 2025);
		$nextDue = $lastRun + 900; // +15 minutes, still :45s

		$html = pfb_ledger_entry_html(['last_run' => $lastRun, 'next_due' => $nextDue]);

		$this->assertStringContainsString(
			'Last: <strong>2025-01-01 09:00:45</strong>',
			$html,
			"the Schedule 'Last' timestamp must include seconds now; got: {$html}"
		);
		$this->assertStringContainsString(
			'Next: <strong>2025-01-01 09:15:45</strong>',
			$html,
			"the Schedule 'Next' timestamp must include seconds now; got: {$html}"
		);
	}

	// -----------------------------------------------------------------------
	// www/index.php:101 -- HTTP Expires header, explicitly OUT OF SCOPE (§1.8)
	// -----------------------------------------------------------------------

}
