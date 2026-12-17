<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #4706 (owner, 2026-12-17): a save of DNS > DNSBL stores the settings, marks them pending and tells Core, and the next
 * Update applies them, as on 3.3 and 4.0. No setting starts an Update on save, a setting the DNSBL snapshot is built with
 * (Regex List, the PSL feed policies, TLD Wildcard, TLD Allow, regexCap) included: issue #4303 had the page start one for those.
 * The Alerts page's whitelist edits wait for the next Update too, so the page's help no longer says they act at once.
 *
 * The page dispatch is top-level with no callable seam, so the wiring is pinned on php_strip_whitespace() output.
 */
final class DnsblBuildSettingsSaveTest extends TestCase
{
	private static string $source;

	public static function setUpBeforeClass(): void
	{
		self::$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
	}

	private static function savedBranch(): string
	{
		$start = strpos(self::$source, 'pfb_mark_pending_changes();');
		$end = strpos(self::$source, "header('Location: /pfblockerng/pfblockerng_dnsbl.php');", $start === FALSE ? 0 : $start);
		self::assertNotFalse($start, 'the DNSBL save marks the change pending');
		self::assertNotFalse($end, 'and redirects after it');
		return substr(self::$source, $start, $end - $start);
	}

	public function testASaveMarksThePendingChangeAndTellsCore(): void
	{
		$this->assertStringContainsString('pfb_core_settings_changed(NULL, TRUE);', self::savedBranch());
	}

	public function testASaveStartsNoUpdate(): void
	{
		$this->assertSame(0, substr_count(self::$source, 'pfb_apply_update_start('), 'the next Update applies a saved setting');
		$this->assertSame(0, substr_count(self::$source, 'pfb_dnsbl_build_settings('), 'no setting is singled out for an Update on save');
		$this->assertFalse(function_exists('pfb_dnsbl_build_settings'), 'nothing is left to call it');
	}

	public function testTheWhitelistHelpSaysTheAlertsAddWaitsForTheNextUpdate(): void
	{
		$this->assertSame(0, substr_count(self::$source, 'from DNSBL immediately'), 'the Alerts whitelist add no longer acts at once');
		$this->assertSame(1, substr_count(self::$source, 'from DNSBL at the next Update'), 'the help says when it acts');
	}
}
