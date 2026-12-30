<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #4706 (owner, 2026-12-17): the Alerts page's DNSBL Whitelist edits wait for the next Update, so its Whitelist prompts say
 * so, and the DNSBL removal of entry_delete takes the save path itself, apart from the IP removals in the same handler.
 * The page dispatch and prompts are top-level with no callable seam, so they are pinned on php_strip_whitespace() output.
 */
final class AlertsDnsblNextUpdateTest extends TestCase
{
	private static string $source;

	public static function setUpBeforeClass(): void
	{
		self::$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
	}

	public function testTheWhitelistPromptsSayTheNextUpdateRemovesTheDomain(): void
	{
		$this->assertSame(0, substr_count(self::$source, 'This will immediately remove the blocked Domain'), 'a whitelist add waits for the next Update');
		$this->assertSame(2, substr_count(self::$source, "pfb_text_html('reports.whitelist.next_update')"), 'each Whitelist prompt says when it acts');
		$this->assertStringStartsWith('The next Update removes the blocked Domain', pfb_text('reports.whitelist.next_update'));
	}

	public function testADnsblRemovalTakesTheSavePathInItsOwnBranch(): void
	{
		$start = strpos(self::$source, 'if ($dnsbl_py_changes) {');
		$this->assertNotFalse($start, 'the DNSBL removal branch of entry_delete');
		$branch = substr(self::$source, $start, strpos(self::$source, '}', $start) - $start);
		$this->assertStringContainsString("pfb_alerts_setting_saved('pfb_core_call');", $branch);
		$this->assertStringContainsString("\$savemsg .= ' ' . pfb_text('reports.message.next_update');", $branch);
	}
}
