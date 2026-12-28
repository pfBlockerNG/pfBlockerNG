<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #5552 -- De-Duplication keeps every row of a Custom List, so the setting's help on the IP page says that
 * The addresses that you enter in a Custom Source are not de-duplicated. The rendered page is read by
 * tests/smoke/ui/test_render_ip_dedup_custom_list_help.py (Tier A).
 */
final class DeDuplicationCustomListHelpTest extends TestCase
{
	private static function help(): string
	{
		$page = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_ip.php');
		if (!preg_match('/\'enable_dup\',.*?->setHelp\([^;]*pfb_text_html\(\'([^\']+)\'\)\);/s', $page, $m)) {
			throw new RuntimeException('the De-Duplication help was not found');
		}
		return strip_tags(pfb_text_html($m[1]));
	}

	public function testTheDeDuplicationHelpSaysCustomSourceEntriesAreNotDeDuplicated(): void
	{
		$help = self::help();
		$this->assertStringContainsString('Remove duplicate addresses across Deny lists', $help, 'the De-Duplication help was read');
		$this->assertStringContainsString('The addresses that you enter in a Custom Source are not de-duplicated.', $help);
	}
}
