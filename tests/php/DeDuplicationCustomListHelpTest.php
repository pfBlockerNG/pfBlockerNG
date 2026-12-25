<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #5292 -- De-Duplication keeps every row of a Custom List, so the setting's help on the IP page says that
 * Custom List entries are not de-duplicated. It also says which earlier list takes an address (issue #6006). The rendered page is read by
 * tests/smoke/ui/test_render_ip_dedup_custom_list_help.py (Tier A).
 */
final class DeDuplicationCustomListHelpTest extends TestCase
{
	private static function help(): string
	{
		$page = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_ip.php');
		if (!preg_match('/\'enable_dup\',\s*\'De-Duplication\',.*?->setHelp\((.*?)\);/s', $page, $m)) {
			throw new RuntimeException('the De-Duplication help was not found');
		}
		$help = eval("return {$m[1]};");
		return trim((string) preg_replace('/\s+/', ' ', strip_tags((string) $help)));
	}

	public function testTheDeDuplicationHelpSaysCustomListEntriesAreNotDeDuplicated(): void
	{
		$help = self::help();
		$this->assertStringContainsString('Remove duplicate addresses across Deny lists', $help, 'the De-Duplication help was read');
		$this->assertStringContainsString('Custom List entries are not de-duplicated.', $help);
	}

	public function testTheHelpSaysWhichEarlierListTakesAnAddress(): void
	{
		$help = self::help();
		$this->assertStringContainsString('an address leaves a list when an earlier one keeps it and blocks at least the same directions.', $help);
		$this->assertStringContainsString('The order is the GeoIP continents, the groups as on the IPv4 and IPv6 pages, then DNSBLIP.', $help);
		$this->assertStringContainsString('An Alias Deny group is only de-duplicated within itself.', $help);
	}
}
