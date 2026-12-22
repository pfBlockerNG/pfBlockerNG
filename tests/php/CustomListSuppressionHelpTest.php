<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #5431 -- the Custom List help of an IP group says that Suppression applies to the addresses Enable Domain/AS
 * resolves, and how to keep such an address blocked. A DNSBL group's Custom List holds domains, so it says nothing of it.
 */
final class CustomListSuppressionHelpTest extends TestCase
{
	private static function help(string $gtype): string
	{
		$page = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_category_edit.php');
		if (!preg_match('/\nif \(\$gtype == \'ipv4\' \|\| \$gtype == \'ipv6\'\) \{\n\n\t\$custom_txt = .*?\n\}\nelse \{\n.*?\n\}\n/s', $page, $block)) {
			throw new RuntimeException('the Custom List help block was not found');
		}
		$alias_roles = '';
		$custom_txt = '';
		eval($block[0]);
		return trim((string) preg_replace('/\s+/', ' ', strip_tags($custom_txt)));
	}

	public function testAnIpGroupSaysWhatSuppressionDropsFromTheResolvedAddresses(): void
	{
		foreach (['ipv4', 'ipv6'] as $gtype) {
			$help = self::help($gtype);
			$this->assertStringContainsString('In a Deny group with Suppression enabled on IP and without Invert, Enable Domain/AS keeps no private, reserved or suppressed address.', $help, $gtype);
			$this->assertStringContainsString('To block such an address, enter it directly in the Custom List of a Deny group without Enable Domain/AS.', $help, $gtype);
		}
	}

	public function testADnsblGroupDoesNotMentionIt(): void
	{
		$help = self::help('dnsbl');
		$this->assertStringContainsString('Enter one domain per line', $help, 'the DNSBL help was read');
		$this->assertStringNotContainsString('Suppression', $help);
	}
}
