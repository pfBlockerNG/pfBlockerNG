<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Block Private-Address help counts hosts on networks behind this firewall as internal,
 * whatever address they use.
 */
final class GeneralPrivateAddressHelpTest extends TestCase
{
	private static function checkboxHelp(): string
	{
		$source = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_general.php');
		if ($source === FALSE) {
			throw new RuntimeException('failed to read General page');
		}
		$field = strpos($source, "'pfb_feed_internal_filter',");
		if ($field === FALSE) {
			throw new RuntimeException('Block Private-Address field is missing');
		}
		$from = strpos($source, '))->setHelp(', $field);
		$to = strpos($source, "'pfb_feed_internal_allowlist',", $from === FALSE ? 0 : $from);
		if ($from === FALSE || $to === FALSE) {
			throw new RuntimeException('Block Private-Address help is missing');
		}
		return substr($source, $from, $to - $from);
	}

	public function testBlockPrivateAddressHelpCountsNetworksBehindTheFirewall(): void
	{
		$this->assertStringContainsString(
			'Hosts on the networks behind this firewall count as internal too, whatever their address.',
			self::checkboxHelp(),
			'Block Private-Address help must count hosts on networks behind this firewall as internal'
		);
	}
}
