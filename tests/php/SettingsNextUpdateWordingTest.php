<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #4706 (owner, 2026-12-17): a suppression or a DNSBL whitelist entry added from the Alerts page waits for the next Update,
 * so neither the IP page's Suppression help nor the Alerts whitelist message says the address or the domain is already removed.
 * The help and the message are page text with no callable seam, so they are pinned on php_strip_whitespace() output.
 */
final class SettingsNextUpdateWordingTest extends TestCase
{
	private static function source(string $page): string
	{
		return php_strip_whitespace(dirname(__DIR__, 2) . "/src/usr/local/www/pfblockerng/{$page}");
	}

	public function testTheSuppressionHelpSaysTheNextUpdateRemovesTheAddress(): void
	{
		$source = self::source('pfblockerng_ip.php');
		$this->assertSame(0, substr_count($source, 'immediately remove them from the Deny alias table'), 'the Alerts + waits for the next Update');
		$this->assertSame(2, substr_count($source, 'the next Update removes them from the Deny alias table'), 'the IPv4 and IPv6 help say when');
	}

	public function testTheWhitelistMessageSaysTheDomainIsAddedToTheWhitelist(): void
	{
		$source = self::source('pfblockerng_alerts.php');
		$this->assertSame(0, substr_count($source, " from DNSBL. You may need to flush"), 'the domain is not removed from DNSBL before the Update');
		$this->assertSame(1, substr_count($source, " to the DNSBL Whitelist. You may need to flush"), 'the message says what was stored');
	}
}
