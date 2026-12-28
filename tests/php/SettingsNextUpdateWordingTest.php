<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #4706 (owner, 2026-12-17): a DNSBL whitelist entry added from the Alerts page waits for the next Update,
 * so the whitelist message does not say that the domain is already removed.
 * The message is page text with no callable seam, so it is pinned on php_strip_whitespace() output.
 */
final class SettingsNextUpdateWordingTest extends TestCase
{
	private static function source(string $page): string
	{
		return php_strip_whitespace(dirname(__DIR__, 2) . "/src/usr/local/www/pfblockerng/{$page}");
	}

	public function testTheWhitelistMessageSaysTheDomainIsAddedToTheWhitelist(): void
	{
		$source = self::source('pfblockerng_alerts.php');
		$this->assertSame(0, substr_count($source, " from DNSBL. You may need to flush"), 'the domain is not removed from DNSBL before the Update');
		$this->assertSame(1, substr_count($source, "gettext('Added to the DNSBL Whitelist: [ ')"), 'the message says what was stored');
	}
}
