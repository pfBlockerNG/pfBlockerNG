<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #4706 (owner, 2026-12-17): a suppression or a DNSBL whitelist entry added from the Alerts page waits for the next Update,
 * so neither the IP page's Suppression help nor the Alerts whitelist message says the address or the domain is already removed.
 * The message is page text with no callable seam, so it is pinned on php_strip_whitespace() output, as is the page's use of the help.
 */
final class SettingsNextUpdateWordingTest extends TestCase
{
	private static function source(string $page): string
	{
		return php_strip_whitespace(dirname(__DIR__, 2) . "/src/usr/local/www/pfblockerng/{$page}");
	}

	public function testTheSuppressionHelpSaysTheNextUpdateRemovesTheAddress(): void
	{
		foreach (['ip.suppression_list.ipv4.help.alerts', 'ip.suppression_list.ipv6.help.alerts'] as $key) {
			$this->assertStringContainsString("pfb_text_html('{$key}')", self::source('pfblockerng_ip.php'));
			$this->assertStringContainsString('the next Update removes them from the Deny alias table', pfb_text($key), 'the Alerts + waits for the next Update');
		}
		$texts = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/i18n/en.json');
		$this->assertDoesNotMatchRegularExpression('/immediately remove/i', $texts . self::source('pfblockerng_ip.php'), 'no text of the page says so');
	}

	public function testTheWhitelistMessageSaysTheDomainIsAddedToTheWhitelist(): void
	{
		$source = self::source('pfblockerng_alerts.php');
		$this->assertSame(0, substr_count($source, " from DNSBL. You may need to flush"), 'the domain is not removed from DNSBL before the Update');
		$this->assertSame(1, substr_count($source, "gettext('Added to the DNSBL Whitelist: [ ')"), 'the message says what was stored');
	}
}
