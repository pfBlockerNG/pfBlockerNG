<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #5895: a feed exception does not open a name the user blocked.
 * The DNSBL Whitelist does. Permit does not open those blocks either.
 */
final class DnsblFeedExceptionHelpTest extends TestCase
{
	private static function page(string $name): string
	{
		$source = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/' . $name);
		if ($source === FALSE) {
			throw new RuntimeException('failed to read ' . $name);
		}
		return $source;
	}

	public function testTldBlacklistSaysOnlyTheWhitelistOpensSuchAName(): void
	{
		$source = self::page('pfblockerng_dnsbl.php');
		$this->assertStringContainsString(
			'Requires <strong>Wildcard Blocking</strong>. Only the <strong>DNSBL Whitelist</strong>, a temporary unlock on the <strong>Alerts</strong> tab or your own <code>@@</code> line opens such a name, not an exception of a feed.',
			$source
		);
	}

	public function testTldAllowSaysAFeedExceptionDoesNotOpenABlockedSuffix(): void
	{
		$source = self::page('pfblockerng_dnsbl.php');
		$this->assertStringContainsString(
			'This will block all TLDs that are not specifically selected. An exception of a feed does not open them; the <strong>DNSBL Whitelist</strong> does. ',
			$source
		);
	}

	public function testIdnAlwaysSaysAFeedExceptionDoesNotOpenThoseNames(): void
	{
		$source = self::page('pfblockerng_dnsbl.php');
		$this->assertStringContainsString(
			'block every IDN/\\\'xn--\\\' domain (blunt). An exception of a feed does not open them; the <strong>DNSBL Whitelist</strong> does.',
			$source
		);
	}

	public function testIdnConfusableSaysAFeedExceptionDoesNotOpenThoseNames(): void
	{
		$source = self::page('pfblockerng_dnsbl.php');
		$this->assertStringContainsString(
			'Does not catch whole-script confusables or pure-ASCII typosquats. An exception of a feed does not open the names it blocks; the <strong>DNSBL Whitelist</strong> does.</li>',
			$source
		);
	}

	public function testPermitNeverOpensWhatYouBlockYourself(): void
	{
		$source = self::page('pfblockerng_category_edit.php');
		$sentence = '<strong>Permit</strong> never opens what you block yourself: <strong>Custom List</strong>, <strong>Regex List</strong>, <strong>TLD Blacklist</strong>, <strong>Allow Only Selected Domain Suffixes</strong> and <strong>IDN Blocking</strong> (<strong>Always</strong>, and the names <strong>Confusable</strong> blocks). Rules marked <code>$important</code> and the <strong>DNSBL Whitelist</strong> also take precedence.';
		$this->assertStringContainsString($sentence, $source);
		$this->assertStringContainsString(str_replace('$important', '\\$important', $sentence), $source);
	}

	public function testADnsblCustomListSaysAFeedExceptionDoesNotOpenThoseDomains(): void
	{
		$source = self::page('pfblockerng_category_edit.php');
		$this->assertStringContainsString(
			'Put regular expressions in <strong>Regex List</strong> on <strong>DNS</strong> &gt; <strong>DNSBL</strong>. An exception of a feed does not open these domains; the <strong>DNSBL Whitelist</strong> does.</p>',
			$source
		);
	}
}
