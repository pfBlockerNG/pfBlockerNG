<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #5943: what the user defines, allow or block, outranks every feed, and the pages say so.
 * tests/smoke/ui/test_render_dnsbl_precedence_help.py reads the same words on the rendered pages.
 */
final class DnsblPrecedenceHelpTest extends TestCase
{
	private static function page(string $name): string
	{
		$source = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/' . $name);
		if ($source === FALSE) {
			throw new RuntimeException('failed to read ' . $name);
		}
		return $source;
	}

	public function testTheDnsblPageListsTheLevelsStrongestFirst(): void
	{
		$source = self::page('pfblockerng_dnsbl.php');
		$this->assertSame(1, preg_match('/<ol id="dnsbl_precedence">(.*?)<\/ol>/s', $source, $m), 'the DNSBL page lists the levels');
		$last = -1;
		foreach ([
			'Your allows: <strong>DNSBL Whitelist</strong>, a temporary unlock on the <strong>Alerts</strong> tab, and <code>@@</code> lines in a <strong>Custom List</strong>.',
			'Your blocks: <strong>Custom List</strong> and <strong>Regex List</strong>.',
			'Blocks from your settings: <strong>TLD Blacklist</strong>, <strong>Allow Only Selected Domain Suffixes</strong> and <strong>IDN Blocking</strong>.',
			'Allows of a feed: <code>@@</code> lines, and the domains of a source set to <strong>Permit</strong>.',
			'Blocks of a feed.',
		] as $level) {
			$pos = strpos($m[1], '<li>' . $level . '</li>');
			$this->assertNotFalse($pos, "missing level: {$level}");
			$this->assertGreaterThan($last, $pos, "out of order: {$level}");
			$last = $pos;
		}
		$this->assertStringContainsString('A temporary lock on the <strong>Alerts</strong> tab blocks a name over all of these until it ends.', $source);
	}

	public function testEachSettingSaysAFeedDoesNotOpenItsNames(): void
	{
		$source = self::page('pfblockerng_dnsbl.php');
		foreach ([
			"An allow of a feed does not open a name blocked here; the <strong>DNSBL Whitelist</strong> does.",
			'This will block all TLDs that are not specifically selected. An allow of a feed does not open them; the <strong>DNSBL Whitelist</strong> does. ',
			'Requires <strong>Wildcard Blocking</strong>. An allow of a feed does not open such a name; the <strong>DNSBL Whitelist</strong> does.',
		] as $text) {
			$this->assertStringContainsString($text, $source);
		}
	}

	/** Issue #6096: the same holds between the Group Policies of a client and Baseline. */
	public function testTheGroupPoliciesPageSaysThatTheStrongestRuleDecides(): void
	{
		$source = self::page('pfblockerng_group_policies.php');
		$last = -1;
		foreach (['<li>What you permit or block yourself: ', '<li>What your settings block: ', '<li>Feeds and <strong>TOP1M</strong>.</li>',
			'Between rules of the same strength, the first policy of the client decides.', 'Your own blocks win over <strong>SafeSearch</strong> in any policy.'] as $text) {
			$pos = strpos($source, $text);
			$this->assertNotFalse($pos, "missing: {$text}");
			$this->assertGreaterThan($last, $pos, "out of order: {$text}");
			$last = $pos;
		}
	}

	public function testPermitSaysWhatStillTakesPrecedence(): void
	{
		$source = self::page('pfblockerng_category_edit.php');
		$precedence = 'over ordinary feed blocks. <strong>Custom List</strong> entries, <strong>DNSBL Whitelist</strong>, <strong>Regex List</strong>, blocks from your settings and rules marked <code>%s</code> still take precedence.';
		$this->assertStringContainsString('allows matching domains ' . sprintf($precedence, '$important'), $source);
		$this->assertStringContainsString('allows them ' . sprintf($precedence, '\\$important'), $source);
	}

	public function testTOP1MOfAPolicySaysItsSettingsStillBlock(): void
	{
		$this->assertStringContainsString("What you block yourself, and what <strong>' . \$label('tldAllow') . '</strong>, <strong>' . \$label('idnMode') . '</strong> or the <strong>TLD Blacklist</strong> blocks, stays blocked in every policy.",
			self::page('pfblockerng_group_policies.php'));
	}
}
