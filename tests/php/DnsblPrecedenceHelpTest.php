<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issue #5943: what the user defines, allow or block, outranks every feed, and the pages say so.
 * tests/smoke/ui/test_render_dnsbl_precedence_help.py reads the same words on the rendered pages.
 */
final class DnsblPrecedenceHelpTest extends TestCase
{
	private static function page(string $name, bool $texts = TRUE): string
	{
		$source = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/' . $name);
		if ($source === FALSE) {
			throw new RuntimeException('failed to read ' . $name);
		}
		return $texts ? pfb_test_with_texts($source) : $source;
	}

	public function testTheDnsblPageListsTheLevelsStrongestFirst(): void
	{
		$source = self::page('pfblockerng_dnsbl.php');
		$this->assertSame(1, preg_match('/<ol id="dnsbl_precedence">(.*?)<\/ol>/s', $source, $m), 'the DNSBL page lists the levels');
		$last = -1;
		foreach ([
			'Your allows: a temporary unlock on the <strong>Alerts</strong> tab, and a <strong>Custom Source</strong>: its domains where it is set to <strong>Permit</strong>, its <code>@@</code> lines where it is set to <strong>Deny</strong>.',
			'Your blocks: <strong>Custom Source</strong> set to <strong>Deny</strong>.',
			'Blocks from your settings: <strong>TLD Allow</strong> and <strong>IDN Blocking</strong>.',
			'Allows of a feed: <code>@@</code> lines, and the domains of a feed set to <strong>Permit</strong>.',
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
		$this->assertStringContainsString('An allow of a feed does not open a name blocked here; a <strong>Custom Source</strong> set to <strong>Permit</strong> does.', $source);
		$this->assertStringContainsString("pfb_text_html('dnsbl.tld_allow.help', ", $source);
		$this->assertStringContainsString('An allow of a feed does not open a blocked TLD; a <strong>Custom Source</strong> set to <strong>Permit</strong> does.', pfb_text_html('dnsbl.tld_allow.help', ['count' => '1']));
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

	/** Issues #6162, #6300: a block meant for one policy applies to other clients too while Baseline uses its group, and the page of a policy says how to change that. */
	public function testTheGroupsOfAPolicySayThatBaselineUsesThemToo(): void
	{
		$source = self::page('pfblockerng_group_policies.php');
		$this->assertStringContainsString('Baseline uses a new group too, so what a group blocks or permits applies to other clients too.', $source);
		$this->assertStringContainsString('clear it in <strong>Baseline</strong> before you enable it.', $source);
		$this->assertStringContainsString('After the policies of a client comes <strong>Baseline</strong>: the DNSBL settings and the DNSBL groups for every client.', $source);
	}

	/** Issue #6454: the order of the steps matters, as an Update after a wrong one applies the group to other clients. */
	public function testTheStepsForAGroupOfPoliciesAloneAreAnOrderedList(): void
	{
		$source = self::page('pfblockerng_group_policies.php');
		$at = strpos($source, 'While you have no policy yet, there is no Baseline to clear it in.');
		$this->assertNotFalse($at);
		foreach (['<ol>', '<li>Enable the group while it is empty.</li>', '<li>Select it here and save this policy.</li>', '<li>Clear the group in <strong>Baseline</strong> and save Baseline.</li>',
			'<li>Add its feeds and categories.</li>', '</ol>', 'No Update in between then applies the group to other clients.'] as $text) {
			$next = strpos($source, $text, $at);
			$this->assertNotFalse($next, "missing or out of order: {$text}");
			$at = $next;
		}
	}

	/** Issue #6300: these pages are for users without Group Policies too, for whom there is no Baseline. */
	public function testThePagesForEveryUserDoNotNameBaseline(): void
	{
		foreach (['pfblockerng_dnsbl.php', 'pfblockerng_dns_general.php'] as $name) {
			preg_match_all('/\bpfb_text(?:_html)?\(\s*\'([^\']+)\'/', self::page($name, FALSE), $keys);
			$text = implode("\n", array_map(static fn(string $key): string => pfb_text($key), $keys[1]));
			$text .= implode("\n", array_map(static fn(array|string $t): string => is_array($t) && !in_array($t[0], [T_COMMENT, T_DOC_COMMENT, T_STRING], TRUE) ? $t[1] : '', token_get_all(self::page($name))));
			$this->assertStringNotContainsStringIgnoringCase('baseline', $text, $name);
		}
		$this->assertStringContainsString("'Zero Trust (pfB-ZTA)', 'dnsbl_zta'", self::page('pfblockerng_dnsbl.php'));
		$this->assertStringContainsString('it does not override a <strong>Custom Source</strong> set to <strong>Deny</strong> in a group of an earlier policy.', self::page('pfblockerng_dnsbl.php'));
	}

	public function testTOP1MOfAPolicySaysItsSettingsStillBlock(): void
	{
		$this->assertStringContainsString("pfb_text_html('policy.top1m.help.detail', ['tld_allow' => \$label('tldAllow'), 'idn_mode' => \$label('idnMode')])", self::page('pfblockerng_group_policies.php'));
		$this->assertStringContainsString('What you block yourself, and what <strong>TLD Allow</strong> or <strong>IDN Blocking</strong> blocks, stays blocked in every policy.',
			pfb_text_html('policy.top1m.help.detail', ['tld_allow' => pfb_policy_labels()['tldAllow'], 'idn_mode' => pfb_policy_labels()['idnMode']]));
	}
}
