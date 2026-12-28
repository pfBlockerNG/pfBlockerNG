<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * A DNS Reply or DNSBL row shows a name in the letter case the client queried it with, and the stored lists are in lower
 * case. The Alerts actions compare the two without case: blocking a name removes its DNSBL Whitelist entry however the
 * row spells it, and the row of a whitelisted name shows the trash can that deletes the stored entry.
 *
 * The dnsbl_add handler is top-level page code, so its body is cut out of the page and run in a namespace of its own,
 * where the redirect and the calls that reload the resolver are recorded instead of made.
 */
#[CoversFunction('dnsbl_whitelist_type')]
#[CoversFunction('convert_dns_reply_log')]
final class AlertsBlockDomainCaseTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const CUSTOM = 'installedpackages/pfblockerngdnsbl/config/0/custom';

	/** @var array<string, mixed> */
	private array $savedGlobals = [];
	private string $tmp = '';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'clists', 'counter', 'local_hosts', 'filterfieldsarray', 'pfbentries', 'skipcount',
			'dnsfilterlimit', 'dnsfilterlimitentries', 'pfb_test_write_config_calls', 'pfb_test_block_calls'] as $name) {
			$this->savedGlobals[$name] = $GLOBALS[$name] ?? NULL;
		}
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_block_' . bin2hex(random_bytes(6));
		mkdir($this->tmp);
		// a stored add flags its Custom List in dnsdir and marks the change pending
		$GLOBALS['pfb'] = ['filterlogentries' => FALSE, 'dnsdir' => $this->tmp, 'pending_marker' => "{$this->tmp}/pending"];
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$_POST = [];
		foreach ($this->savedGlobals as $name => $value) {
			if ($value === NULL) {
				unset($GLOBALS[$name]);
			} else {
				$GLOBALS[$name] = $value;
			}
		}
		rmdir_recursive($this->tmp);
	}

	/**
	 * Post the Block action for $domain over a stored whitelist and one DNSBL Group Custom List, "DNSBL_Mine".
	 *
	 * @param list<string> $whitelist
	 * @param list<string> $custom
	 * @return array{whitelist: list<string>, custom: list<string>, message: string, calls: list<string>}
	 */
	private function block(string $domain, bool $wildcard, array $whitelist, array $custom = []): array
	{
		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "elseif (isset(\$_POST['dnsbl_add'])");
		$this->assertNotFalse($start, 'anchor: the dnsbl_add handler');
		$start = (int) strpos($source, "\n", $start);
		$end = strpos($source, "\n\t}\n", $start);
		$this->assertNotFalse($end, 'anchor: the end of the dnsbl_add handler');
		$body = str_replace('exit;', 'return;', substr($source, $start, $end - $start));

		$namespace = 'AlertsBlockDomainCase' . bin2hex(random_bytes(4));
		eval("namespace {$namespace}; use PfbConfig;"
			. 'function header(string $line): void { $GLOBALS["pfb_test_block_calls"][] = $line; }'
			. 'function pfb_unbound_python_whitelist($mode = ""): void { $GLOBALS["pfb_test_block_calls"][] = "whitelist"; }'
			. 'function pfb_unbound_python_sources_whitelist(): void {}'
			. 'function pfb_reload_unbound(...$args): bool { $GLOBALS["pfb_test_block_calls"][] = "reload"; return TRUE; }'
			. 'function pfb_unbound_py_ccache_flush(array $names): void {'
			. '	$GLOBALS["pfb_test_block_calls"][] = "flush " . implode(",", $names); }'
			. "function handler(array \$clists): void { global \$pfb; \$alert_view = 'reply';\n{$body}\n}");

		$GLOBALS['pfb_test_block_calls'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		PfbConfig::write('dnsbl/whitelist', base64_encode(implode("\r\n", $whitelist)));
		config_set_path(self::CUSTOM, base64_encode(implode("\r\n", $custom)));
		$_POST = ['dnsbl_add' => 'true', 'domain' => $domain, 'dnsbl_customlist' => 'DNSBL_Mine',
			'dnsbl_wildcard' => $wildcard ? 'true' : 'false', 'alert_view' => 'reply'];
		("{$namespace}\\handler")([
			'dnsblwhitelist' => ['data' => $this->stored((string) PfbConfig::read('dnsbl/whitelist'))],
			'dnsbl'          => ['options' => ['DNSBL_Mine'],
				'DNSBL_Mine' => ['base64_idx' => 0, 'data' => $this->stored((string) config_get_path(self::CUSTOM))]],
		]);

		$calls = $GLOBALS['pfb_test_block_calls'];
		$redirect = (string) array_pop($calls);
		$this->assertStringStartsWith('Location: ', $redirect, 'the handler ends in its redirect');
		parse_str((string) parse_url(substr($redirect, strlen('Location: ')), PHP_URL_QUERY), $query);
		return [
			'whitelist' => array_keys($this->stored((string) PfbConfig::read('dnsbl/whitelist'))),
			'custom'    => array_keys($this->stored((string) config_get_path(self::CUSTOM))),
			'message'   => (string) ($query['savemsg'] ?? ''),
			'calls'     => $calls,
		];
	}

	/**
	 * A stored list as the page collects it: the decoded name => its line.
	 *
	 * @return array<string, string>
	 */
	private function stored(string $base64): array
	{
		$data = [];
		foreach (pfb_text_area_decode($base64, TRUE, TRUE, TRUE) as $line) {
			$data[trim($line[0])] = rtrim(implode(' ', $line)) . "\r\n";
		}
		return $data;
	}

	/** @return array<string, array{string, bool, list<string>}> */
	public static function whitelistedNames(): array
	{
		return [
			'lower case, wildcard entry' => ['ads.partner.example', TRUE, ['.ads.partner.example']],
			'mixed case, wildcard entry' => ['ADS.Partner.example', TRUE, ['.ads.partner.example']],
			'mixed case, exact entries'  => ['ADS.Partner.Example', FALSE, ['ads.partner.example', 'www.ads.partner.example']],
			'upper-case www. prefix'     => ['WWW.ADS.partner.example', FALSE, ['ads.partner.example', 'www.ads.partner.example']],
			'its CNAME target too'       => ['ADS.partner.example', FALSE,
				['ads.partner.example', 'edge.example.net # CNAME for (ads.partner.example)']],
		];
	}

	/**
	 * Given  a whitelisted name and an unrelated whitelist entry
	 * When   a row that spells the name in any letter case is blocked
	 * Then   its whitelist entries are gone, the other entry stays, and the page says the whitelist entry was removed
	 *
	 * @param list<string> $entries
	 */
	#[DataProvider('whitelistedNames')]
	public function testBlockRemovesTheWhitelistEntryInAnyLetterCase(string $posted, bool $wildcard, array $entries): void
	{
		$run = $this->block($posted, $wildcard, [...$entries, 'keep.example.org']);

		$this->assertSame(['keep.example.org'], $run['whitelist'], "blocking [{$posted}] must leave only the unrelated entry");
		$this->assertStringContainsString('Removed [ ads.partner.example ] from the DNSBL Whitelist.', $run['message']);
		$this->assertSame([strtolower($posted)], $run['custom']);
		$this->assertSame(['whitelist', 'reload', 'flush ' . strtolower($posted)], $run['calls']);
	}

	/**
	 * Given  a name that is already in the Custom List and not whitelisted
	 * When   a row that spells it with capital letters is blocked
	 * Then   nothing is written twice and the page says the name is already there
	 */
	public function testBlockFindsAListedNameInAnyLetterCase(): void
	{
		$run = $this->block('ADS.Partner.example', FALSE, ['keep.example.org'], ['ads.partner.example']);

		$this->assertSame(['ads.partner.example'], $run['custom']);
		$this->assertSame(['keep.example.org'], $run['whitelist']);
		$this->assertStringContainsString('already exists in DNSBL Group', $run['message']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'an unchanged list is not saved again');
		$this->assertSame([], $run['calls'], 'an unchanged list reloads nothing');
	}

	/** @return array<string, array{bool, list<string>, list<string>, string}> */
	public static function wildcardEntriesThatStay(): array
	{
		return [
			'"2. Block", the name\'s own wildcard'          => [FALSE, ['.ads.partner.example'], ['.ads.partner.example'],
				'[ .ads.partner.example ]'],
			'"2. Block", a parent wildcard'                => [FALSE, ['.partner.example'], ['.partner.example'], '[ .partner.example ]'],
			'"1. Wildcard Block", a parent wildcard'       => [TRUE, ['.partner.example'], ['.partner.example'], '[ .partner.example ]'],
			'"2. Block", the exact entry and a parent'     => [FALSE, ['ads.partner.example', '.partner.example'], ['.partner.example'],
				'[ .partner.example ]'],
			'"1. Wildcard Block", its own and a parent'    => [TRUE, ['.ads.partner.example', '.partner.example'], ['.partner.example'],
				'[ .partner.example ]'],
			'"2. Block", its own and a parent'             => [FALSE, ['.ads.partner.example', '.partner.example'],
				['.ads.partner.example', '.partner.example'], '[ .ads.partner.example ], [ .partner.example ]'],
			'"1. Wildcard Block", a wildcard of the TLD'  => [TRUE, ['.example'], ['.example'], '[ .example ]'],
			'"2. Block", its own wildcard with a trailing dot' => [FALSE, ['.ads.partner.example.'], ['.ads.partner.example.'],
				'[ .ads.partner.example. ]'],
			'"1. Wildcard Block", its own wildcard with a trailing dot' => [TRUE, ['.ads.partner.example.'], ['.ads.partner.example.'],
				'[ .ads.partner.example. ]'],
			'"1. Wildcard Block", the TLD with a trailing dot' => [TRUE, ['.example.'], ['.example.'], '[ .example. ]'],
		];
	}

	/**
	 * Issue #5400. Given  a wildcard whitelist entry that covers the name, and that the chosen Block does not remove
	 * When   the name is blocked
	 * Then   the entry stays, and the page says which entry still whitelists the name
	 *
	 * @param list<string> $entries
	 * @param list<string> $kept
	 */
	#[DataProvider('wildcardEntriesThatStay')]
	public function testBlockNamesAWildcardEntryThatStillWhitelistsTheName(bool $wildcard, array $entries, array $kept, string $named): void
	{
		$run = $this->block('ads.partner.example', $wildcard, [...$entries, 'keep.example.org']);

		$this->assertSame([...$kept, 'keep.example.org'], $run['whitelist'], 'only the entries the chosen Block removes are gone');
		$this->assertSame(['ads.partner.example'], $run['custom']);
		$this->assertStringContainsString("[ ads.partner.example ] is still whitelisted by {$named}: delete it from the DNSBL Whitelist "
			. 'to block the name.', $run['message']);
	}

	/**
	 * Issue #5400. Given  only exact entries of the name, or an entry the wildcard Block removes, or a wildcard of another
	 * name, or a wildcard whose comment names the name, which Block drops with its CNAME entries
	 * When   the name is blocked
	 * Then   the page says nothing of an entry that still whitelists it
	 *
	 * @param list<string> $entries
	 */
	#[TestWith([FALSE, ['ads.partner.example', 'www.ads.partner.example']])]
	#[TestWith([TRUE, ['.ads.partner.example']])]
	#[TestWith([FALSE, ['.other.partner.example', '.partner.example.org']])]
	#[TestWith([FALSE, ['ads.partner.example', '.partner.example # note (ADS.Partner.example)']])]
	public function testBlockNamesNoEntryWhenNoneStillWhitelistsTheName(bool $wildcard, array $entries): void
	{
		$run = $this->block('ads.partner.example', $wildcard, [...$entries, 'keep.example.org']);

		$this->assertStringNotContainsString('still whitelisted', $run['message']);
		$this->assertNotContains('ads.partner.example', $run['whitelist']);
	}

	/**
	 * Issue #5400. Given  a whitelisted name and a CNAME entry whose comment names it with capital letters
	 * When   the name is blocked
	 * Then   the CNAME entry goes with it
	 */
	public function testBlockRemovesACnameEntryWhoseCommentHasCapitals(): void
	{
		$run = $this->block('ads.partner.example', FALSE,
			['ads.partner.example', 'edge.example.net # CNAME for (ADS.Partner.example)', 'keep.example.org']);

		$this->assertSame(['keep.example.org'], $run['whitelist']);
	}

	/**
	 * Issue #5400. Given  a whitelisted name and a CNAME entry whose comment names it with capital letters
	 * When   the name's whitelist entry is deleted from the page (the trash can)
	 * Then   the CNAME entry goes with it, and an unrelated entry stays
	 */
	public function testDeletingAWhitelistEntryRemovesACnameEntryWhoseCommentHasCapitals(): void
	{
		$source = php_strip_whitespace(self::ALERTS_PHP);
		$start = strpos($source, "case 'delete_domain':");
		$end = strpos($source, "case 'delete_exclusion':", (int) $start);
		$this->assertNotFalse($start, 'anchor: the delete_domain case');
		$this->assertNotFalse($end, 'anchor: the delete_exclusion case after it');
		$namespace = 'AlertsDeleteDomainCase' . bin2hex(random_bytes(4));
		eval("namespace {$namespace}; use PfbConfig;"
			. 'function pfb_unlock(...$args): void {}'
			. 'function handler(string $entry, array $clists): void { global $pfb; $dnsbl_unlock = []; $type = ""; $dnsbl_py_changes = FALSE;'
			. ' switch ($_POST["entry_delete"]) { ' . substr($source, $start, $end - $start) . ' } }');

		$whitelist = ['ads.partner.example', 'edge.example.net # CNAME for (ADS.Partner.example)', 'keep.example.org'];
		PfbConfig::write('dnsbl/whitelist', base64_encode(implode("\r\n", $whitelist)));
		$_POST = ['entry_delete' => 'delete_domain'];
		("{$namespace}\\handler")('ads.partner.example',
			['dnsblwhitelist' => ['data' => $this->stored((string) PfbConfig::read('dnsbl/whitelist'))]]);

		$this->assertSame(['keep.example.org'], array_keys($this->stored((string) PfbConfig::read('dnsbl/whitelist'))));
	}

	private function replyRow(string $domain): string
	{
		$GLOBALS['clists'] = [
			'dnsbl'                  => ['options' => ['DNSBL_Mine']],
			'dnsblwhitelist'         => ['data' => ['cdn.partner.example' => "cdn.partner.example\r\n"]],
			'tld_wildcard_exclusion' => ['data' => []],
		];
		$GLOBALS['local_hosts'] = ['10.0.0.9' => ''];
		$GLOBALS['filterfieldsarray'] = [];
		$GLOBALS['counter'] = ['DNS' => 0, 'Unified' => 0];
		$GLOBALS['pfbentries'] = 1000;
		$GLOBALS['skipcount'] = 0;
		$GLOBALS['dnsfilterlimit'] = FALSE;
		$GLOBALS['dnsfilterlimitentries'] = 100;
		ob_start();
		try {
			convert_dns_reply_log('Reports', ['DNS-reply', '2026-01-01 00:00:00', 'reply', 'A', 'A', '300', $domain, '10.0.0.9',
				'198.51.100.9', 'US']);
		} finally {
			$html = (string) ob_get_clean();
		}
		return $html;
	}

	/**
	 * Given  a whitelisted name
	 * When   a DNS Reply row spells it with capital letters
	 * Then   the row shows the trash can, which names the stored entry, and not the "+" that adds the name to DNSBL
	 */
	public function testTheRowOfAWhitelistedNameShowsTheTrashCanInAnyLetterCase(): void
	{
		foreach (['cdn.partner.example', 'CDN.Partner.example'] as $logged) {
			$row = $this->replyRow($logged);
			$this->assertStringContainsString('id="DNSBLWT|delete_domain|cdn.partner.example"', $row, "row of [{$logged}]");
			$this->assertStringNotContainsString('DNSBLWT|dnsbl_add|', $row, "row of [{$logged}]");
			$this->assertStringContainsString(">{$logged}</td>", $row, 'the row still shows the name as it was logged');
		}

		$other = $this->replyRow('CDN.other.example');
		$this->assertStringContainsString('DNSBLWT|dnsbl_add|CDN.other.example|', $other, 'a name that is not whitelisted keeps the "+"');
		$this->assertStringNotContainsString('delete_domain', $other);
	}

	/**
	 * Given  a whitelisted name that a wildcard entry of a feed blocks
	 * When   its DNSBL row spells it with capital letters
	 * Then   the trash can's dialog has the note of the lower-case row. Issue #5689: an exact entry of the queried name
	 *        lifts a TLD row's block, so no note says "still blocked", also when the zone is another domain
	 */
	public function testTheNoteOfTheTrashCanDoesNotDependOnLetterCase(): void
	{
		$clists = ['dnsblwhitelist' => ['data' => ['cdn.partner.example' => "cdn.partner.example\r\n"]]];
		$note = static fn (string $logged, string $evaluated): string => dnsbl_whitelist_type(
			['2' => $logged, '5' => 'TLD', '6' => 'Group', '7' => $evaluated, '8' => 'Feed'], $clists, FALSE, TRUE, $evaluated)[0];

		$this->assertStringNotContainsString('still being Wildcard blocked', $note('cdn.partner.example', 'cdn.partner.example'));
		$this->assertSame($note('cdn.partner.example', 'cdn.partner.example'), $note('CDN.Partner.example', 'cdn.partner.example'));
		$this->assertStringNotContainsString('still being Wildcard blocked', $note('CDN.Partner.example', 'partner.example'));
		$this->assertSame($note('cdn.partner.example', 'partner.example'), $note('CDN.Partner.example', 'partner.example'));
	}
}
