<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6189: a DNS Reply row of a name that DNSBL would block, but an allow or a temporary unlock let through, says what allowed it
 * and what would have blocked it, in DNS Reply and in Unified. No other row says so.
 */
#[CoversFunction('pfb_allowed_log_note')]
#[CoversFunction('pfb_policy_log_note')]
#[CoversFunction('convert_dns_reply_log')]
final class AlertsAllowedReplyTest extends TestCase
{
	private const array GLOBALS_USED = ['pfb', 'local_hosts', 'filterfieldsarray', 'clists', 'counter', 'pfbentries', 'skipcount',
		'dnsfilterlimit', 'dnsfilterlimitentries'];

	/** @var array<string, mixed> */
	private array $saved = [];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	protected function setUp(): void
	{
		foreach (self::GLOBALS_USED as $name) {
			if (array_key_exists($name, $GLOBALS)) {
				$this->saved[$name] = $GLOBALS[$name];
			}
		}
		$GLOBALS['pfb'] = ['filterlogentries' => FALSE];
		$GLOBALS['local_hosts'] = ['10.0.0.9' => ''];
		$GLOBALS['filterfieldsarray'] = [];
		$GLOBALS['clists'] = ['dnsbl' => ['options' => []], 'dnsblwhitelist' => ['data' => []], 'tld_wildcard_exclusion' => ['data' => []]];
		$GLOBALS['counter'] = ['DNS' => 0, 'Unified' => 0];
		$GLOBALS['pfbentries'] = 1000;
		$GLOBALS['skipcount'] = 0;
		$GLOBALS['dnsfilterlimit'] = FALSE;
		$GLOBALS['dnsfilterlimitentries'] = 100;
	}

	protected function tearDown(): void
	{
		foreach (self::GLOBALS_USED as $name) {
			unset($GLOBALS[$name]);
			if (array_key_exists($name, $this->saved)) {
				$GLOBALS[$name] = $this->saved[$name];
			}
		}
	}

	/** @return array<string, array{list<string>, string}> what follows the listener's columns, and the note of the row */
	public static function rows(): array
	{
		$small = '<br /><small';
		return [
			'a permit' => [['', 'permit', '.example.test', 'EasyList', 'DNSBL_Ads', 'ads.example.test'],
				"{$small} title=\"DNSBL_Ads: ads.example.test\">Permitted by .example.test. Otherwise blocked by EasyList</small>"],
			'a temporary unlock' => [['', 'unlock', 'ads.example.test', 'EasyList', 'DNSBL_Ads', 'ads.example.test'],
				"{$small} title=\"DNSBL_Ads: ads.example.test\">Temporary unlock of ads.example.test. Otherwise blocked by EasyList</small>"],
			'a temporary unlock in a Group Policy' => [['p.1', 'unlock', 'a.test', 'EasyList', 'DNSBL_Ads', 'a.test'],
				"{$small} title=\"Temporarily unlocked: a.test\">Policy: p.1 (Temporarily unlocked)</small>"
				. "{$small} title=\"DNSBL_Ads: a.test\">Temporary unlock of a.test. Otherwise blocked by EasyList</small>"],
			'markup in a name' => [['', 'permit', '<b>', 'a"b', 'G&H', "it's"],
				"{$small} title=\"G&amp;H: it&#039;s\">Permitted by &lt;b&gt;. Otherwise blocked by a&quot;b</small>"],
			'a block without a feed' => [['', 'permit', 'a.test', '', 'DNSBL_Policy', 'a.test'],
				"{$small} title=\"DNSBL_Policy: a.test\">Permitted by a.test. Otherwise blocked by DNSBL_Policy</small>"],
			'a Group Policy' => [['p.1', 'permit', 'a.test', 'EasyList', 'DNSBL_Ads', 'a.test'],
				"{$small} title=\"Permitted: a.test\">Policy: p.1 (Permitted)</small>"
				. "{$small} title=\"DNSBL_Ads: a.test\">Permitted by a.test. Otherwise blocked by EasyList</small>"],
			'a Group Policy that outranked nothing' => [['p.1', 'permit', 'a.test'], "{$small} title=\"Permitted: a.test\">Policy: p.1 (Permitted)</small>"],
			'a row of Baseline' => [[], ''],
			'a row cut off before the entry' => [['', 'permit', 'a.test', 'EasyList'], ''],
		];
	}

	/** @param list<string> $said */
	#[DataProvider('rows')]
	public function testTheRowSaysWhatAllowedTheNameAndWhatWouldBlockIt(array $said, string $note): void
	{
		$fields = ['DNS-reply', '2026-01-01 00:00:00', 'reply', 'A', 'A', '300', 'www.example.test', '10.0.0.9', '198.51.100.9', 'US',
			'UDP', '192.0.2.53', 'LAN', ...$said];
		foreach (['Reports', 'Unified'] as $mode) {
			ob_start();
			try {
				convert_dns_reply_log($mode, $fields);
			} finally {
				$html = (string) ob_get_clean();
			}
			$this->assertStringContainsString("www.example.test{$note}</td>", $html, $mode);
		}
	}

	/** Issue #6608: Unified marks a query of the firewall itself by the type that Core logs, whichever loopback address asked. */
	public function testUnifiedMarksTheRowsOfTheFirewallItself(): void
	{
		foreach ([['resolver', '127.0.0.1', TRUE], ['resolver', '::1', TRUE], ['reply', '10.0.0.9', FALSE], ['reply', '127.0.0.1', FALSE]] as [$type, $client, $marked]) {
			$fields = ['DNS-reply', '2026-01-01 00:00:00', $type, 'A', 'A', '300', 'www.example.test', $client, '198.51.100.9', 'US',
				'UDP', '192.0.2.53', 'LAN'];
			$GLOBALS['pfb']['unireply'] = $GLOBALS['pfb']['unireply2'] = '#123456';
			ob_start();
			try {
				convert_dns_reply_log('Unified', $fields);
			} finally {
				$html = (string) ob_get_clean();
			}
			$this->assertSame($marked, str_contains($html, 'title="DNS Reply (Resolver) Event"'), $client);
			$this->assertSame($marked, str_contains($html, 'background-color:#123456'), $client);
		}
	}
}
