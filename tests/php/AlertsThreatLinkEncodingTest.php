<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Threat Domain Lookup icon of a report row opens pfblockerng_threats.php for the name the row is about, whatever
 * characters that name holds: read back from the link as a browser sends it, the domain parameter is the logged name.
 */
#[CoversFunction('convert_dns_reply_log')]
#[CoversFunction('convert_dnsbl_log')]
#[CoversFunction('pfb_alerts_unlocked_entry_actions')]
final class AlertsThreatLinkEncodingTest extends TestCase
{
	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	protected function setUp(): void
	{
		foreach (['pfb', 'pfb_webgui_dark', 'local_hosts', 'dnsbl_int', 'filterfieldsarray', 'clists', 'dnsbl_unlock', 'dup', 'counter',
			'pfbentries', 'skipcount', 'dnsblfilterlimit', 'dnsblfilterlimitentries', 'dnsfilterlimit',
			'dnsfilterlimitentries'] as $name) {
			$this->savedGlobals[$name] = $GLOBALS[$name] ?? NULL;
		}
		$GLOBALS['pfb'] = ['filterlogentries' => FALSE, 'unidnsbl' => 'none', 'unireply' => 'none'];
		$GLOBALS['pfb_webgui_dark'] = FALSE;
		$GLOBALS['local_hosts'] = ['10.0.0.9' => ''];
		$GLOBALS['dnsbl_int'] = [];
		$GLOBALS['filterfieldsarray'] = [];
		$GLOBALS['clists'] = ['dnsbl' => ['options' => []], 'dnsblwhitelist' => ['data' => []],
			'tld_wildcard_exclusion' => ['data' => []]];
		$GLOBALS['dnsbl_unlock'] = [];
		$GLOBALS['dup'] = ['DNSBL' => 0];
		$GLOBALS['counter'] = ['DNSBL' => 0, 'DNS' => 0, 'Unified' => 0];
		$GLOBALS['pfbentries'] = 1000;
		$GLOBALS['skipcount'] = 0;
		$GLOBALS['dnsblfilterlimit'] = $GLOBALS['dnsfilterlimit'] = FALSE;
		$GLOBALS['dnsblfilterlimitentries'] = $GLOBALS['dnsfilterlimitentries'] = 100;
	}

	protected function tearDown(): void
	{
		foreach ($this->savedGlobals as $name => $value) {
			if ($value === NULL) {
				unset($GLOBALS[$name]);
			} else {
				$GLOBALS[$name] = $value;
			}
		}
	}

	/** @return array<string, array{string}> */
	public static function names(): array
	{
		return [
			'plain'          => ['host.example.com'],
			'number sign'    => ['host.example.com#.example.net'],
			'percent escape' => ['host%2eexample.com.example.net'],
			'plus sign'      => ['a+b.example.net'],
			'ampersand'      => ['a&host=1.example.net'],
			'markup'         => ['a"<b>.example.net'],
		];
	}

	/** The domain parameter a browser sends for the Threat Domain Lookup link in $html (a fragment is never sent). */
	private function linkedDomain(string $html): string
	{
		$this->assertSame(1, preg_match('#href="(/pfblockerng/pfblockerng_threats\.php\?domain=[^"]*)"#', $html, $match),
			"no Threat Domain Lookup link in: {$html}");
		$url = explode('#', html_entity_decode($match[1], ENT_QUOTES | ENT_HTML5, 'UTF-8'), 2)[0];
		parse_str((string) substr($url, (int) strpos($url, '?') + 1), $query);
		$this->assertSame(['domain'], array_keys($query), "the link carries one parameter: {$url}");
		return (string) $query['domain'];
	}

	private function render(callable $row): string
	{
		ob_start();
		try {
			$row();
		} finally {
			$html = (string) ob_get_clean();
		}
		return $html;
	}

	#[DataProvider('names')]
	public function testDnsReplyRowLinksToTheWholeName(string $name): void
	{
		foreach (['Reports', 'Unified'] as $mode) {
			$html = $this->render(static fn () => convert_dns_reply_log($mode, ['DNS-reply', '2026-01-01 00:00:00', 'reply', 'A', 'A',
				'300', $name, '10.0.0.9', '198.51.100.9', 'US']));
			$this->assertSame($name, $this->linkedDomain($html), $mode);
		}
	}

	#[DataProvider('names')]
	public function testDnsblRowLinksToTheWholeName(string $name): void
	{
		foreach (['Reports', 'Unified'] as $mode) {
			$html = $this->render(static fn () => convert_dnsbl_log($mode, ['DNSBL-python', '2026-01-01 00:00:00', $name, '10.0.0.9',
				'Python', 'Python', 'Group', $name, 'Feed', '+', 'A']));
			$this->assertSame($name, $this->linkedDomain($html), $mode);
		}
	}

	#[DataProvider('names')]
	public function testUnlockedDomainRowLinksToTheWholeName(string $name): void
	{
		foreach ([FALSE, TRUE] as $lock) {	// a temporary unlock, and a temporary lock
			$actions = pfb_alerts_unlocked_entry_actions('dnsbl', $name, 'DNSBL', $GLOBALS['clists'], $lock);
			$this->assertSame($name, $this->linkedDomain($actions['alert']));
		}
	}
}
