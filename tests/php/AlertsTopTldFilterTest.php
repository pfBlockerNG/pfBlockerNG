<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/AlertsPageLoader.php';
require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';

/**
 * Issue #5390: the Top TLD panel of the DNSBL Stats counts each event under the TLD of the queried name. Its filter
 * button lists the events its row counts: those whose queried name ends in that TLD, also when the report shows the
 * name with its Unicode form beside it (an xn-- label) or with a CNAME target after it, and not those whose CNAME
 * target alone ends in it.
 *
 * The button's value is taken from the rendered panel, put through the page's own step for a Stats filter button, and
 * matched by convert_dnsbl_log() against each row as the report renders it.
 */
#[CoversFunction('pfb_stats_panel')]
final class AlertsTopTldFilterTest extends TestCase
{
	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	public static function setUpBeforeClass(): void
	{
		pfb_test_load_alerts_page_functions();
	}

	protected function setUp(): void
	{
		foreach (['pfb', 'pfb_webgui_dark', 'local_hosts', 'dnsbl_int', 'filterfieldsarray', 'clists', 'dnsbl_unlock', 'dup', 'counter',
			'pfbentries', 'skipcount', 'dnsblfilterlimit', 'dnsblfilterlimitentries', 'pfb_filter_off'] as $name) {
			$this->savedGlobals[$name] = $GLOBALS[$name] ?? NULL;
		}
		$GLOBALS['pfb'] = ['filterlogentries' => TRUE, 'unidnsbl' => 'none'];
		$GLOBALS['pfb_webgui_dark'] = $GLOBALS['pfb_filter_off'] = FALSE;
		$GLOBALS['local_hosts'] = $GLOBALS['dnsbl_int'] = $GLOBALS['dnsbl_unlock'] = [];
		$GLOBALS['clists'] = ['dnsbl' => ['options' => []], 'dnsblwhitelist' => ['data' => []]];
		$GLOBALS['dup'] = ['DNSBL' => 0];
		$GLOBALS['counter'] = ['DNSBL' => 0, 'Unified' => 0];
		$GLOBALS['pfbentries'] = 1000;
		$GLOBALS['skipcount'] = 0;
		$GLOBALS['dnsblfilterlimit'] = FALSE;
		$GLOBALS['dnsblfilterlimitentries'] = 100;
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

	/** The DNSBL domain filter that the filter button of the Top TLD row of $tld posts, as the page stores it. */
	private function buttonFilter(string $tld): string
	{
		$html = pfb_stats_panel('dnsbltld', ['Top TLD', 'Found', 'TLD(s)', FALSE, ''], [$tld => 3], 'max', [])['html'];
		$this->assertMatchesRegularExpression('/name="filterlogentries_submit_dnsbltld"[^>]* value="([^"]*)"/', $html);
		preg_match('/name="filterlogentries_submit_dnsbltld"[^>]* value="([^"]*)"/', $html, $m);
		return pfb_filter(html_entity_decode($m[1], ENT_QUOTES | ENT_HTML5), PFB_FILTER_HTML, 'test');
	}

	/** Whether the report lists a block of $name (with the CNAME target $target) under the DNSBL domain filter $filter. */
	private function listed(string $filter, string $name, ?string $target = NULL): bool
	{
		$GLOBALS['filterfieldsarray'] = [1 => [8 => $filter]];
		$GLOBALS['dnsblfilterlimit'] = FALSE;
		ob_start();
		try {
			convert_dnsbl_log('Reports', ['DNSBL-python', '2026-01-01 00:00:00', $name, '10.0.0.9', 'Python',
				$target === NULL ? 'DNSBL' : 'DNSBL_CNAME', 'Group', $target ?? $name, 'Feed', '+', 'A']);
		} finally {
			$html = (string) ob_get_clean();
		}
		return $html !== '';
	}

	/** @return array<string, array{string, string, ?string}> the TLD, the queried name and its CNAME target */
	public static function countedRows(): array
	{
		return [
			'a plain name'                         => ['net', 'ads.example.net', NULL],
			'a name with an xn-- label'            => ['net', 'ads.xn--bcher-kva.net', NULL],
			'a name under an xn-- TLD'             => ['xn--p1ai', 'ads.xn--e1afmkfd.xn--p1ai', NULL],
			'a CNAME row'                          => ['net', 'ads.example.net', 'edge.cdn.example.com'],
			'a CNAME row whose target is the same' => ['net', 'ads.example.net', 'edge.cdn.example.net'],
			'a CNAME row of a name with xn--'      => ['net', 'ads.xn--bcher-kva.net', 'edge.cdn.example.com'],
		];
	}

	/**
	 * Given  a DNSBL event that the Top TLD row of $tld counts, its queried name ending in $tld
	 * When   the report is filtered by that row's button
	 * Then   the event is listed
	 */
	#[DataProvider('countedRows')]
	public function testTheButtonListsAnEventItsRowCounts(string $tld, string $name, ?string $target): void
	{
		$this->assertTrue($this->listed($this->buttonFilter($tld), $name, $target), "{$name} -> " . ($target ?? '(none)'));
	}

	/** @return array<string, array{string, ?string}> the queried name and its CNAME target, neither counted under net */
	public static function otherRows(): array
	{
		return [
			'another TLD'                              => ['ads.example.com', NULL],
			'a TLD that starts with it'                => ['ads.example.network', NULL],
			'a label that ends in it'                  => ['ads.example.dotnet', NULL],
			'a CNAME row whose target alone ends in it' => ['ads.example.org', 'edge.cdn.example.net'],
			'a name with an xn-- label under another TLD' => ['ads.xn--bcher-kva.com', NULL],
		];
	}

	/**
	 * Given  a DNSBL event whose queried name does not end in .net, so the Top TLD row of net does not count it
	 * When   the report is filtered by that row's button
	 * Then   the event is not listed
	 */
	#[DataProvider('otherRows')]
	public function testTheButtonLeavesOutAnEventOfAnotherTld(string $name, ?string $target): void
	{
		$this->assertFalse($this->listed($this->buttonFilter('net'), $name, $target), "{$name} -> " . ($target ?? '(none)'));
	}
}
