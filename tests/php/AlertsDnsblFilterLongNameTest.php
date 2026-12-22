<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * The "DNSBL - Domain" filter is matched against the whole logged name, and the whole CNAME target, of a DNSBL row. The
 * table cell shortens a long name; that never decides which rows a filter lists or hides.
 */
#[CoversFunction('convert_dnsbl_log')]
final class AlertsDnsblFilterLongNameTest extends TestCase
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

	/** The row the report prints for a block of $name under the domain filter $filter, or '' when the filter hides it. */
	private function row(string $mode, string $name, string $filter, ?string $target = NULL): string
	{
		$GLOBALS['filterfieldsarray'] = [1 => [8 => $filter]];
		$GLOBALS['dnsblfilterlimit'] = FALSE;
		ob_start();
		try {
			convert_dnsbl_log($mode, ['DNSBL-python', '2026-01-01 00:00:00', $name, '10.0.0.9', 'Python',
				$target === NULL ? 'DNSBL' : 'DNSBL_CNAME', 'Group', $target ?? $name, 'Feed', '+', 'A']);
		} finally {
			$html = (string) ob_get_clean();
		}
		return $html;
	}

	/** A name of $length characters under c2.example.net. */
	private static function longName(int $length): string
	{
		$suffix = '.c2.example.net';
		return 'a' . str_repeat('b', $length - 1 - strlen($suffix)) . $suffix;
	}

	/** @return array<string, array{string, int, int}> mode, the length from which a name is shortened, characters shown */
	public static function nameWidths(): array
	{
		return ['Alerts' => ['Reports', 60, 59], 'Unified' => ['Unified', 40, 39]];
	}

	#[TestWith(['Reports', 60], 'Alerts')]
	#[TestWith(['Unified', 40], 'Unified')]
	public function testFilterMatchesTheEndOfALongName(string $mode, int $gate): void
	{
		foreach ([$gate - 1, $gate, $gate + 60] as $length) {
			$name = self::longName($length);
			foreach (['c2.example.net', '\.net$', "^{$name}$"] as $filter) {
				$this->assertNotSame('', $this->row($mode, $name, $filter), "{$length} characters, filter [{$filter}]");
			}
			$this->assertSame('', $this->row($mode, $name, '!c2.example.net'), "{$length} characters, negated filter");
			$this->assertSame('', $this->row($mode, $name, 'other.example.net'), "{$length} characters, another domain");
		}
	}

	#[DataProvider('nameWidths')]
	public function testTheCellStillShortensALongName(string $mode, int $gate, int $shown): void
	{
		$short = self::longName($gate - 1);
		$this->assertStringContainsString("<td>{$short}<", $this->row($mode, $short, 'example'));

		$long = self::longName($gate);
		$row = $this->row($mode, $long, 'example');
		$this->assertStringContainsString('<td>' . substr($long, 0, $shown) . '<small>...</small><', $row);
		$this->assertStringNotContainsString("<td>{$long}", $row, 'the cell keeps its width');
	}

	/** @return array<string, array{string, int, int}> mode, the length from which a CNAME target is shortened, characters shown */
	public static function targetWidths(): array
	{
		return ['Alerts' => ['Reports', 52, 51], 'Unified' => ['Unified', 32, 31]];
	}

	#[DataProvider('targetWidths')]
	public function testFilterMatchesTheEndOfALongCnameTarget(string $mode, int $gate, int $shown): void
	{
		foreach ([$gate - 1, $gate, $gate + 60] as $length) {
			$target = self::longName($length);
			$row = $this->row($mode, 'www.example.org', 'c2.example.net', $target);
			$this->assertNotSame('', $row, "{$length} characters");
			$this->assertSame('', $this->row($mode, 'www.example.org', '!c2.example.net', $target), "{$length} characters, negated");
			$cell = $length < $gate ? $target : substr($target, 0, $shown) . '<small>...</small>';
			$this->assertStringContainsString("<td>Domain: www.example.org<br />CNAME: {$cell}<", $row, 'the cell keeps its width');
		}
	}

	/** Given a long name that carries a punycode label, when the filter is its Unicode form, then the row is listed. */
	public function testFilterMatchesTheUnicodeFormOfALongName(): void
	{
		$name = str_repeat('a', 50) . '.xn--bcher-kva.example.net';

		$this->assertNotSame('', $this->row('Reports', $name, 'bücher.example.net'));
		$this->assertNotSame('', $this->row('Reports', $name, 'xn--bcher-kva.example.net'));
	}
}
