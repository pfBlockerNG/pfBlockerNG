<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/AlertsPageLoader.php';
require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';

/**
 * The Reports DNSBL "Date/Hr" and "Date/Hr/Min" panels label each bucket from the date and hour
 * tokens of a dnsbl.log row. The log is written by the resolver's own process, so the tokens are
 * encoded like every other cell; only the separator and the parentheses are markup.
 */
#[CoversFunction('pfb_stats_panel')]
final class StatsDateHrEncodingTest extends TestCase
{
	protected function setUp(): void
	{
		pfb_test_load_alerts_page_functions();
	}

	private function panel(string $type, string $bucket): string
	{
		return pfb_stats_panel($type, ['', 'Date', 'x', FALSE, ''], [$bucket => 3], 'max', [])['html'];
	}

	/** @return list<array{string}> */
	public static function types(): array
	{
		return [['dnsbldatehr'], ['dnsbldatehrmin']];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('types')]
	public function testMarkupInTheDateTokenIsText(string $type): void
	{
		$html = $this->panel($type, '2026-12-12<img/src=x/title=t> 05');

		$this->assertStringNotContainsString('<img', $html);
		$this->assertStringContainsString('2026-12-12&lt;img/src=x/title=t&gt;&emsp;(05)', $html);
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('types')]
	public function testMarkupInTheHourTokenIsText(string $type): void
	{
		$html = $this->panel($type, '2026-12-12 <script>x</script>');

		$this->assertStringNotContainsString('<script>x', $html);
		$this->assertStringContainsString('&lt;script&gt;x&lt;/script&gt;', $html);
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('types')]
	public function testOrdinaryBucketKeepsTheSeparatorAndParentheses(string $type): void
	{
		$this->assertStringContainsString('2026-12-12&emsp;(05)</td>', $this->panel($type, '2026-12-12 05'));
		$this->assertStringContainsString('2026-12-12&emsp;(05:30)</td>', $this->panel($type, '2026-12-12 05:30'));
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('types')]
	public function testBucketWithoutAnHourRendersEncoded(string $type): void
	{
		$html = $this->panel($type, '2026-12-12"><b>');

		$this->assertStringNotContainsString('<b>', $html);
		$this->assertStringContainsString('2026-12-12&quot;&gt;&lt;b&gt;', $html);
	}
}
