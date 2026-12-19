<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../../src/usr/local/www/widgets/include/widget-pfblockerng.inc';

/**
 * A DNSBL group's name and timestamp come from the resolver's sqlite file, which the resolver
 * process writes. pfb_widget_dnsbl_table() keeps a row only for a group whose name is a word,
 * pfb_widget_packets_link() builds the Packets link from an encoded name, and
 * pfb_widget_js_row() prints one poll row whose fields cannot hold the '||' separator or a
 * line break, so a stored value cannot shift the columns the page script reads.
 */
final class WidgetRowEncodingTest extends TestCase
{
	private const MARKUP = '"><img src=x title=t>';

	/** @param array<string,mixed> $row */
	private function table(array $row): array
	{
		return pfb_widget_dnsbl_table([$row + ['entries' => '5', 'timestamp' => '2026-12-12 01:02:03', 'counter' => '7']], '<up>', '<down>');
	}

	public function testRowForAGroupWhoseNameIsNotAWordIsDropped(): void
	{
		$this->assertSame([], $this->table(['groupname' => self::MARKUP]));
		$this->assertSame([], $this->table(['groupname' => 'a b']));
		$this->assertSame([], $this->table(['groupname' => self::MARKUP, 'entries' => 'disabled']), 'a disabled row is checked too');
	}

	public function testRowForAWordNameIsKeptWithItsValues(): void
	{
		$table = $this->table(['groupname' => 'ADs_Basic']);

		$this->assertSame('5', (string) $table['ADs_Basic']['count']);
		$this->assertSame('<up>', $table['ADs_Basic']['img']);
		$this->assertSame('7', $table['ADs_Basic']['packets']);
		$this->assertSame('DNSBL', $table['ADs_Basic']['type']);
		$this->assertSame('2026-12-12 01:02:03', $table['ADs_Basic']['update']);
	}

	public function testDisabledGroupKeepsTheDownIcon(): void
	{
		$table = $this->table(['groupname' => 'Off_Group', 'entries' => 'disabled']);

		$this->assertSame('disabled', $table['Off_Group']['count']);
		$this->assertSame('<down>', $table['Off_Group']['img']);
	}

	public function testPacketsLinkCarriesTheEncodedName(): void
	{
		$link = pfb_widget_packets_link('filterdnsbl', self::MARKUP, '12');

		$this->assertStringNotContainsString('<img', $link);
		$this->assertStringContainsString('filterdnsbl=' . rawurlencode(self::MARKUP) . '"', $link);
		$this->assertStringContainsString('>12</a>', $link);
	}

	public function testPacketsLinkForAnOrdinaryNameIsUnchanged(): void
	{
		$this->assertSame(
			'<a href="/pfblockerng/pfblockerng_alerts.php?filterip=pfB_PRI1_v4" target="_blank" rel="noopener noreferrer" title="Open &quot;Reports&quot; &gt; &quot;Alerts&quot;" >3</a>',
			pfb_widget_packets_link('filterip', 'pfB_PRI1_v4', '3')
		);
	}

	public function testPollRowHasExactlySixFieldsWhateverTheValues(): void
	{
		$line = pfb_widget_js_row(['a||b', "2\n3", "x\r\ny", "2026||12\n", 'img', 'dnsbl']);

		$this->assertSame(1, substr_count($line, "\n"), 'one row, one line');
		$this->assertStringEndsWith("\n", $line);
		$this->assertCount(6, explode('||', rtrim($line, "\n")));
	}

	public function testPollRowOfOrdinaryValuesIsUnchanged(): void
	{
		$this->assertSame(
			"Alias||1,234||<a href=\"x\">5</a>||2026-12-12 01:02:03||<i class=\"a\"></i>||ip\n",
			pfb_widget_js_row(['Alias', '1,234', '<a href="x">5</a>', '2026-12-12 01:02:03', '<i class="a"></i>', 'ip'])
		);
	}

	public function testALineBreakInAFieldBecomesASpace(): void
	{
		$this->assertSame("Alias||a b||ip\n", pfb_widget_js_row(['Alias', "a\r\nb", 'ip']));
	}

	/** The widget page must build its rows through the helpers: reverting a call site fails here. */
	public function testTheWidgetPageUsesTheHelpersAtEveryPrintSite(): void
	{
		$src = (string) file_get_contents(__DIR__ . '/../../src/usr/local/www/widgets/widgets/pfblockerng.widget.php');

		$this->assertStringContainsString('pfb_widget_dnsbl_table($pfb_dnsbl_rows, $pfb[\'up\'], $pfb[\'down\'])', $src);
		$this->assertStringContainsString("pfb_widget_packets_link('filterdnsbl', (string) \$pfb_alias, \$values['packets'])", $src);
		$this->assertStringContainsString("pfb_widget_packets_link('filterip', (string) \$pfb_alias, \$values['packets'])", $src);
		$this->assertStringContainsString('print pfb_widget_js_row(array($alias_html,', $src);
		$this->assertStringContainsString("pfb_widget_attr(\"{\$res['lastipclear']}\")", $src);
		$this->assertStringContainsString("pfb_widget_attr(\"{\$res['lastdnsblclear']}\")", $src);
		$this->assertDoesNotMatchRegularExpression('/\$packets\s*=\s*"<a[^;]*\$pfb_alias/', $src, 'a Packets link built from the raw alias');
	}
}
