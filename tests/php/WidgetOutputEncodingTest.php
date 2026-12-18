<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../../src/usr/local/www/widgets/include/widget-pfblockerng.inc';

/**
 * Values the dashboard widget prints into the page come from settings and files that a
 * narrower actor than the administrator can write. Each one reaches the page through one of
 * three helpers: pfb_widget_text() (one line of plain text for the widget's '||'-and-newline
 * delimited poll payload), pfb_widget_attr() (the same text encoded for an HTML attribute
 * or element) and pfb_widget_dnsbl_active_message() (the DNSBL status line that holds the
 * VIP and ports).
 */
final class WidgetOutputEncodingTest extends TestCase
{
	private const MARKUP = "\"><img src=x title=t>||\r\nnext";

	public function testTextIsOneLineWithoutTheFieldSeparator(): void
	{
		$text = pfb_widget_text(self::MARKUP);

		$this->assertStringNotContainsString('||', $text);
		$this->assertStringNotContainsString('|', $text);
		$this->assertStringNotContainsString("\n", $text);
		$this->assertStringNotContainsString("\r", $text);
		$this->assertStringContainsString('next', $text, 'the rest of the value survives');
	}

	public function testTextLeavesAnOrdinaryValueAlone(): void
	{
		$this->assertSame('DNSBL is Active on vip: 10.10.10.1 ports: 8081 & 8443', pfb_widget_text('DNSBL is Active on vip: 10.10.10.1 ports: 8081 & 8443'));
	}

	public function testAttrEncodesMarkupAndQuotes(): void
	{
		$attr = pfb_widget_attr(self::MARKUP);

		$this->assertStringNotContainsString('<', $attr);
		$this->assertStringNotContainsString('>', $attr);
		$this->assertStringNotContainsString('"', $attr);
		$this->assertStringContainsString('&lt;img', $attr);
		$this->assertStringContainsString('&quot;', $attr);
	}

	/**
	 * Given  a value holding a single quote
	 * When   it is encoded for an attribute
	 * Then   the quote is encoded too, so the value cannot close a single-quoted attribute
	 */
	public function testAttrEncodesASingleQuote(): void
	{
		$attr = pfb_widget_attr("x' title='t");

		$this->assertStringNotContainsString("'", $attr, "a single quote is encoded; got {$attr}");
		$this->assertStringContainsString('&#039;', $attr);
	}

	public function testAttrKeepsAValueWithAnInvalidByteRenderable(): void
	{
		$attr = pfb_widget_attr("before\xFFafter");

		$this->assertSame("before\u{FFFD}after", $attr, 'an invalid byte is substituted, not allowed to blank the whole value');
	}

	public function testActiveMessageCarriesTheVipAndPorts(): void
	{
		$this->assertSame(
			'DNSBL is Active on vip: 10.10.10.1 ports: 8081 & 8443',
			pfb_widget_dnsbl_active_message('10.10.10.1', '8081', '8443')
		);
	}

	public function testActiveMessageNeverCarriesMarkupSeparatorOrNewlineFromAPort(): void
	{
		$message = pfb_widget_dnsbl_active_message('10.10.10.1', self::MARKUP, "x||y\nz");

		$this->assertStringNotContainsString('||', $message);
		$this->assertStringNotContainsString("\n", $message);
		$this->assertStringNotContainsString("\r", $message);
		$this->assertStringNotContainsString('"', pfb_widget_attr($message));
		$this->assertStringNotContainsString('<img', pfb_widget_attr($message));
	}
}
