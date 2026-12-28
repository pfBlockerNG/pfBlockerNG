<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The widget's IP and DNSBL status cells carry their status line in a title attribute. The
 * DNSBL line holds the VIP and ports, so both lines are encoded where they are printed, and
 * the line is built by the helper that strips the poll payload's separators.
 */
final class WidgetStatusTitleWiringTest extends TestCase
{
	private static string $src;

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(__DIR__ . '/../../src/usr/local/www/widgets/widgets/pfblockerng.widget.php');
		if ($src === false) {
			throw new RuntimeException('failed to read the widget');
		}
		self::$src = $src;
	}

	public function testStatusTitlesAreEncodedAtThePrintSite(): void
	{
		$this->assertDoesNotMatchRegularExpression('/title=\\\\"\{\$(pfb_msg|dnsbl_msg)\}\\\\"/', self::$src, 'a status line printed into a title attribute raw');
		$this->assertStringContainsString('title=\"" . pfb_widget_attr($dnsbl_msg) . "\"', self::$src);
		$this->assertStringContainsString('title=\"" . pfb_widget_attr($pfb_msg) . "\"', self::$src);
	}

	public function testDnsblVipLineIsBuiltByTheHelper(): void
	{
		$this->assertDoesNotMatchRegularExpression('/"DNSBL is Active on vip: \{/', self::$src, 'the VIP and ports are interpolated raw into the status line');
		$this->assertStringContainsString("pfb_widget_dnsbl_active_message(\$pfb['dnsbl_vip4'], \$pfb['dnsbl_port'], \$pfb['dnsbl_port_ssl'], \$pfb['dnsbl_vip6'] ?? '')", self::$src);
	}
}
