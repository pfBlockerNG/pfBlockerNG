<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The Firewall 'Auto' Rule Order help must state the real order_0 default (issue #2895).
 */
final class IpRuleOrderHelpParityTest extends TestCase
{
	private const PAGE = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_ip.php';

	/** The help's stated default is the order_0 option label. */
	public function testStatedDefaultIsTheOrderZeroLabel(): void
	{
		$source = file_get_contents(self::PAGE);
		self::assertIsString($source, 'the IP page must be readable');
		$this->assertStringContainsString("'order_0' => pfb_text('ip.rule_order.order_0')", $source);
		$this->assertStringContainsString("pfb_text_html('ip.rule_order.default', ['value' => \$options_pass_order['order_0']])", $source);
		$this->assertSame('Default Order:<strong>' . htmlspecialchars(pfb_text('ip.rule_order.order_0')) . '</strong>',
			pfb_text_html('ip.rule_order.default', ['value' => pfb_text('ip.rule_order.order_0')]));
	}
}
