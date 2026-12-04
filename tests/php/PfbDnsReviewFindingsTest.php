<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4410 (independent review of #4414): every server name, address and reason the panels show is escaped.
 */
#[CoversFunction('pfb_dns_cert_check_table')]
#[CoversFunction('pfb_dns_upstream_panel')]
final class PfbDnsReviewFindingsTest extends TestCase
{
	public function testServerNamesAndItemsAreEscapedInTextAndAttributes(): void
	{
		$evil = 'x"><script>alert(1)</script>';
		$cert = pfb_dns_cert_check_table([['server' => "dot://{$evil}", 'host' => $evil, 'addresses' => [
			['address' => $evil, 'works' => FALSE, 'transport' => $evil, 'reason' => $evil]]]]);
		$up = pfb_dns_upstream_panel(['serving' => TRUE, 'routes' => [['route' => 'default', 'servers' => [['server' => "dot://{$evil}", 'up' => TRUE]]]]]);
		foreach (['certificate check' => $cert, 'upstream servers' => $up] as $panel => $html) {
			$this->assertStringNotContainsString('<script>', $html, "{$panel}: no raw script");
			$this->assertStringNotContainsString('x">', $html, "{$panel}: no quote that ends an attribute");
		}
		$this->assertStringContainsString('dot://x&quot;&gt;&lt;script&gt;', $up, 'upstream servers: the server name, escaped');
		$this->assertSame(4, substr_count($cert, '<td>x&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;</td>'),
			'certificate check: the server, address, transport and reason cells, escaped');
	}
}
