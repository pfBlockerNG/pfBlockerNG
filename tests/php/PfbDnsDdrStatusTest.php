<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

#[CoversFunction('pfb_dns_ddr_status_panel')]
#[CoversFunction('pfb_dns_status_panel')]
final class PfbDnsDdrStatusTest extends TestCase
{
	public function testAppliedPanelKeepsTheNameOutOfTheThreeColumnTable(): void
	{
		$name = 'dns.example.com"><script>';
		$rows = [];
		foreach (['192.0.2.1:53', '[2001:db8::1]:5353'] as $address) {
			$rows[] = ['interface' => 'LAN', 'identity' => 'Interface', 'address' => $address, 'name' => $name,
				'state' => 'matched', 'reason' => ''];
		}
		$doc = new DOMDocument();
		$this->assertTrue($doc->loadXML('<root>' . pfb_dns_ddr_status_panel([
			'notice' => '', 'queried' => NULL, 'rows' => $rows,
		]) . '</root>'));
		$xpath = new DOMXPath($doc);
		$this->assertSame(0, substr_count($doc->textContent, $name), 'the DNS Name belongs to the pfB-DNS Status overview, not the DDR panel');
		$this->assertSame(0, $xpath->query('//script | //button | //th[text()="DNS Name"]')->length);
		$this->assertSame(3, $xpath->query('//thead/tr/th')->length);
		$this->assertSame(2, $xpath->query('//tbody/tr[count(td)=3 and @data-state="matched"]')->length);
		$this->assertSame(2, $xpath->query('//tbody/tr/td[3]/i[contains(@class,"fa-check-circle") and contains(@class,"text-success")]')->length);
		$this->assertSame(2, $xpath->query('//tbody/tr/td[3]/span[@class="sr-only" and contains(text(),"Advertised")]')->length);
		$this->assertSame(0, $xpath->query('//tbody//i[contains(@class,"fa-spinner")]')->length);
		$this->assertSame(0, $xpath->query('//tbody/tr[@data-state="pending"]')->length);
		$this->assertSame(0, $xpath->query('//tbody//i[contains(@class,"text-danger")]')->length);
		$this->assertSame(0, $xpath->query('//*[@id="pfb-dns-ddr-refresh-status"]')->length, 'refresh failures belong to the complete snapshot, not a per-address panel');
		$this->assertSame(1, $xpath->query('//*[@id="pfb-dns-status-ddr"]//*[@id="pfb-dns-status-ddr_panel-body"]')->length);
		$this->assertTrue($doc->loadXML('<root>' . pfb_dns_status_panel([
			'service' => 'Running', 'active' => TRUE, 'dnsbl' => FALSE, 'name' => 'dns.example.com',
			'transports' => NULL, 'ddr' => ['notice' => '', 'queried' => NULL, 'rows' => $rows],
		]) . '</root>'));
		$xpath = new DOMXPath($doc);
		$this->assertSame(1, $xpath->query('//*[@id="pfb-dns-status"]/p[@id="pfb-dns-ddr-refresh-status" and @role="status" and @hidden="hidden"]')->length);
	}

	public function testAccessibleHouseTableEscapesAllValuesAndHasNoManualOrRawControl(): void
	{
		$hostile = '<script>" & label</script>';
		$rows = [];
		foreach (['matched', 'mismatch', 'error', 'timeout', 'budget', 'off', 'no_transport', 'unverified', 'unexpected'] as $state) {
			$rows[] = ['interface' => $hostile, 'identity' => 'Interface', 'address' => '192.0.2.1:53',
				'state' => $state, 'reason' => $hostile];
		}
		$doc = new DOMDocument();
		$this->assertTrue($doc->loadXML('<root>' . pfb_dns_ddr_status_panel(['notice' => $hostile, 'queried' => 'now', 'rows' => $rows]) . '</root>'));
		$xpath = new DOMXPath($doc);
		$this->assertSame(0, $xpath->query('//script | //pre | //form | //a[@id="pfb-dns-ddr-refresh"]')->length);
		$this->assertSame(9, $xpath->query('//tr[@data-address="192.0.2.1:53"]')->length);
		$this->assertSame(1, $xpath->query('//i[contains(@class,"text-success")]')->length);
		$this->assertSame(8, $xpath->query('//i[contains(@class,"text-danger")]')->length);
		$this->assertSame(9, $xpath->query('//span[@class="sr-only"]')->length);
		$this->assertSame($hostile, $xpath->evaluate('string(//tbody/tr/td[1])'));
		$this->assertSame(1, $xpath->query('//div[@class="table-responsive"]/table')->length);
		$this->assertSame('#pfb-dns-status-ddr_panel-body', $xpath->evaluate('string(//a[@data-toggle="collapse"]/@href)'));
	}

	public function testSuccessfulRowsShowOnlyAnIconWithAccessibleDetails(): void
	{
		$reason = 'SVCB matched; name resolution not checked (no owned address mapping)';
		$doc = new DOMDocument();
		$doc->loadXML('<root>' . pfb_dns_ddr_status_panel(['notice' => '', 'queried' => NULL, 'name' => 'dns.example.com', 'rows' => [[
			'interface' => 'Localhost', 'identity' => 'Interface', 'address' => '127.0.0.1:53',
			'state' => 'matched', 'reason' => $reason,
		]]]) . '</root>');
		$xpath = new DOMXPath($doc);
		$this->assertSame('', trim($xpath->evaluate('string(//tbody/tr/td[3]/text())')), 'Successful rows must not repeat prose');
		$this->assertStringContainsString($reason, $xpath->evaluate('string(//tbody/tr/td[3]/i/@title)'));
		$this->assertStringContainsString($reason, $xpath->evaluate('string(//tbody/tr/td[3]/span[@class="sr-only"])'));
	}
}
