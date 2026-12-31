<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PfbDnsUpstreamPanelsTest.php';

/**
 * issue #4410: DNS General checks a custom server row as it is typed. A row the save would refuse gets the save's own reasons at
 * once, without asking Core; any other row, Normal ones included (owner, 2026-12-04: "is this going to work?"), is checked by Core's
 * server check for that row alone, bounded as on DNS > Status, and shows the Status table for it.
 */
#[CoversFunction('pfb_dns_custom_row_check')]
#[CoversFunction('pfb_dns_server_check_table')]
#[CoversFunction('pfb_dns_server_check')]
final class PfbDnsRowLiveCheckTest extends TestCase
{
	/** @var list<array{string, array<string, mixed>}> */
	private array $calls = [];

	protected function setUp(): void
	{
		$this->calls = [];
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params): array {
			$this->calls[] = [$method, $params];
			return ['status' => 200, 'body' => ['servers' => [['server' => 'dot://192.0.2.1:853#dns.example', 'host' => 'dns.example',
				'addresses' => [['address' => '192.0.2.1', 'works' => TRUE, 'transport' => 'dot']]]]], 'error' => NULL];
		};
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
	}

	public function testARowTheSaveWouldRefuseShowsWhyAndCoreIsNotAsked(): void
	{
		$check = pfb_dns_custom_row_check(['transport' => 'dot', 'host' => '9.9.9.9', 'address' => 'not an address']);

		$this->assertSame(['IP Address "not an address" is not one IPv4 or IPv6 address.', 'Hostname "9.9.9.9" is not valid. Enter a full DNS name without a port, for example dns.example.net. An IP address is not accepted.'],
			$check['errors']);
		$this->assertStringContainsString('Hostname &quot;9.9.9.9&quot; is not valid. Enter a full DNS name without a port, for example dns.example.net. An IP address is not accepted.', $check['html']);
		$this->assertSame([], $this->calls, 'Core was asked about a row the save refuses');
	}

	/**
	 * Issue #6385: the reasons are plain text, which pfSense escapes on a refused save; the result shown in the row escapes them once,
	 * also a value that already reads as an entity.
	 */
	#[TestWith(['dot', 'Hostname "a&amp;b" is not valid. Enter a full DNS name without a port, for example dns.example.net. An IP address is not accepted.'])]
	#[TestWith(['doh', 'Hostname "a&amp;b" is not valid. Enter a full DNS name, with a port if needed, for example dns.example.net or dns.example.net:8443. An IP address is not accepted.'])]
	public function testARefusedRowShowsItsValuesEscapedOnce(string $transport, string $host): void
	{
		$check = pfb_dns_custom_row_check(['transport' => $transport, 'host' => 'a&amp;b', 'address' => '<1>']);

		$this->assertSame(['IP Address "<1>" is not one IPv4 or IPv6 address.', $host], $check['errors']);
		$this->assertSame('<p class="text-danger">IP Address &quot;&lt;1&gt;&quot; is not one IPv4 or IPv6 address.</p><p class="text-danger">'
			. htmlspecialchars($host) . '</p>', $check['html']);
		$this->assertStringContainsString('a&amp;amp;b', $check['html']);
	}

	public function testAnEncryptedRowIsCheckedByCoreForThatRowAloneAndShowsTheStatusTable(): void
	{
		$check = pfb_dns_custom_row_check(['transport' => 'dot', 'host' => ' dns.example ', 'address' => '192.0.2.1']);

		$this->assertSame([['CheckUpstreamServers', ['row' => ['transport' => 'dot', 'host' => 'dns.example', 'address' => '192.0.2.1']]]],
			$this->calls);
		$this->assertSame([], $check['errors']);
		$this->assertSame(pfb_dns_server_check_table([['server' => 'dot://192.0.2.1:853#dns.example', 'host' => 'dns.example',
			'addresses' => [['address' => '192.0.2.1', 'works' => TRUE, 'transport' => 'dot']]]]), $check['html'], 'the Status table, for this row');
		$this->assertSame([['dns.example', '192.0.2.1', 'DoT', 'works', '']], PfbDnsUpstreamPanelsTest::rows($check['html']));
	}

	public function testANormalRowIsCheckedByCoreToo(): void
	{
		$check = pfb_dns_custom_row_check(['transport' => 'normal', 'host' => 'dns.example', 'address' => '192.0.2.53']);

		$this->assertSame([['CheckUpstreamServers', ['row' => ['transport' => 'normal', 'host' => '', 'address' => '192.0.2.53']]]], $this->calls,
			'a Normal row is asked at its IP Address, its Hostname unused');
		$this->assertSame([], $check['errors']);
	}

	public function testARowWithNeitherFieldIsNotChecked(): void
	{
		$this->assertSame(['ok' => TRUE, 'errors' => [], 'html' => ''], pfb_dns_custom_row_check(['transport' => 'dot', 'host' => ' ', 'address' => '']));
		$this->assertSame([], $this->calls);
	}

	public function testCoreRefusingTheRowSaysWhy(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn (): array => ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument',
			'message' => 'the row cannot be checked', 'fieldErrors' => [['field' => 'row.host', 'message' => 'must be a <DNS> hostname']]]],
			'error' => 'invalid_argument'];

		$check = pfb_dns_custom_row_check(['transport' => 'dot', 'host' => 'dns.example', 'address' => '']);

		$this->assertSame(['This server is not valid: the row cannot be checked: must be a <DNS> hostname'], $check['errors']);
		$this->assertStringContainsString('This server is not valid: the row cannot be checked: must be a &lt;DNS&gt; hostname', $check['html']);
		$this->assertStringNotContainsString('did not answer', $check['html']);
	}

	/** Issue #6424: a Core that runs and could not check says why; the row is not marked in error, and nothing was checked. */
	public function testCoreAnsweringWithAnErrorOfItsOwnSaysWhy(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn (): array => ['status' => 503, 'body' => ['error' => ['code' => 'unavailable',
			'message' => 'interfaces, resolver cannot be read']], 'error' => NULL];

		$check = pfb_dns_custom_row_check(['transport' => 'dot', 'host' => 'dns.example', 'address' => '']);

		$this->assertSame(['ok' => FALSE, 'errors' => [], 'html' => '<div class="alert alert-warning">The server was not checked: unavailable: interfaces, resolver cannot be read.</div>'], $check);
	}

	public function testCoreNotAnsweringSaysSo(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn (): array => ['status' => 0, 'body' => NULL, 'error' => 'down'];

		$check = pfb_dns_custom_row_check(['transport' => 'doh', 'host' => 'dns.example:8443', 'address' => '']);

		$this->assertSame([], $check['errors']);
		$this->assertStringContainsString('The server was not checked: the pfBlockerNG service did not answer.', $check['html']);
	}
}
