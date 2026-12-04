<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4410: DNS General checks a custom server row as it is typed. A row the save would refuse gets the save's own reasons at
 * once, without asking Core; a Normal row has no certificate to check; an encrypted row is checked by Core's certificate check for
 * that row alone, bounded as the save-time check, and shows the save-time panel's marks and wording.
 */
#[CoversFunction('pfb_dns_custom_row_check')]
final class PfbDnsRowLiveCheckTest extends TestCase
{
	private const GREEN = 'fa-check-circle text-success';

	/** @var list<array{string, array<string, mixed>}> */
	private array $calls = [];

	protected function setUp(): void
	{
		$this->calls = [];
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params): array {
			$this->calls[] = [$method, $params];
			return ['status' => 200, 'body' => ['servers' => [['server' => 'dot://192.0.2.1:853#dns.example', 'host' => 'dns.example',
				'addresses' => ['192.0.2.1'], 'checked' => TRUE, 'transport' => 'dot', 'hostCovered' => TRUE, 'covered' => []]]], 'error' => NULL];
		};
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
	}

	public function testARowTheSaveWouldRefuseShowsWhyAndCoreIsNotAsked(): void
	{
		$check = pfb_dns_custom_row_check(['transport' => 'dot', 'host' => '9.9.9.9', 'address' => 'not an address']);

		$this->assertSame(['the IP Address "not an address" is not one IPv4 or IPv6 address.', 'the Hostname "9.9.9.9" is not a DNS hostname.'],
			$check['errors']);
		$this->assertStringContainsString('the Hostname &quot;9.9.9.9&quot; is not a DNS hostname.', $check['html']);
		$this->assertSame([], $this->calls, 'Core was asked about a row the save refuses');
	}

	public function testAnEncryptedRowIsCheckedByCoreForThatRowAloneAndShowsTheSavePanelsMarks(): void
	{
		$check = pfb_dns_custom_row_check(['transport' => 'dot', 'host' => ' dns.example ', 'address' => '192.0.2.1']);

		$this->assertSame([['CheckUpstreamCertificates', ['row' => ['transport' => 'dot', 'host' => 'dns.example', 'address' => '192.0.2.1']]]],
			$this->calls);
		$this->assertSame([], $check['errors']);
		$this->assertMatchesRegularExpression('#<li data-item="dns.example">[^<]*<i class="fa-solid ' . self::GREEN . '"#', $check['html'],
			'the host name the certificate covers has its green tick');
		$this->assertStringContainsString('<li data-item="192.0.2.1">192.0.2.1</li>', $check['html'], 'an address it does not cover has no mark');
	}

	public function testANormalRowHasNoCertificateToCheck(): void
	{
		$check = pfb_dns_custom_row_check(['transport' => 'normal', 'host' => 'dns.example', 'address' => '192.0.2.53']);

		$this->assertSame(['errors' => [], 'html' => ''], $check);
		$this->assertSame([], $this->calls);
	}

	public function testARowWithNeitherFieldIsNotChecked(): void
	{
		$this->assertSame(['errors' => [], 'html' => ''], pfb_dns_custom_row_check(['transport' => 'dot', 'host' => ' ', 'address' => '']));
		$this->assertSame([], $this->calls);
	}

	public function testCoreRefusingTheRowSaysWhy(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn (): array => ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument',
			'message' => 'the row cannot be checked', 'fieldErrors' => [['field' => 'row.host', 'message' => 'must be a <DNS> hostname']]]],
			'error' => 'invalid_argument'];

		$check = pfb_dns_custom_row_check(['transport' => 'dot', 'host' => 'dns.example', 'address' => '']);

		$this->assertSame([], $check['errors']);
		$this->assertStringContainsString('pfBlockerNG Core refused the row: the row cannot be checked: must be a &lt;DNS&gt; hostname', $check['html']);
		$this->assertStringNotContainsString('did not answer', $check['html']);
	}

	public function testCoreNotAnsweringSaysSo(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn (): array => ['status' => 0, 'body' => NULL, 'error' => 'down'];

		$check = pfb_dns_custom_row_check(['transport' => 'doh', 'host' => 'dns.example:8443', 'address' => '']);

		$this->assertSame([], $check['errors']);
		$this->assertStringContainsString('pfBlockerNG Core did not answer, so the certificate was not checked.', $check['html']);
	}
}
