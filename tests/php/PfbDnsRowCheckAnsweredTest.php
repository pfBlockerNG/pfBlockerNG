<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * PR #4414 (CodeRabbit): DNS General's live row check says whether it checked (ok), as DNS > Status's check does. Core not
 * answering checked nothing, so the page keeps the row's previous result beside the warning; a check Core answered, a row Core
 * refused and a row the save would refuse are each a result that replaces it.
 */
#[CoversFunction('pfb_dns_custom_row_check')]
final class PfbDnsRowCheckAnsweredTest extends TestCase
{
	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
	}

	public function testCoreNotAnsweringIsNotOk(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn (): array => ['status' => 0, 'body' => NULL, 'error' => 'down'];

		$check = pfb_dns_custom_row_check(['transport' => 'dot', 'host' => 'dns.example', 'address' => '']);

		$this->assertFalse($check['ok'] ?? NULL, 'Core did not answer: nothing was checked');
		$this->assertStringContainsString('The server was not checked: the pfBlockerNG service did not answer.', $check['html']);
	}

	public function testAnAnsweredRefusedOrInvalidRowIsOk(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn (): array => ['status' => 200, 'body' => ['servers' => []], 'error' => NULL];
		$this->assertTrue(pfb_dns_custom_row_check(['transport' => 'dot', 'host' => 'dns.example', 'address' => ''])['ok'] ?? NULL, 'answered');

		$GLOBALS['pfb_test_core_call'] = static fn (): array => ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument',
			'message' => 'the row cannot be checked']], 'error' => 'invalid_argument'];
		$this->assertTrue(pfb_dns_custom_row_check(['transport' => 'dot', 'host' => 'dns.example', 'address' => ''])['ok'] ?? NULL, 'refused');

		$this->assertTrue(pfb_dns_custom_row_check(['transport' => 'dot', 'host' => 'not a name', 'address' => ''])['ok'] ?? NULL, 'invalid');
	}
}
