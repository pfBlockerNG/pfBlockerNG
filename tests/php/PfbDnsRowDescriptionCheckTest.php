<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * PR #4414 (CodeRabbit): DNS General's live check of a custom server row carries its description, so a Normal row with a
 * description and no IP Address gets the save's own reason at once; a row with nothing in it is still no row.
 */
#[CoversFunction('pfb_dns_custom_row_check')]
final class PfbDnsRowDescriptionCheckTest extends TestCase
{
	/** @var list<string> */
	private array $calls = [];

	protected function setUp(): void
	{
		$this->calls = [];
		$GLOBALS['pfb_test_core_call'] = function (string $method): array {
			$this->calls[] = $method;
			return ['status' => 0, 'body' => NULL, 'error' => 'down'];
		};
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
	}

	public function testANormalRowWithADescriptionAndNoIPAddressSaysItNeedsOne(): void
	{
		$check = pfb_dns_custom_row_check(['transport' => 'normal', 'host' => '', 'address' => '', 'descr' => 'office']);

		$this->assertSame(['IP Address is required for a Normal server.'], $check['errors']);
		$this->assertSame([], $this->calls, 'Core was asked about a row the save refuses');
	}

	public function testARowWithNothingInItIsNoRow(): void
	{
		$this->assertSame(['ok' => TRUE, 'errors' => [], 'html' => ''], pfb_dns_custom_row_check(['transport' => 'normal', 'host' => '', 'address' => '', 'descr' => '']));
	}
}
