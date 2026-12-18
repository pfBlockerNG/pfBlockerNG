<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The Alerts page restores its filter fields from a `refresh` request value: a JSON map of
 * slot => (field key => text). Only a slot and a field key the page defines are taken; a value
 * that is not a map, a slot that is not one, or a key the page has no field for is ignored.
 */
final class AlertsRefreshFilterTest extends TestCase
{
	private array $savedRequest = [];

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		if ($src === false) {
			throw new RuntimeException('failed to read pfblockerng_alerts.php');
		}
		if (!function_exists('pfb_alerts_oracle_refresh')) {
			if (!preg_match('/(if \(isset\(\$_REQUEST\[\'refresh\'\]\)\) \{.*?\n\t\}\n)(?=\}\n)/s', $src, $m)) {
				throw new RuntimeException('the refresh block was not found');
			}
			eval('function pfb_alerts_oracle_refresh(array $filterfieldsarray): array { $pfb = array(); ' . $m[1] . ' return $filterfieldsarray; }');
		}
	}

	protected function setUp(): void
	{
		$this->savedRequest = $_REQUEST;
	}

	protected function tearDown(): void
	{
		$_REQUEST = $this->savedRequest;
	}

	private function refresh(string $json): array
	{
		$_REQUEST = ['refresh' => rawurlencode($json)];
		$warnings = [];
		set_error_handler(static function (int $no, string $str) use (&$warnings): bool {
			$warnings[] = $str;
			return true;
		});
		try {
			$result = pfb_alerts_oracle_refresh([0 => [10 => '', 13 => ''], 1 => [5 => '']]);
		} finally {
			restore_error_handler();
		}
		$this->assertSame([], $warnings, 'a refresh value must never warn');
		return $result;
	}

	public function testAKnownSlotAndKeyAreRestored(): void
	{
		$result = $this->refresh('{"0":{"10":"example.com"},"1":{"5":"ads"}}');

		$this->assertSame('example.com', $result[0][10]);
		$this->assertSame('ads', $result[1][5]);
	}

	public function testAKeyThePageHasNoFieldForIsIgnored(): void
	{
		$result = $this->refresh('{"0":{"999":"x"}}');

		$this->assertArrayNotHasKey(999, $result[0]);
	}

	public function testASlotThePageHasNoFieldsForIsIgnored(): void
	{
		$result = $this->refresh('{"7":{"10":"x"}}');

		$this->assertArrayNotHasKey(7, $result);
	}

	public function testValuesThatAreNotMapsAreIgnoredWithoutWarning(): void
	{
		foreach (['1', '"text"', '{"0":"bad"}', '{"0":{"10":["nested"]}}', 'not json'] as $json) {
			$result = $this->refresh($json);
			$this->assertSame('', $result[0][10], "refresh {$json} must leave the field alone");
		}
	}
}
