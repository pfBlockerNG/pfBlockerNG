<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Issue #5907: pfSense shows a notice while Core lists the country data as old. */
#[CoversFunction('pfb_country_data_notice')]
final class CountryDataNoticeTest extends TestCase
{
	private const SINCE = 1764849600;	// 2025-12-04 12:00 UTC

	private mixed $pfb = NULL;
	private string $dir = '';
	private string $zone = '';

	protected function setUp(): void
	{
		$this->pfb = $GLOBALS['pfb'];
		$this->zone = date_default_timezone_get();
		date_default_timezone_set('UTC');
		$this->dir = sys_get_temp_dir() . '/pfb_country_' . bin2hex(random_bytes(8));
		mkdir($this->dir, 0700);
		$GLOBALS['pfb'] = ['outpostdir' => $this->dir, 'log' => "{$this->dir}/log", 'errlog' => "{$this->dir}/err", 'runlog' => ''] + $GLOBALS['pfb'];
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->pfb;
		date_default_timezone_set($this->zone);
		unset($GLOBALS['pfb_test_file_notices']);
		rmdir_recursive($this->dir);
	}

	/** One maintenance run's step, for which Core answers $body; the texts of the notices that stand after it. @return list<string> */
	private function noticesAfter(?array $body): array
	{
		pfb_country_data_notice(function (string $method, array $params) use ($body): array {
			$this->assertSame(['GetUpdateFailures', []], [$method, $params]);
			return ['status' => $body === NULL ? 0 : 200, 'body' => $body, 'error' => $body === NULL ? 'no answer' : NULL];
		});
		return array_values(array_map(static fn(array $n): string => (string) $n['notice'], $GLOBALS['pfb_test_file_notices']));
	}

	/** @param array<string, mixed> $params @return array<string, mixed> */
	private static function old(array $params = []): array
	{
		return ['failures' => [
			['resource' => 'extra/geoip/GeoLite2-Country-CSV.zip', 'stage' => 'download', 'code' => 'http_status', 'since' => self::SINCE],
			['resource' => 'extra/geoip', 'stage' => 'download', 'code' => 'country_data_old', 'since' => self::SINCE] + ($params === [] ? [] : ['params' => $params]),
		]];
	}

	/** @return array<string, array{0: array<string, mixed>, 1: string}> */
	public static function reasons(): array
	{
		return [
			'a refused key'          => [['reason' => 'http_status', 'status' => 401], 'MaxMind refused the Account ID or the License Key'],
			'a server error'         => [['reason' => 'http_status', 'status' => 503], 'No download from MaxMind has succeeded since'],
			'no reason known'        => [[], 'No download from MaxMind has succeeded since'],
			'scheduled updates off'  => [['reason' => 'updates_off'], 'Scheduled Feed Updates'],
			'the conversion fails'   => [['reason' => 'country_conversion_failed'], 'could not be made into country lists'],
		];
	}

	/** @param array<string, mixed> $params */
	#[DataProvider('reasons')]
	public function testTheNoticeNamesTheDateAndTheReason(array $params, string $reason): void
	{
		$notices = $this->noticesAfter(self::old($params));
		$this->assertCount(1, $notices);
		$this->assertStringContainsString('2025-12-04', $notices[0]);
		$this->assertStringContainsString($reason, $notices[0]);
		$this->assertSame('/pfblockerng/pfblockerng_ip.php', array_values($GLOBALS['pfb_test_file_notices'])[0]['url']);
	}

	public function testItIsFiledOnceAndClosesWhenTheDataIsCurrent(): void
	{
		$first = $this->noticesAfter(self::old());
		$this->assertSame($first, $this->noticesAfter(self::old()), 'the same state files nothing again');
		$GLOBALS['pfb_test_file_notices'] = [];
		$this->assertSame([], $this->noticesAfter(self::old()), 'a dismissed notice does not come back');

		$refused = $this->noticesAfter(self::old(['reason' => 'http_status', 'status' => 401]));
		$this->assertCount(1, $refused, 'another reason is told');
		$this->assertCount(1, $this->noticesAfter(self::old()), 'the notice with the earlier reason is closed');
		$this->assertCount(1, $this->noticesAfter(NULL), 'a Core that does not answer changes nothing');
		$this->assertSame([], $this->noticesAfter(['failures' => []]));
		$this->assertSame($first, $this->noticesAfter(self::old()), 'data that is old again is told again');
	}

	public function testOtherFailuresFileNothing(): void
	{
		$this->assertSame([], $this->noticesAfter(['failures' => [['resource' => 'extra/geoip/x', 'code' => 'http_status', 'since' => 1]]]));
	}
}
