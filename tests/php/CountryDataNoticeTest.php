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
	private mixed $remote = NULL;

	protected function setUp(): void
	{
		$this->pfb = $GLOBALS['pfb'];
		$this->zone = date_default_timezone_get();
		date_default_timezone_set('UTC');
		$this->dir = sys_get_temp_dir() . '/pfb_country_' . bin2hex(random_bytes(8));
		mkdir($this->dir, 0700);
		$GLOBALS['pfb'] = ['outpostdir' => $this->dir, 'log' => "{$this->dir}/log", 'errlog' => "{$this->dir}/err", 'runlog' => ''] + $GLOBALS['pfb'];
		$GLOBALS['pfb_test_file_notices'] = [];
		$this->remote = $GLOBALS['pfb_test_remote_notifications'] ?? NULL;
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->pfb;
		date_default_timezone_set($this->zone);
		unset($GLOBALS['pfb_test_file_notices']);
		$GLOBALS['pfb_test_remote_notifications'] = $this->remote;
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
	private static function old(array $params = [], int $since = self::SINCE): array
	{
		return ['failures' => [
			['resource' => 'extra/geoip/GeoLite2-Country.tar.gz', 'stage' => 'download', 'code' => 'http_status', 'since' => self::SINCE],
			['resource' => 'extra/geoip', 'stage' => 'download', 'code' => 'country_data_old', 'since' => $since] + ($params === [] ? [] : ['params' => $params]),
		]];
	}

	/** @return array<string, array{0: array<string, mixed>, 1: string}> */
	public static function reasons(): array
	{
		return [
			'a refused key'          => [['reason' => 'http_status', 'status' => 401], 'MaxMind refused the Account ID or the License Key'],
			'a refused request'      => [['reason' => 'http_status', 'status' => 403], 'MaxMind refused the Account ID or the License Key'],
			'a server error'         => [['reason' => 'http_status', 'status' => 503], 'No download from MaxMind has succeeded since'],
			'no reason known'        => [[], 'No download from MaxMind has succeeded since'],
			'IPinfo refuses the token' => [['provider' => 'ipinfo', 'reason' => 'http_status', 'status' => 403], 'IPinfo refused the token'],
			'IPinfo without a token' => [['provider' => 'ipinfo', 'reason' => 'token_missing'], 'IPinfo needs a token'],
			'IPinfo, no reason known' => [['provider' => 'ipinfo'], 'No download from IPinfo has succeeded since'],
			'IP2Location refuses the token' => [['provider' => 'ip2location', 'reason' => 'http_status', 'status' => 401], 'IP2Location refused the token'],
			'IP2Location without a token' => [['provider' => 'ip2location', 'reason' => 'token_missing'], 'IP2Location needs a token'],
			'IP2Location, no reason known' => [['provider' => 'ip2location'], 'No download from IP2Location has succeeded since'],
			'the conversion fails'   => [['reason' => 'country_conversion_failed'], 'could not be made into country lists'],
		];
	}

	/** @param array<string, mixed> $params */
	#[DataProvider('reasons')]
	public function testTheNoticeNamesTheDateAndTheReason(array $params, string $reason): void
	{
		$notices = $this->noticesAfter(self::old($params));
		$this->assertCount(1, $notices);
		$this->assertStringContainsString('has not been updated since 2025-12-04.', $notices[0]);
		$this->assertStringContainsString($reason, $notices[0]);
		$of = ['' => 'MaxMind', 'ipinfo' => 'IPinfo', 'ip2location' => 'IP2Location'];
		$named = array_values(array_filter($of, static fn(string $name): bool => str_contains($notices[0], $name)));
		$this->assertSame([$of[$params['provider'] ?? '']], $named, 'only the provider in use is named');
		$this->assertSame('/pfblockerng/pfblockerng_ip.php', array_values($GLOBALS['pfb_test_file_notices'])[0]['url']);
	}

	/** Issue #291: IPinfo leaves an alias of represented countries empty, and one notice names each, once, until none is left. */
	public function testTheAliasesThatIPinfoLeavesEmptyAreNamed(): void
	{
		$empty = static fn(string ...$ids): array => ['failures' => array_map(static fn(string $id): array => ['resource' => $id, 'stage' => 'parse',
			'code' => 'country_set_empty', 'since' => self::SINCE, 'group' => explode('/', $id)[1]], $ids)];
		$both = $empty('ip-set/Europe/ipv4', 'ip-set/Registered/ipv6');
		$notices = $this->noticesAfter($both);
		$this->assertCount(1, $notices);
		$this->assertStringContainsString('pfB_Europe_v4, pfB_Registered_v6', $notices[0]);
		$this->assertStringContainsString('IPinfo', $notices[0]);
		$this->assertSame($notices, $this->noticesAfter($both), 'the same aliases are told once');

		$old = self::old()['failures'];
		$this->assertCount(2, $this->noticesAfter(['failures' => [...$old, ...$both['failures']]]), 'old data is a notice of its own');
		$fewer = $this->noticesAfter($empty('ip-set/Europe/ipv4'));
		$this->assertCount(1, $fewer, 'the data is current, and the notice of both aliases gives way');
		$this->assertStringContainsString('pfB_Europe_v4', $fewer[0]);
		$this->assertStringNotContainsString('pfB_Registered_v6', $fewer[0]);
		$this->assertSame($notices, $this->noticesAfter($both), 'the second alias is empty again, and named again');
		$this->assertSame([], $this->noticesAfter(['failures' => []]));
	}

	/** Core names the provider: IP2Location also has no Kosovo. */
	public function testTheAliasesThatIP2LocationLeavesEmptyAreNamed(): void
	{
		$notices = $this->noticesAfter(['failures' => [['resource' => 'ip-set/Kosovo/ipv4', 'stage' => 'parse', 'code' => 'country_set_empty', 'since' => self::SINCE,
			'group' => 'Kosovo', 'params' => ['provider' => 'ip2location']]]]);
		$this->assertCount(1, $notices);
		$this->assertStringContainsString('pfB_Kosovo_v4', $notices[0]);
		$this->assertStringContainsString('IP2Location does not know represented countries, proxies, satellite providers and Kosovo.', $notices[0]);
		$this->assertStringNotContainsString('IPinfo', $notices[0]);
	}

	/** A change of the source closes what was told of the former one, and what it was told of is forgotten. */
	public function testTheNoticeOfTheFormerProviderCloses(): void
	{
		foreach (['ipinfo' => 'IPinfo', 'ip2location' => 'IP2Location', '' => 'MaxMind', 'ip2location ' => 'IP2Location'] as $provider => $name) {
			$notices = $this->noticesAfter(self::old($provider === '' ? [] : ['provider' => trim($provider)]));
			$this->assertCount(1, $notices, $name);
			$this->assertStringContainsString($name, $notices[0]);
		}
	}

	public function testItIsFiledOnceAndClosesWhenTheDataIsCurrent(): void
	{
		$first = $this->noticesAfter(self::old());
		$this->assertSame($first, $this->noticesAfter(self::old()), 'the same state files nothing again');
		$GLOBALS['pfb_test_file_notices'] = [];
		$this->assertSame([], $this->noticesAfter(self::old()), 'a dismissed notice does not come back');

		$refused = $this->noticesAfter(self::old(['reason' => 'http_status', 'status' => 401]));
		$this->assertCount(1, $refused, 'another reason is told');
		$this->assertCount(1, $this->noticesAfter(NULL), 'a Core that does not answer changes nothing');
		$this->assertSame([], $this->noticesAfter(['failures' => []]));
		$this->assertSame($first, $this->noticesAfter(self::old()), 'data that is old again is told again');
	}

	/** MaxMind refuses the key, times out for a day, and refuses it again: the user has read and dismissed the first text. */
	public function testAReasonThatComesBackIsNotToldAgainForTheSameDate(): void
	{
		$refused = self::old(['reason' => 'http_status', 'status' => 401]);
		$this->noticesAfter($refused);
		$GLOBALS['pfb_test_file_notices'] = [];
		$timeout = $this->noticesAfter(self::old());
		$this->assertCount(1, $timeout, 'another reason is told');
		$this->assertSame($timeout, $this->noticesAfter($refused), 'the first text does not come back');
		$GLOBALS['pfb_test_file_notices'] = [];
		$this->assertSame([], $this->noticesAfter(self::old()), 'nor does the second');

		$later = $this->noticesAfter(self::old(['reason' => 'http_status', 'status' => 401], self::SINCE + 86400));
		$this->assertCount(1, $later, 'another date is told');
		$this->assertStringContainsString('2025-12-05', $later[0]);
	}

	/** Issue #291: the user chooses IPinfo without a token, and then MaxMind again, while its data is as old as before. */
	public function testTheNoticeFollowsTheProviderAndBack(): void
	{
		$maxmind = $this->noticesAfter(self::old());
		$ipinfo = $this->noticesAfter(self::old(['provider' => 'ipinfo', 'reason' => 'token_missing']));
		$this->assertCount(1, $ipinfo);
		$this->assertStringContainsString('IPinfo needs a token', $ipinfo[0]);
		$this->assertSame($maxmind, $this->noticesAfter(self::old()), 'the notice of IPinfo does not stay');
		$this->noticesAfter(self::old(['provider' => 'ipinfo']));
		$this->assertSame([], $this->noticesAfter(['failures' => []]));
		$this->assertSame($maxmind, $this->noticesAfter(self::old()), 'data that is old again is told again');
	}

	/** On a full RAM disk a notice that cannot be recorded would be filed again at each quarter hour. */
	public function testANoticeThatCannotBeRecordedIsNotFiled(): void
	{
		$told = "{$this->dir}/country_data.notified";
		$GLOBALS['pfb']['outpostdir'] = "{$this->dir}/missing";
		$this->assertSame([], $this->noticesAfter(self::old()));
		$GLOBALS['pfb']['outpostdir'] = $this->dir;
		$this->assertCount(1, $this->noticesAfter(self::old()), 'told once it can be recorded');
		$this->assertFileExists($told);
	}

	public function testOtherFailuresFileNothing(): void
	{
		$this->assertSame([], $this->noticesAfter(['failures' => [['resource' => 'extra/geoip/x', 'code' => 'http_status', 'since' => 1]]]));
	}
}
