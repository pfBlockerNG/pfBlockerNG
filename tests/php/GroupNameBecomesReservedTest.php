<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * issue #4608: a stored IP group name that becomes a reserved one when an Update takes its special characters out.
 *
 * The group editor refuses such characters, so the name comes from a restore or a hand-edited config.xml, and no Update
 * has run on it. The Update leaves the group out and reports it once, as it does a Header that becomes a reserved one,
 * instead of storing the reserved name. A group stored under the reserved name itself is another case: it works and is
 * kept (AggregateNamedGroupUpdateTest).
 *
 * Real update passes on a temp tree (UpdatePassTrait).
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_ip_group_left_out')]
final class GroupNameBecomesReservedTest extends TestCase
{
	use UpdatePassTrait;

	private const V4 = 'installedpackages/pfblockernglistsv4/config';

	/** @return list<string> the notices about groups that were left out */
	private static function notices(): array
	{
		return array_values(array_filter(array_map(static fn(mixed $notice): string => implode(' ', array_filter((array) $notice, 'is_string')),
			$GLOBALS['pfb_test_file_notices']), static fn(string $text): bool => str_contains($text, 'left out')));
	}

	/** @return array<string, array{string, string, string}> stored name, the name it becomes, the stored name as reported */
	public static function becomesReservedProvider(): array
	{
		return [
			'DNSBL IP'        => ['DNSBL-IP', 'DNSBLIP', 'DNSBL-IP'],
			'a continent'     => ['N-America', 'NAmerica', 'N-America'],
			'DoT/DoQ Block'   => ['DoT_Block.', 'DoT_Block', 'DoT_Block.'],
			'DNS Redirect'    => ['DNS_Re.direct', 'DNS_Redirect', 'DNS_Re.direct'],
			'an aggregate'    => ['Deny _Aggregated', 'Deny_Aggregated', 'Deny _Aggregated'],
			'a markup sign'   => ['DNSBL<IP', 'DNSBLIP', 'DNSBL?IP'],
		];
	}

	#[DataProvider('becomesReservedProvider')]
	public function testTheGroupIsLeftOutAndReportedOnceAndItsNameStays(string $stored, string $becomes, string $shown): void
	{
		// Selected, so that only the special characters decide about the aggregate name.
		config_set_path('installedpackages/pfblockerng/config/0/pfb_agg_types', 'Deny');
		$groups = [self::group($stored, 'Deny_Outbound'), self::group('Watch', 'Deny_Outbound', '198.51.100.7')];

		foreach (['the first Update' => 1, 'the next one' => 0] as $pass => $notices) {
			$GLOBALS['pfb_test_file_notices'] = [];
			$reloads = $this->updatePass(TRUE, ...$groups);

			$this->assertSame($groups, config_get_path(self::V4), "{$pass}: the settings are kept");
			$rules = array_column(config_get_path('filter/rule', []), 'descr');
			$this->assertSame(['pfB_Watch_v4 auto rule'], $rules, "{$pass}: only the other group has a rule");
			$this->assertFileDoesNotExist("{$GLOBALS['pfb']['denydir']}/{$becomes}_custom_v4.txt", $pass);
			$this->assertCount($notices, self::notices(), $pass);
			if ($notices === 1) {
				$this->assertStringContainsString("{$shown} (pfblockernglistsv4)", self::notices()[0], $pass);
			}
			$this->assertSame(1, substr_count((string) file_get_contents($GLOBALS['pfb']['log']), $shown), "{$pass}: one line in the log");
		}
		$this->assertSame(0, $reloads, 'the next Update does not reload the filter');
	}

	public function testAnotherNameIsStoredWithoutItsSpecialCharactersAndWorks(): void
	{
		$this->updatePass(TRUE, self::group('My-Li.st', 'Deny_Outbound'));

		$this->assertSame('MyList', config_get_path(self::V4 . '/0/aliasname'));
		$this->assertSame(['pfB_MyList_v4 auto rule'], array_column(config_get_path('filter/rule', []), 'descr'));
		$this->assertSame([], self::notices());
	}

	public function testADnsblGroupMayBecomeSuchAName(): void
	{
		$group = ['aliasname' => 'DNSBL-IP', 'action' => 'unbound'];
		config_set_path('installedpackages/pfblockerngdnsbl/config', [$group]);

		$this->updatePass(TRUE);

		$this->assertSame('DNSBLIP', config_get_path('installedpackages/pfblockerngdnsbl/config/0/aliasname'));
		$this->assertSame([], self::notices());
	}

	/** pfblockerng_extra.inc is also loaded without pfblockerng.inc (the hook of pfSense's alias page does), so it brings what it uses. */
	public function testTheNamesOfTheAggregatesComeWithTheFileThatUsesThem(): void
	{
		$file = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc';
		$code = 'require $argv[1]; echo implode(",", PFB_AGGREGATE_TYPES);';

		exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($code) . ' ' . escapeshellarg($file) . ' 2>&1', $output, $status);

		$this->assertSame([0, 'Deny,Permit,Match,Native'], [$status, end($output)], implode("\n", $output));
	}
}
