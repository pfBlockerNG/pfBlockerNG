<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\TestCase;

/** The groups that the wizard's last step writes, with their feeds (issue #6119). */
#[CoversNothing]
final class WizardNewGroupLoggingDefaultTest extends TestCase
{
	private const FIRST = '11111111-1111-4111-8111-111111111111';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
		if (!function_exists('pfb_wizard_group')) {
			eval(pfb_test_page_region('src/usr/local/www/wizards/pfblockerng_wizard.inc', 'function pfb_wizard_group(', 'function step3_submitphpaction('));
		}
	}

	private static function info(): array
	{
		$feed = static fn(int $n, array $more = []): array => $more + ['id' => str_repeat((string) $n, 8) . '-1111-4111-8111-111111111111', 'header' => "F{$n}", 'url' => "https://f{$n}.example/"];
		return ['description' => 'wizard fixture', 'feeds' => [$feed(1, ['script' => 'ip_pre_pfB_F1.star']), $feed(2, ['register' => 'https://r.example/']), $feed(3, ['credential' => 'paid']),
			$feed(4, ['status' => 'discontinued'])]];
	}

	/** A feed that needs a registration or credentials, or is discontinued, is left out. A DNSBL group follows the general logging (issue #3288). */
	public function testTheGroupsAndTheirFeeds(): void
	{
		$feed = ['id' => self::FIRST, 'name' => 'F1', 'format' => 'auto', 'state' => 'Enabled', 'url' => 'https://f1.example/', 'script_pre' => 'ip_pre_pfB_F1.star'];
		$group = static fn(string $name): array => ['aliasname' => $name, 'description' => 'wizard fixture'];
		$use = ['kind' => 'feed', 'state' => 'Enabled', 'feed' => self::FIRST];
		$this->assertEquals([[$feed + ['cron' => '01hour']], $group('PRI1') + ['action' => 'Deny_Outbound', 'aliaslog' => 'enabled', 'item' => [$use]]],
			pfb_wizard_group('ipv4', 'PRI1', self::info()));
		$this->assertEquals([[$feed + ['cron' => 'EveryDay']], $group('ADs_Basic') + ['action' => 'unbound', 'block_response' => 'default', 'block_log' => 'default', 'order' => 'default', 'item' => [$use + ['action' => 'Deny']]]],
			pfb_wizard_group('dnsbl', 'ADs_Basic', self::info()));
	}

	public function testTheStepStoresThemWhereCoreReadsThem(): void
	{
		$scope = pfb_test_page_eval(pfb_test_page_region('src/usr/local/www/wizards/pfblockerng_wizard.inc', '// Groups of the default installation', '// foreign structure: bulk wizard init writes'),
			['new_config' => [], 'feed_info_raw' => ['ipv4' => ['PRI1' => self::info()], 'dnsbl' => ['ADs_Basic' => self::info()]]]);
		$this->assertSame(['pfblockerngfeedsv4', 'pfblockernggroupsv4', 'pfblockerngfeedsdnsbl', 'pfblockernggroupsdnsbl'], array_keys($scope['new_config']));
		$this->assertSame(['PRI1', self::FIRST], [$scope['new_config']['pfblockernggroupsv4']['config'][0]['aliasname'], $scope['new_config']['pfblockerngfeedsv4']['config'][0]['id']]);
	}
}
