<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5990: the settings read answers, as platform.applySettings, the settings the Outpost apply uses at the end of the Update.
 * Core writes them to the apply's stdin, so they hold no secret, and no list text that could outgrow the request.
 * What the apply does with them is OutpostApplyStartSettingsTest's.
 */
#[CoversFunction('pfb_update_settings_export')]
#[CoversFunction('pfb_update_settings_import')]
#[CoversFunction('pfb_update_settings_with')]
final class CoreApplySettingsTest extends TestCase
{
	private const LISTS = 'installedpackages/pfblockernglistsv4/config';
	private const IP = 'installedpackages/pfblockerngipsettings/config/0';

	private array $priorConfig;
	private mixed $priorSettings;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorSettings = $GLOBALS['pfb']['update_settings'] ?? NULL;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb']['update_settings'] = $this->priorSettings;
	}

	public function testTheyHoldNoSecretAndNoListText(): void
	{
		config_set_path(self::IP . '/maxmind_key', 'SECRET-key');
		config_set_path(self::IP . '/asn_token', 'SECRET-token');
		config_set_path(self::IP . '/pass_order', 'order_2');
		config_set_path(self::LISTS, [['aliasname' => 'G', 'action' => 'Deny_Both', 'custom' => 'SECRET-text', 'row' => [
			['url' => 'https://SECRET@example.org/', 'state' => 'Enabled', 'header' => 'Feed', 'credentials' => 'SECRET-user'],
			['url' => '', 'state' => 'Enabled', 'header' => 'Empty']]]]);
		$before = $GLOBALS['config'];

		$settings = pfb_update_settings_import(pfb_update_settings_export());

		$this->assertStringNotContainsString('SECRET', json_encode($settings, JSON_THROW_ON_ERROR));
		$this->assertSame('order_2', $settings[self::IP . '/pass_order']);
		$this->assertSame([['aliasname' => 'G', 'action' => 'Deny_Both', 'custom' => 'set', 'row' => [
			['url' => 'set', 'state' => 'Enabled', 'header' => 'Feed'], ['url' => '', 'state' => 'Enabled', 'header' => 'Empty']]]],
			$settings[self::LISTS]);
		$this->assertSame($before, $GLOBALS['config'], 'the configuration is left alone');
	}

	/** A setting the rule step reads that is not in the export would be the one saved meanwhile. */
	public function testEverySettingTheRuleStepReadsIsExported(): void
	{
		$function = new ReflectionFunction('pfb_apply_settings');
		$lines = array_slice(file((string) $function->getFileName()), $function->getStartLine(), $function->getEndLine() - $function->getStartLine());
		preg_match_all("/PfbConfig::read\('([^']+)'\)/", implode('', $lines), $read);

		$this->assertGreaterThan(10, count($read[1]), 'the reads were found');
		$this->assertSame([], array_values(array_diff($read[1], PFB_UPDATE_SETTINGS_KEYS)));
	}

	/** The most groups the 2,048 ids of a request allow leave the request most of its 1 MiB. */
	public function testTheMostGroupsARequestTakesLeaveItRoom(): void
	{
		$group = static fn (int $i): array => ['aliasname' => substr(sha1("g{$i}"), 0, 24), 'action' => 'Deny_Both', 'aliaslog' => 'enabled', 'custom' => '',
			'description' => sha1("d{$i}"), 'row' => array_map(static fn (int $j): array => ['url' => "https://example.org/{$i}/{$j}", 'state' => 'Enabled',
				'header' => substr(sha1("h{$i}-{$j}"), 0, 20)], range(1, 5))];
		config_set_path(self::LISTS, array_map($group, range(1, 2048)));

		$this->assertLessThan(PFB_CORE_UPDATE_MAX_REQUEST / 2, strlen(pfb_update_settings_export()));
	}

	public function testAReadUnderThemSeesTheStartAndLeavesTheConfigurationAsItWas(): void
	{
		config_set_path(self::IP . '/pass_order', 'order_2');
		$GLOBALS['pfb']['update_settings'] = pfb_update_settings_import(pfb_update_settings_export());
		config_set_path(self::IP . '/pass_order', 'order_3');
		config_set_path(self::IP . '/enable_float', 'on');	// absent at the start
		$now = $GLOBALS['config'];

		$seen = pfb_update_settings_with(static fn (): array => [PfbConfig::read('ip/pass_order'), PfbConfig::read('ip/enable_float')]);

		$this->assertSame(['order_2', PfbToggle::Off], $seen);
		$this->assertSame($now, $GLOBALS['config']);
	}

	public function testTheConfigurationIsPutBackWhenTheReadThrows(): void
	{
		config_set_path(self::IP . '/pass_order', 'order_3');
		$GLOBALS['pfb']['update_settings'] = [self::IP . '/pass_order' => 'order_2'];

		try {
			pfb_update_settings_with(static fn () => throw new RuntimeException('stop'));
			$this->fail('the exception was swallowed');
		} catch (RuntimeException $e) {
			$this->assertSame('stop', $e->getMessage());
		}
		$this->assertSame('order_3', config_get_path(self::IP . '/pass_order'));
	}

	public function testSettingsThatAreNotTheExportsAreRefused(): void
	{
		$this->expectException(UnexpectedValueException::class);
		pfb_update_settings_import('AAAA');
	}
}
