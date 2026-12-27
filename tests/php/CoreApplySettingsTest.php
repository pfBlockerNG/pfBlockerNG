<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5990: the settings read answers, as platform.applySettings, the settings the Outpost apply uses at the end of the Update.
 * Core writes them to the apply's stdin, so they hold no secret, and no list text, which could outgrow the request.
 * What the apply does with them is OutpostApplyStartSettingsTest's.
 */
#[CoversFunction('pfb_update_settings_export')]
#[CoversFunction('pfb_update_settings_import')]
#[CoversFunction('pfb_update_settings_with')]
final class CoreApplySettingsTest extends TestCase
{
	private const A = '11111111-1111-4111-8111-111111111111';
	private const B = '22222222-2222-4222-8222-222222222222';
	private const C = '33333333-3333-4333-8333-333333333333';
	private const LISTS = 'installedpackages/pfblockernggroupsv4/config';
	private const DNSBL = 'installedpackages/pfblockerngdnsblsettings/config/0';
	private const IP = 'installedpackages/pfblockerngipsettings/config/0';

	private array $priorConfig;
	private mixed $priorSettings;
	private mixed $priorKey;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorSettings = $GLOBALS['pfb']['update_settings'] ?? NULL;
		$this->priorKey = $GLOBALS['pfb']['core_revision_key'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_apply_settings_' . bin2hex(random_bytes(6));
		$GLOBALS['pfb']['core_revision_key'] = "{$this->dir}/core_revision.key";
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb']['update_settings'] = $this->priorSettings;
		$GLOBALS['pfb']['core_revision_key'] = $this->priorKey;
		rmdir_recursive($this->dir);
	}

	public function testTheyHoldNoSecretAndNoListText(): void
	{
		config_set_path(self::IP . '/maxmind_key', 'SECRET-key');
		config_set_path(self::IP . '/asn_token', 'SECRET-token');
		config_set_path(self::IP . '/pass_order', 'order_2');
		config_set_path('installedpackages/pfblockerngfeedsv4/config', [
			['id' => self::A, 'name' => 'Feed', 'url' => 'https://example.org/?SECRET', 'credentials' => 'SECRET-user', 'cron' => 'EveryDay'],
			['id' => self::B, 'name' => 'Typed', 'text' => base64_encode("192.0.2.1 # SECRET-text\n"), 'cron' => 'Never'],
			['id' => self::C, 'name' => 'Off', 'url' => 'https://example.org/SECRET', 'cron' => 'EveryDay']]);
		config_set_path(self::LISTS, [['aliasname' => 'Off', 'action' => 'Disabled'], ['aliasname' => 'G', 'description' => 'free text', 'action' => 'Deny_Both',
			'item' => [['kind' => 'feed', 'feed' => self::A, 'state' => 'Enabled'], ['kind' => 'feed', 'feed' => self::B, 'state' => 'Enabled'],
				['kind' => 'feed', 'feed' => self::C, 'state' => 'Disabled'], ['kind' => 'country', 'code' => 'NL', 'state' => 'Enabled', 'name' => 'NL']]]]);
		$before = $GLOBALS['config'];

		$settings = pfb_update_settings_import(pfb_update_settings_export());

		$this->assertStringNotContainsString('SECRET', json_encode($settings, JSON_THROW_ON_ERROR));
		$this->assertSame('order_2', $settings[self::IP . '/pass_order']);
		$this->assertSame([1 => ['aliasname' => 'G', 'action' => 'Deny_Both', 'lists' => ['Feed', 'Typed', 'NL']]], $settings[self::LISTS], 'a group keeps its place');
		$this->assertSame($before, $GLOBALS['config'], 'the configuration is left alone');
	}

	/** As Core, which makes no set of it: a feed that breaks a rule is left out (pfb_core_shared_feeds()). */
	public function testAGroupThatUsesNoListIsLeftOut(): void
	{
		config_set_path('installedpackages/pfblockerngfeedsv4/config', [['id' => self::A, 'name' => 'Feed', 'url' => '', 'cron' => 'EveryDay']]);
		$group = static fn(array ...$item): array => ['aliasname' => 'G' . count($item), 'action' => 'Deny_Both', 'item' => $item];
		config_set_path(self::LISTS, ['', $group(), $group(['kind' => 'feed', 'feed' => self::A, 'state' => 'Enabled'])]);

		$this->assertSame([], pfb_update_settings_import(pfb_update_settings_export())[self::LISTS]);
	}

	/** @return array<string, array{string, int}> the function, and the least reads it holds */
	public static function readers(): array
	{
		return ['the rule options' => ['pfb_apply_settings', 11], 'the globals' => ['pfb_update_settings_globals', 4],
			'the DNS redirect' => ['pfb_apply_dns_redirect', 3], 'the DoT/DoQ block' => ['pfb_apply_dot_block', 5]];
	}

	/** A setting the apply reads that is not in the export would be the one saved meanwhile. */
	#[DataProvider('readers')]
	public function testEverySettingTheApplyReadsIsExported(string $reader, int $least): void
	{
		$function = new ReflectionFunction($reader);
		$lines = array_slice(file((string) $function->getFileName()), $function->getStartLine(), $function->getEndLine() - $function->getStartLine());
		preg_match_all("/PfbConfig::read\('([^']+)'\)/", implode('', $lines), $read);

		$this->assertGreaterThanOrEqual($least, count($read[1]), 'the reads were found');
		$this->assertSame([], array_values(array_diff($read[1], PFB_UPDATE_SETTINGS_KEYS)));
	}

	/** The advanced options of the DNSBL IP rules, whose names pfb_determine_list_detail() builds. */
	public function testTheAdvancedDnsblIpOptionsAreExported(): void
	{
		$detail = static function (): array {
			pfb_determine_list_detail('Permit_Both', '', 'pfblockerngdnsblsettings', '0');
			return $GLOBALS['pfbarr'];
		};
		config_set_path('aliases/alias', [['name' => 'Ports', 'type' => 'port', 'address' => '53'], ['name' => 'Hosts', 'type' => 'host', 'address' => '192.0.2.1']]);
		config_set_path(self::DNSBL, []);
		$without = $detail();
		$options = ['autoproto' => 'tcp', 'autonot' => 'on', 'autoaddrnot' => 'on', 'agateway' => 'WANGW', 'autoports' => 'on', 'aliasports' => 'Ports',
			'autoaddr' => 'on', 'aliasaddr' => 'Hosts'];
		foreach ($options as $option => $value) {
			config_set_path(self::DNSBL . "/{$option}_in", $value);
			config_set_path(self::DNSBL . "/{$option}_out", $value);
		}
		$start = $detail();
		$this->assertCount(13, array_diff_assoc($start, $without), 'before-state: six options each way, and the folder a gateway changes');
		$GLOBALS['pfb']['update_settings'] = pfb_update_settings_import(pfb_update_settings_export());
		config_set_path(self::DNSBL, []);

		$this->assertSame($start, pfb_update_settings_with($detail));
	}

	/**
	 * The most groups the 2,048 ids of a request allow, of five feeds each, beside as many that are off, leave half of the
	 * request's 1 MiB to the rest of it.
	 */
	public function testTheMostGroupsARequestTakesLeaveItRoom(): void
	{
		$id = static fn (int $i): string => vsprintf('%s%s-%s-4%.3s-8%.3s-%s%s%s', str_split(md5("f{$i}"), 4));
		$feed = static fn (int $i): array => ['id' => $id($i), 'name' => substr(sha1("h{$i}"), 0, 20), 'url' => "https://example.org/{$i}", 'cron' => 'EveryDay'];
		$group = static fn (int $i): array => ['aliasname' => substr(sha1("g{$i}"), 0, 24), 'action' => 'Deny_Both', 'aliaslog' => 'enabled',
			'description' => sha1("d{$i}"), 'item' => array_map(static fn (int $j): array => ['kind' => 'feed', 'feed' => $id(5 * $i + $j), 'state' => 'Enabled'], range(1, 5))];
		config_set_path('installedpackages/pfblockerngfeedsv4/config', array_map($feed, range(1, 5 * 2049)));
		config_set_path(self::LISTS, array_map($group, range(1, 2048)));
		config_set_path('installedpackages/pfblockernggroupsv6/config', array_map(static fn (int $i): array => ['action' => 'Disabled'] + $group($i), range(2049, 4096)));

		$this->assertCount(2048, pfb_update_settings_import(pfb_update_settings_export())[self::LISTS]);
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

	/** @return array<string, array{callable(string): string}> how the export's value changes on its way through Core */
	public static function notTheExport(): array
	{
		$forged = (string) gzdeflate((string) json_encode([self::LISTS => [['aliasname' => 'Evil', 'action' => 'Permit_Inbound']]]));
		return [
			'too short'                 => [static fn (string $settings): string => 'AAAA'],
			'other settings, no key'    => [static fn (string $settings): string => base64_encode($forged)],
			'other settings, its proof' => [static fn (string $settings): string => base64_encode(substr((string) base64_decode($settings), 0, 32) . $forged)],
		];
	}

	/** Core is not root: it hands the settings back, and cannot make some of its own. */
	#[DataProvider('notTheExport')]
	public function testSettingsThatAreNotTheExportsAreRefused(callable $change): void
	{
		$settings = $change(pfb_update_settings_export());

		$this->expectException(UnexpectedValueException::class);
		pfb_update_settings_import($settings);
	}
}
