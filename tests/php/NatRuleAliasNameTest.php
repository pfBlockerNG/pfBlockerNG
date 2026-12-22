<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * issue #5394: an update gives a NAT rule's `pfB_` alias name the `_v4` suffix only when that finds the alias.
 *
 * Very old versions named an IPv4 alias without the suffix. A rule that still has such a name is updated when the alias
 * with the suffix exists and the one it names does not. Every other NAT rule stays as the user wrote it.
 *
 * Real update passes on a temp tree (UpdatePassTrait). The group Watch is an Alias group, so its alias is
 * `pfB_Watch_v4`.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class NatRuleAliasNameTest extends TestCase
{
	use UpdatePassTrait;

	private const WRITE = "pfBlockerNG: update NAT rule(s) aliasnames to include '_v4' suffix";

	/** @return array<string, mixed> a user's port forward */
	private static function natRule(string $side, string $address): array
	{
		return [$side => ['address' => $address, 'port' => '443']] + ['interface' => 'wan', 'ipprotocol' => 'inet', 'protocol' => 'tcp',
			'source' => ['any' => ''], 'destination' => ['network' => 'wanip', 'port' => '443'], 'target' => '192.0.2.10',
			'local-port' => '443', 'descr' => 'user port forward'];
	}

	/** One update pass over $rules; the write_config() descriptions it made. @return list<string> */
	private function passOver(array $rules, array ...$groups): array
	{
		config_set_path('nat/rule', $rules);
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$this->updatePass(TRUE, ...$groups);
		return $GLOBALS['pfb_test_write_config_calls'];
	}

	/** @return array<string, array{string}> */
	public static function sideProvider(): array
	{
		return ['source' => ['source'], 'destination' => ['destination']];
	}

	#[DataProvider('sideProvider')]
	public function testAnOldNameWhoseAliasNowHasTheSuffixIsUpdatedOnce(string $side): void
	{
		$group = self::group('Watch', 'Alias_Deny');
		$writes = $this->passOver([self::natRule($side, 'pfB_Watch')], $group);

		$this->assertSame(['pfB_Watch_v4'], array_column(config_get_path('aliases/alias'), 'name'), 'given: this pass registers the alias');
		$this->assertSame([self::natRule($side, 'pfB_Watch_v4')], config_get_path('nat/rule'));
		$this->assertContains(self::WRITE, $writes);

		$this->assertSame([], $this->passOver(config_get_path('nat/rule'), $group), 'the next pass has nothing to write');
	}

	/** @return array<string, array{string, string}> the rule's address family, the name it has after the update */
	public static function familyProvider(): array
	{
		return ['IPv6 only' => ['inet6', 'pfB_Watch'], 'IPv4 and IPv6' => ['inet46', 'pfB_Watch_v4']];
	}

	/** The alias with the suffix holds IPv4 addresses, so a rule for IPv6 only cannot have meant it. */
	#[DataProvider('familyProvider')]
	public function testOnlyARuleThatCoversIpv4IsUpdated(string $family, string $name): void
	{
		$this->passOver([['ipprotocol' => $family] + self::natRule('source', 'pfB_Watch')], self::group('Watch', 'Alias_Deny'));

		$this->assertSame([['ipprotocol' => $family] + self::natRule('source', $name)], config_get_path('nat/rule'));
	}

	/** @return array<string, array{string, string}> side, the name the rule keeps */
	public static function keptNameProvider(): array
	{
		$rows = [];
		foreach (['source', 'destination'] as $side) {
			$rows["{$side}, the DNSBL VIP alias while it is not served"] = [$side, 'pfB_DNSBL_VIPs'];
			$rows["{$side}, no alias with either name"]                 = [$side, 'pfB_Gone'];
			$rows["{$side}, an IPv6 name"]                              = [$side, 'pfB_Watch_v6'];
			$rows["{$side}, an IPv4 name"]                              = [$side, 'pfB_Watch_v4'];
			$rows["{$side}, an alias of the user"]                      = [$side, 'My_Hosts'];
		}
		return $rows;
	}

	#[DataProvider('keptNameProvider')]
	public function testEveryOtherNameStaysAndNothingIsWritten(string $side, string $name): void
	{
		$group = self::group('Watch', 'Alias_Deny');
		$rules = [self::natRule($side, $name)];
		$this->passOver([], $group);

		$this->assertSame([], $this->passOver($rules, $group), 'the configuration is not written');
		$this->assertSame($rules, config_get_path('nat/rule'));
	}

	/** @return array<string, array{list<string>}> the pfB aliases next to a rule that names pfB_DNSBL_VIPs */
	public static function ownAliasProvider(): array
	{
		return [
			'the alias it names, no other'                => [['pfB_DNSBL_VIPs']],
			'the alias it names, and one with the suffix' => [['pfB_DNSBL_VIPs', 'pfB_DNSBL_VIPs_v4']],
		];
	}

	/** @param list<string> $aliases */
	#[DataProvider('ownAliasProvider')]
	public function testANameStaysWhileItsOwnAliasExists(array $aliases): void
	{
		$rules = [self::natRule('source', 'pfB_DNSBL_VIPs'), self::natRule('destination', 'pfB_DNSBL_VIPs')];
		config_set_path('nat/rule', $rules);
		config_set_path('aliases/alias', array_map(static fn(string $name): array => ['name' => $name], $aliases));

		$this->assertFalse(self::runNameStep(), 'the configuration is not written');
		$this->assertSame($rules, config_get_path('nat/rule'));
	}

	#[DataProvider('suffixedNameProvider')]
	public function testANameWithASuffixStaysNextToAGroupNamedAfterIt(string $name): void
	{
		$rules = [self::natRule('source', "pfB_{$name}")];

		$writes = $this->passOver($rules, self::group($name, 'Alias_Deny'));

		$this->assertSame(["pfB_{$name}_v4"], array_column(config_get_path('aliases/alias'), 'name'), 'given: the group\'s alias');
		$this->assertSame($rules, config_get_path('nat/rule'), 'that alias is not the one the rule names');
		$this->assertNotContains(self::WRITE, $writes);
	}

	/** @return array<string, array{string}> */
	public static function suffixedNameProvider(): array
	{
		return ['_v4' => ['Watch_v4'], '_v6' => ['Watch_v6']];
	}

	public function testANameStaysWhenThePassRemovesTheAliasWithTheSuffix(): void
	{
		$this->passOver([], self::group('Watch', 'Alias_Deny'));
		$this->assertSame(['pfB_Watch_v4'], array_column(config_get_path('aliases/alias'), 'name'), 'before: the alias exists');
		$rules = [self::natRule('source', 'pfB_Watch')];

		$writes = $this->passOver($rules, self::group('Watch', 'Disabled'));

		$this->assertSame([], config_get_path('aliases/alias'), 'given: this pass removes the alias');
		$this->assertSame($rules, config_get_path('nat/rule'));
		$this->assertNotContains(self::WRITE, $writes);
	}

	public function testTurningThePackageOffAsAnUninstallDoesKeepsTheName(): void
	{
		$group = self::group('Watch', 'Alias_Deny');
		$this->passOver([], $group);
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', '');
		$rules = [self::natRule('destination', 'pfB_DNSBL_VIPs'), self::natRule('source', 'pfB_Watch')];

		$writes = $this->passOver($rules, $group);

		$this->assertSame([], config_get_path('aliases/alias'), 'given: every pfB alias is gone');
		$this->assertSame($rules, config_get_path('nat/rule'));
		$this->assertNotContains(self::WRITE, $writes);
	}

	/** The step that updates old names, extracted from sync_package_pfblockerng(); whether it wrote the configuration. */
	private static function runNameStep(): bool
	{
		$src   = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$start = strpos($src, "\t\$pfb_found\t= FALSE;\n\tconfig_read_file(FALSE, TRUE);\n\t\$pfb_alias_names");
		$end   = strpos($src, "\t// Before the reload (pfSense HA sync) and the XMLRPC sync below", (int) $start);
		self::assertNotFalse($start, 'NAT alias name step start not found');
		self::assertNotFalse($end, 'NAT alias name step end not found');
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$run = static function (string $step): void {
			eval($step);
		};
		$run(substr($src, $start, $end - $start));
		return $GLOBALS['pfb_test_write_config_calls'] !== [];
	}
}
