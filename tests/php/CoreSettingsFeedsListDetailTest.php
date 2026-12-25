<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversFunction('pfb_determine_list_detail')]
#[CoversFunction('pfb_firewall_rule')]
final class CoreSettingsFeedsListDetailTest extends TestCase
{
	public function testSparseCoreGroupsResolveTheirFolderWithoutWarningsAndPresentKeysKeepTheirValues(): void
	{
		$priorConfig = $GLOBALS['config'] ?? [];
		$priorPfb = $GLOBALS['pfb'];
		$priorDetail = $GLOBALS['pfbarr'] ?? [];
		$warnings = [];
		$GLOBALS['config'] = [];
		$path = 'installedpackages/pfblockernglistsv4/config/0';
		config_set_path($path, ['aliasname' => 'Core', 'action' => 'Deny_Both']);
		set_error_handler(static function (int $errno, string $message) use (&$warnings): bool {
			$warnings[] = $message;
			return TRUE;
		});
		try {
			$plain = pfb_determine_list_detail('Deny_Both', '', 'pfblockernglistsv4', 0);
			$noConfig = pfb_determine_list_detail('Deny_Both');
			config_set_path("{$path}/autoaddrnot_out", 'on');
			config_set_path("{$path}/autoproto_out", 'tcp');
			config_set_path("{$path}/agateway_in", 'WAN');
			$invert = pfb_determine_list_detail('Deny_Both', '', 'pfblockernglistsv4', 0);
			$dnsbl = pfb_determine_list_detail('unbound');
			$this->assertSame([], $warnings, 'sparse groups and the no-config caller emit no warnings: ' . json_encode($warnings));
			$this->assertSame($GLOBALS['pfb']['denydir'], $plain['folder']);
			$this->assertSame($plain['folder'], $noConfig['folder']);
			$this->assertSame('', $plain['aproto_out']);
			$this->assertSame('', $plain['agateway_in']);
			$this->assertSame($GLOBALS['pfb']['nativedir'], $invert['folder']);
			$this->assertSame('tcp', $invert['aproto_out']);
			$this->assertSame('WAN', $invert['agateway_in']);
			$this->assertSame($GLOBALS['pfb']['dnsdir'], $dnsbl['folder']);
		} finally {
			restore_error_handler();
			$GLOBALS['config'] = $priorConfig;
			$GLOBALS['pfb'] = $priorPfb;
			$GLOBALS['pfbarr'] = $priorDetail;
		}
	}

	/** @return array<string, array{list<array<string, string>>}> pfSense's aliases */
	public static function aliases(): array
	{
		return [
			'hold entries' => [[['name' => 'PortsA', 'type' => 'port', 'address' => '443'], ['name' => 'HostsA', 'type' => 'host', 'address' => '192.0.2.1']]],
			'are empty'    => [[['name' => 'PortsA', 'type' => 'port', 'address' => ''], ['name' => 'HostsA', 'type' => 'host', 'address' => '']]],
			'are gone'     => [[]],
		];
	}

	/** Issue #6048: a rule names the aliases that limit it whatever they hold: pfSense skips a rule it cannot resolve, and says so. */
	#[DataProvider('aliases')]
	public function testARuleKeepsTheAliasesThatLimitIt(array $aliases): void
	{
		$prior = [$GLOBALS['config'] ?? [], $GLOBALS['pfb'], $GLOBALS['pfbarr'] ?? []];
		$group = ['aliasname' => 'G', 'action' => 'Permit_Both'];
		foreach (['_in', '_out'] as $dir) {
			$group += ["autoproto{$dir}" => 'tcp', "autoports{$dir}" => 'on', "aliasports{$dir}" => 'PortsA', "autoaddr{$dir}" => 'on', "aliasaddr{$dir}" => 'HostsA'];
		}
		$off = array_replace($group, ['autoports_in' => '', 'autoaddr_in' => '', 'autoports_out' => '', 'autoaddr_out' => '']);
		$GLOBALS['config'] = [];
		config_set_path('aliases/alias', $aliases);
		config_set_path('installedpackages/pfblockernglistsv4/config', [$group, $off]);
		$GLOBALS['pfb'] = ['base_rule' => ['ipprotocol' => 'inet'], 'suffix' => ' auto rule', 'float' => PfbToggle::Off, 'global_log' => PfbToggle::Off,
			'permit_inbound' => [], 'permit_outbound' => []] + $GLOBALS['pfb'];
		try {
			foreach ([0, 1] as $key) {
				$d = pfb_determine_list_detail('Permit_Both', '', 'pfblockernglistsv4', $key);
				pfb_firewall_rule('Permit_Both', 'pfB_G_v4', '_v4', '', $d['agateway_in'], $d['agateway_out'], $d['aaddrnot_in'], $d['aaddr_in'], $d['aports_in'],
					$d['aproto_in'], $d['anot_in'], $d['aaddrnot_out'], $d['aaddr_out'], $d['aports_out'], $d['aproto_out'], $d['anot_out']);
			}
			[$in, $inOff] = $GLOBALS['pfb']['permit_inbound'];
			[$out, $outOff] = $GLOBALS['pfb']['permit_outbound'];
		} finally {
			[$GLOBALS['config'], $GLOBALS['pfb'], $GLOBALS['pfbarr']] = $prior;
		}

		$this->assertSame(['address' => 'HostsA', 'port' => 'PortsA'], $in['destination']);
		$this->assertSame(['address' => 'HostsA'], $out['source']);
		$this->assertSame(['address' => 'pfB_G_v4', 'port' => 'PortsA'], $out['destination']);
		$this->assertSame(['any' => ''], $inOff['destination'], 'an option that is off limits nothing');
		$this->assertSame(['any' => ''], $outOff['source']);
		$this->assertSame(['address' => 'pfB_G_v4'], $outOff['destination']);
	}
}
