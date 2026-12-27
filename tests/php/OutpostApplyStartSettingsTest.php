<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * Issue #5990: an Update uses the settings it read at its start until it ends. The Outpost apply, its last step, takes them from
 * the request (platform.applySettings of the settings read, handed back by Core), so a change saved while the Update runs neither
 * fails a group nor reaches this Update's rules, and what the user saved stays in config.xml for the next Update.
 *
 * Each scenario runs in support/OutpostApplyCorpusWorker.php: a first apply builds the group Abuse, then Core reads the settings,
 * the user saves `savedMeanwhile`, and the apply runs.
 */
#[CoversFunction('pfb_outpost_apply_run')]
#[CoversFunction('pfb_apply_dns')]
final class OutpostApplyStartSettingsTest extends TestCase
{
	private const LISTS = 'installedpackages/pfblockernggroupsv4/config';
	private const LISTS6 = 'installedpackages/pfblockernggroupsv6/config';
	private const AFRICA = 'installedpackages/pfblockerngafrica/config/0';
	private const GEN = 'installedpackages/pfblockerng/config/0';
	private const IP = 'installedpackages/pfblockerngipsettings/config/0';
	private const DNSBL = 'installedpackages/pfblockerngdnsblsettings/config/0';
	private const DNS = 'installedpackages/pfblockerngdns/config/0';
	private const NEW = ['192.0.2.1', '198.51.100.0/24', '203.0.113.9'];

	private string $work;

	protected function setUp(): void
	{
		$this->work = sys_get_temp_dir() . '/pfb_start_settings_' . bin2hex(random_bytes(6));
		mkdir($this->work, 0700, TRUE);
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->work);
	}

	private static function group(string $name, string $action = 'Deny_Both'): array
	{
		return ['aliasname' => $name, 'action' => $action, 'cron' => 'EveryDay', 'aliaslog' => 'enabled', 'autoproto_in' => '',
			'autoproto_out' => '', 'agateway_in' => 'default', 'agateway_out' => 'default',
			'item' => [['kind' => 'asn', 'asn' => 'AS64500', 'state' => 'Enabled', 'name' => 'AS64500_Example']]];
	}

	/** What Core sends for the group's set, and what it serves. */
	private static function applyOf(array $names, string $generation, array $more = []): array
	{
		$body = implode('', array_map(static fn (string $l): string => "{$l}\n", self::NEW));
		$resources = $core = [];
		foreach ($names as $name) {
			$id = "ip-set/{$name}/ipv4";
			$resources[] = ['id' => $id, 'generation' => $generation, 'action' => 'deny', 'entries' => 3, 'direction' => ['ingress', 'egress']];
			$core[] = ['status' => 200, 'type' => 'application/json', 'body' => json_encode(['resources' => [$id => ['kind' => 'full',
				'generation' => $generation, 'digest' => hash('xxh128', $body), 'entries' => 3, 'metadata' => ['action' => 'deny']]]])];
			$core[] = ['status' => 200, 'type' => 'text/plain; charset=utf-8', 'body' => $body];
		}
		return ['request' => $more + ['version' => 2, 'trigger' => 'manual', 'scope' => 'ip', 'resources' => $resources], 'core' => $core];
	}

	/** The worker's record of each step. */
	private function records(array $steps): array
	{
		file_put_contents("{$this->work}/scenario.json", json_encode(['description' => self::class, 'steps' => $steps], JSON_THROW_ON_ERROR));
		$process = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/OutpostApplyCorpusWorker.php', "{$this->work}/scenario.json", $this->work,
			"{$this->work}/result.json"], 300.0);
		$this->assertSame(0, $process['exit'], "the worker failed: {$process['stderr']}");
		return json_decode((string) file_get_contents("{$this->work}/result.json"), TRUE, 64, JSON_THROW_ON_ERROR);
	}

	/**
	 * The record of an apply that ends an Update during which the user saved $saved.
	 *
	 * @param array<string, mixed> $saved  config path => value
	 * @param array<string, mixed> $config the configuration at the Update's start
	 * @param array<string, mixed> $more   the request's other fields
	 * @param bool                 $serves whether pfB-DNS serves
	 */
	private function applyAfterASave(array $saved, array $config = [], array $more = [], array $built = ['Abuse'], array $files = [], bool $serves = FALSE): array
	{
		$steps = [
			['config' => [self::LISTS => array_map(self::group(...), $built)], 'apply' => self::applyOf($built, '1')],
			['config' => $config, 'files' => $files, 'savedMeanwhile' => $saved, 'pendingToken' => 'before-the-update', 'apply' => self::applyOf(['Abuse'], '2', $more) + ['proxyRunning' => $serves]],
		];
		$records = $this->records($steps);
		$this->assertSame(0, $records[0]['exit'], 'before-state: ' . $records[0]['log']);
		$r = $records[1];
		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertArrayNotHasKey('failed', $r['resultLines'][0]);
		return $r;
	}

	/** @return list<string> "type interface descr" of each rule of pfBlockerNG */
	private static function rules(array $record): array
	{
		$own = array_filter($record['rules'], static fn (array $rule): bool => str_starts_with($rule['descr'] ?? '', 'pfB_'));
		return array_values(array_map(static fn (array $rule): string => "{$rule['type']} {$rule['interface']} {$rule['descr']}", $own));
	}

	private const START_RULES = ['block wan pfB_Abuse_v4 auto rule', 'reject lan pfB_Abuse_v4 auto rule'];

	/** @return array<string, array{array<string, mixed>}> */
	public static function changesOfTheGroup(): array
	{
		return [
			'its action'    => [[self::LISTS => [self::group('Abuse', 'Permit_Both')]]],
			'its direction' => [[self::LISTS => [self::group('Abuse', 'Deny_Inbound')]]],
			'turned off'    => [[self::LISTS => [self::group('Abuse', 'Disabled')]]],
			'deleted'       => [[self::LISTS => []]],
			'emptied'       => [[self::LISTS => [['item' => []] + self::group('Abuse')]]],
		];
	}

	/** WHEN a group changes meanwhile THEN its table and its rules follow the start, and the user's change stays stored and pending. */
	#[DataProvider('changesOfTheGroup')]
	public function testAGroupChangedMeanwhileIsAppliedAsItWasAtTheStart(array $saved): void
	{
		$r = $this->applyAfterASave($saved, more: ['scope' => 'both', 'pendingToken' => 'before-the-update']);	// settles what waited at the start

		$this->assertSame(['ip-set/Abuse/ipv4' => '2'], $r['resultLines'][0]['applied']);
		$this->assertSame(self::NEW, $r['kernel']['pfB_Abuse_v4'] ?? NULL);
		$this->assertSame(self::START_RULES, self::rules($r));
		$this->assertSame(array_column($saved[self::LISTS], 'action'), array_column($r['savedNow'][self::LISTS], 'action'), 'the save is kept');
		$this->assertTrue($r['pending'], 'the change waits for the next Update');
	}

	/** WHEN a group that was off at the start is turned on again meanwhile THEN its removal is applied. */
	public function testAGroupTurnedOnMeanwhileIsStillRemoved(): void
	{
		$r = $this->applyAfterASave([self::LISTS => [self::group('Abuse'), self::group('Beta')]],
			[self::LISTS => [self::group('Abuse'), self::group('Beta', 'Disabled')]], ['removed' => ['ip-set/Beta/ipv4']], ['Abuse', 'Beta']);

		$this->assertSame(['ip-set/Beta/ipv4'], $r['resultLines'][0]['removed'] ?? NULL);
		$this->assertArrayNotHasKey('pfB_Beta_v4', $r['kernel']);
		$this->assertSame(self::START_RULES, self::rules($r));
		$this->assertSame(['Deny_Both', 'Deny_Both'], array_column($r['savedNow'][self::LISTS], 'action'));
	}

	/** WHEN a GeoIP continent and an IPv6 group are turned off meanwhile THEN their aliases and rules stay. */
	public function testAContinentAndAnIpv6GroupAreThoseOfTheStart(): void
	{
		$saved = [self::AFRICA => ['action' => 'Disabled'] + self::africa(), self::LISTS6 => [self::group('Six', 'Disabled')]];
		$r = $this->applyAfterASave($saved, [self::AFRICA => self::africa(), self::LISTS6 => [self::group('Six', 'Deny_Outbound')]],
			files: ['{aliasdir}/pfB_Africa_v4.txt' => ['192.0.2.9'], '{aliasdir}/pfB_Six_v6.txt' => ['2001:db8::9']]);

		$this->assertEqualsCanonicalizing(['pfB_Abuse_v4', 'pfB_Africa_v4', 'pfB_Six_v6'], array_column($r['aliases'], 'name'));
		$this->assertContains('reject lan pfB_Africa_v4 auto rule', self::rules($r));
		$this->assertContains('reject lan pfB_Six_v6 auto rule', self::rules($r));
		$this->assertSame('Disabled', $r['savedNow'][self::AFRICA]['action']);
	}

	private static function africa(): array
	{
		return ['action' => 'Deny_Outbound', 'aliaslog' => 'enabled', 'countries4' => 'ZA', 'countries6' => '', 'agateway_in' => 'default', 'agateway_out' => 'default'];
	}

	/** WHEN rule options change meanwhile THEN this Update's rules keep those of the start. */
	public function testTheRuleOptionsAreThoseOfTheStart(): void
	{
		$saved = [self::IP . '/inbound_interface' => 'lan', self::IP . '/outbound_interface' => 'wan', self::IP . '/enable_float' => 'on',
			self::IP . '/inbound_deny_action' => 'reject'];
		$r = $this->applyAfterASave($saved);

		$this->assertSame(self::START_RULES, self::rules($r));
		$this->assertSame($saved, $r['savedNow']);
	}

	/** WHEN the DNSBL IP action and the aggregate types change meanwhile THEN their aliases and rules stay, with the start's action. */
	public function testTheDnsblIpAndTheAggregateAliasesAreThoseOfTheStart(): void
	{
		$saved = [self::DNSBL . '/action' => 'Disabled', self::DNSBL . '/aliaslog' => 'disabled', self::GEN . '/pfb_agg_types' => ''];
		$r = $this->applyAfterASave($saved, [self::DNS . '/pfb_dns' => 'on', self::DNSBL . '/pfb_dnsbl' => 'on',
			self::DNSBL . '/action' => 'Deny_Outbound', self::DNSBL . '/aliaslog' => 'enabled', self::GEN . '/pfb_agg_types' => 'Deny'],
			files: ['{aliasdir}/pfB_DNSBLIP_v4.txt' => ['192.0.2.9'], '{aliasdir}/pfB_Deny_Aggregated_v4.txt' => ['192.0.2.1']]);

		$this->assertEqualsCanonicalizing(['pfB_Abuse_v4', 'pfB_DNSBLIP_v4', 'pfB_Deny_Aggregated_v4'], array_column($r['aliases'], 'name'));
		$this->assertContains('reject lan pfB_DNSBLIP_v4 auto rule', self::rules($r));
		$this->assertArrayHasKey('log', array_column($r['rules'], NULL, 'descr')['pfB_DNSBLIP_v4 auto rule']);
		$this->assertSame($saved, $r['savedNow']);
	}

	/** WHEN the delta mode changes meanwhile THEN the table is pushed the way the start says. */
	public function testTheDeltaModeIsThatOfTheStart(): void
	{
		$id = 'ip-set/Abuse/ipv4';
		$old = "192.0.2.1\n192.0.2.2\n198.51.100.0/24\n";
		$new = implode("\n", self::NEW) . "\n";
		$delta = ['kind' => 'delta', 'generation' => '3', 'from' => '2', 'addEntries' => 1, 'removeEntries' => 1, 'digest' => hash('xxh128', $new),
			'entries' => 3, 'metadata' => ['action' => 'deny']];
		$steps = [
			['config' => [self::LISTS => [self::group('Abuse')], self::GEN . '/pfb_alias_delta_mode' => 'delta'], 'apply' => self::applyOf(['Abuse'], '1')],
			['savedMeanwhile' => [self::GEN . '/pfb_alias_delta_mode' => 'replace'],
				'files' => ['{aliasdir}/pfB_Abuse_v4.txt' => explode("\n", trim($old)), '{outpostdir}/pfb_apply_cursors.json' => [json_encode(
					['schema' => 1, 'resources' => [$id => ['generation' => '2', 'digest' => hash('xxh128', $old), 'entries' => 3]]], JSON_UNESCAPED_SLASHES)]],
				'kernel' => ['pfB_Abuse_v4' => 'mirror'],
				'apply' => ['core' => [['status' => 200, 'type' => 'application/json', 'body' => json_encode(['resources' => [$id => $delta]])],
					['status' => 200, 'type' => 'text/plain; charset=utf-8', 'body' => "203.0.113.9\n"],
					['status' => 200, 'type' => 'text/plain; charset=utf-8', 'body' => "192.0.2.2\n"]]] + self::applyOf(['Abuse'], '3')],
		];
		$r = $this->records($steps)[1];

		$this->assertSame(0, $r['exit'], $r['log']);
		$this->assertSame(self::NEW, $r['kernel']['pfB_Abuse_v4']);
		$verbs = array_filter(array_map(static fn (array $c): string => preg_match('/ -T (add|delete|replace)\b/', $c['call'], $m) ? $m[1] : '', $r['pfctl']));
		$this->assertSame([], array_values(array_diff($verbs, ['add', 'delete'])), 'no replace');
	}

	/** The configuration in which the DNS redirect and the DoT/DoQ block have rules on LAN. */
	private static function dnsOn(): array
	{
		return [self::DNS . '/pfb_dns' => 'on', self::DNSBL . '/pfb_dnsbl' => 'on', 'unbound/enable' => '',
			self::DNSBL . '/dnsbl_redir' => 'on', self::DNSBL . '/dnsbl_redir_int' => 'lan',
			self::DNSBL . '/dnsbl_dot_block' => 'on', self::DNSBL . '/dnsbl_dot_block_int' => 'lan'];
	}

	private const DOT_RULE = 'reject lan pfB_DoT_Block_lan';

	/** WHEN the redirect and the DoT/DoQ block change meanwhile THEN their rules follow the start. */
	public function testTheDnsRulesFollowTheStart(): void
	{
		$saved = [self::DNSBL . '/dnsbl_redir_int' => 'wan', self::DNSBL . '/dnsbl_dot_block' => '', self::DNSBL . '/dnsbl_dot_block_int' => 'wan'];
		$r = $this->applyAfterASave($saved, self::dnsOn(), ['scope' => 'both']);

		$this->assertSame(['lan'], array_values(array_unique(array_column($r['nat'], 'interface'))));
		$this->assertContains(self::DOT_RULE, self::rules($r));
		$this->assertSame($saved, $r['savedNow']);
	}

	/** @return array<string, array{array<string, string>}> */
	public static function switchesOff(): array
	{
		return ['pfB-DNS' => [[self::DNS . '/pfb_dns' => '']], 'DNSBL' => [[self::DNSBL . '/pfb_dnsbl' => '']]];
	}

	/** WHEN pfB-DNS or DNSBL is turned off meanwhile THEN no DNS rule is left that relies on it; the IP rules stay those of the start. */
	#[DataProvider('switchesOff')]
	public function testNoDnsRuleOutlivesASwitchTurnedOffMeanwhile(array $saved): void
	{
		$r = $this->applyAfterASave($saved, self::dnsOn(), ['scope' => 'both']);

		$this->assertSame([], $r['nat']);
		$this->assertSame(self::START_RULES, self::rules($r));
	}

	/** WHEN pfB-DNS is turned on meanwhile THEN the next Update, not this one, writes its rules. */
	public function testASwitchTurnedOnMeanwhileWaitsForTheNextUpdate(): void
	{
		$r = $this->applyAfterASave([self::DNS . '/pfb_dns' => 'on'], [self::DNS . '/pfb_dns' => ''] + self::dnsOn(), ['scope' => 'both']);

		$this->assertSame([], $r['nat']);
		$this->assertNotContains(self::DOT_RULE, self::rules($r));
	}

	/** WHEN pfBlockerNG is turned off meanwhile THEN this Update still applies; the Update that save starts takes everything down. */
	public function testPfBlockerNgTurnedOffMeanwhileIsLeftToTheNextUpdate(): void
	{
		$r = $this->applyAfterASave([self::GEN . '/enable_cb' => ''], self::dnsOn(), ['scope' => 'both']);

		$this->assertSame(['pfB_Abuse_v4'], array_column($r['aliases'], 'name'));
		$this->assertSame(self::START_RULES, self::rules($r));
		$this->assertSame(self::NEW, $r['kernel']['pfB_Abuse_v4'] ?? NULL);
		$this->assertStringContainsString('No changes to Firewall rules', $r['log'], 'no teardown reload');
		$this->assertSame([], $r['nat'], 'pfB-DNS stops with pfBlockerNG');
	}

	private const HELD = '{marker}.dns';

	/** The configuration whose Mode and DNS Interfaces changed after the last Update, which pfB-DNS still serves with. @return array{array<string, mixed>, array<string, list<string>>} */
	private static function heldDns(): array
	{
		return [[self::DNS . '/pfb_dns_mode' => 'standalone', self::DNS . '/pfb_dns_interface' => 'lan'] + self::dnsOn(),
			[self::HELD => [(string) json_encode(['pfb_dns_mode' => 'unbound', 'pfb_dns_interface' => 'lo0'])]]];
	}

	/** Issue #6100: WHEN an Update runs THEN pfB-DNS serves with the Mode and the interfaces it took at its start, and Core is told once. */
	public function testAnUpdateReleasesTheHeldModeAndInterfacesOfPfbDns(): void
	{
		[$config, $files] = self::heldDns();
		$r = $this->applyAfterASave([], $config, ['scope' => 'both'], files: $files, serves: TRUE);

		$this->assertNull($r['dnsHeld']);
		$this->assertSame(['SettingsChanged'], $r['settingsNotices']);
	}

	/** WHEN the Mode and the interfaces change again meanwhile THEN pfB-DNS serves with those of the start until the next Update. */
	public function testAModeAndInterfacesChangedMeanwhileStayHeld(): void
	{
		[$config, $files] = self::heldDns();
		$r = $this->applyAfterASave([self::DNS . '/pfb_dns_interface' => 'wan'], $config, ['scope' => 'both'], files: $files, serves: TRUE);

		$this->assertSame(['pfb_dns_mode' => 'standalone', 'pfb_dns_interface' => 'lan'], $r['dnsHeld']);
		$this->assertSame(['SettingsChanged'], $r['settingsNotices']);
	}

	/** WHEN the Mode and the interfaces are saved back meanwhile, so that nothing is held any more, THEN pfB-DNS serves with those of the start all the same. */
	public function testAModeAndInterfacesSavedBackMeanwhileStillGiveWayToThoseOfTheStart(): void
	{
		[$config] = self::heldDns();
		$r = $this->applyAfterASave([self::DNS . '/pfb_dns_mode' => 'unbound', self::DNS . '/pfb_dns_interface' => 'lo0'], $config, ['scope' => 'both'], serves: TRUE);

		$this->assertSame(['pfb_dns_mode' => 'standalone', 'pfb_dns_interface' => 'lan'], $r['dnsHeld']);
		$this->assertSame(['SettingsChanged'], $r['settingsNotices']);
	}

	/** WHEN an Update applies only the IP side THEN what waits for the DNS step still waits. */
	public function testAnUpdateOfTheIpSideReleasesNothing(): void
	{
		[$config, $files] = self::heldDns();
		$r = $this->applyAfterASave([], $config, files: $files);

		$this->assertSame(['pfb_dns_mode' => 'unbound', 'pfb_dns_interface' => 'lo0'], $r['dnsHeld']);
		$this->assertSame([], $r['settingsNotices']);
	}
}
