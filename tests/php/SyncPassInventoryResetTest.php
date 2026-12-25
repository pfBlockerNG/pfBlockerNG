<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/StagedDirFixtureTrait.php';
require_once __DIR__ . '/SyncPrereqSeedTrait.php';

/**
 * One sync pass takes its own inventory of the configured lists and of the lists already on disk.
 *
 * A single process can run more than one sync pass (a manual apply followed by a scheduled feed pass in
 * the same tick), so nothing a pass collects may carry over into the next one. These tests drive the
 * real sync_package_pfblockerng() twice in one process.
 *
 * Feature: per-pass inventory
 *   Scenario: the second pass sees each configured list exactly once
 *   Scenario: a list removal made by the first pass is not made again by the second
 *   Scenario: the firewall rule templates built by the first pass are not built again by the second
 *   Scenario: the recompute header selection names each Deny list once after two passes
 *   Scenario: a feed row with a NUL byte does not end the pass
 *   Scenario: the first pass of a process inventories exactly as before (pins)
 */
#[CoversFunction('sync_package_pfblockerng')]
final class SyncPassInventoryResetTest extends TestCase
{
	use StagedDirFixtureTrait;
	use SyncPrereqSeedTrait;

	private const TYPES = ['match', 'permit', 'deny', 'native', 'dnsbl'];

	private const TEMPLATE_KEYS = [
		'permit_inbound', 'permit_outbound', 'deny_inbound', 'deny_outbound',
		'match_inbound', 'match_outbound', 'permit_self', 'deny_self', 'match_self',
	];

	/** @var array<string, mixed> the global state every test of this class starts from */
	private static array $baselinePfb = [];

	// The advanced destination aliases every fixture list names: a pass reads the destination address
	// and port of a list's rule only from an alias that exists and is not empty.
	private const ADDR_ALIAS  = 'FixtureDestAddr';
	private const PORTS_ALIAS = 'FixtureDestPorts';

	private string $root = '';
	private bool $hadPfb = FALSE;
	private array $originalPfb = [];
	private bool $hadConfig = FALSE;
	private mixed $originalConfig = NULL;
	private bool $hadG = FALSE;
	private mixed $originalG = NULL;

	public static function setUpBeforeClass(): void
	{
		self::$baselinePfb = $GLOBALS['pfb'];
	}

	protected function setUp(): void
	{
		$this->hadPfb         = array_key_exists('pfb', $GLOBALS);
		$this->originalPfb    = $GLOBALS['pfb'] ?? [];
		$this->hadConfig      = array_key_exists('config', $GLOBALS);
		$this->originalConfig = $GLOBALS['config'] ?? NULL;
		$this->hadG           = array_key_exists('g', $GLOBALS);
		$this->originalG      = $GLOBALS['g'] ?? NULL;

		$this->root = sys_get_temp_dir() . '/pfb_sync_inventory_' . uniqid('', TRUE);
		$dirs = [
			'dbdir'      => $this->root,
			'aliasdir'   => "{$this->root}/aliastables",
			'logdir'     => "{$this->root}/log",
			'origdir'    => "{$this->root}/original",
			'nativedir'  => "{$this->root}/native",
			'denydir'    => "{$this->root}/deny",
			'permitdir'  => "{$this->root}/permit",
			'matchdir'   => "{$this->root}/match",
			'matchgendir' => "{$this->root}/match/generated",
			'snapdir'    => "{$this->root}/snapshot",
			'dnsdir'     => "{$this->root}/dnsbl",
			'dnsorigdir' => "{$this->root}/dnsblorig",
		];
		$GLOBALS['pfb'] = array_merge(self::$baselinePfb, $dirs, [
			'folder_array'       => array_values($dirs),
			'schedule_state_dir' => $this->root,
			'log'                => "{$this->root}/pfblockerng.log",
			'errlog'             => "{$this->root}/error.log",
			'runlog'             => "{$this->root}/run.log",
			'install'            => FALSE,
			'domain_clear'       => FALSE,
			'save'               => TRUE,
		]);
		foreach ($dirs as $dir) {
			mkdir($dir, 0755, TRUE);
		}

		$GLOBALS['config'] = [];
		$this->seedSyncPrereqs();

		$gen = 'installedpackages/pfblockerng/config/0';
		$ip  = 'installedpackages/pfblockerngipsettings/config/0';
		config_set_path("{$gen}/pfb_reuse", '');
		config_set_path("{$gen}/enable_cb", 'on');
		foreach (['enable_dup', 'enable_agg', 'enable_float', 'enable_log', 'killstates', 'ip_placeholder',
		    'inbound_deny_action', 'outbound_deny_action', 'pass_order', 'autorule_suffix'] as $key) {
			config_set_path("{$ip}/{$key}", '');
		}
		config_set_path('installedpackages/pfblockerngblacklist/blacklist_enable', 'Disable');
		foreach (['enable_dedup', 'enable_pdup', 'enable_rep', 'et_update', 'ccwhite', 'ccblack', 'etblock',
		    'etmatch', 'p24_max_var', 'p24_dmax_var', 'p24_pmax_var', 'ccexclude'] as $key) {
			config_set_path("installedpackages/pfblockerngreputation/config/0/{$key}", '');
		}
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';
		foreach (['top1m_count', 'top1m_inclusion', 'pfb_dnsbl_rule', 'tld_wildcard', 'pfb_control'] as $key) {
			config_set_path("{$dnsbl}/{$key}", '');
		}
		$GLOBALS['g']['pfblockerng_install'] = FALSE;
		config_set_path('aliases/alias', [
			['name' => self::ADDR_ALIAS, 'address' => '192.0.2.200'],
			['name' => self::PORTS_ALIAS, 'address' => '443'],
		]);
		config_set_path('installedpackages/pfblockernglistsv4/config', []);
		config_set_path('installedpackages/pfblockernglistsv6/config', []);
	}

	protected function tearDown(): void
	{
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->originalPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->originalConfig;
		} else {
			unset($GLOBALS['config']);
		}
		if ($this->hadG) {
			$GLOBALS['g'] = $this->originalG;
		} else {
			unset($GLOBALS['g']);
		}
		$this->removeTree($this->root);
	}

	/** One enabled list group of $action holding one feed, whose member file already exists on disk. */
	private function configureGroup(string $family, string $action, string $alias, string $header, string $dir, string $entry, bool $outboundAddr = TRUE): void
	{
		$section = "installedpackages/pfblockernglists{$family}/config";
		$groups  = config_get_path($section, []);
		$groups[] = [
			'action'         => $action,
			'aliasname'      => $alias,
			'aliaslog'       => 'disabled',
			'stateremoval'   => '',
			'srcint'         => '',
			'autoproto_in'   => '', 'autoproto_out'   => '',
			'autonot_in'     => '', 'autonot_out'     => '',
			'autoaddrnot_in' => '', 'autoaddrnot_out' => '',
			'agateway_in'    => '', 'agateway_out'    => '',
			'autoports_in'   => 'on', 'autoports_out'   => 'on',
			'autoaddr_in'    => 'on', 'autoaddr_out'    => $outboundAddr ? 'on' : '',
			'aliasports_in'  => self::PORTS_ALIAS, 'aliasports_out' => self::PORTS_ALIAS,
			'aliasaddr_in'   => self::ADDR_ALIAS,  'aliasaddr_out'  => self::ADDR_ALIAS,
			'row'            => [['header' => $header, 'url' => "file:///{$header}", 'state' => 'Enabled', 'format' => 'auto']],
		];
		config_set_path($section, $groups);
		file_put_contents("{$dir}/{$header}_{$family}.txt", "{$entry}\n");
	}

	/** Two IPv4 and two IPv6 Alias_Deny feeds, in this config order. */
	private function configureDenyFeeds(): void
	{
		$deny = "{$this->root}/deny";
		$this->configureGroup('v4', 'Alias_Deny', 'GroupA', 'FeedA', $deny, '203.0.113.1');
		$this->configureGroup('v4', 'Alias_Deny', 'GroupB', 'FeedB', $deny, '198.51.100.1');
		$this->configureGroup('v6', 'Alias_Deny', 'GroupC', 'FeedC', $deny, '2001:db8::1');
		$this->configureGroup('v6', 'Alias_Deny', 'GroupD', 'FeedD', $deny, '2001:db8::2');
	}

	/**
	 * One Deny, one Permit and one Match auto-rule group, with the firewall-self option on.
	 * The firewall-self twin of a rule exists only while the rule has no outbound custom source, so
	 * these groups name no outbound destination address alias.
	 */
	private function configureAutoruleGroups(): void
	{
		$this->configureGroup('v4', 'Deny_Both', 'RuleDeny', 'RuleDenyFeed', "{$this->root}/deny", '203.0.113.1', FALSE);
		$this->configureGroup('v4', 'Permit_Both', 'RulePermit', 'RulePermitFeed', "{$this->root}/permit", '198.51.100.1', FALSE);
		$this->configureGroup('v4', 'Match_Both', 'RuleMatch', 'RuleMatchFeed', "{$this->root}/match", '192.0.2.1', FALSE);
		PfbConfig::write('ip/fw_self_outbound', 'on');
		// Neither the inbound nor the outbound interface is configured: the pass builds its rule
		// templates but has nowhere to apply them. The templates read base_rule, which a pass sets
		// only for a configured interface, so seed it to keep the warning output about real gaps.
		$GLOBALS['pfb']['base_rule'] = $GLOBALS['pfb']['base_rule_reg'];
	}

	private function log(): string
	{
		return (string) @file_get_contents("{$this->root}/pfblockerng.log");
	}

	/** @return string[] */
	private function sorted(array $names): array
	{
		sort($names);
		return $names;
	}

	/** @return array<string, string[]> */
	private function emptyInventory(): array
	{
		return array_fill_keys(self::TYPES, []);
	}

	/**
	 * Given two Deny feeds per family
	 * When  the same process runs a second pass
	 * Then  each feed is listed once in what the pass found configured and once in what it found on disk.
	 */
	public function testSecondPassInOneProcessListsEachConfiguredFeedOnce(): void
	{
		$this->configureDenyFeeds();
		$configured = ['FeedA_v4', 'FeedB_v4', 'FeedC_v6', 'FeedD_v6'];

		sync_package_pfblockerng();
		$this->assertSame($configured, $GLOBALS['pfb']['existing']['deny'], 'before-state: pass 1 lists each configured feed once, in config order');
		$this->assertSame($configured, $this->sorted($GLOBALS['pfb']['actual']['deny']), 'before-state: pass 1 lists each feed file once');

		sync_package_pfblockerng();
		$this->assertSame($configured, $GLOBALS['pfb']['existing']['deny'], 'pass 2 must list each configured Deny feed once');
		$this->assertSame($configured, $this->sorted($GLOBALS['pfb']['actual']['deny']), 'pass 2 must list each Deny feed file once');
	}

	/**
	 * Given a Deny group of every action in both families, one with an inverted address, a Permit group, a continent and
	 *       DNSBLIP
	 * When  a pass takes its inventory
	 * Then  it names what each Deny list and its alias block, an Alias Deny list by its group, and no other list; and a
	 *       second pass follows a changed action.
	 */
	public function testAPassNamesWhatEachDenyListBlocks(): void
	{
		$deny = "{$this->root}/deny";
		$this->configureGroup('v4', 'Deny_Both', 'GroupA', 'FeedA', $deny, '203.0.113.1');
		$this->configureGroup('v4', 'Deny_Inbound', 'GroupB', 'FeedB', $deny, '203.0.113.2');
		$this->configureGroup('v4', 'Deny_Outbound', 'GroupC', 'FeedC', $deny, '203.0.113.3');
		$this->configureGroup('v4', 'Alias_Deny', 'GroupD', 'FeedD', $deny, '203.0.113.4');
		$this->configureGroup('v4', 'Permit_Both', 'GroupE', 'FeedE', "{$this->root}/permit", '203.0.113.5');
		$this->configureGroup('v4', 'Deny_Both', 'GroupF', 'FeedF', "{$this->root}/native", '203.0.113.6');
		config_set_path('installedpackages/pfblockernglistsv4/config/5/autoaddrnot_in', 'on');
		$this->configureGroup('v6', 'Deny_Outbound', 'GroupA', 'FeedA', $deny, '2001:db8::1');
		config_set_path('installedpackages/pfblockerngeurope/config/0', [
			'action' => 'Deny_Inbound', 'countries4' => 'DE', 'countries6' => 'DE', 'aliaslog' => 'disabled', 'stateremoval' => '',
		] + array_fill_keys(['autoproto_in', 'autoproto_out', 'autonot_in', 'autonot_out', 'autoaddrnot_in', 'autoaddrnot_out',
			'agateway_in', 'agateway_out', 'autoports_in', 'autoports_out', 'autoaddr_in', 'autoaddr_out'], ''));
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';
		config_set_path("{$dnsbl}/pfb_dnsbl", 'on');
		config_set_path("{$dnsbl}/action", 'Alias_Deny');
		config_set_path("{$dnsbl}/aliaslog", 'disabled');
		$GLOBALS['pfb']['base_rule'] = $GLOBALS['pfb']['base_rule_reg'];

		sync_package_pfblockerng();

		$this->assertSame([
			'pfB_Europe_v4' => 'in', 'pfB_Europe_v6' => 'in',
			'FeedA_v4' => 'both', 'FeedB_v4' => 'in', 'FeedC_v4' => 'out', 'FeedD_v4' => 'alias:pfB_GroupD_v4',
			'DNSBLIP_v4' => 'alias:pfB_DNSBLIP_v4',
			'FeedA_v6' => 'out', 'DNSBLIP_v6' => 'alias:pfB_DNSBLIP_v6',
		], $GLOBALS['pfb']['deny_scope'] ?? NULL);
		$this->assertSame([
			'pfB_Europe_v4' => 'in', 'pfB_Europe_v6' => 'in',
			'pfB_GroupA_v4' => 'both', 'pfB_GroupB_v4' => 'in', 'pfB_GroupC_v4' => 'out', 'pfB_GroupD_v4' => 'alias:pfB_GroupD_v4',
			'pfB_DNSBLIP_v4' => 'alias:pfB_DNSBLIP_v4',
			'pfB_GroupA_v6' => 'out', 'pfB_DNSBLIP_v6' => 'alias:pfB_DNSBLIP_v6',
		], $GLOBALS['pfb']['alias_scope'] ?? NULL);
		$this->assertSame(array_keys($GLOBALS['pfb']['deny_scope']), $GLOBALS['pfb']['existing']['deny']);

		config_set_path('installedpackages/pfblockernglistsv4/config/1/action', 'Deny_Outbound');
		config_set_path('installedpackages/pfblockernglistsv4/config/2/action', 'Disabled');
		sync_package_pfblockerng();
		$this->assertSame('out', $GLOBALS['pfb']['deny_scope']['FeedB_v4']);
		$this->assertArrayNotHasKey('FeedC_v4', $GLOBALS['pfb']['deny_scope'], 'a pass takes its own inventory');
		$this->assertArrayNotHasKey('pfB_GroupC_v4', $GLOBALS['pfb']['alias_scope']);
	}

	/**
	 * Given a stale Native list and a stale DNSBL list that pass 1 removes
	 * When  a second pass runs after something new was placed in the DNSBL folder
	 * Then  the removals are not repeated and the new file is not wiped.
	 */
	public function testSecondPassDoesNotRepeatAListRemovalTheFirstPassMade(): void
	{
		$staleNative = "{$this->root}/native/Gone_v4.txt";
		$staleDnsbl  = "{$this->root}/dnsbl/Gone.txt";
		$marker      = "{$this->root}/dnsbl/staged.keep";
		file_put_contents($staleNative, "203.0.113.9\n");
		file_put_contents($staleDnsbl, "example.test\n");
		$nativeLine = "[ Removing 'native' \tList(s) : Gone_v4 ]";
		$dnsblLine  = "[ Removing 'dnsbl' \tList(s) : Gone ]";

		sync_package_pfblockerng();
		$this->assertFileDoesNotExist($staleNative, 'before-state: pass 1 removes the stale Native list');
		$this->assertFileDoesNotExist($staleDnsbl, 'before-state: pass 1 removes the stale DNSBL list');
		$this->assertSame(1, substr_count($this->log(), $nativeLine), 'before-state: pass 1 logs the Native removal once');
		$this->assertSame(1, substr_count($this->log(), $dnsblLine), 'before-state: pass 1 logs the DNSBL removal once');

		file_put_contents($marker, "kept\n");
		sync_package_pfblockerng();

		$this->assertSame(1, substr_count($this->log(), $nativeLine), 'the Native removal must be logged once across both passes');
		$this->assertSame(1, substr_count($this->log(), $dnsblLine), 'the DNSBL removal must be logged once across both passes');
		$this->assertFileExists($marker, 'a file placed in the DNSBL folder after pass 1 must survive pass 2');
	}

	/**
	 * Given Deny, Permit and Match groups whose interfaces are not configured (the rules cannot be applied)
	 * When  the same process runs a second pass
	 * Then  each of the nine rule template lists holds the same entries as after pass 1.
	 */
	public function testSecondPassDoesNotCarryFirstPassRuleTemplates(): void
	{
		$this->configureAutoruleGroups();

		sync_package_pfblockerng();
		$this->assertStringContainsString('Inbound interface option not configured', $this->log(), 'before-state: the pass took the no-interface path');
		foreach (self::TEMPLATE_KEYS as $key) {
			$this->assertCount(1, $GLOBALS['pfb'][$key] ?? [], "before-state: pass 1 builds one '{$key}' template");
		}

		sync_package_pfblockerng();
		foreach (self::TEMPLATE_KEYS as $key) {
			$this->assertCount(1, $GLOBALS['pfb'][$key] ?? [], "pass 2 must not append a second '{$key}' template");
		}
	}

	/**
	 * Given two Deny feeds per family
	 * When  the same process has run two passes
	 * Then  the headers handed to the recompute memberlist name each feed once, per family.
	 */
	public function testSecondPassFeedsTheDedupRecomputeEachDenyFeedOnce(): void
	{
		$this->configureDenyFeeds();

		sync_package_pfblockerng();
		sync_package_pfblockerng();

		$this->assertSame(['FeedA_v4', 'FeedB_v4'], pfb_ip_recompute_family_headers($GLOBALS['pfb']['existing']['deny'], 'v4'));
		$this->assertSame(['FeedC_v6', 'FeedD_v6'], pfb_ip_recompute_family_headers($GLOBALS['pfb']['existing']['deny'], 'v6'));
	}

	/**
	 * Given De-Duplication on and two scheduled feed passes that each leave the save latch clear
	 * When  the second pass runs in the same process
	 * Then  the recompute memberlist names each feed snapshot once, per family, with what its group blocks.
	 */
	public function testSecondScheduledPassKeepsTheRecomputeMemberlistNamingEachSnapshotOnce(): void
	{
		$this->configureDenyFeeds();
		PfbConfig::write('ip/enable_dup', 'on');
		// A scheduled pass with no feed due: the feeds on disk are kept, the latch stays clear.
		$GLOBALS['pfb']['save']                   = FALSE;
		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		$GLOBALS['pfb']['scheduled_selected_ids'] = [];
		$GLOBALS['pfb']['script']                 = '/bin/true';
		$snapdir = "{$this->root}/snapshot";
		$expected = [
			'v4' => "{$snapdir}/FeedA_v4.snap alias:pfB_GroupA_v4\n{$snapdir}/FeedB_v4.snap alias:pfB_GroupB_v4\n",
			'v6' => "{$snapdir}/FeedC_v6.snap alias:pfB_GroupC_v6\n{$snapdir}/FeedD_v6.snap alias:pfB_GroupD_v6\n",
		];

		sync_package_pfblockerng('cron');
		foreach ($expected as $family => $members) {
			$this->assertSame($members, (string) @file_get_contents("{$this->root}/pfb_recompute_{$family}.members"), "before-state: pass 1 writes the {$family} memberlist once per snapshot");
		}

		sync_package_pfblockerng('cron');
		foreach ($expected as $family => $members) {
			$this->assertSame($members, (string) @file_get_contents("{$this->root}/pfb_recompute_{$family}.members"), "pass 2 must keep the {$family} memberlist naming each snapshot once");
		}
	}

	/**
	 * Given an IPv4 Deny group with a feed and a Custom List, a Deny group whose feed Header ends in _custom,
	 *       and a Permit group with a Custom List
	 * When  the same process runs two passes
	 * Then  the file the pMAX and dMAX passes read names the Deny Custom List once, and neither the feed nor
	 *       the Permit Custom List.
	 */
	public function testEachPassNamesTheDenyCustomListsForTheReputationPasses(): void
	{
		$this->configureGroup('v4', 'Alias_Deny', 'GroupA', 'FeedA', "{$this->root}/deny", '203.0.113.1');
		$this->configureGroup('v4', 'Alias_Deny', 'GroupB', 'list_custom', "{$this->root}/deny", '198.51.100.1');
		$this->configureGroup('v4', 'Alias_Permit', 'GroupP', 'FeedP', "{$this->root}/permit", '192.0.2.1');
		$section = 'installedpackages/pfblockernglistsv4/config';
		$groups  = config_get_path($section);
		$groups[0]['custom'] = base64_encode("192.0.2.9\n");
		$groups[2]['custom'] = base64_encode("192.0.2.10\n");
		config_set_path($section, $groups);
		$file = "{$this->root}/pfb_recompute_custom.lists";

		sync_package_pfblockerng();
		$this->assertSame("GroupA_custom_v4\n", (string) @file_get_contents($file), 'pass 1 names the Deny Custom List only');

		sync_package_pfblockerng();
		$this->assertSame("GroupA_custom_v4\n", (string) @file_get_contents($file), 'pass 2 names the Deny Custom List once');
	}

	/**
	 * Given an IPv4 Deny group with a feed and a typed Custom List, and a Permit group with a Custom List
	 * When  a pass parses the lists
	 * Then  the rows typed into the Deny Custom List are kept beside its snapshot for the Suppression step, those of no
	 *       other list are, and the copy of a list that Enable Domain/AS resolves from now on is empty.
	 */
	public function testAPassKeepsWhatIsTypedIntoADenyCustomList(): void
	{
		$this->configureGroup('v4', 'Alias_Deny', 'GroupA', 'FeedA', "{$this->root}/deny", '203.0.113.1');
		$this->configureGroup('v4', 'Alias_Permit', 'GroupP', 'FeedP', "{$this->root}/permit", '192.0.2.1');
		$section = 'installedpackages/pfblockernglistsv4/config';
		$groups  = config_get_path($section);
		$groups[0]['custom'] = base64_encode("45.66.77.88 # note\n45.66.78.0/30\n");
		$groups[1]['custom'] = base64_encode("45.66.77.99\n");
		$groups[0]['whois_convert'] = $groups[1]['whois_convert'] = '';
		config_set_path($section, $groups);
		// A pass that parses, not one a page save starts.
		$GLOBALS['pfb']['save'] = FALSE;

		sync_package_pfblockerng();
		$this->assertSame(["{$this->root}/snapshot/GroupA_custom_v4.typed"], glob("{$this->root}/snapshot/*.typed"));
		$this->assertSame("45.66.77.88\n45.66.78.0/30\n", file_get_contents("{$this->root}/snapshot/GroupA_custom_v4.typed"));

		// The names resolve to one address: the script that looks them up is a stand-in.
		$script = "{$this->root}/script.sh";
		file_put_contents($script, "#!/bin/sh\n[ \"\$1\" = whoisconvert ] && echo 45.66.77.11 > '{$this->root}/original/'\"\$2\".orig\nexit 0\n");
		chmod($script, 0755);
		$GLOBALS['pfb']['script'] = $script;
		$groups[0]['custom'] = base64_encode("example.com\n");
		$groups[0]['whois_convert'] = 'on';
		config_set_path($section, $groups);
		touch("{$this->root}/deny/GroupA_custom_v4.update");
		sync_package_pfblockerng();
		$this->assertSame("45.66.77.11\n", file_get_contents("{$this->root}/deny/GroupA_custom_v4.txt"), 'precondition: the pass resolved the list');
		$this->assertSame('', file_get_contents("{$this->root}/snapshot/GroupA_custom_v4.typed"), 'nothing in it is typed');
	}

	/**
	 * Given two IPv4 Deny groups with a Custom List, the second one with Enable Domain/AS
	 * When  a pass runs
	 * Then  the file the pMAX and dMAX passes read marks the second one as resolved: Suppression takes addresses out of
	 *       it, so a /24 that a typed list shares may go to it, but never the typed list's rows (#5431).
	 */
	public function testAResolvedCustomListIsMarkedForTheReputationPasses(): void
	{
		$this->configureGroup('v4', 'Alias_Deny', 'GroupA', 'FeedA', "{$this->root}/deny", '203.0.113.1');
		$this->configureGroup('v4', 'Alias_Deny', 'GroupB', 'FeedB', "{$this->root}/deny", '198.51.100.1');
		$section = 'installedpackages/pfblockernglistsv4/config';
		$groups  = config_get_path($section);
		$groups[0]['custom'] = base64_encode("192.0.2.9\n");
		$groups[1]['custom'] = base64_encode("192.0.2.10\n");
		$groups[1]['whois_convert'] = '';
		config_set_path($section, $groups);
		$file = "{$this->root}/pfb_recompute_custom.lists";

		sync_package_pfblockerng();
		$this->assertSame("GroupA_custom_v4\nGroupB_custom_v4\n", (string) @file_get_contents($file), 'before: both lists are typed');

		$groups[1]['custom'] = base64_encode("example.com\n");
		$groups[1]['whois_convert'] = 'on';
		config_set_path($section, $groups);
		sync_package_pfblockerng();
		$this->assertSame("GroupA_custom_v4\nGroupB_custom_v4 resolved\n", (string) @file_get_contents($file));
	}

	/** @return array<string, array{string}> */
	public static function nulRows(): array
	{
		return ['before a /2' => ["8.8.4.0\0/2 x"], 'before a /8' => ["8.8.4.0\0/8"], 'with no prefix' => ["8.8.4.0\0 x"]];
	}

	/**
	 * Given three IPv4 Deny feeds and Suppression on, the second feed holding a row with a NUL byte that could not be normalized
	 * When  a pass runs
	 * Then  the row loads its address alone, the feeds round it load, and the pass runs to its end (#5733).
	 */
	#[\PHPUnit\Framework\Attributes\DataProvider('nulRows')]
	public function testAFeedRowWithANulByteDoesNotEndThePass(string $row): void
	{
		PfbConfig::write('gen/pfb_reuse', 'on');
		PfbConfig::write('ip/suppression', 'on');
		$GLOBALS['pfb']['normalize_tmo'] = 'false';	// every step of the normalizer fails
		$GLOBALS['pfb']['save']          = FALSE;
		foreach (['FeedA' => '9.9.9.1', 'FeedB' => $row, 'FeedC' => '9.9.9.3'] as $header => $entry) {
			$this->configureGroup('v4', 'Alias_Deny', "Group{$header}", $header, "{$this->root}/deny", '');
			unlink("{$this->root}/deny/{$header}_v4.txt");
			file_put_contents("{$this->root}/original/{$header}_v4.orig", "{$entry}\n");
		}
		$groups = config_get_path('installedpackages/pfblockernglistsv4/config');
		foreach ($groups as $i => $group) {
			$groups[$i]['row'][0]['url'] = "https://example.com/{$group['row'][0]['header']}.txt";	// .txt: parsed as an address list
		}
		config_set_path('installedpackages/pfblockernglistsv4/config', $groups);

		sync_package_pfblockerng();

		$loaded = [];
		foreach (['FeedA', 'FeedB', 'FeedC'] as $header) {
			$loaded[$header] = trim((string) @file_get_contents("{$this->root}/deny/{$header}_v4.txt"));
		}
		$this->assertStringContainsString('parsing the raw .orig', $this->log(), 'before-state: the feeds were not normalized');
		$this->assertSame(['FeedA' => '9.9.9.1', 'FeedB' => '8.8.4.0', 'FeedC' => '9.9.9.3'], $loaded);
		$this->assertStringContainsString('UPDATE PROCESS ENDED', $this->log());
	}

	/**
	 * Pin: the first pass of a process inventories as it always has.
	 * Given Deny feeds, a Native list and a stale Native file
	 * When  one pass runs
	 * Then  the configured lists are in config order, the files on disk are listed, and every type exists.
	 */
	public function testSinglePassInventoriesConfiguredAndOnDiskLists(): void
	{
		$this->configureDenyFeeds();
		$this->configureGroup('v4', 'Alias_Native', 'GroupN', 'FeedN', "{$this->root}/native", '192.0.2.1');
		file_put_contents("{$this->root}/native/Stale_v4.txt", "192.0.2.2\n");

		sync_package_pfblockerng();

		$existing = $GLOBALS['pfb']['existing'];
		$actual   = $GLOBALS['pfb']['actual'];
		$this->assertSame(self::TYPES, array_keys($existing), 'every list type is present in the configured inventory');
		$this->assertSame(self::TYPES, array_keys($actual), 'every list type is present in the on-disk inventory');
		$this->assertSame(['FeedA_v4', 'FeedB_v4', 'FeedC_v6', 'FeedD_v6'], $existing['deny']);
		$this->assertSame(['FeedN_v4'], $existing['native']);
		$this->assertSame(['FeedA_v4', 'FeedB_v4', 'FeedC_v6', 'FeedD_v6'], $this->sorted($actual['deny']));
		$this->assertSame(['FeedN_v4', 'Stale_v4'], $this->sorted($actual['native']));
		foreach (['match', 'permit', 'dnsbl'] as $type) {
			$this->assertSame([], $existing[$type], "no '{$type}' list is configured");
			$this->assertSame([], $actual[$type], "no '{$type}' file is on disk");
		}
		$this->assertFileDoesNotExist("{$this->root}/native/Stale_v4.txt", 'the stale Native list is removed');
	}

	/**
	 * Pin: with pfBlockerNG disabled and keep-blocklists on, a pass neither inventories nor removes anything.
	 */
	public function testDisabledWithKeepLeavesTheListsAloneAndTheInventoryEmpty(): void
	{
		$this->configureDenyFeeds();
		file_put_contents("{$this->root}/native/Kept_v4.txt", "192.0.2.3\n");
		PfbConfig::write('gen/enable_cb', '');
		PfbConfig::write('gen/pfb_keep', 'on');

		sync_package_pfblockerng();
		sync_package_pfblockerng();

		$this->assertSame($this->emptyInventory(), $GLOBALS['pfb']['existing']);
		$this->assertSame($this->emptyInventory(), $GLOBALS['pfb']['actual']);
		$this->assertFileExists("{$this->root}/native/Kept_v4.txt", 'keep-blocklists must leave the list files in place');
		$this->assertFileExists("{$this->root}/deny/FeedA_v4.txt");
	}

	/**
	 * Pin: with no lists configured and none on disk, two passes leave an empty inventory of every type.
	 */
	public function testNoListsLeavesAnEmptyInventoryOfEveryType(): void
	{
		sync_package_pfblockerng();
		sync_package_pfblockerng();

		$this->assertSame($this->emptyInventory(), $GLOBALS['pfb']['existing']);
		$this->assertSame($this->emptyInventory(), $GLOBALS['pfb']['actual']);
	}
}
