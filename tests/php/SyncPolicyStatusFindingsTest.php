<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3453 -- effective-policy findings (docs/specs/xmlrpc-per-field-sync.md, "Reporting" item 4
 * and acceptance 12): once an apply completes, received policy that cannot take effect on this node
 * (a credential the local node never receives, a skipped reserved header)
 * is listed in {outpostdir}/pfb_sync_findings.json and raised as ONE notice, never again for an unchanged
 * list. Findings are fixed value-free strings: no credential ever reaches the file, the notice or the log.
 * Issue #4053 removed the DNSBL VIP and with it the VIP force-disable and auto-VIP conflict findings.
 */
#[CoversFunction('pfb_sync_effective_findings')]
#[CoversFunction('pfb_sync_effective_facts')]
#[CoversFunction('pfb_sync_findings_record')]
#[CoversFunction('pfb_sync_findings_read')]
#[CoversFunction('pfb_blacklist_reg_providers')]
#[CoversFunction('pfb_global')]
final class SyncPolicyStatusFindingsTest extends TestCase
{
	private const NOTICE_PREFIX = 'Received policy that needs attention on this node: ';
	private const ANY_FINDING   = 'TOP1M: provider token missing';
	private const COUNTRY       = ['kind' => 'country', 'code' => 'NL'];

	private string $dir = '';
	private mixed $originalPfb = NULL;
	private mixed $originalConfig = NULL;
	private mixed $originalG = NULL;

	protected function setUp(): void
	{
		$this->originalPfb    = $GLOBALS['pfb'];
		$this->originalConfig = $GLOBALS['config'] ?? NULL;
		$this->originalG      = $GLOBALS['g'] ?? NULL;

		$this->dir = sys_get_temp_dir() . '/pfb_findings_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir($this->dir, 0755, TRUE);
		file_put_contents($this->dir . '/regprov_global_usage', "# fixture\nTITLE: Reg Provider\nXML: RegProv\nREG: yes\nNAME:\tads\n");
		file_put_contents($this->dir . '/regprov2_global_usage', "XML: RegProv2\nREG:\n");
		file_put_contents($this->dir . '/plainprov_global_usage', "# fixture\nTITLE: Plain Provider\nXML: plainprov\nNAME:\tads\n");

		$GLOBALS['config']                = [];
		$this->interfaces('wan', 'lan');
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_logger_calls'] = [];
		$GLOBALS['pfb']['enable']         = PfbToggle::On;
		$GLOBALS['pfb']['dnsbl_top1m']    = PfbToggle::Off;
		$GLOBALS['pfb']['dnsbl_top1m_type'] = PfbTop1mSource::Tranco;
		$GLOBALS['pfb']['geoip_provider'] = 'maxmind';
		$GLOBALS['pfb']['maxmind_key']    = '';
		$GLOBALS['pfb']['maxmind_account'] = '';
		$GLOBALS['pfb']['asn_provider']   = 'ipinfo';
		$GLOBALS['pfb']['asn_token']      = '';
		$GLOBALS['pfb']['ip2location_token'] = '';
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb']    = $this->originalPfb;
		$GLOBALS['config'] = $this->originalConfig;
		if ($this->originalG === NULL) {
			unset($GLOBALS['g']);
		} else {
			$GLOBALS['g'] = $this->originalG;
		}
		unset($GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_logger_calls'], $GLOBALS['pfb_test_vip_list']);
		foreach (glob($this->dir . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
			if (is_file($entry)) {
				@unlink($entry);
			}
		}
		@rmdir($this->dir);
	}

	// ---- helpers -----------------------------------------------------------------------

	private function usageGlob(): string
	{
		return $this->dir . '/*_global_usage';
	}

	/** The interfaces of the auto rules on this node (IP tab), which are not synced. */
	private function interfaces(string $inbound, string $outbound): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/inbound_interface', $inbound);
		config_set_path('installedpackages/pfblockerngipsettings/config/0/outbound_interface', $outbound);
	}

	/** @return array<string,mixed> */
	private function gather(): array
	{
		return pfb_sync_effective_facts($this->usageGlob());
	}

	private function stateBytes(): string
	{
		return (string) @file_get_contents($this->dir . '/pfb_sync_findings.json');
	}

	/** @return list<string> */
	private function noticeTexts(): array
	{
		return array_column($GLOBALS['pfb_test_file_notices'], 'notice');
	}

	/** @param array<string,string> $entry */
	private function groupWith(array $entry, string $action = 'Deny_Inbound', string $gtype = 'ipv4'): void
	{
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS[$gtype] . '/config', [['aliasname' => 'G', 'action' => $action, 'item' => [$entry + ['state' => 'Enabled']]]]);
	}

	/** @param list<array<string,string>> $items */
	private function seedCategories(array $items, string $action = 'unbound', string $state = 'Enabled'): void
	{
		config_set_path('installedpackages/pfblockerngblacklist/item', $items);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config', [['aliasname' => 'G', 'action' => $action, 'item' => array_map(
			static fn(array $item): array => ['kind' => 'category', 'state' => $state, 'provider' => $item['xml'], 'category' => 'ads', 'action' => 'Deny'], $items)]]);
	}

	// ---- 1. the pure mapping -----------------------------------------------------------

	/** @return array<string,array{0:array<string,mixed>,1:list<string>}> */
	public static function singleFindingProvider(): array
	{
		return [
			'maxmind key'    => [['maxmind_missing' => ['license key']], ['MaxMind: license key missing']],
			'maxmind acct'   => [['maxmind_missing' => ['account ID']], ['MaxMind: account ID missing']],
			'asn'            => [['asn_token_missing' => 'IPinfo'], ['ASN: IPinfo token missing']],
			'geoip token'    => [['geoip_token_missing' => 'IPinfo'], ['GeoIP: IPinfo token missing']],
			'IP2Location'    => [['asn_token_missing' => 'IP2Location', 'geoip_token_missing' => 'IP2Location'], ['ASN: IP2Location token missing', 'GeoIP: IP2Location token missing']],
			'top1m'          => [['top1m_token_missing' => TRUE], ['TOP1M: provider token missing']],
			'reserved'       => [['reserved_headers' => ['pfB_Top (pfblockerngfeedsv4)']], ['Header skipped as reserved: pfB_Top (pfblockerngfeedsv4)']],
			'blacklist'      => [['blacklist_missing' => ['regprov']], ['Blacklist regprov: username or password missing']],
			'open permit'    => [['open_permits' => ['IPv4 group G', 'GeoIP Europe']], ['Inbound permit is open and in effect (no protocol, or no port and no destination; fix it on the sender): GeoIP Europe', 'Inbound permit is open and in effect (no protocol, or no port and no destination; fix it on the sender): IPv4 group G']],
			'inverted list'  => [['inverted_lists' => [['Invert Source', 'inbound Permit', 'IPv4 group G'], ['Invert Destination', 'outbound Deny', 'IPv4 group G']]], [
				'Inverted list is in effect (Invert Destination is on: the outbound Deny rule matches every address not in the group; fix it on the sender): IPv4 group G',
				'Inverted list is in effect (Invert Source is on: the inbound Permit rule matches every address not in the group; fix it on the sender): IPv4 group G']],
			'warnings first' => [['inverted_lists' => [['Invert Source', 'inbound Match', 'IPv4 group G']], 'asn_token_missing' => 'IPinfo', 'open_permits' => ['IPv4 group G']], [
				'Inbound permit is open and in effect (no protocol, or no port and no destination; fix it on the sender): IPv4 group G',
				'Inverted list is in effect (Invert Source is on: the inbound Match rule matches every address not in the group; fix it on the sender): IPv4 group G',
				'ASN: IPinfo token missing']],
			'no interface'   => [['rules_unwritten' => ['outbound'], 'asn_token_missing' => 'IPinfo', 'open_permits' => ['IPv4 group G']], [
				'Firewall rules were not updated, inbound or outbound (no interface is selected under Outbound Firewall Rules; fix it on the IP tab of this node)',	// first of all
				'Inbound permit is open and in effect (no protocol, or no port and no destination; fix it on the sender): IPv4 group G',
				'ASN: IPinfo token missing']],
			'no interfaces'  => [['rules_unwritten' => ['inbound', 'outbound']], [
				'Firewall rules were not updated, inbound or outbound (no interface is selected under Inbound and Outbound Firewall Rules; fix it on the IP tab of this node)']],
			'nothing'        => [[], []],
			'all falsy'      => [['maxmind_missing' => [], 'asn_token_missing' => '', 'top1m_token_missing' => FALSE, 'reserved_headers' => [], 'blacklist_missing' => []], []],
		];
	}

	/** @param array<string,mixed> $facts @param list<string> $expected */
	#[DataProvider('singleFindingProvider')]
	public function testEachFindingTypeAloneYieldsExactlyItsString(array $facts, array $expected): void
	{
		$this->assertSame($expected, pfb_sync_effective_findings($facts));
	}

	public function testAllFindingsTogetherAreSortedAndUnique(): void
	{
		$findings = pfb_sync_effective_findings([
			'maxmind_missing'     => ['license key', 'account ID'],
			'asn_token_missing'   => 'IPinfo',
			'top1m_token_missing' => TRUE,
			'reserved_headers'    => ['Zed (v4)', 'Zed (v4)'],
			'blacklist_missing'   => ['regprov'],
			'open_permits'        => ['IPv4 group G'],
		]);

		$this->assertSame([
			'Inbound permit is open and in effect (no protocol, or no port and no destination; fix it on the sender): IPv4 group G',	// a rule in effect comes first
			'ASN: IPinfo token missing',
			'Blacklist regprov: username or password missing',
			'Header skipped as reserved: Zed (v4)',
			'MaxMind: account ID missing',
			'MaxMind: license key missing',
			'TOP1M: provider token missing',
		], $findings);
	}

	// ---- 2. no value ever leaks --------------------------------------------------------

	public function testNoSecretReachesFindingsStateNoticeOrLog(): void
	{
		$sentinels = [
			'maxmind_key' => 'LEAK_SENTINEL_MAXMIND_KEY', 'maxmind_account' => 'LEAK_SENTINEL_MAXMIND_ACCT',
			'asn_token'   => 'LEAK_SENTINEL_ASN_TOKEN',   'top1m_token'     => 'LEAK_SENTINEL_TOP1M_TOKEN',
			'bl_user'     => 'LEAK_SENTINEL_BL_USER',     'bl_pass'         => 'LEAK_SENTINEL_BL_PASS',
		];
		config_set_path('installedpackages/pfblockerngipsettings/config/0/maxmind_key', $sentinels['maxmind_key']);
		config_set_path('installedpackages/pfblockerngipsettings/config/0/maxmind_account', $sentinels['maxmind_account']);
		config_set_path('installedpackages/pfblockerngipsettings/config/0/asn_token', $sentinels['asn_token']);
		PfbConfig::write('dnsbl/top1m_token', $sentinels['top1m_token']);
		// Each sentinel credential sits next to a finding that is raised for a DIFFERENT field of the same row.
		$this->seedCategories([
			['xml' => 'regprov', 'username' => $sentinels['bl_user'], 'password' => ''],
			['xml' => 'regprov2', 'username' => '', 'password' => $sentinels['bl_pass']],
		]);
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], [
			'maxmind_key'        => $sentinels['maxmind_key'],
			'maxmind_account'    => '',
			'asn_token'          => $sentinels['asn_token'],
		]);
		$this->groupWith(self::COUNTRY);

		$configBytes = json_encode($GLOBALS['config']) . json_encode($GLOBALS['pfb']);
		foreach ($sentinels as $name => $sentinel) {
			$this->assertStringContainsString($sentinel, $configBytes, "fixture really holds the {$name} sentinel");
		}

		$findings = pfb_sync_effective_findings($this->gather());
		$this->assertContains('MaxMind: account ID missing', $findings, 'a finding really fires next to the sentinels');
		$this->assertContains('Blacklist regprov: username or password missing', $findings);
		$this->assertContains('Blacklist regprov2: username or password missing', $findings);
		$this->assertTrue(pfb_sync_findings_record($findings, $this->dir));

		$surface = json_encode($findings) . $this->stateBytes() . implode("\n", $this->noticeTexts()) . json_encode($GLOBALS['pfb_test_logger_calls']);
		$this->assertNotSame('', $this->stateBytes());
		foreach ($sentinels as $name => $sentinel) {
			$this->assertStringNotContainsString($sentinel, $surface, "{$name} must never reach findings, state, notice or log");
		}
	}

	// ---- 3. Blacklist username/password -------------------------------------------------

	public function testBlacklistRegProviderWithEmptyUsernameRaisesFinding(): void
	{
		$this->seedCategories([['xml' => 'regprov', 'username' => '', 'password' => 'p']]);
		$this->assertSame(['regprov'], $this->gather()['blacklist_missing']);
	}

	public function testBlacklistRegProviderWithEmptyPasswordRaisesFinding(): void
	{
		$this->seedCategories([['xml' => 'regprov', 'username' => 'u', 'password' => '']]);
		$this->assertSame(['regprov'], $this->gather()['blacklist_missing']);
	}

	public function testBlacklistRegProviderWithBothSetRaisesNothing(): void
	{
		$this->seedCategories([['xml' => 'regprov', 'username' => 'u', 'password' => 'p']]);
		$this->assertSame([], $this->gather()['blacklist_missing']);
	}

	public function testBlacklistProviderWithoutRegAndEmptyCredentialsRaisesNothing(): void
	{
		$this->seedCategories([['xml' => 'plainprov', 'username' => '', 'password' => '']]);
		$this->assertSame([], $this->gather()['blacklist_missing']);
	}

	public function testACategoryThatIsOffRaisesNothing(): void
	{
		$item = ['xml' => 'regprov', 'username' => '', 'password' => ''];
		$this->seedCategories([$item], 'Disabled');
		$this->assertSame([], $this->gather()['blacklist_missing'], 'a Disabled group');

		$this->seedCategories([$item], state: 'Disabled');
		$this->assertSame([], $this->gather()['blacklist_missing'], 'a Disabled entry');

		$this->groupWith(['kind' => 'category', 'provider' => 'plainprov', 'category' => 'ads'], 'unbound', 'dnsbl');
		$this->assertSame([], $this->gather()['blacklist_missing'], 'a provider that no group uses');
	}

	public function testRegProvidersComeFromTheUsageFilesNotTheShippedOnes(): void
	{
		$this->assertEqualsCanonicalizing(['regprov', 'regprov2'], array_keys(pfb_blacklist_reg_providers($this->usageGlob())));
	}

	// ---- 4. MaxMind / ASN / TOP1M ------------------------------------------------------

	public function testMaxmindAndAsnOnlyWhenAnEntryIsEnabled(): void
	{
		$this->assertSame([], $this->gather()['maxmind_missing'], 'no entry at all');
		$this->assertSame('', $this->gather()['asn_token_missing']);

		$this->groupWith(self::COUNTRY);
		$this->assertSame(['license key', 'account ID'], $this->gather()['maxmind_missing']);
		$this->assertSame('', $this->gather()['asn_token_missing'], 'a country does not need the ASN token');

		$GLOBALS['pfb']['maxmind_key'] = 'k';
		$this->assertSame(['account ID'], $this->gather()['maxmind_missing']);

		$this->groupWith(['kind' => 'asn', 'asn' => 'AS64500']);
		$this->assertSame([], $this->gather()['maxmind_missing'], 'an AS number does not need MaxMind');
		$this->assertSame('IPinfo', $this->gather()['asn_token_missing']);
		$GLOBALS['pfb']['asn_provider'] = 'maxmind';
		$this->assertSame('IPinfo', $this->gather()['asn_token_missing'], 'Core reads an unknown source as IPinfo');

		$GLOBALS['pfb']['asn_token'] = 't';
		$this->assertSame('', $this->gather()['asn_token_missing']);
	}

	/** Issue #291: with IPinfo a country needs its token, and nothing of MaxMind. */
	public function testACountryNeedsTheTokenWithIPinfo(): void
	{
		$GLOBALS['pfb']['geoip_provider'] = 'ipinfo';
		$this->assertSame('', $this->gather()['geoip_token_missing'], 'no country in use');

		$this->groupWith(self::COUNTRY);
		$this->assertSame([[], 'IPinfo', ''], [$this->gather()['maxmind_missing'], $this->gather()['geoip_token_missing'], $this->gather()['asn_token_missing']]);

		$GLOBALS['pfb']['asn_token'] = 't';
		$this->assertSame('', $this->gather()['geoip_token_missing']);

		$GLOBALS['pfb']['geoip_provider'] = 'maxmind';
		$GLOBALS['pfb']['asn_token'] = '';
		$this->assertSame('', $this->gather()['geoip_token_missing'], 'MaxMind needs no token');
	}

	/** IP2Location has a token of its own, for each of the two sources that chooses it. */
	public function testIP2LocationsTokenIsAskedForByTheSourceThatChoosesIt(): void
	{
		$GLOBALS['pfb'] = ['geoip_provider' => 'ip2location', 'asn_token' => 't'] + $GLOBALS['pfb'];
		$this->groupWith(self::COUNTRY);
		$this->assertSame([[], 'IP2Location', ''], [$this->gather()['maxmind_missing'], $this->gather()['geoip_token_missing'], $this->gather()['asn_token_missing']]);

		$GLOBALS['pfb'] = ['geoip_provider' => 'maxmind', 'asn_provider' => 'ip2location'] + $GLOBALS['pfb'];
		$this->groupWith(['kind' => 'asn', 'asn' => 'AS64500']);
		$this->assertSame(['', 'IP2Location'], [$this->gather()['geoip_token_missing'], $this->gather()['asn_token_missing']], 'IPinfo\'s token is no help');

		$GLOBALS['pfb']['ip2location_token'] = 't';
		$this->assertSame('', $this->gather()['asn_token_missing']);
	}

	public function testDisabledCountriesAndDisabledPfblockerRaiseNothing(): void
	{
		$this->groupWith(['state' => 'Disabled'] + self::COUNTRY);
		$this->assertSame([], $this->gather()['maxmind_missing'], 'disabled entry');

		$this->groupWith(self::COUNTRY, 'Disabled');
		$this->assertSame([], $this->gather()['maxmind_missing'], 'disabled group');

		$this->groupWith(self::COUNTRY);
		$GLOBALS['pfb']['enable'] = PfbToggle::Off;
		$this->assertSame([], $this->gather()['maxmind_missing'], 'pfBlockerNG disabled');
	}

	/**
	 * Issue #6657: the interfaces of the auto rules belong to each node. When the stored policy has a rule for a side and no interface is
	 * selected for it, the Update writes no rule at all and still ends as applied. The receiver says that first. The lines about an open permit and an inverted list stay, as a rule that an earlier Update wrote stays too.
	 */
	public function testAPolicyWhoseRulesTheUpdateDoesNotWriteIsAFact(): void
	{
		$on = ['item' => [['kind' => 'feed', 'feed' => 'f1', 'state' => 'Enabled']]];
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['ipv4'] . '/config', [
			['aliasname' => 'A', 'action' => 'Permit_Inbound'] + $on,
			['aliasname' => 'B', 'action' => 'Deny_Inbound', 'autoaddrnot_in' => 'on'] + $on,
			['aliasname' => 'C', 'action' => 'Alias_Deny'] + $on,
			['aliasname' => 'D', 'action' => 'Match_Outbound', 'item' => [['kind' => 'feed', 'feed' => 'f1', 'state' => 'Disabled']]],
		]);
		$facts = $this->gather();
		$this->assertSame([], $facts['rules_unwritten'], 'before-state: an interface is selected for the one side that has a rule');
		$this->assertSame(['IPv4 group A'], $facts['open_permits']);
		$this->assertCount(1, $facts['inverted_lists']);

		$this->interfaces('', 'lan');
		$facts = $this->gather();
		$this->assertSame(['inbound'], $facts['rules_unwritten']);
		$this->assertSame(['IPv4 group A'], $facts['open_permits'], 'the lines depend on the settings alone: a rule of an earlier Update stays in the configuration');
		$this->assertCount(1, $facts['inverted_lists']);

		$this->interfaces('wan', '');
		$this->assertSame([], $this->gather()['rules_unwritten'], 'no entry that is on has an outbound rule');

		config_set_path('installedpackages/pfblockerngeurope/config/0', ['action' => 'Deny_Both', 'countries4' => 'DE']);
		$facts = $this->gather();
		$this->assertSame(['outbound'], $facts['rules_unwritten'], 'a continent with a country has a rule on both sides');
		$this->assertSame([1, 1], [count($facts['open_permits']), count($facts['inverted_lists'])], 'also when the missing interface is of the other side');

		$this->interfaces('', '');
		$this->assertSame(['inbound', 'outbound'], $this->gather()['rules_unwritten']);

		$GLOBALS['pfb']['enable'] = PfbToggle::Off;
		$this->assertSame([], $this->gather()['rules_unwritten'], 'a disabled package writes no rule anyway');
	}

	/**
	 * Issue #6657 with #3382: with "Firewall's own traffic" on, an outbound rule has a twin on the Inbound interfaces (not one with a
	 * Custom Source), so the Update writes no rule when no Inbound interface is selected, although no group has an inbound action.
	 */
	public function testAnOutboundRuleForTheFirewallsOwnTrafficNeedsAnInboundInterface(): void
	{
		$on = ['item' => [['kind' => 'feed', 'feed' => 'f1', 'state' => 'Enabled']]];
		$groups = 'installedpackages/' . PFB_GROUPS_SECTIONS['ipv4'] . '/config';
		config_set_path($groups, [['aliasname' => 'A', 'action' => 'Deny_Outbound'] + $on]);
		$this->interfaces('', 'lan');
		$this->assertSame([], $this->gather()['rules_unwritten'], 'before-state: the setting is off');

		PfbConfig::write('ip/fw_self_outbound', PfbToggle::On);
		$this->assertSame(['inbound'], $this->gather()['rules_unwritten']);

		config_set_path($groups, [['aliasname' => 'A', 'action' => 'Deny_Outbound', 'autoaddr_out' => 'on', 'aliasaddr_out' => 'Clients'] + $on]);
		$this->assertSame([], $this->gather()['rules_unwritten'], 'a rule with a Custom Source has no twin');

		config_set_path($groups, [['aliasname' => 'A', 'action' => 'Deny_Outbound', 'aliasaddr_out' => 'Clients'] + $on]);
		$this->assertSame(['inbound'], $this->gather()['rules_unwritten'], 'the Custom Source counts only while its box is on');

		config_set_path($groups, []);
		config_set_path('installedpackages/pfblockerngeurope/config/0', ['action' => 'Match_Outbound']);
		$this->assertSame([], $this->gather()['rules_unwritten'], 'a continent without a country gets no rule');
		config_set_path('installedpackages/pfblockerngeurope/config/0', ['action' => 'Match_Outbound', 'countries6' => 'DE']);
		$this->assertSame(['inbound'], $this->gather()['rules_unwritten']);
		config_set_path('installedpackages/pfblockerngeurope/config/0', ['action' => 'Match_Outbound', 'countries6' => 'DE', 'autoaddr_out' => 'on', 'aliasaddr_out' => 'Clients']);
		$this->assertSame([], $this->gather()['rules_unwritten'], 'a continent with a Custom Source has no twin either');

		// the sides of several rules add up
		PfbConfig::write('ip/fw_self_outbound', PfbToggle::Off);
		$this->interfaces('', '');
		config_set_path($groups, [['aliasname' => 'A', 'action' => 'Deny_Outbound'] + $on]);
		config_set_path('installedpackages/pfblockerngeurope/config/0', ['action' => 'Permit_Inbound', 'countries4' => 'DE']);
		$this->assertSame(['inbound', 'outbound'], $this->gather()['rules_unwritten'], 'an outbound rule of a group and an inbound Permit of a continent');
		config_set_path($groups, []);
		$this->assertSame(['inbound'], $this->gather()['rules_unwritten']);
	}

	/**
	 * Issue #6657: the rule of the DNSBL IPs list is a rule like the others. A Deny of it turns the auto rules on by itself; a Permit or a
	 * Match of it is placed only while another rule action has them on (issue #5693).
	 */
	public function testTheRuleOfTheDnsblIpsNeedsItsInterfaceToo(): void
	{
		$dnsbl  = 'installedpackages/pfblockerngdnsblsettings/config/0';
		$groups = 'installedpackages/' . PFB_GROUPS_SECTIONS['ipv4'] . '/config';
		$GLOBALS['pfb']['pfb_dns'] = $GLOBALS['pfb']['dnsbl'] = PfbToggle::On;
		$this->interfaces('', '');
		config_set_path($dnsbl, ['action' => 'Deny_Both']);
		$this->assertSame(['inbound', 'outbound'], $this->gather()['rules_unwritten']);

		$this->interfaces('wan', '');
		config_set_path($dnsbl, ['action' => 'Deny_Inbound']);
		$this->assertSame([], $this->gather()['rules_unwritten'], 'its side has an interface');
		config_set_path($dnsbl, ['action' => 'Deny_Outbound']);
		$this->assertSame(['outbound'], $this->gather()['rules_unwritten']);

		$this->interfaces('', 'lan');
		$this->assertSame([], $this->gather()['rules_unwritten'], 'before-state: no twin for the firewall\'s own traffic');
		PfbConfig::write('ip/fw_self_outbound', PfbToggle::On);
		$this->assertSame(['inbound'], $this->gather()['rules_unwritten'], 'its outbound rule has the twin on the Inbound interfaces');
		config_set_path($dnsbl, ['action' => 'Deny_Outbound', 'autoaddr_out' => 'on', 'aliasaddr_out' => 'Clients']);
		$this->assertSame([], $this->gather()['rules_unwritten'], 'no twin with a Custom Source');
		config_set_path($dnsbl, ['action' => 'Deny_Outbound', 'aliasaddr_out' => 'Clients']);
		$this->assertSame(['inbound'], $this->gather()['rules_unwritten'], 'the Custom Source counts only while its box is on');
		config_set_path($dnsbl, ['action' => 'Deny_Outbound', 'autoaddr_out' => 'on']);
		$this->assertSame(['inbound'], $this->gather()['rules_unwritten'], 'and only with an alias');
		PfbConfig::write('ip/fw_self_outbound', PfbToggle::Off);

		$this->interfaces('', '');
		foreach (['Permit_Inbound', 'Match_Both', 'Alias_Deny', 'Disabled', 'bogus'] as $action) {
			config_set_path($dnsbl, ['action' => $action]);
			$this->assertSame([], $this->gather()['rules_unwritten'], "{$action}: no rule action has the auto rules on, so the Update places no rule");
		}
		config_set_path($groups, [['aliasname' => 'A', 'action' => 'Deny_Outbound']]);
		$this->interfaces('', 'lan');
		config_set_path($dnsbl, ['action' => 'Permit_Inbound']);
		$this->assertSame(['inbound'], $this->gather()['rules_unwritten'], 'a group with a rule action has the auto rules on, also without an entry');
		config_set_path($dnsbl, ['action' => 'Alias_Deny']);
		$this->assertSame([], $this->gather()['rules_unwritten'], 'an alias-only action has no rule');
		config_set_path($dnsbl, ['action' => 'Match_Inbound']);
		$this->assertSame(['inbound'], $this->gather()['rules_unwritten'], 'a Match is a rule too');

		config_set_path($groups, [['aliasname' => 'A', 'action' => 'Alias_Deny']]);
		$this->interfaces('', '');
		config_set_path($dnsbl, ['action' => 'Permit_Inbound']);
		$this->assertSame([], $this->gather()['rules_unwritten'], 'an alias-only group turns no auto rule on');
		config_set_path('installedpackages/pfblockerngeurope/config/0', ['action' => 'Alias_Match']);
		$this->assertSame([], $this->gather()['rules_unwritten'], 'nor does an alias-only continent');
		config_set_path('installedpackages/pfblockerngeurope/config/0', ['action' => 'Match_Outbound']);
		$this->assertSame(['inbound'], $this->gather()['rules_unwritten'], 'a rule action of a continent turns the auto rules on, also without a country');

		config_set_path($dnsbl, ['action' => 'Deny_Both']);
		$this->interfaces('', '');
		$GLOBALS['pfb']['dnsbl'] = PfbToggle::Off;
		$this->assertSame([], $this->gather()['rules_unwritten'], 'DNSBL is off: no DNSBL IP rule');
	}

	/** Issue #6646: the group editor refuses Invert Source and Invert Destination with a rule action; a receive stores them, so the receiver names them. */
	public function testAStoredGroupWithAnInvertedListIsAFact(): void
	{
		$on    = ['item' => [['kind' => 'feed', 'feed' => 'f1', 'state' => 'Enabled']]];
		$group = static fn(string $name, string $action, array $more): array => ['aliasname' => $name, 'action' => $action] + $more + $on;
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['ipv4'] . '/config', [
			$group('A', 'Permit_Inbound', ['autoaddrnot_in' => 'on', 'autoproto_in' => 'tcp', 'autoports_in' => 'on', 'aliasports_in' => 'Ports']),
			$group('B', 'Deny_Both', ['autoaddrnot_in' => 'on', 'autoaddrnot_out' => 'on']),
			$group('C', 'Alias_Native', ['autoaddrnot_in' => 'on']),
			$group('D', 'Deny_Inbound', ['autoaddrnot_in' => '']),
			$group('J', 'Deny_Inbound', ['autoaddrnot_in' => 'On', 'autoaddrnot_out' => 'on']),	// the box as an older version stored it
			$group('H', 'Deny_Outbound', ['autoaddrnot_in' => 'on']),
			$group('I', 'Alias_Deny', ['autoaddrnot_in' => 'on', 'autoaddrnot_out' => 'on']),
			['aliasname' => 'E', 'action' => 'Deny_Inbound', 'autoaddrnot_in' => 'on', 'item' => [['kind' => 'feed', 'feed' => 'f1', 'state' => 'Disabled']]],
		]);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['ipv6'] . '/config', [$group('F', 'Match_Outbound', ['autoaddrnot_out' => 'on'])]);

		$facts = $this->gather();
		$this->assertSame([['Invert Source', 'inbound Permit', 'IPv4 group A'], ['Invert Source', 'inbound Deny', 'IPv4 group B'], ['Invert Destination', 'outbound Deny', 'IPv4 group B'],
			['Invert Source', 'inbound Deny', 'IPv4 group J'], ['Invert Destination', 'outbound Match', 'IPv6 group F']], $facts['inverted_lists'],
			'not Alias Native, not a box that is off, not a group without an entry that is on, not a side or an action that gets no rule');
		$this->assertSame([], $facts['open_permits'], 'the permit has a protocol and a port');

		// the editor and the receiver read one helper: the editor refuses the box of group A and of an Alias Deny group, which the receiver leaves out as it has no rule
		$this->assertContains(pfb_text('group.error.invert.in'), pfb_group_rule_errors($group('A', 'Permit_Inbound', ['autoaddrnot_in' => 'on'])));
		$this->assertSame(['in', 'out'], pfb_group_inverted_sides('Alias_Deny', ['autoaddrnot_in' => 'on', 'autoaddrnot_out' => 'on']));
		$this->assertContains(pfb_text('group.error.invert.in'), pfb_group_rule_errors($group('I', 'Alias_Deny', ['autoaddrnot_in' => 'on'])));
		foreach (['Disabled', 'Alias_Native', 'Exempt'] as $action) {
			$this->assertSame([], pfb_group_inverted_sides($action, ['autoaddrnot_in' => 'on', 'autoaddrnot_out' => 'on']), $action);
		}
	}

	/** Issue #6595: a received policy is stored without the editor's check, so the receiver says which inbound permits that check would refuse. */
	public function testAStoredInboundPermitTheEditorWouldRefuseIsAFact(): void
	{
		$entry = ['kind' => 'feed', 'feed' => 'f1'];
		$this->groupWith($entry, 'Permit_Inbound');
		$this->assertSame(['IPv4 group G'], $this->gather()['open_permits'], 'no protocol, no port, no destination');

		$on = ['item' => [$entry + ['state' => 'Enabled']]];
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['ipv6'] . '/config', [
			['aliasname' => 'H', 'action' => 'Permit_Both'],
			['aliasname' => 'K', 'action' => 'Permit_Both', 'item' => [$entry + ['state' => 'Disabled']]],
			['aliasname' => 'I', 'action' => 'Permit_Inbound', 'autoproto_in' => ['tcp'], 'autoports_in' => 'on', 'aliasports_in' => 'Ports'] + $on,
			['aliasname' => 'J', 'action' => 'Permit_Inbound', 'autoproto_in' => 'tcp'] + $on]);
		$this->assertSame(['IPv4 group G', 'IPv6 group I', 'IPv6 group J'], $this->gather()['open_permits'],
			'one whose protocol is no text and one with a protocol alone; a group without an entry that is on gets no rule, so it is none');

		$ported = ['aliasname' => 'G', 'action' => 'Permit_Inbound', 'autoproto_in' => 'tcp', 'autoports_in' => 'on', 'aliasports_in' => 'Ports', 'item' => [$entry + ['state' => 'Enabled']]];
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['ipv4'] . '/config', [$ported]);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['ipv6'] . '/config', [['action' => 'Deny_Inbound'] + $ported]);
		$this->assertSame([], $this->gather()['open_permits'], 'a permit with a port and a Deny are none');

		config_set_path('installedpackages/pfblockerngeurope/config/0', ['action' => 'Permit_Inbound', 'countries4' => 'DE']);
		config_set_path('installedpackages/pfblockerngasia/config/0', ['action' => 'Permit_Both', 'countries4' => 'JP'] + array_diff_key($ported, ['item' => 0, 'aliasname' => 0]));
		config_set_path('installedpackages/pfblockerngafrica/config/0', ['action' => 'Permit_Inbound', 'countries4' => '', 'countries6' => '']);
		$this->assertSame(['GeoIP Europe'], $this->gather()['open_permits'], 'a continent with a port is none, and neither is one without a country, which gets no rule');

		$GLOBALS['pfb']['enable'] = PfbToggle::Off;
		$this->assertSame([], $this->gather()['open_permits'], 'a disabled package writes no rule');
	}

	public function testEnabledContinentNeedsMaxmind(): void
	{
		config_set_path('installedpackages/pfblockerngeurope/config/0/action', 'Deny_Inbound');
		$this->assertSame(['license key', 'account ID'], $this->gather()['maxmind_missing']);
	}

	public function testContinentWithAnActionTheRuntimeRejectsNeedsNothing(): void
	{
		config_set_path('installedpackages/pfblockerngeurope/config/0/action', 'bogus');
		$this->assertSame([], $this->gather()['maxmind_missing']);
	}

	public function testTop1mTokenFindingNeedsAnAuthProviderAndAnEmptyToken(): void
	{
		$GLOBALS['pfb']['dnsbl_top1m']      = PfbToggle::On;
		$GLOBALS['pfb']['dnsbl_top1m_type'] = PfbTop1mSource::Tranco;
		$this->assertFalse($this->gather()['top1m_token_missing'], 'keyless provider, empty token');

		$GLOBALS['pfb']['dnsbl_top1m_type'] = PfbTop1mSource::Cloudflare;
		$this->assertTrue($this->gather()['top1m_token_missing'], 'auth provider, empty token');

		PfbConfig::write('dnsbl/top1m_token', 'tok');
		$this->assertFalse($this->gather()['top1m_token_missing'], 'auth provider, token set');

		PfbConfig::write('dnsbl/top1m_token', '');
		$GLOBALS['pfb']['dnsbl_top1m'] = PfbToggle::Off;
		$this->assertFalse($this->gather()['top1m_token_missing'], 'TOP1M disabled');
	}

	/** A feed with a reserved name is not given to Core. It is reported where a group uses it, once. */
	public function testReservedHeadersAreTheReservedNamesOfTheFeedsInUse(): void
	{
		$this->assertSame([], $this->gather()['reserved_headers'], 'before-state: no group, no reserved name');
		$feed = static fn(string $id, string $name): array => ['id' => $id, 'name' => $name, 'url' => 'https://example.org/l', 'state' => 'Enabled'];
		$group = static fn(string $name, string $action, string $state, string ...$ids): array => ['aliasname' => $name, 'action' => $action,
			'item' => array_map(static fn(string $id): array => ['kind' => 'feed', 'state' => $state, 'feed' => $id], $ids)];
		foreach (PFB_FEEDS_SECTIONS as $gtype => $section) {
			$on = $gtype === 'dnsbl' ? 'unbound' : 'Deny_Inbound';
			config_set_path("installedpackages/{$section}/config", [$feed('used', 'DNSBLIP'), $feed('fine', 'Fine'), $feed('off', 'pfB_Europe'), $feed('unused', 'pfB_Asia')]);
			config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS[$gtype] . '/config',
				[$group('A', $on, 'Enabled', 'fine', 'used', 'gone'), $group('B', $on, 'Enabled', 'used'), $group('C', $on, 'Disabled', 'off'), $group('D', 'Disabled', 'Enabled', 'off')]);
		}
		$this->assertSame(['DNSBLIP (pfblockerngfeedsv4)', 'DNSBLIP (pfblockerngfeedsv6)', 'DNSBLIP (pfblockerngfeedsdnsbl)'], $this->gather()['reserved_headers']);
	}

	/** config.xml is the user's: a malformed section is no fault of the pass that reads it. */
	public function testMalformedSectionsRaiseNothing(): void
	{
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config', ['x', ['id' => ['x']]]);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['ipv4'] . '/config', ['x', ['action' => 'Deny_Inbound', 'item' => ['x', ['kind' => 'feed', 'feed' => ['x']]]], ['action' => 'Deny_Inbound', 'item' => 'x']]);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'], '');
		$this->assertSame([], pfb_sync_effective_findings($this->gather()));
	}

	// ---- 5. de-duplicated notice -------------------------------------------------------

	public function testNoticeFiresOncePerChangedFindingList(): void
	{
		$a = ['ASN: IPinfo token missing'];
		$b = ['ASN: IPinfo token missing', self::ANY_FINDING];

		$this->assertTrue(pfb_sync_findings_record($a, $this->dir));
		$this->assertSame([self::NOTICE_PREFIX . 'ASN: IPinfo token missing'], $this->noticeTexts(), 'change: one notice');
		$notice = $GLOBALS['pfb_test_file_notices'][0];
		$this->assertSame('pfBlockerNG Sync', $notice['id']);
		$this->assertSame('pfBlockerNG', $notice['category']);
		$this->assertSame('/pfblockerng/pfblockerng_sync.php', $notice['url']);
		$this->assertSame(2, $notice['priority']);
		$this->assertCount(1, $GLOBALS['pfb_test_logger_calls'], 'one log line beside the notice');
		$this->assertSame(LOG_WARNING, $GLOBALS['pfb_test_logger_calls'][0]['priority']);
		$this->assertSame(self::NOTICE_PREFIX . 'ASN: IPinfo token missing', $GLOBALS['pfb_test_logger_calls'][0]['message']);
		$this->assertSame($a, pfb_sync_findings_read($this->dir)['findings']);
		$this->assertSame(0600, fileperms($this->dir . '/pfb_sync_findings.json') & 0777, 'root-only state file');

		$bytes = $this->stateBytes();
		$inode = fileinode($this->dir . '/pfb_sync_findings.json');
		$mtime = filemtime($this->dir . '/pfb_sync_findings.json');
		clearstatcache();
		$this->assertTrue(pfb_sync_findings_record($a, $this->dir));
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices'], 'repeat: no second notice');
		$this->assertCount(1, $GLOBALS['pfb_test_logger_calls'], 'repeat: no second log line');
		$this->assertSame($bytes, $this->stateBytes(), 'repeat: file untouched');
		$this->assertSame($inode, fileinode($this->dir . '/pfb_sync_findings.json'), 'repeat: file not rewritten');
		$this->assertSame($mtime, filemtime($this->dir . '/pfb_sync_findings.json'));

		$this->assertTrue(pfb_sync_findings_record($b, $this->dir));
		$this->assertCount(2, $GLOBALS['pfb_test_file_notices'], 'different list: one more notice');
		$this->assertSame(self::NOTICE_PREFIX . implode('; ', $b), $this->noticeTexts()[1]);

		$this->assertTrue(pfb_sync_findings_record([], $this->dir));
		$this->assertCount(2, $GLOBALS['pfb_test_file_notices'], 'cleared: no notice');
		$this->assertSame([], pfb_sync_findings_read($this->dir)['findings']);
		$this->assertSame([], json_decode($this->stateBytes(), TRUE)['findings'], 'cleared: stored as []');

		$this->assertTrue(pfb_sync_findings_record($a, $this->dir));
		$this->assertCount(3, $GLOBALS['pfb_test_file_notices'], 're-appear: notice again');
	}

	public function testPublishFailureLogsOneValueFreeLineAndReturnsFalseWithoutNotice(): void
	{
		$this->assertFalse(pfb_sync_findings_record(['ASN: IPinfo token missing'], $this->dir, ['fail_write' => TRUE]));

		$this->assertSame([], $this->noticeTexts());
		$this->assertCount(1, $GLOBALS['pfb_test_logger_calls']);
		$this->assertStringNotContainsString('ASN', $GLOBALS['pfb_test_logger_calls'][0]['message']);
		$this->assertSame([], pfb_sync_findings_read($this->dir)['findings']);
	}

	// ---- 6. missing / corrupt state ----------------------------------------------------

	public function testMissingFindingsFileReadsEmptyAndFirstRecordNoticesOnce(): void
	{
		$this->assertSame(['time' => NULL, 'findings' => []], pfb_sync_findings_read($this->dir));

		$this->assertTrue(pfb_sync_findings_record([self::ANY_FINDING], $this->dir));
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices']);
		$this->assertTrue(pfb_sync_findings_record([self::ANY_FINDING], $this->dir));
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices']);
		$read = pfb_sync_findings_read($this->dir);
		$this->assertIsInt($read['time']);
		$this->assertSame([self::ANY_FINDING], $read['findings']);
	}

	public function testCorruptFindingsFileReadsEmptyAndIsRewrittenOnTheNextFinding(): void
	{
		file_put_contents($this->dir . '/pfb_sync_findings.json', '{not json');
		$this->assertSame(['time' => NULL, 'findings' => []], pfb_sync_findings_read($this->dir));

		$this->assertTrue(pfb_sync_findings_record([self::ANY_FINDING], $this->dir));
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices']);
		$this->assertSame([self::ANY_FINDING], pfb_sync_findings_read($this->dir)['findings']);
	}

	public function testMalformedFindingEntriesAreDropped(): void
	{
		file_put_contents($this->dir . '/pfb_sync_findings.json', json_encode(['time' => 5, 'findings' => ['ok', 7, NULL, ['x'], 'also ok']]));
		$this->assertSame(['time' => 5, 'findings' => ['ok', 'also ok']], pfb_sync_findings_read($this->dir));

		file_put_contents($this->dir . '/pfb_sync_findings.json', json_encode(['time' => 'soon', 'findings' => 'not a list']));
		$this->assertSame(['time' => NULL, 'findings' => []], pfb_sync_findings_read($this->dir));
	}

	// ---- 8. receiver drift --------------------------------------------------------------

	private const DRIFT_FINDING = 'Policy changed locally since the last accepted receive';

	/** @return array<string,array{0:array<string,mixed>,1:list<string>}> */
	public static function driftProvider(): array
	{
		return [
			'drift'   => [['drift' => TRUE], [self::DRIFT_FINDING]],
			'no drift' => [['drift' => FALSE], []],
			'absent'  => [[], []],
		];
	}

	/** @param array<string,mixed> $facts @param list<string> $expected */
	#[DataProvider('driftProvider')]
	public function testDriftFactMapsToItsFinding(array $facts, array $expected): void
	{
		$this->assertSame($expected, pfb_sync_effective_findings($facts));
	}

	private function acceptDigest(?string $digest): void
	{
		$GLOBALS['pfb']['dbdir'] = $this->dir;
		$GLOBALS['pfb']['outpostdir'] = $this->dir;
		if ($digest !== NULL) {
			file_put_contents($this->dir . '/pfb_sync_receive.json', json_encode(['accepted_digest' => $digest]));
		}
	}

	public function testFactsReportDriftWhenAcceptedDigestDiffersFromCurrent(): void
	{
		$this->acceptDigest(str_repeat('0', 64));
		$this->assertTrue($this->gather()['drift']);
	}

	public function testFactsReportNoDriftWhenAcceptedDigestIsCurrent(): void
	{
		$this->acceptDigest(pfb_sync_policy_current_digest());
		$this->assertFalse($this->gather()['drift']);
	}

	public function testFactsReportNoDriftWithoutStateFile(): void
	{
		$this->acceptDigest(NULL);
		$this->assertFalse($this->gather()['drift']);
	}

	public function testDriftNoticeFiresOnceAndNotAgainWhenCleared(): void
	{
		$drift = [self::DRIFT_FINDING];
		$this->assertTrue(pfb_sync_findings_record($drift, $this->dir));
		$this->assertSame([self::NOTICE_PREFIX . self::DRIFT_FINDING], $this->noticeTexts());
		$this->assertTrue(pfb_sync_findings_record($drift, $this->dir));
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices'], 'repeat: no second notice');
		$this->assertTrue(pfb_sync_findings_record([], $this->dir));
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices'], 'cleared: no notice');
	}

}
