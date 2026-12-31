<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issue #1621 -- what DNS > User Groups and DNS > Group Policies store. Core checks each change before it is stored (go/pfb_core tests
 * what it refuses): here a stand-in answers for it and keeps the two documents it was given.
 */
#[CoversFunction('pfb_policy_user_save')]
#[CoversFunction('pfb_policy_user_group_save')]
#[CoversFunction('pfb_policy_save')]
#[CoversFunction('pfb_policy_baseline_save')]
#[CoversFunction('pfb_policy_baseline_groups')]
#[CoversFunction('pfb_policy_layers')]
#[CoversFunction('pfb_policy_unused_dnsbl_groups')]
#[CoversFunction('pfb_policy_delete')]
#[CoversFunction('pfb_policy_form_loaded')]
#[CoversFunction('pfb_policy_move')]
#[CoversFunction('pfb_policy_clients_change')]
#[CoversFunction('pfb_policy_clients_check')]
#[CoversFunction('pfb_policy_error_text')]
#[CoversFunction('pfb_policy_identifier')]
#[CoversFunction('pfb_policy_list_parse')]
#[CoversFunction('pfb_policy_doh_servers')]
#[CoversFunction('pfb_policy_dnsbl_groups')]
#[CoversFunction('pfb_policy_dnsbl_group_refusal')]
#[CoversFunction('pfb_policy_dnsbl_group_renamed')]
#[CoversFunction('pfb_policy_dnsbl_group_removed')]
#[CoversFunction('pfb_policy_summary')]
#[CoversFunction('pfb_policy_alias_names')]
#[CoversFunction('pfb_policy_alias_sizes')]
#[CoversFunction('pfb_policy_missing')]
#[CoversFunction('pfb_policy_row_buttons')]
#[CoversFunction('pfb_row_icon')]
#[CoversFunction('pfb_policy_done_url')]
final class GroupPolicyPagesTest extends TestCase
{
	private const KEY = 'installedpackages/pfblockerngdnsblsettings/config/0/pfb_client_policies';

	/** What a policy can switch on or off, or leave to the next one. */
	private const FEATURES = ['tldWildcard', 'tldAllow', 'top1m', 'idnMode', 'cnameValidation', 'noAaaa', 'safeSearch', 'safeSearchYoutube', 'safeSearchDoh', 'ztaMode'];

	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_policy_pages_' . bin2hex(random_bytes(8));
		mkdir("{$this->dir}/core/bin", 0700, TRUE);
		mkdir("{$this->dir}/core/share");
		file_put_contents("{$this->dir}/core/share/pfb_dnsbl.doh.conf", "local-zone: \"dns.google\" always_nxdomain\nlocal-zone: \"doh.pub\" always_nxdomain\n");
		$GLOBALS['pfb'] = ['log' => "{$this->dir}/p.log", 'errlog' => "{$this->dir}/e.log", 'runlog' => '',
			'pending_marker' => "{$this->dir}/pending", 'core_settings_failed' => "{$this->dir}/failed",
			'pfctl' => 'true'] + $this->priorPfb; // it lists no table
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['config'] = ['schedules' => ['schedule' => [['name' => 'School']]]];
		config_set_path('installedpackages/pfblockernggroupsdnsbl/config', [['aliasname' => 'Ads', 'action' => 'unbound'], ['aliasname' => 'Off', 'action' => 'Disabled']]);
		config_set_path('installedpackages/pfblockerngblacklist', ['blacklist_enable' => 'Enable', 'blacklist_selected' => 'ut1',
			'item' => [['title' => 'UT1', 'xml' => 'ut1', 'feed' => 'https://example.com/b.tgz', 'selected' => 'ut1_adult', 'password' => 's3cret']]]);
		$this->core(0, []);
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_write_config_result'], $GLOBALS['pfb_test_expanded']);
		rmdir_recursive($this->dir);
	}

	/** The stand-in for pfb-core --check-settings: it answers with $errors (field => message) and exits with $status. */
	private function core(int $status, array $errors): void
	{
		$report = ['fieldErrors' => [], 'faults' => [], 'sets' => []];
		foreach ($errors as $field => $message) {
			$report['fieldErrors'][] = ['field' => $field, 'message' => $message];
		}
		file_put_contents("{$this->dir}/report", (string) json_encode($report));
		$bin = "{$this->dir}/core/bin/pfb-core";
		file_put_contents($bin, "#!/bin/sh\n[ \"\$1 \$2\" = '--check-settings --current-settings' ] || exit 3\ncat \"\$3\" > '{$this->dir}/before'\ncat > '{$this->dir}/after'\n"
			. "cat '{$this->dir}/report'\nexit {$status}\n");
		chmod($bin, 0755);
	}

	private function coreDir(): string
	{
		return "{$this->dir}/core";
	}

	/** @return array<string, mixed> the document Core was given: `before` or `after` */
	private function given(string $which): array
	{
		return json_decode((string) file_get_contents("{$this->dir}/{$which}"), TRUE);
	}

	/** The stored Users, User Groups and Group Policies. */
	private static function stored(): array
	{
		return pfb_core_policy_clients_settings();
	}

	private function user(string $name, string $identifiers = '', string $loaded = ''): array
	{
		return pfb_policy_user_save(['loaded' => $loaded, 'name' => $name, 'description' => '', 'identifiers' => $identifiers], $this->coreDir());
	}

	private function group(string $name, array $post = []): array
	{
		return pfb_policy_user_group_save($post + ['loaded' => '', 'name' => $name, 'description' => '', 'networks' => '192.0.2.0/24'], $this->coreDir());
	}

	private function policy(string $name, array $post = []): array
	{
		return pfb_policy_save($post + ['loaded' => '', 'name' => $name, 'description' => '', 'enabled' => 'on', 'userGroups' => [self::stored()['userGroups'][0]['id']],
			'dnsblGroups' => ['Ads']] + ['schedule' => '', 'top1mCount' => '1000', 'blockResponse' => 'null', 'logBlocks' => 'on']
			+ array_fill_keys(self::FEATURES, 'fallthrough'), $this->coreDir());
	}

	/** Saves Baseline's form with the DNSBL groups $groups selected, opened on the version $seen. */
	private function baseline(mixed $groups, ?string $seen = NULL): array
	{
		return pfb_policy_baseline_save(($groups === [] ? [] : ['dnsblGroups' => $groups]) + ($seen === NULL ? [] : ['seen' => $seen]), $this->coreDir());
	}

	/** @param array<string, string> $groups the action of each stored DNSBL group, by its name */
	private function dnsblGroups(array $groups): void
	{
		config_set_path('installedpackages/pfblockernggroupsdnsbl/config',
			array_map(static fn(int|string $name, string $action): array => ['aliasname' => (string) $name, 'action' => $action], array_keys($groups), $groups));
	}

	/** Stores that Baseline leaves out the DNSBL groups $names. */
	private function leftOut(array $names): void
	{
		PfbConfig::write('dnsbl/pfb_client_policies', pfb_core_policy_clients_stored(
			['policyOnlyGroups' => array_map(static fn(string $n): array => ['group' => $n], $names)] + self::stored()));
	}

	/** Turns the first Group Policy off. */
	private function turnOff(): void
	{
		$clients = self::stored();
		$clients['policies'][0]['enabled'] = FALSE;
		PfbConfig::write('dnsbl/pfb_client_policies', pfb_core_policy_clients_stored($clients));
	}

	/** The list of DNS > Group Policies and its info box, as the page prints them. */
	private function listed(): string
	{
		$clients = self::stored();
		$GLOBALS['pfb_test_info_boxes'] = [];
		ob_start();
		try {
			pfb_test_page_eval(pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_group_policies.php', '$alias_names = pfb_policy_alias_names();', "include('foot.inc');"),
				['clients' => $clients, 'group_names' => array_column($clients['userGroups'], 'name', 'id'), 'dnsbl_groups' => pfb_policy_dnsbl_groups(),
					'baseline' => pfb_policy_baseline_groups($clients)]);
		} finally {
			$html = (string) ob_get_clean() . implode(array_column($GLOBALS['pfb_test_info_boxes'], 0));
			unset($GLOBALS['pfb_test_info_boxes']);
		}
		return $html;
	}

	public function testAUserIsStoredAsCoreReadsItAndKeepsItsGroupsWhenRenamed(): void
	{
		$this->assertSame([], $this->user(' Alice ', " 192.0.2.7 \r\n\n2001:DB8:0::7\nAA-BB-cc-00-11-22\naa:bb:cc:00:11:22\n10.0.0.0/8"));
		$this->assertSame([['name' => 'Alice', 'description' => '', 'identifiers' => [['identifier' => '192.0.2.7'], ['identifier' => '2001:db8::7'],
			['identifier' => 'aa:bb:cc:00:11:22'], ['identifier' => '10.0.0.0/8']]]], self::stored()['users'], 'stripped, in one spelling, each once');
		$this->assertFileExists("{$this->dir}/pending", 'it applies with the next Update');
		$this->assertFileExists("{$this->dir}/failed", 'Core is told');

		$this->assertSame([], $this->group('Kids', ['users' => ['Alice']]));
		$this->assertSame([], $this->user('Alicia', '192.0.2.7', 'Alice'));
		$this->assertSame(['Alicia'], array_column(self::stored()['users'], 'name'));
		$this->assertSame([['user' => 'Alicia']], self::stored()['userGroups'][0]['users']);
	}

	/** @return array<string, array{0: string, 1: list<string>}> a line of addresses, words of the refusal */
	public static function identifiers(): array
	{
		return [
			'a network with host bits'  => ["192.0.2.1\n192.0.2.9/24", ['line 2', '192.0.2.0/24', '192.0.2.9']],
			'an IPv6 one'               => ['2001:db8::9/64', ['line 1', '2001:db8::/64']],
			'a host name'               => ['phone.lan', ['line 1', 'phone.lan']],
			'a zone'                    => ['fe80::1%em0', ['line 1']],
			'a prefix that is too long' => ['192.0.2.0/33', ['line 1']],
			'a short MAC address'       => ['aa:bb:cc', ['line 1']],
		];
	}

	#[DataProvider('identifiers')]
	public function testAnAddressThatCannotBeUsedIsRefusedWithItsLine(string $text, array $words): void
	{
		$errors = implode("\n", $this->user('Alice', $text));
		foreach ($words as $word) {
			$this->assertStringContainsString($word, $errors);
		}
		$this->assertSame([], self::stored()['users']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	public function testAUserGroupHoldsUsersNetworksAndAliasesAndKeepsItsID(): void
	{
		$this->user('Alice');
		config_set_path('aliases/alias', [['name' => 'Consoles', 'type' => 'host', 'address' => '192.0.2.7']]);
		$GLOBALS['pfb_test_expanded'] = ['Consoles' => ['192.0.2.7']];
		$this->assertSame([], $this->group('Kids', ['users' => ['Alice'], 'aliases' => ['Consoles'], 'networks' => '192.0.2.0/24']));
		$group = self::stored()['userGroups'][0];
		$this->assertMatchesRegularExpression('/^[0-9a-f]{16}$/D', $group['id']);
		$this->assertSame(['id' => $group['id'], 'name' => 'Kids', 'description' => '', 'users' => [['user' => 'Alice']], 'networks' => [['network' => '192.0.2.0/24']],
			'aliases' => [['alias' => 'Consoles', 'label' => '']]], $group);

		$this->assertSame([], $this->group('Children', ['loaded' => $group['id'], 'networks' => '']));
		$this->assertSame(['id' => $group['id'], 'name' => 'Children', 'description' => '', 'users' => [], 'networks' => [], 'aliases' => []], self::stored()['userGroups'][0]);

		$this->assertStringContainsString('line 1', implode("\n", $this->group('MAC', ['networks' => 'aa:bb:cc:00:11:22'])), 'a MAC address belongs to a User');
	}

	public function testAPolicyIsStoredWithWhatItDecides(): void
	{
		config_set_path('aliases/alias', [['name' => 'Cameras', 'type' => 'network', 'address' => '203.0.113.0/24']]);
		$this->group('Kids');
		$this->assertSame([], $this->policy('Evening', ['description' => ' late ', 'schedule' => 'School', 'dnsblGroups' => ['Ads', 'UT1'],
			'tldWildcard' => 'on', 'tldExclusions' => "Example.net\n\n.Example.org.\nbücher.example\nexample.net", 'tldAllow' => 'on', 'tldAllowList' => ".COM\norg", 'top1m' => 'on', 'top1mCount' => '5000', 'top1mInclusions' => 'com',
			'idnMode' => 'confusable', 'idnBlockMalicious' => 'on', 'noAaaa' => 'off', 'safeSearch' => 'off', 'safeSearchYoutube' => 'Strict',
			'safeSearchDoh' => 'on', 'safeSearchDohList' => ['dns.google'], 'blockResponse' => 'nxdomain', 'ztaMode' => 'enforce', 'ztaExempt' => 'Cameras']));
		$stored = self::stored()['policies'][0];
		$this->assertMatchesRegularExpression('/^[0-9a-f]{16}$/D', $stored['id']);
		$list = static fn(string $key, string ...$values): array => array_map(static fn(string $v): array => [$key => $v], $values);
		$this->assertSame(['id' => $stored['id'], 'name' => 'Evening', 'description' => 'late', 'enabled' => TRUE,
			'userGroups' => $list('group', self::stored()['userGroups'][0]['id']), 'schedule' => 'School', 'scheduleLabel' => '', 'bypassAll' => FALSE,
			'dnsblGroups' => $list('group', 'Ads', 'UT1'), 'tldWildcard' => 'on',
			'tldExclusions' => $list('domain', 'example.net', 'example.org', 'xn--bcher-kva.example'), 'tldAllow' => 'on', 'tldAllowList' => $list('tld', 'com', 'org'), 'top1m' => 'on', 'top1mCount' => 5000,
			'top1mInclusions' => $list('tld', 'com'), 'idnMode' => 'confusable', 'idnBlockMalicious' => TRUE, 'idnEscalateSuspicious' => FALSE,
			'cnameValidation' => 'fallthrough', 'noAaaa' => 'off', 'safeSearch' => 'off', 'safeSearchYoutube' => 'Strict', 'safeSearchDoh' => 'on',
			'safeSearchDohList' => $list('host', 'dns.google'), 'blockResponse' => 'nxdomain', 'logBlocks' => TRUE, 'ztaMode' => 'enforce', 'ztaExempt' => 'Cameras'], $stored);
	}

	/** @return array<string, array{0: array<string, mixed>, 1: list<string>}> what a policy is posted with, words of the refusal */
	public static function refusals(): array
	{
		return [
			'no name'                      => [['name' => ' '], ['Name']],
			'a name with a tag'            => [['name' => '<b>'], ['Name']],
			'a name that is too long'      => [['name' => str_repeat('a', 129)], ['Name']],
			'a comment'                    => [['tldExclusions' => "example.com\nexample.org # mine"], ['Wildcard Blocking Exclusions, line 2']],
			'a TLD list with a path'       => [['tldAllowList' => "com\na/b"], ['TLD Allow List, line 2', 'a/b']],
			'a count that is no number'    => [['top1mCount' => '5k'], ['TOP1M']],
			'a count out of range'         => [['top1mCount' => '1000001'], ['TOP1M']],
			'a mode that does not exist'   => [['idnMode' => 'all'], ['IDN']],
			'a setting that does not exist' => [['noAaaa' => 'none'], ['No AAAA']],
			'No AAAA as before its action'  => [['noAaaa' => 'on'], ['No AAAA']],
			'a Zero Trust mode there is not' => [['ztaMode' => 'block'], ['Zero Trust Mode']],
			'an exempt alias there is not' => [['ztaExempt' => 'Printers'], ['alias "Printers" does not exist']],
			'a Schedule that is not there' => [['schedule' => 'Holidays'], ['Schedule', 'Holidays']],
			'a server Core does not know'  => [['safeSearchDohList' => ['dns.google', 'doh.corp.example']], ['DNS over HTTPS Servers', 'doh.corp.example']],
			'a list where text belongs'    => [['tldExclusions' => ['x']], ['Invalid']],
			'text where a list belongs'    => [['dnsblGroups' => 'Ads'], ['Invalid']],
			'a list in a list'             => [['dnsblGroups' => [['Ads']]], ['Invalid']],
		];
	}

	#[DataProvider('refusals')]
	public function testAPolicyThatCannotBeUsedIsRefused(array $post, array $words): void
	{
		$this->group('Kids');
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$errors = implode("\n", $this->policy('Evening', $post));
		foreach ($words as $word) {
			$this->assertStringContainsString($word, $errors);
		}
		$this->assertSame([], self::stored()['policies']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	/** Core gets the settings as they are and as they would be, without a feed or a password, and its refusal stores nothing. */
	public function testCoreChecksAChangeBeforeItIsStored(): void
	{
		$this->group('Kids');
		$id = self::stored()['userGroups'][0]['id'];
		$this->core(1, ['policy/clients.policies[0].tldExclusions[1].domain' => 'is refused', 'policy/clients.policies[0].userGroups[0].group' => 'names no User Group',
			'policy/clients.policies[0].bypassAll' => 'why']);
		$errors = $this->policy('Evening', ['tldExclusions' => "example.com\nexample.org"]);
		$this->assertSame(['Group Policy "Evening", Wildcard Blocking Exclusions "example.org": is refused', 'Group Policy "Evening", User Groups "Kids": names no User Group',
			'Group Policy "Evening", Bypass All: why'], $errors);
		$this->assertSame([], self::stored()['policies']);
		$this->assertSame([], $this->given('before')['policy/clients']['policies']);
		$this->assertSame('Evening', $this->given('after')['policy/clients']['policies'][0]['name']);
		$this->assertSame($id, $this->given('after')['policy/clients']['userGroups'][0]['id']);
		$this->assertEquals([['name' => 'Ads', 'action' => 'unbound'], ['name' => 'Off', 'action' => 'Disabled']], $this->given('after')['feeds/dnsbl']['groups']);
		$this->assertStringNotContainsString('s3cret', (string) file_get_contents("{$this->dir}/after"));
	}

	public function testARefusedGroupOfBaselineIsNamedAsThePageDoes(): void
	{
		$this->core(1, ['policy/clients.policyOnlyGroups[0].group' => 'there is no DNSBL group "Ads"']);
		$this->assertSame(['Baseline, DNSBL Groups: there is no DNSBL group "Ads"'], $this->baseline([]));
	}

	/** Issue #6300: Baseline's form selects the groups it uses, on or off, and those that are not selected are stored as left out. */
	public function testBaselineLeavesOutTheGroupsThatAreNotSelected(): void
	{
		$this->dnsblGroups(['Ads' => 'unbound', '1' => 'unbound', '01' => 'unbound', 'Off' => 'Disabled', 'Later' => 'Disabled']);
		$left = static fn(): array => array_column(self::stored()['policyOnlyGroups'], 'group');
		$this->leftOut(['Later', 'Gone']);
		$this->assertSame(['used' => ['Ads', '1', '01', 'Off'], 'unused' => ['Later']], pfb_policy_baseline_groups(self::stored()));

		$this->assertSame([], $this->baseline(['Ads', '01', 'Off']));
		$this->assertSame(['1', 'Later'], $left(), 'one that is gone is forgotten');
		$this->assertSame(['used' => ['Ads', '01', 'Off'], 'unused' => ['1', 'Later']], pfb_policy_baseline_groups(self::stored()));
		$this->assertSame([], $this->baseline(['Ads', '1', '01', 'Off']));
		$this->assertSame(['Later'], $left());

		foreach ([['Gone'], 'Ads', [['Ads']]] as $posted) {
			$this->assertSame(['Invalid value submitted.'], $this->baseline($posted));
			$this->assertSame(['Later'], $left());
		}
	}

	/** Issue #6300: a group for policies alone is cleared in Baseline before it is enabled, so that no Update in between applies it to every client. */
	public function testAGroupThatIsOffCanBeLeftOutBeforeItIsEnabled(): void
	{
		$this->dnsblGroups(['Ads' => 'unbound', 'Off' => 'Disabled']);
		$this->assertSame([], $this->baseline(['Ads']));
		$this->assertSame([['group' => 'Off']], self::stored()['policyOnlyGroups']);
		$this->dnsblGroups(['Ads' => 'unbound', 'Off' => 'unbound']);
		$this->assertSame(['used' => ['Ads'], 'unused' => ['Off']], pfb_policy_baseline_groups(self::stored()));
	}

	/** Issue #6300: a group that is made or enabled is used by Baseline without a save of it, unless Baseline leaves out its name. */
	public function testANewGroupIsUsedByBaseline(): void
	{
		$this->leftOut(['Ads']);
		$this->dnsblGroups(['Ads' => 'unbound', 'Off' => 'unbound', 'New' => 'unbound']);
		$this->assertSame(['Off', 'New'], pfb_policy_baseline_groups(self::stored())['used']);
	}

	/** Issue #6300: there are layers with a policy, on or off, and after the last one is deleted until Baseline leaves no group out. */
	public function testThereAreLayersWithAPolicyOrAGroupThatBaselineLeavesOut(): void
	{
		$this->assertFalse(pfb_policy_layers());
		$this->group('Kids');
		$this->assertFalse(pfb_policy_layers(), 'a User Group is no layer');
		$this->assertSame([], $this->policy('Evening'));
		$this->turnOff();
		$this->assertTrue(pfb_policy_layers(), 'a policy that is off');
		$this->assertSame([], $this->baseline(['Off']));
		$this->assertNull(pfb_policy_delete('policies', self::stored()['policies'][0]['id'], $this->coreDir()));
		$this->assertSame([['group' => 'Ads']], self::stored()['policyOnlyGroups'], 'deleting the last policy changes no selection');
		$this->assertTrue(pfb_policy_layers());
		$this->assertSame([], $this->baseline(['Ads', 'Off']));
		$this->assertFalse(pfb_policy_layers());
	}

	/** Issue #6300: a group that is on does nothing while neither Baseline nor a policy that is on uses it. */
	public function testTheGroupsThatNothingUses(): void
	{
		$this->dnsblGroups(['Ads' => 'unbound', 'Kept' => 'unbound', 'Off' => 'Disabled']);
		$this->assertSame([], pfb_policy_unused_dnsbl_groups());
		$this->leftOut(['Ads', 'Off']);
		$this->assertSame(['Ads'], pfb_policy_unused_dnsbl_groups());
		$this->group('Kids');
		$this->policy('Evening');
		$this->assertSame([], pfb_policy_unused_dnsbl_groups());
		$this->turnOff();
		$this->assertSame(['Ads'], pfb_policy_unused_dnsbl_groups());
	}

	/** Issue #6300: Baseline has no page without layers, and the list says why: there is no policy, or the stored ones cannot be read. */
	public function testBaselineHasNoPageWithoutLayers(): void
	{
		$opened = static fn(): array => array_intersect_key(pfb_test_page_eval(pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_group_policies.php',
			"if (\$act === 'baseline' && !pfb_policy_layers()) {", "if (\$_POST && isset(\$_POST['save'])"), ['act' => 'baseline', 'input_errors' => []]), ['act' => 0, 'input_errors' => 0]);
		$this->assertSame(['act' => '', 'input_errors' => ['There is no Group Policy, so every enabled DNSBL group applies to all clients.']], $opened());
		$this->leftOut(['Ads']);
		$this->assertSame(['act' => 'baseline', 'input_errors' => []], $opened());
		config_set_path(self::KEY, 'bm90IGpzb24=');
		$this->assertSame(['act' => '', 'input_errors' => [pfb_policy_clients_fault()]], $opened());
	}

	/** Issue #6300: a list without policies has no layers, so it does not name Baseline. */
	public function testTheListNamesBaselineOnlyWithLayers(): void
	{
		$html = $this->listed();
		$this->assertStringNotContainsStringIgnoringCase('baseline', $html);
		$this->assertStringContainsString('Every enabled DNSBL group applies to all clients.', $html);

		$this->group('Kids');
		$this->policy('Evening');
		$html = $this->listed();
		$this->assertStringContainsString('<tr id="baseline">', $html);
		$this->assertStringContainsString('<strong>Baseline</strong> is always last', $html);
		$this->assertStringNotContainsString('Every enabled DNSBL group applies to all clients.', $html);
		$this->assertStringContainsString('DNSBL Groups: Ads<br />', substr($html, (int) strpos($html, '<tr id="baseline">')));

		$this->baseline([]);
		$this->assertStringContainsString('DNSBL Groups: None<br />', $this->listed());
		$this->dnsblGroups(['Ads' => 'unbound', '0' => 'unbound', 'Off' => 'Disabled']);
		$this->assertStringContainsString('DNSBL Groups: 0<br />', $this->listed(), 'one that is off decides nothing');

		config_set_path(self::KEY, 'bm90IGpzb24=');
		$this->assertStringNotContainsString('No Group Policy is defined', $this->listed(), 'they cannot be read');
	}

	/** Baseline's form opened before another save of it stores nothing, as a policy's does. */
	public function testAStaleBaselineFormStoresNothing(): void
	{
		$seen = static fn(): string => pfb_policy_seen(pfb_policy_baseline_groups(self::stored()));
		$opened = $seen();
		$this->assertSame([], $this->baseline(['Off'], $opened));
		$this->assertStringContainsString('changed by another save', implode($this->baseline(['Ads'], $opened)));
		$this->assertSame([['group' => 'Ads']], self::stored()['policyOnlyGroups']);

		$opened = $seen();
		$this->dnsblGroups(['Ads' => 'unbound', 'Off' => 'unbound', 'New' => 'unbound']);
		$this->assertStringContainsString('changed by another save', implode($this->baseline(['Ads'], $opened)), 'the form did not offer the group that is new');
		$this->assertSame([], $this->baseline(['Off', 'New'], $seen()));
		$this->assertSame([['group' => 'Ads']], self::stored()['policyOnlyGroups']);
	}

	public function testWithoutAnAnswerFromCoreNothingIsStored(): void
	{
		$this->core(2, []);
		$this->assertStringContainsString('could not be checked', implode("\n", $this->user('Alice')));
		unlink("{$this->dir}/core/bin/pfb-core");
		$this->assertStringContainsString('Reinstall', implode("\n", $this->user('Alice')));
		$this->assertSame([], self::stored()['users']);
	}

	public function testASaveThatCouldNotBeWrittenSaysSo(): void
	{
		$GLOBALS['pfb_test_write_config_result'] = FALSE;
		$this->assertStringContainsString('could not be written', implode("\n", $this->user('Alice')));
		$this->assertFileDoesNotExist("{$this->dir}/pending");
	}

	/** A stored document that cannot be read is not replaced by one without its entries. */
	public function testAStoredDocumentThatCannotBeReadIsKept(): void
	{
		config_set_path(self::KEY, 'bm90IGpzb24=');
		$this->assertStringContainsString('cannot be read', implode("\n", $this->user('Alice')));
		$this->assertSame('bm90IGpzb24=', config_get_path(self::KEY));
	}

	public function testWhatIsInUseIsNotDeletedAndTheRefusalSaysWhere(): void
	{
		$this->user('Alice');
		$this->group('Kids', ['users' => ['Alice']]);
		$this->policy('Evening');
		['userGroups' => [['id' => $group]], 'policies' => [['id' => $policy]]] = self::stored();

		$this->assertStringContainsString('Kids', (string) pfb_policy_delete('users', 'Alice', $this->coreDir()));
		$this->assertStringContainsString('Evening', (string) pfb_policy_delete('userGroups', $group, $this->coreDir()));
		$this->assertCount(1, self::stored()['users']);
		$this->assertNull(pfb_policy_delete('policies', $policy, $this->coreDir()));
		$this->assertNull(pfb_policy_delete('userGroups', $group, $this->coreDir()));
		$this->assertNull(pfb_policy_delete('users', 'Alice', $this->coreDir()));
		$this->assertSame('', config_get_path(self::KEY), 'nothing is left of an empty document');
		$this->assertStringContainsString('does not exist', (string) pfb_policy_delete('users', 'Alice', $this->coreDir()));
	}

	public function testAnEntryAnotherSaveRemovedIsNotAddedAgain(): void
	{
		$this->assertStringContainsString('another save', implode("\n", $this->user('Alice', '', 'Alice')));
		$this->assertStringContainsString('another save', implode("\n", $this->group('Kids', ['loaded' => 'gone'])));
		$this->assertSame('', pfb_core_table_text('dnsbl/pfb_client_policies'));
	}

	/**
	 * Scenario (#5194): another save removes the entry that a form is open on. The save is refused and says that the next one stores the
	 * entered values as a new entry, and the form shown then is one for a new entry, so the next save does it.
	 */
	public function testTheValuesOfARemovedEntryAreStoredAsANewOneByTheNextSave(): void
	{
		$this->assertSame([], $this->group('Kids'));
		$saves = [
			'policies'   => fn(string $loaded): array => $this->policy('Evening', ['loaded' => $loaded, 'seen' => 'old', 'safeSearch' => 'on']),
			'userGroups' => fn(string $loaded): array => $this->group('Adults', ['loaded' => $loaded, 'seen' => 'old']),
			'users'      => fn(string $loaded): array => $this->user('Alice', '192.0.2.7', $loaded),
		];
		foreach ($saves as $kind => $save) {
			$before = self::stored();
			$errors = $save('gone');
			$this->assertCount(1, $errors, $kind);
			$this->assertStringContainsString($kind === 'users' ? 'removed or renamed by another save' : 'removed by another save', $errors['gone'], 'a User is known by its name');
			$this->assertStringEndsWith(['policies' => ' Save again to store it as a new Group Policy.', 'userGroups' => ' Save again to store it as a new User Group.',
				'users' => ' If it was renamed, edit it under its new name. Save again to store it as a new User.'][$kind], $errors['gone']);
			$this->assertSame($before, self::stored(), 'the refused save stores nothing');

			$loaded = pfb_policy_form_loaded(['loaded' => 'gone'], $errors);
			$this->assertSame('', $loaded, 'the form is now for a new entry');
			$this->assertSame([], $save($loaded));
			$this->assertCount(count($before[$kind]) + 1, self::stored()[$kind]);
		}
		$this->assertNotContains('gone', array_column(self::stored()['policies'], 'id'), 'a new policy has its own ID');
	}

	/** A form refused for another reason stays on its entry: a later save must not add a copy of it. */
	public function testAFormRefusedForAnotherReasonStaysOnItsEntry(): void
	{
		$this->assertSame([], $this->group('Kids'));
		$this->assertSame([], $this->policy('Evening'));
		$id = self::stored()['policies'][0]['id'];
		$typo = $this->policy('Evening', ['loaded' => $id, 'top1mCount' => '5k']);
		$stale = $this->policy('Evening', ['loaded' => $id, 'seen' => 'old']);
		$this->assertNotSame([], $typo);
		$this->assertStringContainsString('changed by another save', implode($stale));
		$this->assertSame($id, pfb_policy_form_loaded(['loaded' => $id], $typo));
		$this->assertSame($id, pfb_policy_form_loaded(['loaded' => $id], $stale));
		$this->assertSame('', pfb_policy_form_loaded(['loaded' => ['x']], ['Invalid value submitted.']));
	}

	/** Whether a refused form stays on its entry does not depend on the text of the refusal, which a translation can use twice (#6460). */
	public function testATextThatTwoRefusalsShareDoesNotTurnAnEditIntoANewEntry(): void
	{
		$this->assertSame([], $this->group('Kids'));
		$this->assertSame([], $this->policy('Evening'));
		['userGroups' => [['id' => $group]], 'policies' => [['id' => $policy]]] = self::stored();
		$this->assertSame([], $this->user('Alice'));
		$saves = [
			'policies'   => [$policy, fn(string $loaded): array => $this->policy('Evening', ['loaded' => $loaded, 'seen' => 'old'])],
			'userGroups' => [$group, fn(string $loaded): array => $this->group('Kids', ['loaded' => $loaded, 'seen' => 'old'])],
			'users'      => ['Alice', fn(string $loaded): array => pfb_policy_user_save(['loaded' => $loaded, 'seen' => 'old', 'name' => 'Alice', 'description' => '', 'identifiers' => ''], $this->coreDir())],
		];
		foreach ($saves as $kind => [$id, $save]) {
			$gone = $save('gone');
			$changed = $save($id);
			$this->assertNotSame(array_values($gone), array_values($changed), $kind);
			$same = static fn(array $errors): array => array_map(static fn(): string => current($gone), $errors);
			$this->assertSame($id, pfb_policy_form_loaded(['loaded' => $id], $same($changed)), "{$kind}: a changed entry is still edited");
			$other = static fn(array $errors): array => array_map(static fn(): string => current($changed), $errors);
			$this->assertSame('', pfb_policy_form_loaded(['loaded' => 'gone'], $other($gone)), "{$kind}: a removed entry becomes a new one");
		}
	}

	/** A form is saved over the entry it was opened on: one that another save changed since is not put back. */
	public function testAFormOpenedBeforeAnotherSaveIsRefused(): void
	{
		$this->user('Alice', '192.0.2.7');
		$this->group('Kids', ['users' => ['Alice']]);
		$this->policy('Evening');
		['users' => [$user], 'userGroups' => [$group], 'policies' => [$policy]] = self::stored();
		$alice = fn(string $address, array $seen): array => pfb_policy_user_save(['loaded' => 'Alice', 'seen' => pfb_policy_seen($seen), 'name' => 'Alice', 'identifiers' => $address],
			$this->coreDir());

		$this->assertSame([], $this->policy('Evening', ['loaded' => $policy['id'], 'seen' => pfb_policy_seen($policy), 'description' => 'later', 'safeSearch' => 'on']));
		$this->assertSame([], $this->group('Children', ['loaded' => $group['id'], 'seen' => pfb_policy_seen($group), 'users' => ['Alice']]));
		$this->assertSame([], $alice('192.0.2.8', $user));
		$now = self::stored();
		foreach ([$this->policy('Night', ['loaded' => $policy['id'], 'seen' => pfb_policy_seen($policy)]),
			$this->group('Adults', ['loaded' => $group['id'], 'seen' => pfb_policy_seen($group)]), $alice('192.0.2.9', $user)] as $errors) {
			$this->assertCount(1, $errors);
			$this->assertStringContainsString('changed by another save', $errors[0]);
		}
		$this->assertSame($now, self::stored());
	}

	/** The pages say when what is stored cannot be read, and not that there is nothing. */
	public function testAStoredDocumentThatCannotBeReadIsSaid(): void
	{
		$this->assertNull(pfb_policy_clients_fault(), 'nothing is stored');
		$this->group('Kids');
		$this->assertNull(pfb_policy_clients_fault());
		config_set_path(self::KEY, 'bm90IGpzb24=');
		$this->assertStringContainsString('cannot be read', (string) pfb_policy_clients_fault());
	}

	public function testPoliciesMoveOneRowAndStopAtTheEnds(): void
	{
		$this->group('Kids');
		foreach (['A', 'B', 'C'] as $name) {
			$this->policy($name);
		}
		$names = static fn(): string => implode('', array_column(self::stored()['policies'], 'name'));
		$ids = array_column(self::stored()['policies'], 'id', 'name');
		$this->assertSame('ABC', $names(), 'a new one is the last before Baseline');
		$this->assertNull(pfb_policy_move($ids['C'], -1, $this->coreDir()));
		$this->assertSame('ACB', $names());
		$this->assertNull(pfb_policy_move($ids['A'], 1, $this->coreDir()));
		$this->assertSame('CAB', $names());
		$this->assertNull(pfb_policy_move($ids['C'], -1, $this->coreDir()));
		$this->assertNull(pfb_policy_move($ids['B'], 1, $this->coreDir()));
		$this->assertSame('CAB', $names(), 'the first and the last stay');
		$this->assertSame('The Group Policy was removed by another save, so nothing was saved.', pfb_policy_move('gone', 1, $this->coreDir()), 'the list has no form to save again');
	}

	/** The groups a policy can name, and whether each is on: a category is an entry of a group (issue #6102). */
	public function testTheDnsblGroupsAPolicyCanName(): void
	{
		$this->assertSame(['Ads' => TRUE, 'Off' => FALSE], pfb_policy_dnsbl_groups());
	}

	/** Renaming a DNSBL group takes its policies along; a policy's group cannot go; the caller writes config.xml. */
	public function testADnsblGroupThatAPolicyUsesIsRenamedAndNotRemoved(): void
	{
		$this->group('Kids');
		$this->policy('Evening');
		$this->dnsblGroups(['Ads' => 'unbound', 'UT1' => 'unbound']);
		$this->assertSame([], $this->baseline([]));
		$calls = count($GLOBALS['pfb_test_write_config_calls']);

		$this->assertNull(pfb_policy_dnsbl_group_refusal('UT1'));
		$this->assertStringContainsString('"Evening"', (string) pfb_policy_dnsbl_group_refusal('Ads'));
		pfb_policy_dnsbl_group_renamed('Ads', 'Adverts');
		$this->assertSame([['group' => 'Adverts']], self::stored()['policies'][0]['dnsblGroups']);
		$this->assertSame([['group' => 'Adverts'], ['group' => 'UT1']], self::stored()['policyOnlyGroups']);
		$this->assertNull(pfb_policy_dnsbl_group_refusal('Ads'));
		pfb_policy_dnsbl_group_removed('UT1');
		$this->assertSame([['group' => 'Adverts']], self::stored()['policyOnlyGroups'], 'another group of that name later serves Baseline');
		$this->assertCount($calls, $GLOBALS['pfb_test_write_config_calls']);
	}

	/** #6581: Core builds the groups of a policy with Baseline's Wildcard Blocking, also when another policy is next. */
	public function testAFeatureThatAPolicyDoesNotDecideNamesWhoDoes(): void
	{
		$inherit = array_column(pfb_policy_features(), 'fallthrough');
		$this->assertCount(count(self::FEATURES), $inherit);
		$this->assertSame('As in Baseline', pfb_policy_features()['tldWildcard']['fallthrough']);
		$this->assertEquals(['As in Baseline' => 1, 'Next policy decides' => count(self::FEATURES) - 1], array_count_values($inherit));
	}

	public function testTheSummarySaysWhatAPolicyDecides(): void
	{
		$this->group('Kids');
		$this->policy('All', ['bypassAll' => 'on', 'dnsblGroups' => []]);
		$this->policy('Evening', ['safeSearch' => 'off', 'top1m' => 'on', 'top1mInclusions' => 'com',
			'idnMode' => 'confusable', 'safeSearchYoutube' => 'Disable']);
		[$all, $evening] = self::stored()['policies'];
		$this->assertSame(['Bypass All'], pfb_policy_summary($all));
		$this->assertSame(['DNSBL Groups: Ads', 'TOP1M: On', 'IDN Blocking: Confusable names only', 'SafeSearch: Off',
			'YouTube Restrictions: Off'], pfb_policy_summary($evening));
	}

	/** Issue #5744: a policy exempts an alias that is there. One that goes later stays stored, and the policy applies without it, as the list says. */
	public function testTheExemptAliasOfAPolicyMayGoLater(): void
	{
		config_set_path('aliases/alias', [['name' => 'Cameras', 'type' => 'network', 'address' => '203.0.113.0/24']]);
		$this->group('Kids');
		$this->assertSame([], $this->policy('Evening', ['dnsblGroups' => [], 'ztaMode' => 'tag', 'ztaExempt' => 'Cameras']));
		$this->assertContains('Zero Trust Mode: Tag only (no protected interface is selected)', pfb_policy_summary(self::stored()['policies'][0]));
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_zta_interfaces', 'lan');
		$this->assertSame(['Zero Trust Mode: Tag only', 'Zero Trust Exempt Destinations: Cameras'], pfb_policy_summary(self::stored()['policies'][0]));

		config_set_path('aliases/alias', []);
		$policy = self::stored()['policies'][0];
		$this->assertSame([], $this->policy('Night', ['loaded' => $policy['id'], 'dnsblGroups' => [], 'ztaMode' => 'off', 'ztaExempt' => 'Cameras']));
		$policy = self::stored()['policies'][0];
		$this->assertSame(['Zero Trust Mode: Off', 'Zero Trust Exempt Destinations: Cameras (does not exist)'], pfb_policy_summary($policy));
		$this->assertSame([], pfb_policy_missing($policy, self::stored(), [], pfb_policy_dnsbl_groups()));
	}

	/** The aliases a User Group can name, and how many entries each holds: none is not the same as no alias. */
	public function testTheAliasesAUserGroupCanNameAreCounted(): void
	{
		$alias = static fn(string $name, string $type, string $address): array => ['name' => $name, 'type' => $type, 'address' => $address];
		config_set_path('aliases/alias', [$alias('Tablets', 'host', '192.0.2.7 192.0.2.8'), $alias('Labs', 'network', '198.51.100.0/24'),
			$alias('Empty', 'host', ''), $alias('Web', 'port', '80'), $alias('pfB_Deny_v4', 'network', '203.0.113.0/24')]);
		$GLOBALS['pfb_test_expanded'] = ['Tablets' => ['192.0.2.7', '192.0.2.8']];
		$this->assertSame(['Tablets', 'Labs', 'Empty'], pfb_policy_alias_names());
		$this->assertSame(['Tablets' => 2, 'Labs' => 0, 'Empty' => 0], pfb_policy_alias_sizes());
		$GLOBALS['pfb']['pfctl'] = 'false';
		$this->assertSame(['Tablets' => NULL, 'Labs' => NULL, 'Empty' => NULL], pfb_policy_alias_sizes(), 'they are there, and cannot be read');
	}

	/** A User Group takes a new alias that is there, and one without members once that is confirmed; what it has stays in later saves. */
	public function testAUserGroupsNewAliasIsThereAndHasMembers(): void
	{
		$alias = static fn(string $name, string $type, string $address): array => ['name' => $name, 'type' => $type, 'address' => $address];
		config_set_path('aliases/alias', [$alias('Tablets', 'host', '192.0.2.7'), $alias('Empty', 'host', ''), $alias('Web', 'port', '80')]);
		$GLOBALS['pfb_test_expanded'] = ['Tablets' => ['192.0.2.7']];
		foreach (['Gone' => 'does not exist', 'Web' => 'does not exist', 'Empty' => 'no members'] as $name => $why) {
			$errors = implode("\n", $this->group('Kids', ['aliases' => ['Tablets', $name]]));
			$this->assertStringContainsString("\"{$name}\"", $errors);
			$this->assertStringContainsString($why, $errors);
			$this->assertStringNotContainsString('Tablets', $errors);
		}
		$this->assertSame([], self::stored()['userGroups']);

		$this->assertSame([], $this->group('Kids', ['aliases' => ['Tablets', 'Empty'], 'confirm_empty' => 'on']));
		config_set_path('aliases/alias', [$alias('Empty', 'host', '')]);
		$id = self::stored()['userGroups'][0]['id'];
		$this->assertSame([], $this->group('Children', ['loaded' => $id, 'aliases' => ['Tablets', 'Empty']]));
		$this->assertSame(['Tablets', 'Empty'], array_column(self::stored()['userGroups'][0]['aliases'], 'alias'));
	}

	/** Whether an alias has members is not guessed while pfSense cannot say. */
	public function testANewAliasWhoseMembersCannotBeReadIsRefused(): void
	{
		config_set_path('aliases/alias', [['name' => 'Tablets', 'type' => 'host', 'address' => '192.0.2.7']]);
		$GLOBALS['pfb_test_expand_throws'] = TRUE;
		try {
			$this->assertStringContainsString('"Tablets" cannot be read', implode("\n", $this->group('Kids', ['aliases' => ['Tablets']])));
		} finally {
			unset($GLOBALS['pfb_test_expand_throws']);
		}
		$this->assertSame([], self::stored()['userGroups']);
	}

	/** A save that changes nothing writes nothing, and no Update has to apply it. */
	public function testASaveWithoutAChangeWritesNothing(): void
	{
		$this->user('Alice', '192.0.2.7');
		$this->group('Kids', ['users' => ['Alice']]);
		$this->policy('Evening');
		['userGroups' => [['id' => $group]], 'policies' => [['id' => $policy]]] = self::stored();
		$GLOBALS['pfb_test_write_config_calls'] = [];
		unlink("{$this->dir}/pending");
		$this->assertSame([], $this->user('Alice', '192.0.2.7', 'Alice'));
		$this->assertSame([], $this->group('Kids', ['loaded' => $group, 'users' => ['Alice']]));
		$this->assertSame([], $this->policy('Evening', ['loaded' => $policy]));
		$this->assertSame([], $this->baseline(['Ads', 'Off']));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
		$this->assertFileDoesNotExist("{$this->dir}/pending");
	}

	/** A policy whose Schedule was deleted can still be edited: the page says what it misses. */
	public function testAPolicyKeepsAScheduleThatIsGone(): void
	{
		$this->group('Kids');
		$this->policy('Evening', ['schedule' => 'School']);
		config_set_path('schedules/schedule', []);
		$this->assertSame([], $this->policy('Evening', ['loaded' => self::stored()['policies'][0]['id'], 'schedule' => 'School', 'description' => 'edited']));
		$this->assertSame(['School', 'edited'], [self::stored()['policies'][0]['schedule'], self::stored()['policies'][0]['description']]);
	}

	/** Each server of the list the package installs is one to choose, by the name Core finds it by. */
	public function testTheServersOfTheInstalledList(): void
	{
		$servers = pfb_policy_doh_servers(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/core');
		$this->assertContains('dns.google', $servers);
		$this->assertCount(substr_count((string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/pfb_dnsbl.doh.conf'), 'always_nxdomain'), $servers);
		$this->assertSame(['dns.google', 'doh.pub'], pfb_policy_doh_servers($this->coreDir()));
	}

	/** The page names each thing a policy points at that is gone, and no more. */
	public function testAPolicyNamesWhatItMisses(): void
	{
		$tablets = ['name' => 'Tablets', 'type' => 'host', 'address' => '192.0.2.7'];
		config_set_path('aliases/alias', [$tablets, ['name' => 'Gone'] + $tablets]);
		$this->group('Kids', ['aliases' => ['Tablets'], 'confirm_empty' => 'on']);
		$this->group('Staff', ['aliases' => ['Gone'], 'confirm_empty' => 'on']);
		config_set_path('aliases/alias', [$tablets]);
		$this->policy('Evening', ['schedule' => 'School', 'dnsblGroups' => ['Ads']]);
		$clients = self::stored();
		$missing = static fn(): array => pfb_policy_missing($clients['policies'][0], $clients, pfb_policy_alias_names(), pfb_policy_dnsbl_groups());
		$this->assertSame([], $missing());
		config_set_path('aliases/alias', []);
		config_set_path('schedules/schedule', []);
		config_set_path('installedpackages/pfblockernggroupsdnsbl/config/0/action', 'Disabled');
		$this->assertSame(['The alias "Tablets" of the User Group "Kids" does not exist.', 'The Schedule "School" does not exist.',
			'The DNSBL group "Ads" does not exist or is disabled.'], $missing());
	}

	/** Issue #6461: each reason is a sentence and a list item of its own, so that a translation can order its words. */
	public function testTheListNamesEachReasonWhyAPolicyDoesNotApply(): void
	{
		$this->dnsblGroups(['Ads' => 'unbound']);
		config_set_path('schedules/schedule', [['name' => 'A&B']]);
		$this->group('Kids');
		$this->policy('Evening', ['schedule' => 'A&B', 'dnsblGroups' => ['Ads']]);
		$this->assertStringNotContainsString('Does not apply', $this->listed());
		config_set_path('schedules/schedule', []);
		$this->dnsblGroups(['Ads' => 'Disabled']);
		$this->assertStringContainsString('<div class="text-danger">Does not apply:<ul><li>The Schedule &quot;A&amp;B&quot; does not exist.</li>'
			. '<li>The DNSBL group &quot;Ads&quot; does not exist or is disabled.</li></ul></div>', $this->listed());
	}

	/** Issue #6680: a row's actions are icons without words, each with its tooltip and accessible name; one that a row lacks leaves a gap. */
	public function testARowsActionsAreIconsInTheSamePlaces(): void
	{
		$this->dnsblGroups(['Ads' => 'unbound']);
		$this->group('Kids');
		$this->policy('First');
		$this->policy('Second');
		$page = new DOMDocument();
		$page->loadHTML('<?xml encoding="UTF-8">' . $this->listed(), LIBXML_NOERROR);
		$rows = [];
		foreach ((new DOMXPath($page))->query('//table[@id="policies"]/tbody/tr/td[last()]') as $cell) {
			$this->assertSame('', trim($cell->textContent));
			$row = [];
			foreach ((new DOMXPath($page))->query('.//a|.//button|.//span', $cell) as $action) {
				$this->assertSame($action->getAttribute('title'), $action->getAttribute('aria-label'));
				$this->assertSame($action->nodeName === 'span' ? 'true' : '', $action->getAttribute('aria-hidden'));
				$icon = preg_match('/ (fa-(?!solid)\S+)/', $action->getAttribute('class'), $m) === 1 ? "{$action->nodeName} {$m[1]} " : '';
				$row[] = $icon . $action->getAttribute('title');
			}
			$rows[] = $row;
		}
		$this->assertSame([
			['', 'button fa-arrow-down Move First down', 'a fa-pencil Edit First', 'button fa-trash-can Delete First'],
			['button fa-arrow-up Move Second up', '', 'a fa-pencil Edit Second', 'button fa-trash-can Delete Second'],
			['', '', 'a fa-pencil Edit Baseline', ''],
		], $rows);
	}

	public function testANameInARowsButtonsOrInTheAnswerCannotBreakOut(): void
	{
		$buttons = pfb_policy_row_buttons('/p.php', 'user', 'users', 'A&B "<i>', 'A&B "<i>');
		$this->assertStringContainsString('href="/p.php?act=user&amp;id=A%26B+%22%3Ci%3E"', $buttons);
		$this->assertStringContainsString('value="A&amp;B &quot;&lt;i&gt;"', $buttons);
		$this->assertStringNotContainsString('<i>', $buttons);
		$this->dnsblGroups(['Ads' => 'unbound']);
		$this->group('Kids');
		$this->assertSame([], $this->policy('A&B'));
		$this->assertSame([], $this->policy('C&D'));
		$this->assertStringContainsString('title="Move A&amp;B down"', $this->listed());
		$this->assertStringContainsString('title="Move C&amp;D up"', $this->listed());
		$this->assertSame('/p.php?savemsg=A%26B+was+saved.+It+applies+with+the+next+Update.', pfb_policy_done_url('/p.php', 'A&B was saved.'));
	}
}
