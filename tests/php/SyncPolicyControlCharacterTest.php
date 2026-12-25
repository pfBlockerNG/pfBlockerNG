<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A control character in a synced value stops the policy sync, and both nodes name the setting
 * (docs/specs/xmlrpc-per-field-sync.md, "Control characters"): the sender holds the policy back, a receiver that gets
 * such a value refuses it. The text shows the field, the group and row, and the escaped character; every bad value here
 * carries SENTVALUE, so one that is echoed shows. Line breaks inside a base64 list field are no error.
 */
#[CoversFunction('pfb_sync_policy_control_error')]
#[CoversFunction('pfb_sync_policy_held')]
#[CoversFunction('pfb_sync_policy_merge')]
#[CoversFunction('pfblockerng_sync_on_changes')]
#[CoversFunction('pfblockerng_plugin_xmlrpc_send')]
#[CoversFunction('pfblockerng_plugin_xmlrpc_recv')]
#[CoversFunction('pfb_sync_sender_panel')]
final class SyncPolicyControlCharacterTest extends TestCase
{
	private const BASE64_FIELDS = [
		'pfblockerng/config/0/pfb_feed_internal_allowlist',
		'pfblockerngdnsblsettings/config/0/pfb_regex_list',
		'pfblockerngdnsblsettings/config/0/pfb_noaaaa_list',
		'pfblockerngdnsblsettings/config/0/pfb_gp_bypass_list',
		'pfblockerngdnsblsettings/config/0/tld_wildcard_blacklist',
		'pfblockerngdnsblsettings/config/0/tld_wildcard_exclusion',
		'pfblockerngdnsblsettings/config/0/whitelist',
		'pfblockerngipsettings/config/0/v4suppression',
		'pfblockerngipsettings/config/0/v6suppression',
		'pfblockernglistsv4/config/0/custom',
		'pfblockernglistsv6/config/0/custom',
		'pfblockerngdnsbl/config/1/custom',
	];

	private string $dir;
	private mixed $savedConfig;
	private mixed $savedPfb;

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->savedPfb    = $GLOBALS['pfb'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_sync_ctl_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700);
		$GLOBALS['pfb']['dbdir']          = $this->dir;
		$GLOBALS['pfb']['log']            = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pfb_pending_changes";
		$this->resetCalls();
		pfb_sync_receive_changed(FALSE);
	}

	protected function tearDown(): void
	{
		foreach (glob("{$this->dir}/{,.}*", GLOB_BRACE) ?: [] as $file) {
			if (is_file($file)) {
				unlink($file);
			}
		}
		rmdir($this->dir);
		$GLOBALS['config'] = $this->savedConfig;
		$GLOBALS['pfb']    = $this->savedPfb;
		if ($this->savedConfig === NULL) {
			unset($GLOBALS['config']);
		}
		if ($this->savedPfb === NULL) {
			unset($GLOBALS['pfb']);
		}
		$this->resetCalls();
		unset($GLOBALS['pfb_test_logger_calls']);
		pfb_sync_receive_changed(FALSE);
	}

	private function resetCalls(): void
	{
		$GLOBALS['pfb_test_logger_calls'] = [];
		unset($GLOBALS['pfb_test_xmlrpc_connection'], $GLOBALS['pfb_test_xmlrpc_connections'], $GLOBALS['pfb_test_xmlrpc_calls'], $GLOBALS['pfb_test_xmlrpc_fail']);
	}

	// ---- fixtures ----------------------------------------------------------------------

	/** @return array<string,mixed> a policy without a control character, with a value at every kind of position */
	private static function policy(): array
	{
		$group = static fn (string $name): array => ['aliasname' => $name, 'description' => 'd', 'action' => 'Deny_Both', 'custom' => '', 'row' => [
			0 => ['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://feeds.example/a', 'header' => 'HdrA'],
			1 => ['format' => 'auto', 'state' => 'Disabled', 'url' => 'https://feeds.example/b', 'header' => 'HdrB'],
		]];
		return [
			'pfblockerng'              => ['config' => [0 => ['pfb_keep' => 'on']]],
			'pfblockerngipsettings'    => ['config' => [0 => ['autorule_suffix' => 'autorule']]],
			'pfblockerngdnsblsettings' => ['config' => [0 => ['tld_allow_gtld' => 'arpa,com']]],
			'pfblockernglistsv4'       => ['config' => [0 => $group('PRI1')]],
			'pfblockernglistsv6'       => ['config' => [0 => $group('PRI6')]],
			'pfblockerngreputation'    => ['config' => [0 => ['et_header' => '']]],
			'pfblockerngafrica'        => ['config' => [0 => ['action' => 'Disabled', 'aliasports_in' => '']]],
			'pfblockerngdnsbl'         => ['config' => [0 => $group('ADs_Basic'), 1 => $group('Mail')]],
			'pfblockerngblacklist'     => ['blacklist_enable' => 'Disable', 'item' => [0 => ['title' => 'T', 'xml' => 'shallalist', 'selected' => '']]],
			'pfblockerngglobal'        => ['feed_foo' => 'on'],
			'pfblockerngsafesearch'    => ['safesearch_enable' => 'Disable'],
		];
	}

	/** @return array<string,mixed> policy() with $value at $path ('<section>/<keys>') */
	private static function with(string $path, string $value): array
	{
		$policy = self::policy();
		array_set_path($policy, $path, $value);
		return $policy;
	}

	/**
	 * This node stores $sections and syncs in $scope: 'manual' to two targets, or 'auto' through pfSense HA sync. It holds
	 * no receive record: a node sends nothing while its policy is the one it received.
	 */
	private function node(array $sections, string $mode, string $scope = 'policy'): void
	{
		@unlink("{$this->dir}/pfb_sync_receive.json");
		$target = static fn (string $ip): array => [
			'varsyncdestinenable' => 'on', 'varsyncipaddress' => $ip, 'varsyncport' => '443',
			'varsyncpassword' => 'secret-pass', 'varsyncprotocol' => 'https', 'varsyncusername' => 'admin',
		];
		$GLOBALS['config'] = ['installedpackages' => $sections + ['pfblockerngsync' => ['config' => [0 => [
			'varsynconchanges' => $mode, 'varsynctimeout' => '5', 'syncscope' => $scope,
			'row' => [$target('192.0.2.10'), $target('192.0.2.11')],
		]]]]];
	}

	/** Receives $sections as a policy payload on a node that stores policy(). @return array<string,mixed> the changed paths */
	private function receive(array $sections): array
	{
		$this->node(self::policy(), 'disabled');
		$sections['pfblockerngsync']['config'][0]['syncscope'] = 'policy';
		return pfblockerng_plugin_xmlrpc_recv(['installedpackages' => $sections]);
	}

	private function refusal(): ?string
	{
		$last = pfb_sync_receive_state_read($this->dir)['last'];
		return ($last['outcome'] ?? NULL) === 'refused' ? $last['reason'] : NULL;
	}

	/** @return list<string> */
	private function warnings(): array
	{
		return array_column(array_filter($GLOBALS['pfb_test_logger_calls'], static fn (array $call): bool => $call['priority'] === LOG_WARNING), 'message');
	}

	// ---- the receiver ------------------------------------------------------------------

	/** @return array<string,array{string,string,string}> path, value, the text that names it */
	public static function badValues(): array
	{
		return [
			'line break in a TLD Allow list' => ['pfblockerngdnsblsettings/config/0/tld_allow_gtld', "com\nSENTVALUE", 'DNSBL settings (pfblockerngdnsblsettings), tld_allow_gtld: control character \x0A'],
			'tab in an IP setting'      => ['pfblockerngipsettings/config/0/autorule_suffix', "SENTVALUE\t", 'IP settings (pfblockerngipsettings), autorule_suffix: control character \x09'],
			'NUL in a General setting'  => ['pfblockerng/config/0/pfb_schedule_minute', "\0SENTVALUE", 'General settings (pfblockerng), pfb_schedule_minute: control character \x00'],
			'group description'         => ['pfblockernglistsv4/config/0/description', "SENTVALUE\tx", 'IPv4 group "PRI1" (pfblockernglistsv4), description: control character \x09'],
			'feed URL of a group row'   => ['pfblockerngdnsbl/config/0/row/1/url', "https://feeds.example/SENTVALUE\t", 'DNSBL group "ADs_Basic" (pfblockerngdnsbl), row 2, url: control character \x09'],
			'feed header'               => ['pfblockernglistsv6/config/0/row/0/header', "Hdr\x7FSENTVALUE", 'IPv6 group "PRI6" (pfblockernglistsv6), row 1, header: control character \x7F'],
			'a group name is not shown when it is the bad value' => ['pfblockerngdnsbl/config/1/aliasname', "Mail\nSENTVALUE", 'DNSBL group 2 (pfblockerngdnsbl), aliasname: control character \x0A'],
			'GeoIP setting'             => ['pfblockerngafrica/config/0/aliasports_in', "SENTVALUE\r", 'GeoIP settings (pfblockerngafrica), aliasports_in: control character \x0D'],
			'Reputation setting'        => ['pfblockerngreputation/config/0/et_header', "SENTVALUE\x1B", 'Reputation settings (pfblockerngreputation), et_header: control character \x1B'],
			'Blacklist setting'         => ['pfblockerngblacklist/blacklist_selected', "SENTVALUE\n", 'Blacklist settings (pfblockerngblacklist), blacklist_selected: control character \x0A'],
			'Blacklist provider'        => ['pfblockerngblacklist/item/0/title', "SENTVALUE\n", 'Blacklist provider "shallalist" (pfblockerngblacklist), title: control character \x0A'],
			'Blacklist provider identity' => ['pfblockerngblacklist/item/0/xml', "SENTVALUE\n", 'Blacklist provider 1 (pfblockerngblacklist), xml: control character \x0A'],
			'SafeSearch setting'        => ['pfblockerngsafesearch/safesearch_doh_list', "SENTVALUE\n", 'SafeSearch settings (pfblockerngsafesearch), safesearch_doh_list: control character \x0A'],
			'a feed key is not shown'   => ['pfblockerngglobal/feed_sentvalue', "SENTVALUE\n", 'Feeds settings (pfblockerngglobal), feed_*: control character \x0A'],
			'an unknown key is not shown' => ['pfblockernglistsv4/config/0/sentvalue', "\n", 'IPv4 group "PRI1" (pfblockernglistsv4), a field this version does not know: control character \x0A'],
			'C1 control character'      => ['pfblockernglistsv4/config/0/description', "SENTVALUE\u{0085}", 'IPv4 group "PRI1" (pfblockernglistsv4), description: control character \x85'],
			'tab in a base64 list'      => ['pfblockerngdnsblsettings/config/0/whitelist', "Zm9v\n\tYmFy", 'DNSBL settings (pfblockerngdnsblsettings), whitelist: control character \x09'],
			'line break in a base64 list that is no base64' => ['pfblockerngdnsblsettings/config/0/whitelist', "SENT-VALUE\nx", 'DNSBL settings (pfblockerngdnsblsettings), whitelist: control character \x0A'],
			'another control character in a wrapped base64 list' => ['pfblockerngdnsblsettings/config/0/whitelist', "Zm9v\n\x1BYmFy", 'DNSBL settings (pfblockerngdnsblsettings), whitelist: control character \x1B'],
			'blanks in a wrapped base64 list' => ['pfblockerngdnsblsettings/config/0/whitelist', "Zm9v \n YmFy", 'DNSBL settings (pfblockerngdnsblsettings), whitelist: control character \x0A'],
			'only a line break in a base64 list' => ['pfblockernglistsv4/config/0/custom', "\n", 'IPv4 group "PRI1" (pfblockernglistsv4), custom: control character \x0A'],
			'a base64 name on a source row' => ['pfblockernglistsv4/config/0/row/0/custom', "Zm9v\nYmFy", 'IPv4 group "PRI1" (pfblockernglistsv4), row 1, custom: control character \x0A'],
			'a base64 name in another section' => ['pfblockerngafrica/config/0/custom', "Zm9v\nYmFy", 'GeoIP settings (pfblockerngafrica), custom: control character \x0A'],
			'Reputation ET update'      => ['pfblockerngreputation/config/0/et_update', "enabled\n", 'Reputation settings (pfblockerngreputation), et_update: control character \x0A'],
			'base64 with a line break in a field that is no base64 list' => ['pfblockerngdnsbl/config/0/description', "Zm9v\nYmFy", 'DNSBL group "ADs_Basic" (pfblockerngdnsbl), description: control character \x0A'],
		];
	}

	#[DataProvider('badValues')]
	public function testReceiverRefusesTheWholeSyncAndNamesTheSetting(string $path, string $value, string $reason): void
	{
		$changed = $this->receive(['pfblockerngsafesearch' => ['safesearch_youtube' => 'Strict']] + self::policy());
		$this->assertNotSame([], $changed, 'control: the same policy without the bad value is accepted');
		$this->resetCalls();

		$changed = $this->receive(self::with($path, $value));

		$this->assertSame([], $changed, 'nothing is written');
		$this->assertSame($reason, $this->refusal(), 'the Sync page reason');
		$this->assertSame(["XMLRPC policy receive: refused ({$reason})."], $this->warnings(), 'the system log line');
		$this->assertStringNotContainsStringIgnoringCase('sentvalue', $reason, 'no part of the value, key or name is shown');
	}

	/** Every setting the registry syncs is checked and named, not only the ones listed above. */
	public function testEveryRegisteredPolicySettingIsNamed(): void
	{
		$settings = array_map(static fn (array $entry): string => $entry[0], pfb_sync_settings_sections());
		$checked  = 0;
		foreach (pfb_cfg_registry() as $key => $entry) {
			[$alias, $field] = explode('/', (string) $key, 2);
			$section = array_search($alias, $settings, TRUE);
			if ($section === FALSE || $entry['sync'] !== 'policy') {
				continue;
			}
			$this->receive(self::with("{$section}/config/0/{$field}", "x\t"));
			$this->assertStringEndsWith(" ({$section}), {$field}: control character \\x09", (string) $this->refusal());
			$checked++;
		}
		$this->assertGreaterThan(80, $checked, 'premise: the General, IP and DNSBL settings were walked');
	}

	/** @return array<string,array{string}> settings that never sync */
	public static function valuesThatDoNotSync(): array
	{
		return [
			'local setting'       => ['pfblockerngdnsblsettings/config/0/pfb_py_nolog'],
			'unregistered setting' => ['pfblockerngdnsblsettings/config/0/dnsbl_webpage'],
			'local group field'   => ['pfblockernglistsv4/config/0/script_pre'],
			'provider password'   => ['pfblockerngblacklist/item/0/password'],
			'widget setting'      => ['pfblockerngglobal/widget-popup'],
			'key that is no element name' => ['pfblockernglistsv4/config/0/Bad Key'],
		];
	}

	#[DataProvider('valuesThatDoNotSync')]
	public function testAValueThatDoesNotSyncStopsNeitherSide(string $path): void
	{
		$sections = self::with($path, "x\n");
		$sections['pfblockerngsafesearch']['safesearch_enable'] = 'Enable';

		$this->assertSame(['installedpackages/pfblockerngsafesearch'], array_keys($this->receive($sections)));
		$this->assertNull($this->refusal());

		$this->node($sections, 'auto');
		$this->assertNotSame([], pfblockerng_plugin_xmlrpc_send());
	}

	/** @return array<string,array{string,string,array<string,string>,string}> one row's leaves, the text that names it */
	public static function rowNames(): array
	{
		return [
			'Blacklist name with a hyphen' => ['pfblockerngblacklist', 'item', ['xml' => 'my-list', 'title' => "T\t"], 'Blacklist provider "my-list" (pfblockerngblacklist), title: control character \x09'],
			'Blacklist name that is none'  => ['pfblockerngblacklist', 'item', ['xml' => 'a b', 'title' => "T\t"], 'Blacklist provider 1 (pfblockerngblacklist), title: control character \x09'],
			'group name 0'                 => ['pfblockernglistsv4', 'config', ['aliasname' => '0', 'description' => "d\t"], 'IPv4 group 1 (pfblockernglistsv4), description: control character \x09'],
			'IPv4 group name too long'     => ['pfblockernglistsv4', 'config', ['aliasname' => str_repeat('n', 25), 'description' => "d\t"], 'IPv4 group 1 (pfblockernglistsv4), description: control character \x09'],
			'long DNSBL group name'        => ['pfblockerngdnsbl', 'config', ['aliasname' => str_repeat('n', 30), 'description' => "d\t"], 'DNSBL group "' . str_repeat('n', 30) . '" (pfblockerngdnsbl), description: control character \x09'],
		];
	}

	/** Only a name the receiver would accept is shown; any other row is named by its position. */
	#[DataProvider('rowNames')]
	public function testOnlyAValidRowNameIsShown(string $section, string $list, array $row, string $reason): void
	{
		$this->receive([$section => [$list => [0 => $row]]] + self::policy());
		$this->assertSame($reason, $this->refusal());
	}

	/** A key that is no element name is ignored, also when it reads like the path of a setting. */
	public function testAKeyThatReadsLikeAPathNeitherStandsForASettingNorHidesOne(): void
	{
		$sections = self::policy();
		$sections['pfblockernglistsv4']['config/0/description'] = "a\tb";
		$sections['pfblockerngsafesearch']['safesearch_enable'] = 'Enable';
		$this->assertSame(['installedpackages/pfblockerngsafesearch'], array_keys($this->receive($sections)), 'the key is ignored');
		$this->assertNull($this->refusal());

		$sections = self::with('pfblockernglistsv4/config/0/description', "a\tb");
		$sections['pfblockernglistsv4']['config/0/description'] = 'clean';
		$this->assertSame([], $this->receive($sections), 'the setting itself is still checked');
		$this->assertSame('IPv4 group "PRI1" (pfblockernglistsv4), description: control character \x09', $this->refusal());
	}

	// ---- base64 lists --------------------------------------------------------------------

	/** @return array<string,array{string}> */
	public static function base64Fields(): array
	{
		return array_combine(self::BASE64_FIELDS, array_map(static fn (string $path): array => [$path], self::BASE64_FIELDS));
	}

	#[DataProvider('base64Fields')]
	public function testLineBreaksInsideABase64ListStillSync(string $path): void
	{
		foreach (["\n", "\r\n"] as $break) {
			$value    = rtrim(chunk_split(base64_encode(str_repeat("list.example.com\r\n", 12)), 76, $break));
			$sections = self::with($path, $value);
			$this->assertStringContainsString($break, $value, 'premise: the value is wrapped');

			$changed = $this->receive($sections);
			$this->assertNull($this->refusal());
			$this->assertSame($value, $this->stored($changed, $path), 'stored as sent');

			$this->node($sections, 'auto');
			$this->assertNotSame([], pfblockerng_plugin_xmlrpc_send(), 'the sender does not hold it back');
		}
	}

	private function stored(array $changed, string $path): mixed
	{
		[$section, $rest] = explode('/', $path, 2);
		$sections = $changed["installedpackages/{$section}"] ?? [];
		return array_get_path($sections, $rest);
	}

	/** The wizard's own statement, from its source. */
	private static function wizardWhitelist(): string
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/wizards/pfblockerng_wizard.inc');
		$start  = strpos($source, "\$new_config['pfblockerngdnsblsettings']['config'][0]['whitelist']");
		$end    = strpos($source, ';', (int) $start);
		if ($start === FALSE || $end === FALSE) {
			throw new RuntimeException('test bootstrap: wizard whitelist statement not found');
		}
		$new_config = [];
		eval(substr($source, $start, $end - $start + 1));
		return $new_config['pfblockerngdnsblsettings']['config'][0]['whitelist'];
	}

	public function testTheWizardStoresItsWhitelistOnOneLine(): void
	{
		$whitelist = self::wizardWhitelist();
		$this->assertSame($whitelist, base64_encode((string) base64_decode($whitelist, TRUE)), 'one line of base64, as the DNSBL page saves it');
		$this->assertContains('.netgate.com', pfb_text_area_decode($whitelist, TRUE, FALSE), 'the last entry is there');
		$this->assertContains('s3.amazonaws.com', pfb_text_area_decode($whitelist, TRUE, FALSE), 'the first entry is there');
	}

	/** Scenario: a primary set up by the wizard, now or by a version that wrapped the whitelist, syncs to a secondary. */
	public function testAConfigurationMadeByTheWizardSyncsFromSenderToReceiver(): void
	{
		$now = self::wizardWhitelist();
		foreach (['now' => $now, 'earlier version' => rtrim(chunk_split(str_replace("\n", '', $now), 76, "\n")) . "\n"] as $made => $whitelist) {
			$this->resetCalls();
			$this->node(self::with('pfblockerngdnsblsettings/config/0/whitelist', $whitelist), 'manual');
			pfblockerng_sync_on_changes();
			$this->assertSame(['sent', 'sent'], array_column(pfb_sync_send_state_read($this->dir)['attempts'], 'outcome'), $made);
			$payload = $GLOBALS['pfb_test_xmlrpc_calls'][0][1];

			$this->node(self::policy(), 'disabled');
			$changed = pfblockerng_plugin_xmlrpc_recv($payload);

			$this->assertNull($this->refusal(), $made);
			$this->assertSame($whitelist, $this->stored($changed, 'pfblockerngdnsblsettings/config/0/whitelist'), $made);
		}
	}

	// ---- the sender ------------------------------------------------------------------------

	/** The same value gives the same decision and the same text on both nodes. */
	#[DataProvider('badValues')]
	public function testSenderHoldsThePolicyBackForTheReasonTheReceiverWouldGive(string $path, string $value, string $reason): void
	{
		$this->node(self::policy(), 'manual');
		pfblockerng_sync_on_changes();
		$this->assertSame(['sent', 'sent'], array_column(pfb_sync_send_state_read($this->dir)['attempts'], 'outcome'), 'control: a clean policy is sent');
		$line = "XMLRPC policy sync not sent: {$reason}. Save that setting again on its own page.";

		$this->resetCalls();
		$this->node(self::with($path, $value), 'manual');
		pfblockerng_sync_on_changes();
		$this->assertArrayNotHasKey('pfb_test_xmlrpc_connection', $GLOBALS, 'manual: no target is called');
		$attempts = pfb_sync_send_state_read($this->dir)['attempts'];
		$this->assertSame(['192.0.2.10:443', '192.0.2.11:443'], array_column($attempts, 'target'));
		$this->assertSame(['held', 'held'], array_column($attempts, 'outcome'));
		$this->assertSame([$reason, $reason], array_column($attempts, 'error'));
		$this->assertSame([$line], $this->warnings(), 'manual: one log line for the pass, not one per target');
		$this->assertSame(array_fill(0, 2, pfb_sync_policy_current_digest()), array_column($attempts, 'digest'), 'the digest of the policy that was held');
		$this->assertStringContainsString("https://192.0.2.10:443 ] not sent: {$reason}\n", (string) file_get_contents("{$this->dir}/pfblockerng.log"));

		$this->resetCalls();
		$this->node(self::with($path, $value), 'auto');
		$this->assertSame([], pfblockerng_plugin_xmlrpc_send(), 'auto: pfSense HA sync gets no pfBlockerNG path and sends its own sections');
		$attempts = pfb_sync_send_state_read($this->dir)['attempts'];
		$this->assertSame(
			[['pfSense HA sync', 'held', $reason, pfb_sync_policy_current_digest()]],
			array_map(static fn (array $a): array => [$a['target'], $a['outcome'], $a['error'], $a['digest']], $attempts)
		);
		$this->assertSame([$line], $this->warnings());
	}

	/** Nothing was going to be sent, so nothing is reported as held back. */
	public function testAPassWithoutAUsableTargetReportsNothingHeldBack(): void
	{
		$this->node(self::with('pfblockernglistsv4/config/0/description', "x\t"), 'manual');
		config_set_path('installedpackages/pfblockerngsync/config/0/row/0/varsyncdestinenable', '');
		config_set_path('installedpackages/pfblockerngsync/config/0/row/1/varsyncpassword', '');

		pfblockerng_sync_on_changes();

		$this->assertSame(['failed'], array_column(pfb_sync_send_state_read($this->dir)['attempts'], 'outcome'), 'the target without a password');
		$this->assertStringNotContainsString('not sent', implode("\n", array_column($GLOBALS['pfb_test_logger_calls'], 'message')));
	}

	#[DataProvider('legacyScopes')]
	public function testTheLegacyScopesStillSend(string $scope): void
	{
		$this->node(self::with('pfblockernglistsv4/config/0/description', "x\t"), 'manual', $scope);
		pfblockerng_sync_on_changes();
		$this->assertSame(['sent', 'sent'], array_column(pfb_sync_send_state_read($this->dir)['attempts'], 'outcome'));
	}

	/** @return array<string,array{string}> */
	public static function legacyScopes(): array
	{
		return ['all' => ['all'], 'lists' => ['lists']];
	}

	public function testTheSyncPageShowsWhyNothingWasSent(): void
	{
		$this->node(self::with('pfblockerngdnsbl/config/0/row/1/url', "https://feeds.example/\t"), 'auto');
		pfblockerng_plugin_xmlrpc_send();

		$html = pfb_sync_sender_panel(pfb_sync_send_state_read($this->dir));

		$this->assertStringContainsString('<td>not sent: DNSBL group &quot;ADs_Basic&quot; (pfblockerngdnsbl), row 2, url: control character \x09</td>', $html);
		$this->assertStringContainsString('<strong>Not sent</strong> names a setting that holds a control character: save it again on its own page.', $html);
	}
}
