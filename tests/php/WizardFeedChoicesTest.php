<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #6106: the setup wizard offers four choices of feeds, and Finish resets pfBlockerNG to what was chosen. */
final class WizardFeedChoicesTest extends TestCase
{
	private const GLOBALS = ['pfb', 'config', 'input_errors', 'stepid', 'pkg', 'description', 'pfb_test_write_config_hook'];
	private const SAVED = 'pfBlockerNG: Default Wizard configuration saved';
	private const DROP = 'e7c19bf8-2560-4726-9d26-0dcb49c0a092';
	private const DROP6 = '0acbed61-9396-4696-8c1c-8bc56b6cad09';
	private const OISD = '3bec9ade-1f21-4419-8b82-7ceb9367c43c';
	private const ADGUARD = '9f6c41d1-b25c-49a0-9e59-dafd9bf7c96e';
	private const REFERRAL = 'ef6f4f4f-9fa4-40ce-84b0-a3cc9895f80f';

	/** @var array<string, mixed> */
	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = array_intersect_key($GLOBALS, array_flip(self::GLOBALS));
		$this->dir = sys_get_temp_dir() . '/pfb_wizard_feeds_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0700);
		$feed = static fn(string $id, string $header, string $category, array $more = []): array =>
			$more + ['id' => $id, 'feed' => $header, 'header' => $header, 'url' => "https://{$header}.example/", 'categories' => [$category], 'license' => 'GPL-3.0-only', 'commercial_use' => 'unknown'];
		$this->catalog([
			'ipv4' => ['PRI1' => ['cron' => '01hour', 'feeds' => [$feed(self::DROP, 'Spamhaus_Drop', 'cat.ip.malware')]]],
			'ipv6' => ['PRI1_6' => ['cron' => '01hour', 'feeds' => [$feed(self::DROP6, 'Spamhaus_Drop6', 'cat.ip.malware')]]],
			'dnsbl' => ['ADs' => ['cron' => 'EveryDay', 'feeds' => [$feed(self::OISD, 'OISD', 'cat.dnsbl.ads'), $feed(self::ADGUARD, 'AdGuard_DNS_Filter', 'cat.dnsbl.ads')]],
				'Allow' => ['cron' => 'EveryDay', 'action' => 'permit', 'feeds' => [$feed(self::REFERRAL, 'HaGeZi_Referral_Allowlist', 'cat.dnsbl.allow')]]],
		]);
		$GLOBALS['input_errors'] = [];
		$GLOBALS['stepid'] = 3;
		$_POST = [];
		$GLOBALS['pfb_test_write_config_hook'] = static function (string $description): void {
			if ($description === self::SAVED) {
				throw new RuntimeException(self::SAVED);
			}
		};
	}

	protected function tearDown(): void
	{
		foreach (self::GLOBALS as $name) {
			unset($GLOBALS[$name]);
		}
		foreach ($this->saved as $name => $value) {
			$GLOBALS[$name] = $value;
		}
		$_POST = [];
		unset($_SESSION['Username']);
		rmdir_recursive($this->dir);
	}

	/** @param array<string, mixed> $catalog */
	private function catalog(array $catalog): void
	{
		file_put_contents("{$this->dir}/feeds.bundle", pfb_test_feeds_bundle($catalog));
		$GLOBALS['pfb'] = ['feeds' => "{$this->dir}/feeds.bundle", 'core_socket' => "{$this->dir}/none.sock", 'dnsbl_cache' => "{$this->dir}/cache",
			'logdir' => $this->dir, 'log' => "{$this->dir}/log", 'errlog' => "{$this->dir}/err", 'dns_proxy_pidfile' => "{$this->dir}/core.pid", 'pkgdbdir' => $this->dir];
	}

	/** Finish with the $chosen feeds on a configuration that has settings, from a last page with the warning; TRUE when it reached the write. */
	private function finish(string $chosen, bool $warned = TRUE): bool
	{
		$_POST = $warned ? ['pfb_wizard_warned' => '1'] : [];
		$GLOBALS['config'] = [
			'pfblockerng_wizard' => ['step2' => ['outbound_interface' => 'lan,opt1'], 'step3' => ['feeds' => $chosen]],
			'installedpackages' => [
				'package' => [['name' => 'pfBlockerNG-devel', 'version' => '4.0.3']],
				'pfblockerng' => ['config' => [['settings_family' => '4.0', 'enable_cb' => 'on', 'skipfeed' => '5']]],
				'pfblockernggroupsv4' => ['config' => [['aliasname' => 'Mine']]],
			],
		];
		try {
			step4_submitphpaction();
		} catch (RuntimeException $stop) {
			$this->assertSame(self::SAVED, $stop->getMessage());
			return TRUE;
		}
		return FALSE;
	}

	/** @return array<string, array{string, array<string, array<string, list<string>>>}> what is chosen, and the feeds in each group, by type */
	public static function choices(): array
	{
		$drop = ['ipv4' => ['Malware' => [self::DROP]], 'ipv6' => ['Malware' => [self::DROP6]]];
		return [
			'nothing' => ['', []],
			'Spamhaus DROP' => ['spamhaus', $drop],
			'OISD' => ['oisd', ['dnsbl' => ['Ads' => [self::OISD]]]],
			'AdGuard' => ['adguard', ['dnsbl' => ['Ads' => [self::ADGUARD]]]],
			'the referral list' => ['referral', ['dnsbl' => ['Allow' => [self::REFERRAL]]]],
			'all' => ['spamhaus,oisd,adguard,referral', $drop + ['dnsbl' => ['Ads' => [self::OISD, self::ADGUARD], 'Allow' => [self::REFERRAL]]]],
		];
	}

	/** @param array<string, array<string, list<string>>> $groups */
	#[DataProvider('choices')]
	public function testFinishAddsWhatWasChosenAndNothingElse(string $chosen, array $groups): void
	{
		$this->assertTrue($this->finish($chosen));
		$this->assertSame([], $GLOBALS['input_errors']);
		$dns = isset($groups['dnsbl']) ? 'on' : '';
		$general = $GLOBALS['config']['installedpackages']['pfblockerngdnsblsettings']['config'][0];
		$this->assertSame(['null', 'on'], [$general['block_response'] ?? NULL, $general['block_log'] ?? NULL], 'a blocked name gets the null address, and the block is logged');
		foreach (['ipv4' => 'v4', 'ipv6' => 'v6', 'dnsbl' => 'dnsbl'] as $gtype => $section) {
			$stored = config_get_path("installedpackages/pfblockernggroups{$section}/config", []);
			$feeds = array_column(config_get_path("installedpackages/pfblockerngfeeds{$section}/config", []), NULL, 'id');
			$found = [];
			foreach ($stored as $group) {
				if ($group['aliasname'] === 'User_DNSBL_Whitelist') {
					continue;
				}
				$found[$group['aliasname']] = array_column($group['item'], 'feed');
				$this->assertSame($gtype === 'dnsbl' ? ['unbound', 'default', 'default', NULL] : ['Deny_Outbound', NULL, NULL, 'enabled'],
					[$group['action'], $group['block_response'] ?? NULL, $group['block_log'] ?? NULL, $group['aliaslog'] ?? NULL],
					'a DNSBL group follows the general answer and logging (issues #3288, #6583)');
				foreach ($group['item'] as $item) {
					$this->assertSame('Enabled', $item['state']);
					$this->assertSame('Enabled', $feeds[$item['feed']]['state']);
					$this->assertSame($gtype === 'dnsbl' ? 'EveryDay' : '01hour', $feeds[$item['feed']]['cron']);
					$this->assertSame($gtype !== 'dnsbl' ? NULL : ($item['feed'] === self::REFERRAL ? 'Permit' : 'Deny'), $item['action'] ?? NULL);
				}
			}
			$this->assertSame($groups[$gtype] ?? [], $found, $gtype);
			$this->assertSame($gtype === 'dnsbl' && $dns === 'on', in_array('User_DNSBL_Whitelist', array_column($stored, 'aliasname'), TRUE), 'the default whitelist comes with a DNS feed');
		}
		$this->assertSame($dns, config_get_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl'));
		$this->assertSame($dns, config_get_path('installedpackages/pfblockerngdns/config/0/pfb_dns'));
		$this->assertSame('on', config_get_path('installedpackages/pfblockerngdns/config/0/pfb_dns_dnsbl_migrated'));
		$this->assertSame(['wan', 'lan,opt1'], [config_get_path('installedpackages/pfblockerngipsettings/config/0/inbound_interface'),
			config_get_path('installedpackages/pfblockerngipsettings/config/0/outbound_interface')]);
		$this->assertSame('5', config_get_path('installedpackages/pfblockerng/config/0/skipfeed'), 'the limit on Failed Downloads per Day is kept');
		$this->assertNull(config_get_path('pfblockerng_wizard'), 'a second Finish finds no answers');
	}

	/** Issue #4095: without the mark of the settings' version, the next upgrade puts the settings of the last upgrade back. */
	public function testAnUpgradeAfterFinishKeepsWhatTheWizardStored(): void
	{
		$GLOBALS['config'] = ['installedpackages' => ['pfblockernggroupsdnsbl' => ['config' => [['aliasname' => 'BeforeTheWizard']]]]];
		$this->assertTrue(pfb_settings_family_save('4.0'));
		$this->assertTrue($this->finish('oisd'));
		$this->assertSame('4.0', pfb_install_settings_family_capture_restore());
		$this->assertSame(['Ads', 'User_DNSBL_Whitelist'], array_column(config_get_path('installedpackages/pfblockernggroupsdnsbl/config'), 'aliasname'));
		$this->assertSame('', config_get_path(PFB_SECTIONS['ip'] . '/enable_rdns'), 'Reverse DNS lookups are off, and stored, so the upgrade does not turn them on');
		$sections = array_combine(PFB_SECTIONS, array_map(static fn(string $path): array => PfbConfig::readSection($path), PFB_SECTIONS));
		pfb_install_registry_writeback($sections, pfb_registry_section_modes($sections));
		$this->assertSame(['auto', 'ports'], [config_get_path(PFB_SECTIONS['gen'] . '/pfb_alias_delta_mode'), config_get_path(PFB_SECTIONS['dnsbl'] . '/pfb_dnsbl_parse_mode')],
			'the upgrade does not take the wizard for a version without these settings');
	}

	public function testTheGeneralPageOpensTheWizardWithOnlyInstallerSettings(): void
	{
		$GLOBALS['config'] = [];
		foreach (pfb_registry_pass([]) as $path => $section) {
			config_set_path($path, $section);
		}
		foreach (pfb_wizard_new_installation() as $path => $value) {
			config_set_path($path, $value);
		}
		config_set_path(PFB_SECTIONS['gen'] . '/settings_family', '5.0');
		$general = 'src/usr/local/www/pfblockerng/pfblockerng_general.php';
		$guard = pfb_test_page_region($general, '$pfb_wizard = TRUE;', "\$pfb['gconfig'] =");
		$old = $_GET;
		$_GET = [];
		try {
			$this->assertTrue(pfb_test_page_eval($guard, [])['pfb_wizard']);
			config_set_path(PFB_SECTIONS['gen'] . '/enable_cb', 'on');
			$this->assertFalse(pfb_test_page_eval($guard, [])['pfb_wizard']);
		} finally {
			$_GET = $old;
		}
	}

	/** Finish sets up a new installation, so it stores what the installer stores there beside the defaults. */
	public function testFinishStoresTheValuesOfANewInstallation(): void
	{
		$this->assertTrue($this->finish(''));
		foreach (pfb_wizard_new_installation() as $path => $value) {
			$this->assertSame($value, config_get_path($path), $path);
		}
	}

	/** @return array<string, array{string, bool}> what is chosen, and whether the catalog can be read */
	public static function missing(): array
	{
		return ['no catalog' => ['oisd', FALSE], 'one half of Spamhaus DROP' => ['spamhaus', TRUE], 'a feed the catalog lacks' => ['referral', TRUE], 'one of several' => ['oisd,referral', TRUE]];
	}

	#[DataProvider('missing')]
	public function testAMissingFeedChangesNothing(string $chosen, bool $readable): void
	{
		$feed = static fn(string $id, string $category): array => ['id' => $id, 'header' => 'F', 'url' => 'https://f.example/', 'categories' => [$category]];
		$this->catalog(['ipv4' => ['PRI1' => ['feeds' => [$feed(self::DROP, 'cat.ip.malware')]]], 'dnsbl' => ['ADs' => ['feeds' => [$feed(self::OISD, 'cat.dnsbl.ads')]]]]);
		if (!$readable) {
			unlink("{$this->dir}/feeds.bundle");
		}
		$this->assertFalse($this->finish($chosen));
		$this->assertSame(['A feed that you chose is not available. Nothing was changed. Go back and choose again, or reinstall the package.'], $GLOBALS['input_errors']);
		$this->assertSame(2, $GLOBALS['stepid'], 'wizard.php adds one, and shows the last page again');
		$this->assertSame('Mine', config_get_path('installedpackages/pfblockernggroupsv4/config/0/aliasname'));
		$this->assertSame($chosen, config_get_path('pfblockerng_wizard/step3/feeds'));
	}

	/** Issue #6106: the last page of a new installation has no warning. Settings saved while it is open are not deleted by its Finish. */
	public function testFinishOfAPageWithoutTheWarningShowsItFirst(): void
	{
		$this->assertFalse($this->finish('oisd', FALSE));
		$this->assertSame(2, $GLOBALS['stepid'], 'wizard.php adds one, and shows the last page again');
		$this->assertSame([], $GLOBALS['input_errors']);
		$this->assertSame('Mine', config_get_path('installedpackages/pfblockernggroupsv4/config/0/aliasname'));
		$this->assertSame('oisd', config_get_path('pfblockerng_wizard/step3/feeds'));
		$before = $GLOBALS['description'] ?? NULL;
		try {
			pfb_wizard_show_finish();
			$page = Dom\HTMLDocument::createFromString('<!DOCTYPE html>' . $GLOBALS['description'], LIBXML_NOERROR);
		} finally {
			$GLOBALS['description'] = $before;
		}
		$this->assertNotNull($page->querySelector('.alert-danger'));
		$this->assertSame('1', $page->querySelector('input[type=hidden][name=pfb_wizard_warned]')?->getAttribute('value'), 'Finish of this page tells that it had the warning');
	}

	/** With no feed there is nothing to look up. */
	public function testNothingChosenNeedsNoCatalog(): void
	{
		unlink("{$this->dir}/feeds.bundle");
		$this->assertTrue($this->finish(''));
		$this->assertSame('on', config_get_path('installedpackages/pfblockerng/config/0/enable_cb'));
	}

	/** Issue #3576: Finish deletes the answers, so it runs only once for them. */
	#[TestWith([[], FALSE])]
	#[TestWith([['step2' => ['outbound_interface' => 'lan']], FALSE])]
	#[TestWith([['step3' => ['feeds' => 'oisd']], FALSE])]
	#[TestWith([['step2' => ['outbound_interface' => 'lan'], 'step3' => ['feeds' => '']], TRUE])]
	public function testFinishNeedsTheAnswersOfBothSteps(array $stored, bool $answered): void
	{
		$GLOBALS['config'] = ['pfblockerng_wizard' => $stored];
		$this->assertSame($answered, pfb_wizard_answered());
	}

	/** The browser's Back after a Finish can post the Feeds page again, so its answer is stored and that of the networks is not. */
	public function testFinishWithoutNetworksAsksForThem(): void
	{
		$GLOBALS['config'] = ['pfblockerng_wizard' => ['step3' => ['feeds' => 'oisd']], 'installedpackages' => ['pfblockernggroupsv4' => ['config' => [['aliasname' => 'Mine']]]]];
		step4_submitphpaction();
		$this->assertSame(['Choose at least one of your networks.'], $GLOBALS['input_errors']);
		$this->assertSame(0, $GLOBALS['stepid'], 'wizard.php adds one, and shows the networks');
		$this->assertSame('Mine', config_get_path('installedpackages/pfblockernggroupsv4/config/0/aliasname'));
	}

	/** pfSense stores no answer of a user who may not write its configuration. */
	public function testFinishOfAUserWhoMayNotWriteSaysThatNothingWasSaved(): void
	{
		$GLOBALS['config'] = ['system' => ['user' => [['name' => 'reader', 'uid' => '2001', 'priv' => ['user-config-readonly']]]]];
		$_SESSION['Username'] = 'reader';
		step4_submitphpaction();
		$this->assertCount(1, $GLOBALS['input_errors']);
		$this->assertStringContainsString('the configuration could not be written', $GLOBALS['input_errors'][0]);
		$this->assertSame(2, $GLOBALS['stepid']);
	}

	/** @return array<string, array{list<string>, string, bool, bool, bool}> the stored feeds, DNSBL, and whether the Update page says that nothing is blocked, names the devices, and offers the referral list */
	public static function updateBoxes(): array
	{
		return [
			'nothing' => [[], '', TRUE, FALSE, FALSE],
			'Spamhaus DROP' => [['Spamhaus_Drop'], '', FALSE, FALSE, FALSE],
			'OISD' => [['OISD'], 'on', FALSE, TRUE, FALSE],
			'AdGuard' => [['OISD', 'AdGuard_DNS_Filter'], 'on', FALSE, TRUE, TRUE],
			'AdGuard and the referral list' => [['AdGuard_DNS_Filter', 'HaGeZi_Referral_Allowlist'], 'on', FALSE, TRUE, FALSE],
		];
	}

	/** @param list<string> $feeds */
	#[DataProvider('updateBoxes')]
	public function testTheUpdatePageSaysWhatFollowsFromTheChoice(array $feeds, string $dnsbl, bool $nothing, bool $devices, bool $referral): void
	{
		$GLOBALS['config'] = ['installedpackages' => ['pfblockerngfeedsdnsbl' => ['config' => array_map(static fn(string $name): array => ['name' => $name], $feeds)],
			'pfblockerngdnsblsettings' => ['config' => [['pfb_dnsbl' => $dnsbl]]]]];
		$page = 'src/usr/local/www/pfblockerng/pfblockerng_update.php';
		$box = pfb_test_page_eval(pfb_test_page_statement($page, '/\$pfb_wizard_feeds = /') . pfb_test_page_statement($page, '/\$pfb_wizard_box = /'), [])['pfb_wizard_box']();
		$this->assertSame([$nothing, !$nothing, $devices, $referral], array_map(static fn(string $text): bool => str_contains($box, $text),
			['so nothing is blocked', 'an update is running', 'only for devices that use this firewall for DNS', 'HaGeZi Referral Allowlist']));
	}

	#[TestWith([['feed_oisd' => 'on', 'feed_adguard' => 'on', 'next' => 'Next'], 'oisd,adguard', 2])]
	#[TestWith([['next' => 'Next'], '', 2])]
	#[TestWith([['feed_spamhaus' => 'on', 'feed_mine' => 'on', 'next' => 'Next'], 'spamhaus', 2])]
	#[TestWith([['feed_referral' => 'on', 'back' => 'Zurück'], 'referral', 0])]
	#[TestWith([['back' => 'Back'], '', 0])]
	public function testTheFeedsStepKeepsTheChoicesAlsoOnBack(array $post, string $stored, int $step): void
	{
		$GLOBALS['config'] = [];
		$GLOBALS['stepid'] = 2;
		$_POST = $post;
		step3_submitphpaction();
		$this->assertSame($stored, config_get_path('pfblockerng_wizard/step3/feeds'));
		$this->assertSame($step, $GLOBALS['stepid']);
	}

	#[TestWith([NULL, ['spamhaus', 'oisd']])]
	#[TestWith(['', []])]
	#[TestWith(['adguard,referral', ['adguard', 'referral']])]
	public function testTheFeedsStepStartsWithTwoChecked(?string $stored, array $checked): void
	{
		$GLOBALS['config'] = $stored === NULL ? [] : ['pfblockerng_wizard' => ['step3' => ['feeds' => $stored]]];
		$xml = json_decode((string) json_encode(simplexml_load_file(dirname(__DIR__, 2) . '/src/usr/local/www/wizards/pfblockerng_wizard.xml')), TRUE);
		$GLOBALS['pkg'] = ['step' => pfb_wizard_texts($xml['step'])];
		$GLOBALS['stepid'] = 2;
		pfb_wizard_show_feeds();
		$fields = array_filter($GLOBALS['pkg']['step'][2]['fields']['field'], static fn(array $f): bool => str_starts_with($f['name'], 'feed_'));
		$this->assertSame(['feed_spamhaus', 'feed_oisd', 'feed_adguard', 'feed_referral'], array_column($fields, 'name'));
		$this->assertSame(array_map(static fn(string $c): string => "feed_{$c}", $checked), array_column(array_filter($fields, static fn(array $f): bool => isset($f['value'])), 'name'),
			'wizard.php checks a box whose field has a value');
		foreach ($fields as $field) {
			$this->assertStringContainsString('GPL-3.0-only', $field['description']);
			$this->assertStringContainsString(' &middot; Commercial Use <i class="fa-solid fa-question" role="img" aria-label="Commercial use: unknown"', $field['description']);
		}
	}

	/** Back from the interfaces shows the first page; Next there must not forget the answers. */
	public function testOnlyANewRunForgetsTheAnswers(): void
	{
		foreach ([[['next' => 'Next'], NULL], [['next' => 'Next', 'pfb_wizard_back' => '1'], 'adguard']] as [$post, $kept]) {
			$GLOBALS['config'] = ['pfblockerng_wizard' => ['step3' => ['feeds' => 'adguard']]];
			$_POST = $post;
			step1_submitphpaction();
			$this->assertSame($kept, config_get_path('pfblockerng_wizard/step3/feeds'));
		}
		$xml = [['fields' => ['field' => []]], ['fields' => ['field' => []]], ['fields' => ['field' => []]], ['fields' => ['field' => []]]];
		$_POST = ['back' => 'Back'];
		$this->assertStringContainsString('name="pfb_wizard_back"', pfb_wizard_texts($xml)[0]['description']);
		$_POST = [];
		$this->assertStringNotContainsString('pfb_wizard_back', pfb_wizard_texts($xml)[0]['description']);
	}

	/** @return array<string, array{string, list<string>, list<string>}> what is chosen, what the last page says, and what it does not say */
	public static function lastPages(): array
	{
		[$adds, $whitelist, $nodomains, $nothing, $onlyallows] = ['Finishing this wizard turns on pfBlockerNG and adds these feeds:', 'User_DNSBL_Whitelist', 'domain blocking (DNSBL) will be off', 'You chose no feed. Finishing this wizard turns on pfBlockerNG, but', 'only a list that allows'];
		return [
			'nothing' => ['', [$nothing], [$adds, $whitelist, $nodomains, $onlyallows]],
			'Spamhaus DROP' => ['spamhaus', [$adds, 'Spamhaus DROP', $nodomains], [$whitelist, $nothing, $onlyallows, 'OISD']],
			'the referral list' => ['referral', [$adds, 'HaGeZi Referral Allowlist', $whitelist, $onlyallows], [$nodomains, $nothing]],
			'OISD and the referral list' => ['oisd,referral', [$adds, 'OISD', $whitelist], [$nodomains, $nothing, $onlyallows]],
		];
	}

	#[DataProvider('lastPages')]
	public function testTheLastPageSaysWhatFinishDoes(string $chosen, array $says, array $not): void
	{
		$GLOBALS['config'] = ['pfblockerng_wizard' => ['step2' => ['outbound_interface' => 'lan'], 'step3' => ['feeds' => $chosen]]];
		pfb_wizard_show_finish();
		$text = strip_tags($GLOBALS['description']);
		foreach ($says as $part) {
			$this->assertStringContainsString($part, $text);
		}
		foreach ($not as $part) {
			$this->assertStringNotContainsString($part, $text);
		}
		$this->assertStringNotContainsString('deletes all your pfBlockerNG settings', $text);

		config_set_path('installedpackages/pfblockernggroupsv4/config', [['aliasname' => 'Mine']]);
		pfb_wizard_show_finish();
		$this->assertStringEndsWith('Warning: Finishing this wizard deletes all your pfBlockerNG settings, the downloaded lists and the DNS statistics.', trim(strip_tags($GLOBALS['description'])), 'the warning is the last thing above Finish');
	}
}
