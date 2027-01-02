<?php

declare(strict_types=1);

require_once __DIR__ . '/ConfigXmlDiskTrait.php';
require_once __DIR__ . '/PageStatementLoader.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5148 -- on pfSense 26.10 config_set_path() and config_del_path() change the configuration every process reads, at once and
 * with no write_config(), and config_read_file() does not take that back, unless the process asked for a copy of its own. So every
 * process that writes asks for one first, and a page whose write is refused says so and acts on nothing.
 */
#[CoversFunction('pfb_config_own_copy')]
#[CoversFunction('pfb_dns_config_write_failed')]
final class RefusedSaveLiveConfigTest extends TestCase
{
	use ConfigXmlDiskTrait;

	private const WWW = 'src/usr/local/www/pfblockerng';
	private const WIDGET = 'src/usr/local/www/widgets/widgets/pfblockerng.widget.php';
	private const SYNC = 'installedpackages/pfblockerngsync/config/0';

	private string $dir = '';
	private mixed $savedConfig;
	private array $savedPfb;
	private array $savedPost;
	/** @var list<string> what the last settingsSave() warned of */
	private array $warnings = [];

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->savedPfb = $GLOBALS['pfb'];
		$this->savedPost = $_POST;
		$this->dir = sys_get_temp_dir() . '/pfb_refused_live_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		unset($GLOBALS['pfb_test_write_config_calls']);
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
		$GLOBALS['config'] = $this->savedConfig;
		$GLOBALS['pfb'] = $this->savedPfb;
		$_POST = $this->savedPost;
		foreach (['write_config_calls', 'write_config_hook', 'write_config_result', 'config_read_hook', 'config_read_calls', 'allowed_pages', 'info_boxes'] as $name) {
			unset($GLOBALS["pfb_test_{$name}"]);
		}
	}

	// ----- a copy of its own -----

	/** @return array<string, array{string}> the reads of a process that writes, or that runs beside one */
	public static function reads(): array
	{
		return ['pfb_global()' => ['global'], 'a refused write' => ['refused']];
	}

	/**
	 * Given  another process on pfSense 26.10 stored one value and set a second it has not written yet
	 * When   this process set a value it never wrote and reads the configuration again
	 * Then   its own value is gone, it sees both of the other's, and the other's unwritten value is still live, so its write stores it
	 */
	#[RunInSeparateProcess]
	#[PreserveGlobalState(FALSE)]
	#[DataProvider('reads')]
	public function testOn2610AReadDropsThisProcesssSetAndNoOneElses(string $read): void
	{
		require_once __DIR__ . '/support/Pfsense2610Config.php';
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		config_set_path('installedpackages/pfblockerng/config/0/skipfeed', '0');
		pfb_test_config_2610();
		$GLOBALS['pfb_test_config_disk']['theirs'] = ['stored' => 'yes'];
		$GLOBALS['pfb_test_config_live']['theirs'] = ['stored' => 'yes', 'unwritten' => 'yes'];
		$again = match ($read) {
			'global' => static function (): void {
				$GLOBALS['g']['unbound_chroot_path'] ??= '/var/unbound';
				pfb_global();
			},
			'refused' => static fn() => pfb_dns_config_write_failed(FALSE),
		};

		$again(); // asks for the own copy, or the model throws: only from here on is a set this process's alone
		config_set_path('mine/unwritten', 'yes');
		$again();

		$this->assertNull(config_get_path('mine/unwritten'), 'before-state: it did read again');
		$this->assertSame(['stored' => 'yes', 'unwritten' => 'yes'], config_get_path('theirs'));
		$this->assertSame(['stored' => 'yes', 'unwritten' => 'yes'], $GLOBALS['pfb_test_config_live']['theirs']);
	}

	#[RunInSeparateProcess]
	#[PreserveGlobalState(FALSE)]
	#[DataProvider('refusedWrites')]
	public function testOn2610ARefusedSaveChangesNothing(mixed $answer): void
	{
		require_once __DIR__ . '/support/Pfsense2610Config.php';
		$GLOBALS['config'] = $before = ['installedpackages' => ['pfblockerng' => ['config' => [['pfb_keep' => 'on']]]]];
		pfb_test_config_2610($answer);
		$this->assertTrue(pfb_config_own_copy(), 'before-state: this is 26.10');
		config_set_path('installedpackages/pfblockerng/config/0/pfb_keep', '');

		$this->assertTrue(pfb_dns_config_write_failed(write_config('a refused save')));

		$this->assertSame([$before, $before, $before], [$GLOBALS['config'], $GLOBALS['pfb_test_config_live'], $GLOBALS['pfb_test_config_disk']]);
	}

	/** On 26.10 a fresh read takes back what another process set and has not written yet: pfb_config_own_copy() picks the read. */
	public function testThePackageNeverReadsConfigXmlAfreshOn2610(): void
	{
		$fresh = [];
		foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__, 2) . '/src/usr/local', FilesystemIterator::SKIP_DOTS)) as $file) {
			if (in_array($file->getExtension(), ['php', 'inc'], TRUE) && preg_match('/config_read_file\(\s*\w+\s*,\s*FALSE\s*\)/i', php_strip_whitespace($file->getPathname())) === 1) {
				$fresh[] = $file->getFilename();
			}
		}
		$this->assertSame([], $fresh);
	}

	/** A page that sets before it asked would be live on 26.10 at once: each file that writes asks first. */
	public function testEveryPageThatWritesAsksForItsOwnCopyFirst(): void
	{
		foreach ($this->webSources() as $name => $source) {
			$code = php_strip_whitespace($source);
			if (preg_match('/\b(write_config\(|config_set_path\(|config_del_path\(|PfbConfig::write)/', $code, $set, PREG_OFFSET_CAPTURE) === 1) {
				$asked = strpos($code, 'pfb_global();');
				$this->assertNotFalse($asked, $name);
				$this->assertLessThan($set[0][1], $asked, "{$name} sets before pfb_global()");
			}
		}
	}

	/**
	 * issue #5330: the writers that run without pfb_global() first (the settings adapter, the Resolver hook and VIP upkeep of the
	 * maintenance, Core's dns_unbound and HA receive, a removal's registration recovery) took no lock that asked for their copy:
	 * each asks itself, before it changes anything, and then takes the cached read pfb_global() takes: a copy taken after this
	 * process already set and wrote (the HA receive restores the received sections first) is not known to hold what was written,
	 * and a fresh read of config.xml (FALSE before 26.10) is the second read the lock made.
	 */
	public function testEveryWriterThatRunsWithoutPfbGlobalAsksForItsOwnCopyFirst(): void
	{
		$writes = ['config_set_path(', 'config_del_path(', 'PfbConfig::write', 'write_config(', 'pfb_dns_resolver_hook_write(',
			'pfb_dns_listen_vips_apply(', 'pfb_package_services_register('];
		foreach (['pfb_core_settings_backend', 'pfb_dns_resolver_hook_keep', 'pfb_dns_listen_vips_upkeep', 'pfb_package_registration_restore'] as $writer) {
			$function = new ReflectionFunction($writer);
			$lines = file((string) $function->getFileName());
			$source = implode('', array_slice($lines, $function->getStartLine() - 1, $function->getEndLine() - $function->getStartLine() + 1));
			$body = '';
			foreach (token_get_all("<?php {$source}") as $token) {
				if (is_string($token)) {
					$body .= $token;
				} elseif (!in_array($token[0], [T_COMMENT, T_DOC_COMMENT, T_WHITESPACE, T_OPEN_TAG], TRUE)) {
					$body .= $token[1];
				}
			}
			$first = min(array_filter(array_map(static fn(string $write): int|false => strpos($body, $write), $writes), 'is_int'));
			$asked = strpos($body, 'pfb_config_own_copy();config_read_file(FALSE,TRUE);');
			$this->assertNotFalse($asked, "{$writer} never asks for its own copy");
			$this->assertLessThan($first, $asked, "{$writer} changes the configuration before it asks for its own copy");
		}
	}

	// ----- the pages -----

	/** @return array<string, array{array<string, string>, mixed, string}> what is posted over a good save, write_config()'s refusal, the error */
	public static function refusedSyncSaves(): array
	{
		return [
			'a bad port'             => [['varsyncport-0' => 'eighty'], NULL, 'The Port is invalid.'],
			'a bad username'         => [['varsyncusername-0' => 'bad user!'], NULL, 'The username contains invalid characters.'],
			'the write is refused'   => [[], FALSE, 'the configuration could not be written'],
			'config.xml not written' => [[], -1, 'the configuration could not be written'],
		];
	}

	/** @param array<string, string> $post */
	#[DataProvider('refusedSyncSaves')]
	public function testARefusedSyncSaveChangesNothingAndSaysWhy(array $post, mixed $answer, string $error): void
	{
		$target = ['varsyncprotocol' => 'https', 'varsyncipaddress' => 'peer.example', 'varsyncport' => '443', 'varsyncusername' => 'syncer',
			'varsyncpassword' => 'stored', 'varsyncdestinenable' => 'on'];
		config_set_path(self::SYNC, ['varsynconchanges' => 'manual', 'varsynctimeout' => '150', 'syncscope' => PFB_SYNC_POLICY, 'row' => [$target, $target]]);
		$this->configXmlOnDisk($answer);
		$before = $GLOBALS['config'];
		file_put_contents("{$this->dir}/pfb_sync_receive.json", json_encode(['accepted_digest' => 'peer-digest', 'last' => NULL]));

		$scope = $this->syncSave($post);

		$this->assertFalse($scope['redirected'], 'the form comes back');
		$this->assertStringContainsString($error, implode("\n", $scope['input_errors']));
		$this->assertSame($before, $GLOBALS['config'], 'no row was changed, and the row the form no longer holds is still there');
		$this->assertSame('peer-digest', pfb_sync_receive_state_read($this->dir)['accepted_digest'], 'this node still accepts its peer\'s policy');
	}

	public function testASyncSaveWhoseWriteIsRefusedShowsTheFormAsItWasPosted(): void
	{
		config_set_path(self::SYNC, ['varsynconchanges' => 'manual', 'varsynctimeout' => '150', 'syncscope' => PFB_SYNC_POLICY]);
		$this->configXmlOnDisk(FALSE);

		$scope = $this->syncSave(['varsynconchanges' => 'auto', 'varsynctimeout' => '300']);

		$this->assertSame(['auto', '300', 'all'], [$scope['pconfig']['varsynconchanges'], $scope['pconfig']['varsynctimeout'], $scope['pconfig']['syncscope']]);
		$this->assertSame('other.example', $scope['pfb']['sconfig']['row'][0]['varsyncipaddress']);
		$this->assertContains('Type the password again for Target #1. This page never shows a password.', $scope['input_errors']);
	}

	public function testAGoodSyncSaveStoresTheRowsOfTheFormAlone(): void
	{
		config_set_path(self::SYNC, ['varsynconchanges' => 'manual', 'syncscope' => PFB_SYNC_POLICY, 'row' => [['varsyncipaddress' => 'a.example'], ['varsyncipaddress' => 'b.example']]]);
		$this->configXmlOnDisk();

		$scope = $this->syncSave([]);

		$this->assertSame([], $scope['input_errors']);
		$this->assertTrue($scope['redirected']);
		$rows = $this->onDisk(self::SYNC . '/row');
		$this->assertSame([0], array_keys($rows), 'the second row left the form');
		$this->assertSame('other.example', $rows[0]['varsyncipaddress']);
		$this->assertSame('on', $rows[0]['varsyncdestinenable']);
	}

	/**
	 * @param array<string, string> $post over a good save of one target
	 * @return array<string, mixed> the page's variables after it handled the save
	 */
	private function syncSave(array $post): array
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => TRUE];
		$_POST = $post + ['save' => 'Save', 'varsynconchanges' => 'manual', 'varsynctimeout' => '150', 'syncscope' => 'all', 'varsyncprotocol-0' => 'https',
			'varsyncipaddress-0' => 'other.example', 'varsyncport-0' => '443', 'varsyncusername-0' => 'syncer', 'varsyncpassword-0' => 'new', 'varsyncdestinenable-0' => 'on'];
		$region = pfb_test_page_region(self::WWW . '/pfblockerng_sync.php', '$pconfig = array();', '$pgtitle = array(');
		$region = preg_replace("~header\\('Location: [^']+'\\);\\s*exit;~", '$redirected = TRUE;', $region, -1, $count);
		$this->assertSame(1, $count);
		return pfb_test_page_eval($region, ['pfb' => ['sconfig' => PfbConfig::readSection(self::SYNC), 'outpostdir' => $this->dir], 'redirected' => FALSE]);
	}

	// ----- a page says that a refused write saved nothing -----

	/** @return array<string, array{string, array<string, string>, array<string, mixed>}> the line its handler runs from, what is posted, the variables before that line */
	public static function alertsSettingChanges(): array
	{
		$add = "\$domain	= pfb_filter(\$_POST['domain'], PFB_FILTER_DOMAIN, 'alerts dnsbl_add');";
		$whitelist = '// Whitelist Domain/CNAME(s)';	// after the look-up of the CNAME chain, which needs a network
		$delete = "\$entry = '';\n\t\t\$table = '';";
		$vars = ['cname_list' => [], 'descr' => '', 'wildcard' => FALSE, 'dnsbl_changed' => FALSE];
		return [
			'a domain added to a group' => [$add, ['domain' => 'new.example.com', 'dnsbl_customlist' => 'DNSBL_Mine', 'dnsbl_wildcard' => ''], []],
			'a whitelisted domain added to a group' => [$add, ['domain' => 'white.example.com', 'dnsbl_customlist' => 'DNSBL_Mine', 'dnsbl_wildcard' => ''], []],
			'a whitelisted domain the group already has' => [$add, ['domain' => 'both.example.com', 'dnsbl_customlist' => 'DNSBL_Mine', 'dnsbl_wildcard' => ''], []],
			'a domain whitelisted' => [$whitelist, [], ['domain' => 'new.example.com', 'dnsbl_exclude' => FALSE] + $vars],
			'a domain of two groups whitelisted' => [$whitelist, [], ['domain' => 'blocked.example.com', 'dnsbl_exclude' => FALSE] + $vars],
			'a domain excluded' => [$whitelist, [], ['domain' => 'x.example', 'dnsbl_exclude' => TRUE] + $vars],
			'a whitelist entry deleted' => [$delete, ['domain' => 'white.example.com', 'entry_delete' => 'delete_domain'], []],
			'a TLD Exclusion entry deleted' => [$delete, ['domain' => 'excluded.example', 'entry_delete' => 'delete_exclusion'], []],
		];
	}

	/** @param array<string, string> $post */
	#[DataProvider('alertsSettingChanges')]
	public function testARefusedAlertsChangeSaysNothingWasSavedAndMarksNothing(string $start, array $post, array $vars): void
	{
		foreach ([FALSE, -1] as $answer) {
			$before = $this->alertsConfig($answer);

			$message = $this->alertsMessage($start, $post, $vars);

			$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'one write for all it changes, so that is stored as a whole or not at all');
			$this->assertStringEndsWith(' ' . pfb_text('reports.error.not_saved'), $message);
			$this->assertStringNotContainsString(pfb_text('reports.message.next_update'), $message);
			$this->assertDoesNotMatchRegularExpression('~Added|Removed|has been deleted~', $message, 'nothing was');
			$this->assertSame($before, $GLOBALS['config']);
			$this->assertFileDoesNotExist("{$this->dir}/pending");
			$this->assertFileDoesNotExist("{$this->dir}/core_settings_failed", 'Core was not told');
		}
	}

	/** @return array<string, array{string, string, bool, ?string}> the lines of the group's Custom Source, the domain, the wildcard choice, the line added */
	public static function blockedDomains(): array
	{
		return [
			'the domain alone'                      => ['a.example', 'new.example', FALSE, 'new.example'],
			'with its subdomains'                   => ['a.example', 'new.example', TRUE, '.new.example'],
			'its subdomains join it'                => ['new.example', 'new.example', TRUE, '.new.example'],
			'it is there'                           => ['new.example # why', 'new.example', FALSE, NULL],
			'its subdomains are there, and so is it' => ['.new.example', 'new.example', FALSE, NULL],
			'its subdomains are there'              => ['.new.example', 'new.example', TRUE, NULL],
			'an Adblock list'                       => ["[Adblock Plus]\r\na.example", 'new.example', TRUE, '||new.example^'],
			'a public suffix, which has no subdomains' => ['a.example', 'co.uk', TRUE, 'co.uk'],
			'a public suffix in an Adblock list'    => ["[Adblock Plus]\r\na.example", 'co.uk', TRUE, 'co.uk'],
			'an Adblock list has them'              => ["[Adblock Plus]\r\nnew.example^", 'new.example', TRUE, NULL],
		];
	}

	/** issue #6119: a leading dot in a Custom Source is the domain with all its subdomains, which the wildcard choice asks for. */
	#[DataProvider('blockedDomains')]
	public function testTheWildcardChoiceBlocksTheSubdomainsToo(string $text, string $domain, bool $wildcard, ?string $added): void
	{
		$this->alertsConfig(NULL);
		$GLOBALS['pfb']['dnsbl_psl'] = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl';
		config_set_path('installedpackages/pfblockerngfeedsdnsbl/config/0/text', base64_encode("{$text}\r\n"));
		$message = $this->alertsMessage("\$domain	= pfb_filter(\$_POST['domain'], PFB_FILTER_DOMAIN, 'alerts dnsbl_add');",
			['domain' => $domain, 'dnsbl_customlist' => 'DNSBL_Mine', 'dnsbl_wildcard' => $wildcard ? 'true' : 'false']);
		$this->assertSame("{$text}\r\n" . ($added === NULL ? '' : "{$added}\r\n"), base64_decode(config_get_path('installedpackages/pfblockerngfeedsdnsbl/config/0/text')));
		$this->assertStringContainsString($added === NULL ? 'already exists' : 'Added domain', $message);
		$this->assertSame($wildcard && $added === $domain, str_contains($message, 'Public Suffix List'), 'the user is told that the choice was not possible');
	}

	/** @param array<string, string> $post */
	#[DataProvider('alertsSettingChanges')]
	public function testAStoredAlertsChangeIsOneWriteAndWaitsForTheNextUpdate(string $start, array $post, array $vars): void
	{
		$before = $this->alertsConfig(NULL);

		$message = $this->alertsMessage($start, $post, $vars);

		$this->assertStringEndsWith(' ' . pfb_text('reports.message.next_update'), $message);
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		$this->assertNotSame($before, $this->disk);
		$this->assertSame($this->disk, $GLOBALS['config']);
		$this->assertFileExists("{$this->dir}/pending");
	}

	#[DataProvider('refusedWrites')]
	public function testRefusedAlertsSettingsAreReported(mixed $answer): void
	{
		$this->alertsConfig($answer);

		$message = $this->alertsMessage("PfbConfig::writeSection('installedpackages/pfblockerngglobal', \$pfb['aglobal']);", [], ['pageview' => 'unified', 'pfb' => ['aglobal' => ['pfbpageload' => 'unified']]]);

		$this->assertSame(pfb_text('reports.error.not_saved'), trim($message));
	}

	/** @return array<string, mixed> the configuration, stored: a Custom Source on Permit, an exclusion list and two DNSBL groups with a Custom Source each */
	private function alertsConfig(mixed $answer): array
	{
		$GLOBALS['config'] = ['installedpackages' => [
			'pfblockerngdnsblsettings' => ['config' => [['tld_wildcard_exclusion' => base64_encode("excluded.example\r\n")]]],
			'pfblockerngfeedsdnsbl' => ['config' => [['id' => 'a', 'name' => 'A', 'text' => base64_encode("both.example.com\r\nblocked.example.com\r\n")],
				['id' => 'b', 'name' => 'B', 'text' => base64_encode("blocked.example.com\r\n")],
				['id' => 'w', 'name' => 'User_DNSBL_Whitelist', 'text' => base64_encode("white.example.com\r\nboth.example.com\r\n")]]],
			'pfblockernggroupsdnsbl' => ['config' => [['aliasname' => 'Mine', 'action' => 'unbound', 'item' => [['kind' => 'feed', 'state' => 'Enabled', 'feed' => 'a']]],
				['aliasname' => 'Other', 'action' => 'unbound', 'item' => [['kind' => 'feed', 'state' => 'Enabled', 'feed' => 'b']]],
				['aliasname' => 'User_DNSBL_Whitelist', 'action' => 'unbound', 'item' => [['kind' => 'feed', 'state' => 'Enabled', 'feed' => 'w', 'action' => 'Permit']]]]],
			'pfblockerngglobal' => ['pfbpageload' => 'default'],
		]];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$this->configXmlOnDisk($answer);
		return $GLOBALS['config'];
	}

	/** The message the Alerts page redirects with after it ran from its line $start to the end of that block. */
	private function alertsMessage(string $start, array $post, array $vars = []): string
	{
		$_POST = $post + ['alert_view' => ''];
		$list = static fn (string ...$names): array => array_combine($names, array_map(static fn (string $name): string => "{$name}\r\n", $names));
		$this->pfbMarkers();
		$scope = $this->pageCode(pfb_test_page_block_from(self::WWW . '/pfblockerng_alerts.php', $start), $vars + ['policy' => '', 'row_policy' => '', 'alert_view' => 'alert', 'clists' => [
			'dnsblwhitelist' => ['data' => pfb_whitelisted()],
			'tld_wildcard_exclusion' => ['data' => $list('excluded.example')],
			'dnsbl' => pfb_own_lists('dnsbl', 'Deny'),
		], 'pfb' => $GLOBALS['pfb']]);
		parse_str((string) parse_url($scope['redirect'], PHP_URL_QUERY), $query);
		return (string) ($query['savemsg'] ?? '');
	}

	#[DataProvider('refusedWrites')]
	public function testARefusedSoftwareSaveIsAnErrorOnThePage(mixed $answer): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['pkg_mgr_installed.php' => TRUE];
		config_set_path('installedpackages/pfblockerng/config/0/pfb_software_check', '');
		$this->configXmlOnDisk($answer);
		$before = $GLOBALS['config'];
		$_POST = ['save' => 'Save', 'pfb_software_check' => 'on'];

		$scope = $this->pageCode(pfb_test_page_region(self::WWW . '/pfblockerng_software.php', "if (\$_POST && isset(\$_POST['save'])) {", '// "Check Now"'), ['input_errors' => []]);

		$this->assertSame(NULL, $scope['redirect'] ?? NULL, 'the page comes back');
		$this->assertTrue($scope['pfb_sw_check'], 'as it was posted: Save again stores that');
		$this->assertStringContainsString('the configuration could not be written', implode("\n", $scope['input_errors']));
		$this->assertSame($before, $GLOBALS['config']);
	}

	/**
	 * issue #5294: each settings page that redirected and marked its change pending whatever write_config() answered.
	 *
	 * @return array<string, array{string, string, array<string, mixed>, array<string, mixed>, array<string, mixed>}> the page, the line its
	 *     code runs from, the variables before that line, what is posted, the form fields that must come back
	 */
	public static function settingsPages(): array
	{
		$pkg = 'src/usr/local/pkg/pfblockerng';
		$countries = ['ZA' => 'South Africa', 'EG' => 'Egypt'];
		$geoip_vars = ['conf_type' => 'pfblockerngafrica', 'continent_display' => 'Africa', 'continent_en' => 'Africa', 'options_countries4' => $countries,
			'options_countries6' => $countries, 'options_action' => ['Disabled' => '', 'Deny_Both' => ''], 'options_aliaslog' => ['enabled' => '', 'disabled' => '']]
			+ array_fill_keys(['options_autoproto_in', 'options_autoproto_out'], ['any' => '', 'tcp' => ''])
			+ array_fill_keys(['options_agateway_in', 'options_agateway_out'], ['default' => '']);
		$reputation_vars = ['options_ccexclude' => $countries, 'options_ccwhite' => ['ignore' => '', 'match' => ''], 'options_ccblack' => ['block' => '', 'match' => '']]
			+ array_fill_keys(['options_p24_max_var', 'options_p24_pmax_var', 'options_p24_dmax_var'], ['5' => '', '25' => ''])
			+ ['pconfig' => array_fill_keys(['enable_rep', 'p24_max_var', 'enable_pdup', 'p24_pmax_var', 'enable_dedup', 'p24_dmax_var', 'ccwhite', 'ccblack', 'et_header'], 'stored')
				+ array_fill_keys(['ccexclude', 'etblock', 'etmatch'], ['stored'])];	// the page reads the stored settings before the line it runs from
		$reputation = ['enable_rep' => 'on', 'p24_max_var' => '25', 'ccwhite' => 'match', 'et_header' => 'MyET', 'etblock' => ['ET_Cnc', 'ET_Bot']];
		$ip = ['ip_placeholder' => '127.1.9.9', 'maxmind_locale' => 'fr', 'inbound_interface' => ['wan'],
			'autorule_suffix' => 'ar', 'enable_dup' => 'on', 'pfb_agg_types' => ['Deny'], 'pfb_alias_delta_batch' => '99', 'spoa_aliases' => 'pfB_One', 'maxmind_key' => 'typedkey'];
		$continent = ['countries4' => ['ZA', 'EG'], 'action' => 'Deny_Both', 'aliaslog' => 'disabled', 'autoproto_in' => 'tcp'];
		return [
			'SafeSearch' => [self::WWW . '/pfblockerng_safesearch.php', '$pconfig = array();', [],
				['safesearch_enable' => 'Enable', 'safesearch_youtube' => 'Strict'], ['safesearch_enable' => 'Enable', 'safesearch_youtube' => 'Strict']],
			'IP' => [self::WWW . '/pfblockerng_ip.php', '$pconfig = array();', [], $ip, $ip + ['outbound_interface' => []]],
			'GeoIP continent' => ["{$pkg}/pfblockerng_geoip_page.inc", '$pconfig = $input_errors = array();', $geoip_vars, $continent, $continent],
			'Reputation' => ["{$pkg}/pfblockerng_reputation_page.inc", '$options_et_categories', $reputation_vars, $reputation, $reputation],
			'Update Hooks' => [self::WWW . '/pfblockerng_hooks.php', "\$options_when = [", [],
				['hook_enabled-3' => 'on', 'hook_when-3' => 'post', 'hook_timeout-3' => '45', 'hook_description-3' => 'posted'], []],
		];
	}

	/** @return array<string, array<int, mixed>> each page with each answer of a refused write */
	public static function refusedSettingsPages(): array
	{
		$cases = [];
		foreach (self::settingsPages() as $page => $case) {
			foreach (self::refusedWrites() as $name => [$answer]) {
				$cases["{$page}: {$name}"] = [...$case, $answer];
			}
		}
		return $cases;
	}

	/**
	 * @param array<string, mixed> $vars
	 * @param array<string, mixed> $post
	 * @param array<string, mixed> $form
	 */
	#[DataProvider('refusedSettingsPages')]
	public function testARefusedSettingsSaveSaysSoKeepsTheFormAndMarksNothing(string $page, string $start, array $vars, array $post, array $form, mixed $answer): void
	{
		$this->configXmlOnDisk($answer);
		$before = $GLOBALS['config'];

		$scope = $this->settingsSave($page, $start, $vars, $post);

		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'] ?? [], 'before-state: the page did try to write');
		$this->assertNull($scope['redirect'] ?? NULL, 'the page comes back');
		$this->assertCount(1, $scope['input_errors']);
		$this->assertStringContainsString('the configuration could not be written, so these settings were not saved', $scope['input_errors'][0]);
		$this->assertSame($form, array_intersect_key($scope['pconfig'] ?? [], $form), 'the form is as it was posted: Save again stores that');
		$this->assertSame($before, $GLOBALS['config']);
		$this->assertFileDoesNotExist("{$this->dir}/pending", 'nothing waits for the next Update');
		$this->assertFileDoesNotExist("{$this->dir}/core_settings_failed", 'Core was not told: no Core listens here, so a call would leave this record');
	}

	/**
	 * @param array<string, mixed> $vars
	 * @param array<string, mixed> $post
	 * @param array<string, mixed> $form
	 */
	#[DataProvider('settingsPages')]
	public function testAStoredSettingsSaveRedirectsAndWaitsForTheNextUpdate(string $page, string $start, array $vars, array $post, array $form): void
	{
		$this->configXmlOnDisk();
		$before = $GLOBALS['config'];

		$scope = $this->settingsSave($page, $start, $vars, $post);

		$this->assertSame([], $scope['input_errors'] ?? []);
		$this->assertStringStartsWith('Location: /pfblockerng/', $scope['redirect'] ?? '');
		$this->assertNotSame($before, $this->disk);
		$this->assertFileExists("{$this->dir}/pending");
		$this->assertFileExists("{$this->dir}/core_settings_failed", 'Core was told');
	}

	/** The Hooks form renders its rows from $pfb['gconfig'], not from $pconfig: a refused save puts the posted rows there. */
	public function testARefusedHooksSaveRendersTheRowsAsTheyWerePosted(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/hooks/row', [['script' => '', 'when' => 'pre', 'enabled' => '', 'description' => 'stored', 'timeout' => '']]);
		$this->configXmlOnDisk(FALSE);
		[$page, $start, $vars, $post] = self::settingsPages()['Update Hooks'];

		$scope = $this->settingsSave($page, $start, $vars, $post);

		$rows = pfb_test_page_eval(pfb_test_page_region($page, '$rowdata = ', '$numrows'), ['pfb' => $scope['pfb']])['rowdata'];
		$this->assertSame([['script' => '', 'when' => 'post', 'enabled' => 'on', 'description' => 'posted', 'timeout' => '45']], $rows);
	}

	/** Issue #6422: a save that the page refuses over one row shows every row as it was posted, so no edit of the page is lost. */
	public function testAHooksSaveRefusedOverOneRowRendersAllRowsAsTheyWerePosted(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/hooks/row', [['script' => '', 'when' => 'pre', 'enabled' => '', 'description' => 'stored', 'timeout' => '']]);
		$this->configXmlOnDisk();
		[$page, $start, $vars] = self::settingsPages()['Update Hooks'];

		$scope = $this->settingsSave($page, $start, $vars, ['hook_enabled-0' => 'on', 'hook_when-0' => 'post', 'hook_timeout-0' => '45', 'hook_description-0' => 'changed',
			'hook_when-1' => 'pre', 'hook_timeout-1' => 'soon', 'hook_description-1' => 'added']);

		$this->assertSame(['The hook timeout must be a positive number of seconds.'], $scope['input_errors']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'nothing is stored');
		$rows = pfb_test_page_eval(pfb_test_page_region($page, '$rowdata = ', '$numrows'), ['pfb' => $scope['pfb']])['rowdata'];
		$this->assertSame([['script' => '', 'when' => 'post', 'enabled' => 'on', 'description' => 'changed', 'timeout' => '45'],
			['script' => '', 'when' => 'pre', 'enabled' => '', 'description' => 'added', 'timeout' => 'soon']], $rows);
	}

	/** Issue #6422: a crafted field that is no text is refused without a PHP warning, whatever the order of the fields, and drawn empty. */
	public function testAHooksSaveWithFieldsThatAreNoTextIsRefusedQuietly(): void
	{
		$this->configXmlOnDisk();
		[$page, $start, $vars] = self::settingsPages()['Update Hooks'];

		$scope = $this->settingsSave($page, $start, $vars, ['hook_script-0' => 'x', 'hook_when-0' => ['a'], 'hook_description-0' => ['d'], 'hook_timeout-0' => '45',
			'hook_credentials-0' => [['nested'], 'b'], 'hook_credentials-1' => ['b'], 'hook_script-1' => ['x'], 'hook_when-1' => 'pre']);

		$this->assertSame([], $this->warnings);
		$this->assertContains('Invalid hook field value.', $scope['input_errors']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'nothing is stored');
		$rows = pfb_test_page_eval(pfb_test_page_region($page, '$rowdata = ', '$numrows'), ['pfb' => $scope['pfb']])['rowdata'];
		$this->assertSame([['script' => 'x', 'when' => '', 'enabled' => '', 'description' => '', 'timeout' => '45', 'credential_sets' => 'b'],
			['script' => '', 'when' => 'pre', 'enabled' => '', 'description' => '', 'timeout' => '', 'credential_sets' => 'b']], $rows);
	}

	/** pfSense's Form_Input escapes a value itself: one the page escaped first comes back changed, and the next save stores that. */
	public function testTheHooksFormGivesFormInputTheTextAsItIs(): void
	{
		foreach (['timeout', 'description'] as $field) {
			$row = [$field => 'R&D "a"'];
			$found = preg_match("~new Form_Input\\(\\s*'hook_{$field}-'[^,]+,\\s*NULL,\\s*'\\w+',\\s*(.+),\\n~", pfb_test_page_source(self::WWW . '/pfblockerng_hooks.php'), $value);
			$this->assertSame(1, $found, "the {$field} field");
			$this->assertSame($row[$field], pfb_test_page_eval("\$value = {$value[1]};", ['row' => $row])['value'], $field);
		}
	}

	/** The Reputation page prints its errors on every load: they are defined on one that saves nothing too. */
	public function testTheReputationPageDefinesItsErrorsOnAPlainLoad(): void
	{
		$_POST = [];
		$region = pfb_test_page_region('src/usr/local/pkg/pfblockerng/pfblockerng_reputation_page.inc', '$options_et_categories', '$pgtitle = array(');

		$this->assertSame([], pfb_test_page_eval($region, [])['input_errors'] ?? NULL);
	}

	/** A browser leaves out a list with nothing selected; PHP 8.5 deprecates looking up the missing value (NULL) as an array key. */
	public function testAReputationSaveWithNothingSelectedStoresEmptyListsQuietly(): void
	{
		$this->configXmlOnDisk();
		[$page, $start, $vars, $post] = self::settingsPages()['Reputation'];

		$this->settingsSave($page, $start, $vars, array_diff_key($post, ['etblock' => 0]));

		$lists = ['ccexclude' => '', 'etblock' => '', 'etmatch' => ''];
		$this->assertSame($lists, array_intersect_key(config_get_path('installedpackages/pfblockerngreputation/config/0'), $lists));
		$this->assertSame([], preg_grep('/"(ccexclude|etblock|etmatch)"/', $this->warnings));
	}

	/** Issue #6449: a pasted name can end in a space. The space is removed before the check, and the name is stored without it. */
	public function testAReputationNamePastedWithASpaceIsStoredWithoutIt(): void
	{
		$this->configXmlOnDisk();
		[$page, $start, $vars, $post] = self::settingsPages()['Reputation'];

		$scope = $this->settingsSave($page, $start, $vars, ['et_header' => " MyET\t"] + $post);

		$this->assertSame([], $scope['input_errors'] ?? []);
		$this->assertSame('MyET', config_get_path('installedpackages/pfblockerngreputation/config/0/et_header'));
		$this->assertStringContainsString('only letters, digits and underscores', implode('', $this->settingsSave($page, $start, $vars, ['et_header' => 'My ET'] + $post)['input_errors']));

		$this->assertSame([], $this->settingsSave($page, $start, $vars, ['et_header' => ['MyET']] + $post)['input_errors'] ?? [], 'a name that is no text is no name');
		$this->assertSame('', config_get_path('installedpackages/pfblockerngreputation/config/0/et_header'));
	}

	/** @return array<string, array{string, array<string, mixed>}> the page, and fields of its form that the browser did not send, with what the form shows for them */
	public static function fieldsABrowserLeavesOut(): array
	{
		return [
			'GeoIP continent' => ['GeoIP continent', ['countries6' => [], 'autoports_in' => '', 'autonot_out' => '']],
			'Reputation' => ['Reputation', ['enable_pdup' => '', 'enable_dedup' => '']],
		];
	}

	/**
	 * Issue #6449: a browser sends nothing for a box that is not ticked and for a list with nothing selected. The form of a refused save
	 * still has a value for each of them: the empty one, not the stored one.
	 *
	 * @param array<string, mixed> $left_out
	 */
	#[DataProvider('fieldsABrowserLeavesOut')]
	public function testTheFormOfARefusedSaveHasEveryFieldOfThePage(string $name, array $left_out): void
	{
		$this->configXmlOnDisk(FALSE);
		[$page, $start, $vars, $post] = self::settingsPages()[$name];

		$scope = $this->settingsSave($page, $start, $vars, $post);

		$this->assertCount(1, $scope['input_errors'], 'before-state: the save was refused');
		$this->assertSame($left_out, array_intersect_key($scope['pconfig'], $left_out));
		$this->assertSame([], preg_grep('/Undefined array key "(autoports|autoaddr|autonot|enable_|countries)/', $this->warnings), 'a box that is not ticked and an empty list are read without a warning');
	}

	/** The form posts to its own address, which carries the last good save's message. */
	public function testARefusedSafeSearchSaveDoesNotRepeatTheLastSavesMessage(): void
	{
		$this->pfbMarkers();
		$region = pfb_test_page_region(self::WWW . '/pfblockerng_safesearch.php', 'pfb_print_pending_changes_box();', '// Create Form');
		$_REQUEST['savemsg'] = 'Changes saved.';
		try {
			foreach ([[[], 'Changes saved.'], [['refused'], '']] as [$errors, $message]) {
				$GLOBALS['pfb_test_info_boxes'] = [];
				pfb_test_page_eval($region, ['input_errors' => $errors]);
				$this->assertSame($message, implode('', array_column($GLOBALS['pfb_test_info_boxes'], 0)));
			}
		} finally {
			unset($_REQUEST['savemsg']);
		}
	}

	/**
	 * Run a settings page from its line $start to its title.
	 *
	 * @param array<string, mixed> $vars
	 * @param array<string, mixed> $post
	 * @return array<string, mixed> the page's variables afterwards
	 */
	private function settingsSave(string $page, string $start, array $vars, array $post): array
	{
		$_POST = $post + ['save' => 'Save'];
		$this->pfbMarkers();
		$pfb = $GLOBALS['pfb'];
		$pfb['gconfig'] = config_get_path('installedpackages/pfblockerng/config/0', []);
		$this->warnings = [];
		set_error_handler(function (int $level, string $message): bool {	// the pages read fields a browser leaves out
			$this->warnings[] = $message;
			return TRUE;
		}, E_WARNING);
		try {
			return $this->pageCode(pfb_test_page_region($page, $start, '$pgtitle = array('), $vars + ['pfb' => $pfb]);
		} finally {
			restore_error_handler();
		}
	}

	#[DataProvider('refusedWrites')]
	public function testARefusedWidgetSaveTellsCoreNothing(mixed $answer): void
	{
		config_set_path('installedpackages/pfblockerngglobal', ['widget-clearip' => 'never']);
		$this->configXmlOnDisk($answer);
		$before = $GLOBALS['config'];
		$_POST = ['pfb_submit' => 'save', 'pfb_clearip' => 'daily'];
		$this->pfbMarkers();

		$scope = $this->pageCode(pfb_test_page_block_from(self::WIDGET, "\$pfb['wglobal']['widget-popup']			="), ['pfb' => $GLOBALS['pfb']]);

		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'before-state: the widget did try to write');
		$this->assertSame($before, $GLOBALS['config']);
		$this->assertFileDoesNotExist("{$this->dir}/core_settings_failed", 'Core was not told: no Core listens here, so a call would leave this record');
		$this->assertSame('Location: /index.php?pfb_widget_not_saved=1', $scope['redirect'], 'the dashboard says so (issue #5294); pfSense denies "/?" to a user who may open index.php');
	}

	public function testAStoredWidgetSaveGoesBackToTheDashboardAndReportsNoError(): void
	{
		$this->configXmlOnDisk();
		$_POST = ['pfb_submit' => 'save', 'pfb_clearip' => 'daily'];
		$this->pfbMarkers();

		$scope = $this->pageCode(pfb_test_page_block_from(self::WIDGET, "\$pfb['wglobal']['widget-popup']			="), ['pfb' => $GLOBALS['pfb']]);

		$this->assertSame('daily', $this->onDisk('installedpackages/pfblockerngglobal/widget-clearip'));
		$this->assertSame('Location: /', $scope['redirect']);
	}

	/** issue #5294: the widget saves from the dashboard and goes back to it, so the dashboard's widget says what became of the save. */
	public function testTheWidgetSaysThatItsSaveWasRefused(): void
	{
		$region = pfb_test_page_region(self::WIDGET, "if (isset(\$_GET['pfb_widget_not_saved']))", '?>');
		$saved = $_GET;
		try {
			foreach ([[], ['pfb_widget_not_saved' => '1']] as $get) {
				$_GET = $get;
				$GLOBALS['pfb_test_info_boxes'] = [];
				pfb_test_page_eval($region, []);
				$boxes[] = $GLOBALS['pfb_test_info_boxes'];
			}
		} finally {
			$_GET = $saved;
		}
		$this->assertSame([], $boxes[0]);
		$this->assertCount(1, $boxes[1]);
		$this->assertStringContainsString('the configuration could not be written, so these settings were not saved', $boxes[1][0][0]);
	}

	/** No Core listens in the sandbox: a page that tells it leaves the record of the failed call, and one that marks its change the marker. */
	private function pfbMarkers(): void
	{
		$GLOBALS['pfb'] = array_replace($GLOBALS['pfb'], ['pending_marker' => "{$this->dir}/pending", 'core_socket' => "{$this->dir}/api.sock",
			'core_settings_failed' => "{$this->dir}/core_settings_failed", 'log' => "{$this->dir}/pfb.log", 'errlog' => "{$this->dir}/pfb.err", 'runlog' => '', 'dbdir' => $this->dir]);
	}

	/** Run a page's code; where it would redirect and exit, the scope comes back with the address as `redirect`. */
	private function pageCode(string $code, array $vars): array
	{
		$code = preg_replace(['~header\((.+)\);~', '~\bexit(?:\(0\))?;~'], ['$redirect = $1;', '$exited = TRUE; return get_defined_vars();'], $code, -1, $count);
		$this->assertGreaterThan(0, $count, 'the page redirects');
		$scope = pfb_test_page_eval('$pfb_page = (static function (array $pfb_vars): array { extract($pfb_vars); ' . $code
			. "\nreturn get_defined_vars(); })(\$pfb_vars);", ['pfb_vars' => $vars]);
		$this->assertSame(isset($scope['pfb_page']['redirect']), isset($scope['pfb_page']['exited']), 'a redirect ends the request');
		return $scope['pfb_page'];
	}

	/** @return array<string, string> file name => path, every PHP source of the web pages */
	private function webSources(): array
	{
		$sources = [];
		foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__, 2) . '/src/usr/local/www', FilesystemIterator::SKIP_DOTS)) as $file) {
			if (in_array($file->getExtension(), ['php', 'inc'], TRUE)) {
				$sources[$file->getFilename()] = $file->getPathname();
			}
		}
		$this->assertGreaterThan(10, count($sources));
		return $sources;
	}
}
