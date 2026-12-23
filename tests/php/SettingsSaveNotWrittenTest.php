<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * General, the group editor and list, DNSBL Category, Feeds and Hooks: a save whose configuration write fails says so,
 * shows what was typed and changes nothing else. PageSaveNotWrittenTest covers IP, SafeSearch, Sync and the widget.
 *
 * The pages cannot be required off-appliance, so each page's own code around its write is extracted from the shipped
 * source and evaluated (PageStatementLoader.php).
 */
#[CoversNothing]
final class SettingsSaveNotWrittenTest extends TestCase
{
	private const WWW = 'src/usr/local/www/pfblockerng/pfblockerng_';
	private const NOT_SAVED = 'the configuration could not be written, so these settings were not saved. Save again in a moment.';
	private const GROUP = ['aliasname' => 'Ads', 'description' => 'stored', 'action' => 'unbound', 'custom' => '',
		'autoproto_in' => '', 'autoproto_out' => '', 'agateway_in' => '', 'agateway_out' => ''];

	private string $dir = '';
	private mixed $savedConfig = NULL;
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$this->dir = sys_get_temp_dir() . '/pfb_not_saved_' . getmypid() . '_' . bin2hex(random_bytes(6));
		mkdir("{$this->dir}/dnsbl", 0700, TRUE);
		$GLOBALS['pfb'] = ['pending_marker' => "{$this->dir}/pending", 'dbdir' => $this->dir, 'dnsdir' => "{$this->dir}/dnsbl", 
			'reuse_dnsbl' => '', 'errlog' => "{$this->dir}/error.log", 'log' => "{$this->dir}/pfb.log", 'schedule_state_dir' => $this->dir] + $this->savedPfb;
		$GLOBALS['config'] = [];
		config_set_path('installedpackages/pfblockerngdnsbl/config', [self::GROUP]);
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0', ['global_log_mode' => 'Enabled']);
		config_set_path('installedpackages/pfblockerngblacklist', ['blacklist_enable' => 'Disable', 'blacklist_lang' => 'EN']);
		config_set_path('installedpackages/pfblockerng/config/0', ['enable_cb' => 'on', 'pfb_metrics_client_ip' => '']);
		$GLOBALS['pfb_test_write_config_calls'] = [];
	}

	protected function tearDown(): void
	{
		$_POST = [];
		unset($GLOBALS['pfb_test_write_config_result'], $GLOBALS['pfb_test_config_read_hook'], $GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_config_read_calls']);
		$GLOBALS['config'] = $this->savedConfig;
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/** @return array<string, array{mixed}> what write_config() answers when config.xml does not take the write */
	public static function failedWrites(): array
	{
		return ['write_config() answers FALSE' => [FALSE], 'write_config() answers -1' => [-1]];
	}

	/**
	 * Run a page's own code for $post, with config.xml read again after a write it did not take, as pfSense does.
	 *
	 * @param array<string, mixed> $post
	 * @param array<string, mixed> $vars
	 * @return array<string, mixed> the page's variables afterwards; 'sent' = its redirects, 'printed' = its output
	 */
	private function evaluate(string $code, array $post, array $vars, mixed $answer): array
	{
		global $pfb;
		$stored = $GLOBALS['config'];
		$GLOBALS['pfb_test_config_read_hook'] = static function () use ($stored): void {
			$GLOBALS['config'] = $stored;
		};
		$GLOBALS['pfb_test_write_config_result'] = $answer;
		$_POST = $post;
		$code = (string) preg_replace('/\bheader\((.*)\);$/m', '$sent[] = $1;', $code);
		ob_start();
		try {
			// The page's exit ends the evaluated code, with its variables kept.
			$scope = pfb_test_page_eval('$sent = []; try {' . str_replace('exit;', "throw new LogicException('exit');", $code)
				. "} catch (LogicException \$ended) { if (\$ended->getMessage() !== 'exit') { throw \$ended; } }", $vars + ['pfb' => $pfb, 'input_errors' => []]);
		} finally {
			$printed = (string) ob_get_clean();
		}
		return $scope + ['printed' => $printed];
	}

	private function region(string $page, string $start, string $end): string
	{
		return pfb_test_page_region(self::WWW . "{$page}.php", $start, $end);
	}

	private function assertNothingPending(): void
	{
		$this->assertFileDoesNotExist("{$this->dir}/pending", 'nothing is marked as a pending change');
	}

	// ----- General -----

	/** @return array<string, mixed> */
	private function saveGeneral(mixed $answer): array
	{
		$GLOBALS['pfb']['gconfig'] = ['skipfeed' => '4'] + PfbConfig::readSection('installedpackages/pfblockerng/config/0');
		return $this->evaluate($this->region('general', '$pfb_section_refused = FALSE;', '$runtime_model = ') . '$reached = TRUE; }',
			['save' => 'Save', 'pfb_metrics_client_ip' => '', 'skipfeed' => '4'],
			['pconfig' => ['enable_cb' => PfbToggle::On, 'pfb_metrics_client_ip' => '', 'skipfeed' => '0', 'pfb_feed_internal_allowlist' => 'kept']], $answer);
	}

	#[DataProvider('failedWrites')]
	public function testAGeneralSaveThatIsNotWrittenSaysSoAndShowsWhatWasTyped(mixed $answer): void
	{
		$scope = $this->saveGeneral($answer);

		$this->assertSame(['General: ' . self::NOT_SAVED], $scope['input_errors']);
		$this->assertArrayNotHasKey('reached', $scope, 'nothing that follows a save runs');
		$this->assertSame(['enable_cb' => '', 'pfb_metrics_client_ip' => '', 'skipfeed' => '4', 'pfb_feed_internal_allowlist' => 'kept'], $scope['pconfig'],
			'the form shows what was typed; the allowlist field that is not posted while greyed out keeps its text');
	}

	public function testAGeneralSaveThatIsWrittenGoesOn(): void
	{
		$scope = $this->saveGeneral(TRUE);

		$this->assertSame([], $scope['input_errors']);
		$this->assertTrue($scope['reached']);
	}

	/**
	 * The whole General save, from the raw request: the browser does not send a greyed-out field.
	 *
	 * @param array<string, string> $sent
	 * @return array<string, mixed> what the form shows after a write that failed
	 */
	private function wholeGeneralSave(array $sent): array
	{
		$suffixes = ['log', 'errlog', 'extraslog', 'ip_blocklog', 'ip_permitlog', 'ip_matchlog', 'ip_parse_err', 'dnslog', 'dnsbl_parse_err', 'dnsreplylog', 'unilog'];
		$post = ['save' => 'Save', 'enable_cb' => 'on', 'log_syslog' => '', 'skipfeed' => '4', 'pfb_schedule_weekday' => '7', 'pfb_schedule_hour' => '0', 'pfb_schedule_minute' => '0'] + $sent;
		foreach ($suffixes as $suffix) {
			$post += ["log_max_{$suffix}" => '20000', "log_max_days_{$suffix}" => '0'];
		}
		$GLOBALS['pfb']['gconfig'] = PfbConfig::readSection('installedpackages/pfblockerng/config/0');
		$scope = $this->evaluate($this->region('general', '// Validate input fields and save', '$runtime_model = ') . '} } } }', $post, [
			'options_log_types' => ['20000' => ''], 'options_skipfeed' => ['0' => '', '4' => ''], 'log_suffixes' => $suffixes,
			'metrics_export_pkg' => FALSE, 'metrics_export_stored_on' => FALSE,
			'pconfig' => ['skipfeed' => '0', 'pfb_feed_internal_filter' => 'on', 'pfb_feed_internal_allowlist' => '10.0.0.0/8',
				'pfb_quiet_hours_enabled' => '', 'pfb_quiet_hours_start' => '00:00', 'pfb_quiet_hours_end' => '06:00'],
		], FALSE);
		$this->assertSame(['General: ' . self::NOT_SAVED], $scope['input_errors']);
		return $scope['pconfig'];
	}

	public function testAFailedGeneralSaveKeepsTheTextOfGreyedOutFields(): void
	{
		$shown = $this->wholeGeneralSave([]);

		$this->assertSame('4', $shown['skipfeed'], 'what was typed');
		$this->assertSame('', $shown['pfb_feed_internal_filter'], 'the box that was unticked');
		$this->assertSame('10.0.0.0/8', $shown['pfb_feed_internal_allowlist'], 'a later save must not store an empty list');
		$this->assertSame(['00:00', '06:00'], [$shown['pfb_quiet_hours_start'], $shown['pfb_quiet_hours_end']]);
	}

	public function testAFailedGeneralSaveShowsTheTypedTextOfFieldsThatAreNotGreyedOut(): void
	{
		$shown = $this->wholeGeneralSave(['pfb_feed_internal_filter' => 'on', 'pfb_feed_internal_allowlist' => '192.168.0.0/16',
			'pfb_quiet_hours_enabled' => 'on', 'pfb_quiet_hours_start' => '01:00', 'pfb_quiet_hours_end' => '02:00']);

		$this->assertSame('192.168.0.0/16', $shown['pfb_feed_internal_allowlist']);
		$this->assertSame(['on', '01:00', '02:00'], [$shown['pfb_quiet_hours_enabled'], $shown['pfb_quiet_hours_start'], $shown['pfb_quiet_hours_end']]);

		$this->assertSame('', $this->wholeGeneralSave(['pfb_feed_internal_filter' => 'on', 'pfb_feed_internal_allowlist' => ''])['pfb_feed_internal_allowlist'],
			'a list that was emptied is shown empty');
	}

	// ----- group editor -----

	/** @return array<string, mixed> */
	private function saveGroup(mixed $answer): array
	{
		pfb_sync_status_open('dnsbl', 'DNSBL_Ads', 'download', 'failed', $this->dir);
		$code = $this->region('category_edit', "if (!\$input_errors) {\n\t\t// issue #3288: a VALIDATED per-row Save", "\n}\nelse {\n\n\tif (\$action == 'addgroup'");
		return $this->evaluate('$pfbarr = []; global $pfbarr;' . $code, [
			'save' => 'Save', 'aliasname' => 'Renamed', 'description' => 'typed', 'action' => 'unbound', 'cron' => 'Never', 'custom' => 'typed.example',
			'schedule_override' => '', 'schedule_weekday' => '7', 'schedule_hour' => '0', 'schedule_minute' => '0', 'sort' => 'sort', 'srcint' => '',
			'script_pre' => '', 'script_post' => '', 'logging' => 'default', 'order' => 'default', 'filter_top1m' => '',
			'format-0' => 'auto', 'state-0' => 'Enabled', 'url-0' => 'https://192.0.2.1/feed', 'header-0' => 'typed_feed', 'action-0' => 'Deny',
		], ['gtype' => 'dnsbl', 'conf_type' => 'pfblockerngdnsbl', 'rowid' => 0, 'type' => 'DNSBL', 'suffix' => '', 'action' => '', 'rowdata' => [], 'pconfig' => [],
			'pfb_logging_default' => 'default'], $answer);
	}

	#[DataProvider('failedWrites')]
	public function testAGroupSaveThatIsNotWrittenSaysSoAndLeavesNoFlag(mixed $answer): void
	{
		$scope = $this->saveGroup($answer);

		$this->assertSame(['Group: ' . self::NOT_SAVED], $scope['input_errors']);
		$this->assertSame([], $scope['sent'], 'no "Saved" message is sent');
		$this->assertSame('typed', $scope['pconfig']['description'], 'the form shows what was typed');
		$this->assertSame('typed.example', $scope['pconfig']['custom']);
		$this->assertSame('typed_feed', $scope['rowdata'][0]['row'][0]['header'], 'the source rows too');
		$this->assertSame([], glob("{$this->dir}/dnsbl/*"), 'no update flag for a Custom List that was not saved');
		$this->assertCount(1, pfb_sync_status_list_open($this->dir), 'the failure of the group that keeps its name stays listed');
		$this->assertNothingPending();
	}

	public function testAGroupSaveThatIsWrittenStillFlagsTheCustomList(): void
	{
		$scope = $this->saveGroup(TRUE);

		$this->assertSame([], $scope['input_errors']);
		$this->assertStringContainsString('Saved', $scope['sent'][0]);
		$this->assertSame(["{$this->dir}/dnsbl/Renamed_custom.update"], glob("{$this->dir}/dnsbl/*"));
		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'a rename closes the failure of the old name');
		$this->assertFileExists("{$this->dir}/pending");
	}

	// ----- group list -----

	/** @param array<string, mixed> $vars @return array<string, mixed> */
	private function groupList(string $action, array $vars, mixed $answer): array
	{
		pfb_sync_status_open('dnsbl', 'DNSBL_Ads', 'download', 'failed', $this->dir);
		return $this->evaluate($this->region('category', "if (!empty(\$action) && isset(\$gtype) && isset(\$rowid)) {", "\$pgtype = 'IP';"), ['save' => 'x'], $vars + [
			'action' => $action, 'gtype' => 'dnsbl', 'rowid' => 0, 'type' => 'DNSBL Groups', 'rowdata' => [self::GROUP], 'rowdata_path' => 'installedpackages/pfblockerngdnsbl/config',
		], $answer);
	}

	#[DataProvider('failedWrites')]
	public function testAGroupDeleteThatIsNotWrittenSaysSo(mixed $answer): void
	{
		$scope = $this->groupList('del', [], $answer);

		$this->assertCount(1, $scope['sent']);
		parse_str((string) parse_url($scope['sent'][0], PHP_URL_QUERY), $query);
		$this->assertSame('Could not delete [ Type: DNSBL Groups, Name: Ads ]: the configuration could not be written, so nothing was changed.', $query['savemsg'] ?? NULL);
		$this->assertSame('Ads', config_get_path('installedpackages/pfblockerngdnsbl/config/0/aliasname'), 'the group is still there');
		$this->assertCount(1, pfb_sync_status_list_open($this->dir), 'and so is its listed failure');
		$this->assertNothingPending();
	}

	public function testAGroupDeleteThatIsWrittenStillSaysRemoved(): void
	{
		$scope = $this->groupList('del', [], TRUE);

		$this->assertStringContainsString('Removed', $scope['sent'][0]);
		$this->assertNull(config_get_path('installedpackages/pfblockerngdnsbl/config/0/aliasname'));
		$this->assertSame([], pfb_sync_status_list_open($this->dir));
		$this->assertFileExists("{$this->dir}/pending");
	}

	#[DataProvider('failedWrites')]
	public function testAGroupListSaveThatIsNotWrittenAnswersWithTheError(mixed $answer): void
	{
		$scope = $this->groupList('update', ['post_data' => ['cron-0' => 'Weekly'], 'post_ids' => []], $answer);

		$this->assertSame(['Group list: ' . self::NOT_SAVED], json_decode($scope['printed'], TRUE), 'the page shows the answer of this request');
		$this->assertNothingPending();
	}

	public function testAGroupListSaveThatIsWrittenStillAnswersNothing(): void
	{
		$scope = $this->groupList('update', ['post_data' => ['cron-0' => 'Weekly'], 'post_ids' => []], TRUE);

		$this->assertSame('', $scope['printed']);
		$this->assertSame('Weekly', config_get_path('installedpackages/pfblockerngdnsbl/config/0/cron'));
		$this->assertFileExists("{$this->dir}/pending");
	}

	/** @return array<string, array{string, string}> message, box style */
	public static function groupListMessages(): array
	{
		return [
			'not deleted' => ['Could not delete [ Type: DNSBL Groups, Name: Ads ]: the configuration could not be written, so nothing was changed.', 'danger'],
			'deleted'     => ['Removed [ Type: DNSBL Groups, Name: Ads ]', 'success'],
		];
	}

	#[DataProvider('groupListMessages')]
	public function testTheGroupListShowsAFailedDeleteAsAnError(string $message, string $style): void
	{
		$_REQUEST = ['savemsg' => $message];
		$GLOBALS['pfb_test_info_boxes'] = [];
		try {
			$this->evaluate($this->region('category', "if ((\$savemsg = pfb_savemsg_read()) !== '') {", '?>'), [], [], TRUE);
			$this->assertSame([[$message, $style]], array_map(static fn (array $box): array => array_slice($box, 0, 2), $GLOBALS['pfb_test_info_boxes']));
		} finally {
			$_REQUEST = [];
			unset($GLOBALS['pfb_test_info_boxes']);
		}
	}

	// ----- DNSBL Category -----

	/** @param array<string, mixed> $post @return array<string, mixed> */
	private function saveBlacklist(array $post, mixed $answer): array
	{
		$GLOBALS['pfb']['bconfig'] = PfbConfig::readSection('installedpackages/pfblockerngblacklist');
		return $this->evaluate($this->region('blacklist', '// Select field options', '$pgtitle = '), $post + ['enableall' => '', 'disableall' => ''], [
			'blacklist_options' => ['ut1' => 'UT1'],
			'blacklist_types' => ['ut1' => ['TITLE' => 'UT1', 'XML' => 'ut1', 'FEED' => 'f', 'SIZE' => '1', 'CATEGORIES' => ['cars', 'porn']]],
			'pconfig' => ['blacklist_enable' => 'Disable', 'blacklist_lang' => 'EN', 'blacklist_selected' => [], 'blacklist_freq' => 'Never', 'blacklist_logging' => 'default', 'blacklist_ut1' => ['porn']],
		], $answer);
	}

	#[DataProvider('failedWrites')]
	public function testADnsblCategorySaveThatIsNotWrittenSaysSoAndShowsWhatWasTyped(mixed $answer): void
	{
		$typed = ['blacklist_enable' => 'Enable', 'blacklist_lang' => 'DE', 'blacklist_selected' => ['ut1'], 'blacklist_freq' => 'Weekly', 'blacklist_logging' => 'default', 'blacklist_ut1' => ['cars']];
		$scope = $this->saveBlacklist(['save' => 'Save'] + $typed, $answer);

		$this->assertSame(['DNSBL Category: ' . self::NOT_SAVED], $scope['input_errors']);
		$this->assertSame([], $scope['sent']);
		$this->assertSame($typed, $scope['pconfig']);
		$this->assertNothingPending();
	}

	public function testADnsblCategorySelectWithoutTheSaveButtonKeepsTheOtherFields(): void
	{
		$scope = $this->saveBlacklist(['blacklist_lang' => 'DE'], FALSE);

		$this->assertSame('DE', $scope['pconfig']['blacklist_lang']);
		$this->assertSame(['porn'], $scope['pconfig']['blacklist_ut1'], 'a field that was not posted shows its stored value');
	}

	public function testADnsblCategorySaveThatIsWrittenStillRedirects(): void
	{
		$scope = $this->saveBlacklist(['blacklist_lang' => 'DE'], TRUE);

		$this->assertSame([], $scope['input_errors']);
		$this->assertCount(1, $scope['sent']);
		$this->assertFileExists("{$this->dir}/pending");
	}

	// ----- Feeds -----

	/** @return array<string, mixed> */
	private function saveFeeds(mixed $answer): array
	{
		$GLOBALS['pfb']['feeds_list'] = ['ipv4' => ['PRI1' => 'PRI1']];
		return $this->evaluate($this->region('feeds', "\$input_errors = array();\n\nif (\$_POST) {", '// Render the Feed Settings alias-name override inputs'),
			['save' => 'Save', 'feed_pri1' => 'typed', 'alt_selected' => 'Header1', 'alt_Header1' => 'alt_typed'],
			['gtype' => 'ipv4', 'fconfig' => [], 'pconfig' => ['feed_pri1' => ''], 'feeds_list' => ['dnsbl' => []], 'feed_alt_selected' => []], $answer);
	}

	#[DataProvider('failedWrites')]
	public function testAFeedsSaveThatIsNotWrittenSaysSoAndShowsWhatWasTyped(mixed $answer): void
	{
		$scope = $this->saveFeeds($answer);

		$this->assertSame(['Feeds: ' . self::NOT_SAVED], $scope['input_errors']);
		$this->assertSame([], $scope['sent']);
		$this->assertSame('typed', $scope['pconfig']['feed_pri1']);
		$this->assertSame(['typed'], $scope['feed_alt_selected'], 'the chosen alternative too');
		$this->assertNothingPending();
	}

	public function testAFeedsSaveThatIsWrittenStillRedirects(): void
	{
		$scope = $this->saveFeeds(TRUE);

		$this->assertSame([], $scope['input_errors']);
		$this->assertCount(1, $scope['sent']);
		$this->assertFileExists("{$this->dir}/pending");
	}

	// ----- Hooks -----

	/** @return array<string, mixed> */
	private function saveHooks(mixed $answer): array
	{
		$hook = ['script' => '', 'when' => 'pre', 'enabled' => 'on', 'description' => 'typed', 'timeout' => '30'];
		return $this->evaluate('if (TRUE) { if (TRUE) { if (TRUE) { ' . $this->region('hooks', "if (empty(\$hooks)) {\n\t\t\t\tconfig_del_path(", "\$pgtitle = array("),
			['save' => 'Save'], ['hooks' => [$hook]], $answer);
	}

	#[DataProvider('failedWrites')]
	public function testAHooksSaveThatIsNotWrittenSaysSoAndShowsWhatWasTyped(mixed $answer): void
	{
		$scope = $this->saveHooks($answer);

		$this->assertSame(['Hooks: ' . self::NOT_SAVED], $scope['input_errors']);
		$this->assertSame([], $scope['sent']);
		$this->assertSame('typed', $scope['pfb']['gconfig']['hooks']['row'][0]['description'] ?? NULL);
		$this->assertNothingPending();
	}

	public function testAHooksSaveThatIsWrittenStillRedirects(): void
	{
		$scope = $this->saveHooks(TRUE);

		$this->assertSame([], $scope['input_errors']);
		$this->assertCount(1, $scope['sent']);
		$this->assertFileExists("{$this->dir}/pending");
	}
}
