<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * IP, SafeSearch, Sync and the dashboard widget: a save whose configuration write fails says so, shows
 * what was typed and changes nothing else -- no pending change, no cron job, no sync state, no background job.
 *
 * The three pages cannot be required off-appliance, so each page's own save block is extracted from the shipped source
 * and evaluated (PageStatementLoader.php); the widget runs whole in its own PHP process.
 */
#[CoversNothing]
final class PageSaveNotWrittenTest extends TestCase
{
	private const WWW = 'src/usr/local/www/pfblockerng/pfblockerng_';
	private const NOT_SAVED = 'the configuration could not be written, so these settings were not saved. Save again in a moment.';

	private const IP_POST = [
		'save' => 'Save', 'ip_placeholder' => '127.1.7.7', 'maxmind_locale' => 'fr', 'asn_reporting' => 'disabled',
		'asn_token' => 'abcdef0123456789', 'inbound_deny_action' => 'block', 'outbound_deny_action' => 'reject',
		'pass_order' => 'order_0', 'autorule_suffix' => 'autorule', 'suppression_cidr' => '12', 'suppression_cidr_v6' => 'Disabled',
		'v4suppression' => '', 'v6suppression' => '', 'pfb_alias_delta_mode' => 'auto', 'pfb_alias_delta_batch' => '',
		'inbound_interface' => ['wan'],
	];
	private const SYNC_POST = [
		'save' => 'Save', 'varsynconchanges' => 'manual', 'varsynctimeout' => '222', 'syncscope' => 'all',
		'varsyncprotocol-0' => 'https', 'varsyncipaddress-0' => 'other.example', 'varsyncport-0' => '443',
		'varsyncusername-0' => 'syncer', 'varsyncpassword-0' => 'typed', 'varsyncdestinenable-0' => 'on',
	];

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
		$this->dir = sys_get_temp_dir() . '/pfb_not_written_' . getmypid() . '_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700, TRUE);
		$GLOBALS['pfb'] = ['pending_marker' => "{$this->dir}/pending", 'asn_retry' => "{$this->dir}/asn.retry", 'asn_cache' => "{$this->dir}/asn.sqlite",
			'sqlite_timeout' => 1000, 'dbdir' => $this->dir, 'extraslog' => "{$this->dir}/extras.log", 'errlog' => "{$this->dir}/error.log",
			'log' => "{$this->dir}/pfb.log", 'core_socket' => "{$this->dir}/core.sock", 'core_settings_failed' => "{$this->dir}/core_failed"] + $this->savedPfb;
		$GLOBALS['config'] = [];
		config_set_path('installedpackages/pfblockerngipsettings/config/0', ['maxmind_locale' => 'en', 'suppression_cidr' => 'Disabled', 'inbound_interface' => 'lan']);
		config_set_path('installedpackages/pfblockerngsafesearch', ['safesearch_enable' => 'Disable', 'safesearch_youtube' => 'Disable']);
		config_set_path('installedpackages/pfblockerngsync/config/0', ['varsynconchanges' => 'disabled', 'varsynctimeout' => '150', 'syncscope' => 'policy', 'row' => []]);
		// pfSense reads config.xml again after a write it did not take: the unsaved values are gone from memory.
		$stored = $GLOBALS['config'];
		$GLOBALS['pfb_test_config_read_hook'] = static function () use ($stored): void {
			$GLOBALS['config'] = $stored;
		};
		touch("{$this->dir}/asn.retry");
		file_put_contents("{$this->dir}/pfb_sync_receive.json", json_encode(['accepted_digest' => 'peer-digest', 'last' => NULL]));
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => TRUE];
		$GLOBALS['pfb_test_mwexec_bg'] = $GLOBALS['pfb_test_write_config_calls'] = [];
	}

	protected function tearDown(): void
	{
		$_POST = [];
		unset($GLOBALS['pfb_test_write_config_result'], $GLOBALS['pfb_test_config_read_hook'], $GLOBALS['pfb_test_allowed_pages'],
			$GLOBALS['pfb_test_mwexec_bg'], $GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_config_read_calls']);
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
	 * Run a page's own save block for $post; its redirects are recorded instead of sent.
	 *
	 * @param array<string, mixed> $post
	 * @param array<string, mixed> $vars
	 * @return array<string, mixed> the page's variables afterwards, 'sent' = its redirects
	 */
	private function save(string $page, string $start, string $end, array $post, array $vars, mixed $answer): array
	{
		global $pfb;
		$GLOBALS['pfb_test_write_config_result'] = $answer;
		$_POST = $post;
		$region = pfb_test_page_region(self::WWW . "{$page}.php", $start, $end);
		$region = (string) preg_replace('/\bheader\((.*)\);$/m', '$sent[] = $1;', $region);
		// The host's own process list must not decide the IP page's check for a running conversion.
		$region = str_replace("exec('/bin/ps -wx', \$result_cron);", '$result_cron = [];', $region);
		return pfb_test_page_eval('$sent = []; $run = static function () use (&$sent, &$pfb, &$input_errors, &$pconfig, &$pfb_sync_typed_password, $vars): void { extract($vars); '
			. str_replace('exit;', 'return;', $region) . ' }; $run(); unset($run);',
			['pfb' => $pfb, 'input_errors' => [], 'pfb_sync_typed_password' => [], 'pconfig' => $vars['pconfig'] ?? [], 'vars' => array_diff_key($vars, ['pconfig' => 1])]);
	}

	/** @return array<string, mixed> */
	private function saveIp(mixed $answer): array
	{
		$GLOBALS['pfb']['iconfig'] = PfbConfig::readSection('installedpackages/pfblockerngipsettings/config/0');
		return $this->save('ip', '// Validate input fields and save', '$pgtitle = array(', self::IP_POST, [
			'pconfig' => ['maxmind_locale' => 'en', 'asn_reporting' => 'disabled', 'suppression_cidr' => 'Disabled'],
			'options_inbound_interface' => ['wan' => 'WAN', 'lan' => 'LAN'], 'options_outbound_interface' => ['wan' => 'WAN', 'lan' => 'LAN'],
			'options_asn_reporting' => ['disabled' => ''], 'options_maxmind_locale' => ['en' => '', 'fr' => ''],
			'options_inbound_deny_action' => ['block' => ''], 'options_outbound_deny_action' => ['reject' => ''], 'options_pass_order' => ['order_0' => ''],
			'options_autorule_suffix' => ['autorule' => ''], 'options_suppression_cidr' => ['Disabled' => '', '12' => ''], 'options_suppression_cidr_v6' => ['Disabled' => ''],
			'options_pfb_agg_types' => ['Deny' => ''], 'options_pfb_alias_delta_mode' => ['auto' => ''],
		], $answer);
	}

	#[DataProvider('failedWrites')]
	public function testAnIpSaveThatIsNotWrittenSaysSoAndChangesNothing(mixed $answer): void
	{
		$scope = $this->saveIp($answer);

		$this->assertSame(['IP: ' . self::NOT_SAVED], $scope['input_errors']);
		$this->assertSame([], $scope['sent'], 'the page shows the form again');
		$this->assertSame('12', $scope['pconfig']['suppression_cidr'], 'with what was typed');
		$this->assertFileDoesNotExist("{$this->dir}/pending", 'nothing is marked as a pending change');
		$this->assertSame([], $GLOBALS['pfb_test_mwexec_bg'], 'the MaxMind language conversion is not started');
		$this->assertFileExists("{$this->dir}/asn.retry", 'the ASN download limit is kept');
	}

	public function testAnIpSaveThatIsWrittenStillStartsTheConversionAndMarksAChange(): void
	{
		$scope = $this->saveIp(TRUE);

		$this->assertSame([], $scope['input_errors']);
		$this->assertCount(1, $scope['sent']);
		$this->assertStringContainsString('MaxMind', $scope['sent'][0], 'the message about the conversion');
		$this->assertCount(1, $GLOBALS['pfb_test_mwexec_bg']);
		$this->assertStringContainsString("pfblockerng.php ugc 'en' 'fr'", $GLOBALS['pfb_test_mwexec_bg'][0]);
		$this->assertFileExists("{$this->dir}/pending");
		$this->assertFileDoesNotExist("{$this->dir}/asn.retry");
	}

	/** @return array<string, mixed> */
	private function saveSafeSearch(mixed $answer): array
	{
		$GLOBALS['pfb']['bconfig'] = PfbConfig::readSection('installedpackages/pfblockerngsafesearch');
		return $this->save('safesearch', "if (isset(\$_POST['save'])) {", '$pgtitle = array(', ['save' => 'Save', 'safesearch_enable' => 'Enable', 'safesearch_youtube' => 'Strict'], [
			'pconfig' => ['safesearch_enable' => 'Disable', 'safesearch_youtube' => 'Disable'],
			'options_safesearch_enable' => ['Disable' => '', 'Enable' => ''], 'options_safesearch_youtube' => ['Disable' => '', 'Strict' => ''],
		], $answer);
	}

	#[DataProvider('failedWrites')]
	public function testASafeSearchSaveThatIsNotWrittenSaysSoAndChangesNothing(mixed $answer): void
	{
		$scope = $this->saveSafeSearch($answer);

		$this->assertSame(['SafeSearch: ' . self::NOT_SAVED], $scope['input_errors']);
		$this->assertSame([], $scope['sent'], 'no "Changes saved" message is sent');
		$this->assertSame(['safesearch_enable' => 'Enable', 'safesearch_youtube' => 'Strict'], $scope['pconfig'], 'the form shows what was typed');
		$this->assertFileDoesNotExist("{$this->dir}/pending");
	}

	public function testASafeSearchSaveThatIsWrittenStillSaysSaved(): void
	{
		$scope = $this->saveSafeSearch(TRUE);

		$this->assertSame([], $scope['input_errors']);
		$this->assertCount(1, $scope['sent']);
		$this->assertStringContainsString('Changes+saved', $scope['sent'][0]);
		$this->assertFileExists("{$this->dir}/pending");
	}

	/** @return array<string, mixed> */
	private function saveSync(mixed $answer): array
	{
		$GLOBALS['pfb']['sconfig'] = PfbConfig::readSection('installedpackages/pfblockerngsync/config/0');
		return $this->save('sync', '$pfb_sync_kept_passwords = static function', '$pgtitle = array(', self::SYNC_POST, [
			'pconfig' => ['varsynconchanges' => 'disabled', 'varsynctimeout' => '150', 'syncscope' => 'policy'],
			'options_varsynconchanges' => ['disabled' => '', 'manual' => ''], 'options_syncscope' => ['policy' => '', 'all' => ''],
			'pfb_sync_may_save' => TRUE,
		], $answer);
	}

	#[DataProvider('failedWrites')]
	public function testASyncSaveThatIsNotWrittenSaysSoAndKeepsTheSyncState(mixed $answer): void
	{
		$scope = $this->saveSync($answer);

		$this->assertSame(['Sync: ' . self::NOT_SAVED], $scope['input_errors']);
		$this->assertSame([], $scope['sent']);
		$this->assertEquals(['varsynconchanges' => 'manual', 'varsynctimeout' => '222', 'syncscope' => 'all'], $scope['pconfig'], 'the form shows what was typed');
		$this->assertSame('other.example', $scope['pfb']['sconfig']['row'][0]['varsyncipaddress'] ?? NULL, 'the typed target too');
		$this->assertSame('typed', $scope['pfb_sync_typed_password'][0] ?? NULL, 'and its password');
		$this->assertSame('peer-digest', pfb_sync_receive_state_read($this->dir)['accepted_digest'], 'the sync state is kept');
	}

	public function testASyncSaveThatIsWrittenStillChangesTheSyncState(): void
	{
		$scope = $this->saveSync(TRUE);

		$this->assertSame([], $scope['input_errors']);
		$this->assertCount(1, $scope['sent']);
		$this->assertNull(pfb_sync_receive_state_read($this->dir)['accepted_digest']);
	}

	/**
	 * Run the widget whole in its own process.
	 *
	 * @param array<string, string> $post
	 * @param array<string, string> $get
	 * @return array{cron: list<string>, writes: list<string>, sent: list<string>, boxes: list<mixed>, stderr: string}
	 */
	private function runWidget(array $post, array $get, mixed $answer): array
	{
		$widget = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/widgets/widgets/pfblockerng.widget.php');
		$widget = str_replace(['dirname(__DIR__)', 'dirname(__DIR__, 3)'], [var_export(dirname(__DIR__, 2) . '/src/usr/local/www/widgets', TRUE),
			var_export(dirname(__DIR__, 2) . '/src/usr/local', TRUE)], $widget);
		file_put_contents("{$this->dir}/widget.php", (string) preg_replace('/\bheader\(/', 'pfb_probe_header(', $widget));
		file_put_contents("{$this->dir}/guiconfig.inc", '<?php');
		$vars = var_export(['root' => dirname(__DIR__, 2), 'dir' => $this->dir, 'post' => $post, 'get' => $get, 'answer' => $answer], TRUE);
		$script = str_replace('VARS', $vars, <<<'PHP'
$t = VARS;
require $t['root'] . '/tests/php/bootstrap.php';
function pfb_probe_header(string $line): void {
	$GLOBALS['sent'][] = $line;
}
$GLOBALS['config'] = ['installedpackages' => ['pfblockerngglobal' => ['widget-clearip' => 'never', 'widget-cleardnsbl' => 'never']]];
$stored = $GLOBALS['config'];
$GLOBALS['pfb_test_config_read_hook'] = static function () use ($stored): void {
	$GLOBALS['config'] = $stored;
};
$GLOBALS['pfb_test_write_config_result'] = $t['answer'];
$GLOBALS['pfb_test_install_cron_hook'] = static function (string $command, bool $active): void {
	$GLOBALS['cron'][] = ($active ? 'add ' : 'remove ') . $command;
};
$_GET = $t['get'];
$_POST = $t['post'];
$_SERVER = ['HTTP_SEC_FETCH_SITE' => 'same-origin'];
$widgetname = 'pfblockerng';
set_include_path($t['dir'] . PATH_SEPARATOR . get_include_path());
set_error_handler(static fn (): bool => TRUE);
register_shutdown_function(static function () use ($t): void {
	file_put_contents($t['dir'] . '/state.json', json_encode(['cron' => $GLOBALS['cron'] ?? [], 'writes' => $GLOBALS['pfb_test_write_config_calls'] ?? [],
		'sent' => $GLOBALS['sent'] ?? [], 'boxes' => $GLOBALS['pfb_test_info_boxes'] ?? []]));
});
$GLOBALS['pfb_test_info_boxes'] = [];
require $t['dir'] . '/widget.php';
PHP);
		$process = proc_open([PHP_BINARY, '-r', $script], [1 => ['file', '/dev/null', 'w'], 2 => ['pipe', 'w']], $pipes);
		$this->assertIsResource($process);
		$stderr = (string) stream_get_contents($pipes[2]);
		fclose($pipes[2]);
		proc_close($process);
		$this->assertFileExists("{$this->dir}/state.json", "the widget did not run to its end:\n{$stderr}");
		return json_decode((string) file_get_contents("{$this->dir}/state.json"), TRUE, 512, JSON_THROW_ON_ERROR) + ['stderr' => $stderr];
	}

	private const WIDGET_POST = ['pfb_submit' => 'save', 'pfb_clearip' => 'daily', 'pfb_cleardnsbl' => 'weekly'];

	#[DataProvider('failedWrites')]
	public function testAWidgetSaveThatIsNotWrittenLeavesTheCronJobsAlone(mixed $answer): void
	{
		$run = $this->runWidget(self::WIDGET_POST, [], $answer);

		$this->assertSame([], $run['cron'], 'no cron job is added or removed');
		$this->assertSame(['pfBlockerNG: Saved Widget customizations via Dashboard'], $run['writes'], 'one write is tried');
		$this->assertSame(['Location: /?pfb_widget_save=failed'], $run['sent']);
	}

	public function testTheWidgetSaysThatItsSettingsWereNotSaved(): void
	{
		$shown = array_column($this->runWidget([], ['pfb_widget_save' => 'failed'], TRUE)['boxes'], 0);
		$this->assertSame(['Widget settings: ' . self::NOT_SAVED], $shown);
		$this->assertSame([], $this->runWidget([], [], TRUE)['boxes'], 'and nothing otherwise');
	}

	public function testAWidgetSaveThatIsWrittenStillSetsTheCronJobs(): void
	{
		$run = $this->runWidget(self::WIDGET_POST, [], TRUE);

		$this->assertCount(2, $run['cron'], implode("\n", $run['cron']));
		$this->assertStringStartsWith('add ', $run['cron'][0]);
		$this->assertStringContainsString('pfblockerng.php clearip', $run['cron'][0]);
		$this->assertStringContainsString('pfblockerng.php cleardnsbl', $run['cron'][1]);
		$this->assertSame(['Location: /'], $run['sent']);
	}
}
