<?php

declare(strict_types=1);

require_once __DIR__ . '/PageStatementLoader.php';
require_once __DIR__ . '/PidShimHarnessTrait.php';
require_once __DIR__ . '/support/CoreLogStandIn.php';
require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4449 part 1: the widget, the Alerts statistics and the metrics job read the DNSBL and Resolver statistics through Core's API
 * (GetDNSBLStats, GetResolverStats), every clear goes through ClearDNSCounters, and the metrics job asks Core to revalidate the client
 * epochs it collected under, under its publication lock, before it publishes client addresses. No statistics database exists in any of
 * these cases: what the pages and the job show can only come from Core.
 */
final class CoreStatisticsApiTest extends TestCase
{
	use PidShimHarnessTrait;

	private const ROOT = __DIR__ . '/../..';
	private const WIDGET = self::ROOT . '/src/usr/local/www/widgets/widgets/pfblockerng.widget.php';
	private const WIDGET_PAGE = 'src/usr/local/www/widgets/widgets/pfblockerng.widget.php';
	private const EPOCH = '0123456789abcdef0123456789abcdef';

	private string $dir;
	/** @var array<string, mixed> */
	private array $prior;

	protected function pidShimPrefix(): string
	{
		return 'pfb_core_stats_shim_';
	}

	protected function setUp(): void
	{
		$this->prior = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_core_stats_' . bin2hex(random_bytes(6));
		foreach (['etc', 'node', 'db'] as $sub) {
			$this->assertTrue(mkdir("{$this->dir}/{$sub}", 0755, TRUE));
		}
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->prior;
		$GLOBALS['config'] = [];
		unset($GLOBALS['pfb_test_core_call'], $GLOBALS['pfb_test_core_body'], $GLOBALS['pfb_test_config_read_hook']);
		rmdir_recursive($this->dir);
		$this->sweepPlantedShims();
	}

	/** @return array<string, mixed> Core's GetDNSBLStats answer of the cases below */
	private static function dnsblStats(string $clientEpoch = ''): array
	{
		return [
			'groups' => [
				['groupname' => 'Upstream', 'timestamp' => '2026-12-01 10:00:00', 'entries' => 0, 'counter' => 4],
				['groupname' => 'DNSBL_Ads', 'timestamp' => '2026-12-01 10:00:00', 'entries' => 120, 'counter' => 7],
				['groupname' => 'DNSBL_Off', 'timestamp' => '', 'entries' => 'disabled', 'counter' => 1],
			],
			'totals' => [['owner' => 'DNSBL_Ads', 'origin' => 'custom', 'groupname' => 'DNSBL_Ads', 'count' => 5]],
			'owners' => [['owner' => 'DNSBL_Ads', 'origin' => 'custom', 'epoch' => str_repeat('a', 32)]],
			'detail' => [['owner' => 'DNSBL_Ads', 'origin' => 'custom', 'groupname' => 'DNSBL_Ads', 'qtype' => 'A', 'transport' => 'UDP',
				'listener_ip' => '192.0.2.1', 'listener_interface' => 'lan', 'client_ip' => '198.51.100.7', 'count' => 3]],
			'clientEpoch' => $clientEpoch,
		];
	}

	/** @return array<string, mixed> Core's GetResolverStats answer of the cases below */
	private static function resolverStats(string $clientEpoch = ''): array
	{
		return [
			'resolver' => [['totalqueries' => 40, 'queries' => 2]],
			'detail' => [['qtype' => 'AAAA', 'transport' => 'DoT', 'listener_ip' => '192.0.2.1', 'listener_interface' => 'lan',
				'client_ip' => '198.51.100.7', 'count' => 9]],
			'lastClear' => ['ip' => '2026-12-01 00:00:00', 'dnsbl' => '2026-12-02 00:00:00'],
			'clientEpoch' => $clientEpoch,
		];
	}

	/** The widget, run in its own process like the dashboard runs it, against a Core whose calls are recorded in calls.jsonl. */
	private function runWidget(array $get, array $post, ?array $answers = NULL): array
	{
		$root = var_export(self::ROOT, TRUE);
		$widget = var_export(self::WIDGET, TRUE);
		$dir = var_export($this->dir, TRUE);
		$getCode = var_export($get, TRUE);
		$postCode = var_export($post, TRUE);
		$answers = var_export($answers ?? ['GetDNSBLStats' => self::dnsblStats(), 'GetResolverStats' => self::resolverStats(), 'ClearDNSCounters' => []], TRUE);
		$config = var_export(['installedpackages' => [
			'pfblockerng' => ['config' => [['enable_cb' => 'on']]],
			'pfblockerngdns' => ['config' => [['pfb_dns' => 'on']]],
			'pfblockerngdnsblsettings' => ['config' => [['pfb_dnsbl' => 'on']]],
		]], TRUE);
		$preamble = $this->pidShimPreamble('widget include shim creation failed');
		file_put_contents("{$this->dir}/pfctl", "#!/bin/sh\nprintf '%s\\n' \"\$*\" >> {$this->dir}/pfctl.log\n");
		chmod("{$this->dir}/pfctl", 0755);
		$script = <<<PHP
stream_get_contents(STDIN);
\$GLOBALS['argv'] = ['widget'];
error_reporting(E_ERROR | E_PARSE);
\$_GET = {$getCode};
\$_POST = {$postCode};
\$_SERVER = ['HTTP_SEC_FETCH_SITE' => 'same-origin'];
\$widgetname = 'pfblockerng';
{$preamble}
require {$root} . '/tests/php/bootstrap.php';
\$GLOBALS['config'] = {$config};
\$sandbox = {$dir};
\$GLOBALS['pfb_test_core_call'] = static function (string \$method, array \$params) use (\$sandbox): array {
	file_put_contents(\$sandbox . '/calls.jsonl', json_encode([\$method, \$params]) . "\\n", FILE_APPEND);
	\$answers = {$answers};
	return isset(\$answers[\$method]) ? ['status' => 200, 'body' => \$answers[\$method], 'error' => NULL] : ['status' => 0, 'body' => NULL, 'error' => 'down'];
};
\$GLOBALS['pfb_test_config_read_hook'] = static function () use (\$sandbox): void {
	\$GLOBALS['pfb']['pfctl'] = \$sandbox . '/pfctl';
	\$GLOBALS['pfb']['errlog'] = \$sandbox . '/error.log';
};
set_error_handler(static fn(int \$no, string \$text): bool => (bool) file_put_contents(\$sandbox . '/diagnostics.log', \$text . "\\n", FILE_APPEND));
require {$widget};
PHP;
		$process = proc_open([PHP_BINARY, '-r', $script], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
		$this->assertIsResource($process);
		fclose($pipes[0]);
		$stdout = (string) stream_get_contents($pipes[1]);
		$stderr = (string) stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		$status = proc_close($process);
		$this->assertSame(0, $status, $stdout . $stderr);
		return ['stdout' => $stdout, 'calls' => $this->calls(), 'pfctl' => is_file("{$this->dir}/pfctl.log") ? file("{$this->dir}/pfctl.log", FILE_IGNORE_NEW_LINES) : [],
			'diagnostics' => (string) @file_get_contents("{$this->dir}/diagnostics.log")];
	}

	/** @return list<array{0: string, 1: array<string, mixed>}> the Core calls made, requestIds left out */
	private function calls(): array
	{
		$calls = [];
		foreach (is_file("{$this->dir}/calls.jsonl") ? file("{$this->dir}/calls.jsonl", FILE_IGNORE_NEW_LINES) : [] as $line) {
			[$method, $params] = json_decode($line, TRUE, 512, JSON_THROW_ON_ERROR);
			$this->assertTrue(!isset($params['requestId']) || (is_string($params['requestId']) && $params['requestId'] !== ''), "{$method}: a mutating call needs a requestId");
			unset($params['requestId']);
			$calls[] = [$method, $params];
		}
		return $calls;
	}

	/** @return array<string, array{array<string, string>, array<string, bool>, list<string>}> button, what Core clears, pfctl's calls */
	public static function widgetClears(): array
	{
		return [
			'clear all' => [['pfblockerngclearall' => '1'], ['ip' => TRUE, 'dnsbl' => TRUE], ['-z']],
			'clear IP' => [['pfblockerngclearip' => '1'], ['ip' => TRUE, 'dnsbl' => FALSE], ['-z']],
			'clear DNSBL' => [['pfblockerngcleardnsbl' => '1'], ['ip' => FALSE, 'dnsbl' => TRUE], []],
		];
	}

	/**
	 * Scenario: each clear button of the widget clears the statistics through Core.
	 * Given a dashboard with no statistics database of its own,
	 * When a clear button is posted,
	 * Then Core is asked once to clear the counters the button names, and pf's counters are zeroed only for the IP counters.
	 *
	 * @param array<string, string> $post
	 * @param array<string, bool> $cleared
	 * @param list<string> $pfctl
	 */
	#[DataProvider('widgetClears')]
	public function testEachWidgetClearButtonClearsTheStatisticsThroughCore(array $post, array $cleared, array $pfctl): void
	{
		$run = $this->runWidget([], $post);

		$this->assertSame([['ClearDNSCounters', $cleared]], $run['calls']);
		$this->assertSame($pfctl, $run['pfctl']);
	}

	/**
	 * Scenario: the widget shows the statistics Core serves.
	 * Given Core's DNSBL groups (7 blocks in DNSBL_Ads, 4 Upstream, 1 in a disabled group), 42 Resolver queries and both clear stamps,
	 * When the widget refreshes,
	 * Then it shows Core's queries and blocks, and both clear stamps.
	 */
	public function testTheWidgetShowsTheStatisticsCoreServes(): void
	{
		$run = $this->runWidget(['getNewWidget' => '1'], []);

		$this->assertContains(['GetResolverStats', []], $run['calls']);
		$this->assertContains(['GetDNSBLStats', []], $run['calls']);
		$this->assertStringContainsString("\nQueries||42||-\n", $run['stdout']);
		$this->assertStringContainsString("\nDNSBL||12||-\n", $run['stdout'], 'the blocks of every group Core counts');
		$this->assertStringContainsString('_BR_Last clear: 2026-12-01 00:00:00||title', $run['stdout'], 'the IP clear stamp');
		$this->assertStringContainsString("\nQueries||Number of Unbound Resolver Queries since last clearing_BR_Last clear: 2026-12-02 00:00:00||title\n", $run['stdout'],
			'the DNSBL clear stamp, in a line that the script takes as a tooltip (issue #6397)');
		$this->assertMatchesRegularExpression('/DNSBL_Ads/', $run['stdout']);
		$this->assertStringContainsString("DNSBL_Off||disabled||", $run['stdout'], 'a group that is off');
		foreach (['Pass||Number of PERMIT ' => '2026-12-01', 'Match||Number of MATCH ' => '2026-12-01', 'DNSBL||DNSBL blocks: 12_BR_' => '2026-12-02'] as $title => $day) {
			$this->assertMatchesRegularExpression('/^' . preg_quote($title, '/') . ".*_BR_Last clear: {$day} 00:00:00\\|\\|title$/m", $run['stdout']);
		}
	}

	public function testThePageShowsAGroupThatIsOffAndHandsTheTextsOfTheClearDialogToItsScript(): void
	{
		$page = $this->runWidget([], [])['stdout'];

		$this->assertMatchesRegularExpression('~DNSBL_Off</small></td>\s*<td><small>disabled</small></td>~', $page);
		$this->assertSame(1, preg_match('/pfBlockerNG_clearTexts\s*=\s*(\{.*?\});/s', $page, $m));
		$this->assertSame(['title', 'help', 'all', 'cancel'], array_keys(json_decode($m[1], TRUE, 512, JSON_THROW_ON_ERROR)));
	}

	/**
	 * Issue #6436: Core holds the DNS counters, so a clear that Core did not do is said on the dashboard, not only in the log.
	 *
	 * @param array<string, string> $post
	 * @param array<string, bool> $cleared
	 * @param list<string> $pfctl
	 */
	#[DataProvider('widgetClears')]
	public function testAClearThatCoreDidNotDoGoesBackToTheDashboardWithItsError(array $post, array $cleared, array $pfctl): void
	{
		$this->assertSame('Location: /', $this->clearRedirect($post, ['status' => 200, 'body' => [], 'error' => NULL]), 'before-state: a clear that Core did reports nothing');
		$this->assertSame('Location: /index.php?pfb_widget_not_cleared=1', $this->clearRedirect($post, ['status' => 0, 'body' => NULL, 'error' => 'down']));
	}

	public function testTheWidgetSaysThatCoreDidNotClearItsCounters(): void
	{
		$region = pfb_test_page_region(self::WIDGET_PAGE, "if (isset(\$_GET['pfb_widget_not_saved']))", '?>');
		$saved = $_GET;
		try {
			foreach ([[], ['pfb_widget_not_cleared' => '1']] as $get) {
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
		// A clear has parts, and a lost answer says nothing about them: the text claims no outcome and asks for no second clear
		$this->assertStringContainsString('did not confirm that it cleared its counters', $boxes[1][0][0]);
		$this->assertStringContainsString('<strong>Log Files</strong>', $boxes[1][0][0]);
		$this->assertStringNotContainsString('try again', $boxes[1][0][0]);
		$this->assertSame('danger', $boxes[1][0][1]);
	}

	/** Issue #6395: the tooltip of the DNSBL counter is text. The reason why the count is unknown stays on the count itself. */
	#[DataProvider('unknownDnsblCounts')]
	public function testAnUnknownDnsblCountLeavesNoMarkupInTheTooltipOfItsCell(array $coreGivesNoDnsblStatistics, string $reason): void
	{
		$page = $this->runWidget([], [], $coreGivesNoDnsblStatistics)['stdout'];
		$this->assertSame(1, preg_match('/<td [^>]*class="pfb_title_DNSBL" title="([^"]*)">(.*)$/m', $page, $cell), $page);
		$this->assertStringStartsWith("DNSBL blocks: Unknown\n", $cell[1] . "\n");
		$this->assertStringContainsString('<span title="' . $reason, $cell[2]);
		$this->assertStringContainsString('<span class="pfb_DNSBL"><span title=', $cell[2], 'the reason is the tooltip of the count');

		$refresh = $this->runWidget(['getNewWidget' => '1'], [], $coreGivesNoDnsblStatistics)['stdout'];
		$this->assertMatchesRegularExpression('/^DNSBL\|\|DNSBL blocks: Unknown_BR_.*\|\|title$/m', $refresh);
		$this->assertMatchesRegularExpression('/^DNSBL\|\|<span title="[^"]+">Unknown<\/span>\|\|-$/m', $refresh);
	}

	/** @return array<string, array{array<string, mixed>, string}> what Core answers, and how the reason starts */
	public static function unknownDnsblCounts(): array
	{
		return [
			'Core gives no DNSBL statistics' => [['GetResolverStats' => self::resolverStats()], 'The pfBlockerNG service did not give the DNSBL statistics'],
			'the statistics database is missing' => [['GetResolverStats' => self::resolverStats(), 'GetDNSBLStats' => ['groups' => []]], '*** The DNSBL statistics database is missing'],
		];
	}

	/** Issue #6435: the dashboard asks for a refresh every few seconds, and each one names only its own parameter. */
	public function testARequestOfTheWidgetReadsOnlyTheParametersItWasGiven(): void
	{
		foreach (['the refresh of the table' => ['getNewWidget' => '1'], 'the dashboard after a refused save' => ['pfb_widget_not_saved' => '1']] as $what => $get) {
			$run = $this->runWidget($get, []);
			$this->assertNotSame('', $run['stdout'], "before-state: {$what} is answered");
			$this->assertStringNotContainsString('getNew', $run['diagnostics'], $what);
			$this->assertStringNotContainsString('widget-', $run['diagnostics'], "{$what}, with no setting of the widget saved yet");
		}
	}

	/**
	 * Issue #6434: a label names its control, so that a screen reader reads it and a click on it reaches the control; the two icons
	 * that clear something are buttons, which the keyboard reaches.
	 */
	public function testEachSettingOfTheWidgetHasALabelAndTheClearIconIsAButton(): void
	{
		$page = $this->runWidget([], [])['stdout'];

		$this->assertGreaterThanOrEqual(8, preg_match_all('/<label for="([^"]+)"/', $page, $labels));
		foreach ($labels[1] as $id) {
			$this->assertSame(1, preg_match_all('/<(?:input|select)\b[^>]*\bid="' . preg_quote($id, '/') . '"/', $page), "one control has the id {$id}");
		}
		foreach (['pfb_popup', 'pfb_show_agg', 'pfb_clearip', 'pfb_cleardnsbl', 'pfb_maxfails', 'pfb_sortcolumn', 'pfb_sortmix', 'pfb_maxheight'] as $id) {
			$this->assertContains($id, $labels[1]);
			$this->assertMatchesRegularExpression('/<(?:input|select)\b[^>]*\bname="' . $id . '"[^>]*\bid="' . $id . '"/', $page);
		}
		// pfSense asks before a click on a trash can, and a declined question does not stop the widget: the widget asks by itself
		$this->assertStringContainsString('var pfBlockerNG_ackText = "Clear the failed downloads?";', $page);
		$this->assertMatchesRegularExpression('/<button type="button" class="fa-regular fa-trash-can no-confirm"[^>]*\bid="pfblockerngclearicon"[^>]*\btitle="Clear Packets"[^>]*\baria-label="Clear Packets"/', $page);
		$this->assertStringNotContainsString('<i class="fa-regular fa-trash-can"', $page);
		$this->assertMatchesRegularExpression('/<label id="pfb_sortdir_label"[^>]*>Select sort direction</', $page);
		$this->assertStringContainsString('role="radiogroup" aria-labelledby="pfb_sortdir_label"', $page);
	}

	/** The address a clear button of the widget sends the browser to, with $answer as Core's answer to the clear. */
	private function clearRedirect(array $post, array $answer): string
	{
		$code = 'if (FALSE) {}' . pfb_test_page_region(self::WIDGET_PAGE, "\t// Clear widget IP/DNSBL Packet Counts", "\n}\n\n\n// Collect all pfBlockerNG statistics");
		$code = preg_replace(['~header\((.+)\);~', '~\bexit\(0\);~'], ['$redirect = $1;', 'return $redirect;'], $code, -1, $count);
		$this->assertSame(6, $count, 'each of the three clears redirects and ends the request');
		require_once self::ROOT . '/src/usr/local/www/widgets/include/widget-pfblockerng.inc';
		$GLOBALS['pfb'] = array_replace($GLOBALS['pfb'], ['pfctl' => 'true', 'log' => "{$this->dir}/pfb.log", 'errlog' => "{$this->dir}/pfb.err", 'runlog' => '']);
		$GLOBALS['pfb_test_core_call'] = static fn (string $method, array $params): array => $answer;
		$savedPost = $_POST;
		$savedServer = $_SERVER;
		try {
			$_POST = $post;
			$_SERVER['HTTP_SEC_FETCH_SITE'] = 'same-origin';
			return (string) eval($code);
		} finally {
			$_POST = $savedPost;
			$_SERVER = $savedServer;
		}
	}

	public function testAWidgetWithoutADnsblCountLogsNoPhpWarning(): void
	{
		foreach (['the page' => [], 'its refresh' => ['getNewWidget' => '1']] as $what => $get) {
			$run = $this->runWidget($get, [], []);
			$this->assertStringContainsString('Last clear: Unknown', $run['stdout'], "{$what} is shown");
			$this->assertStringNotContainsString('"DNSBL"', $run['diagnostics'], $what);
			$this->assertStringNotContainsString('Passing null', $run['diagnostics'], $what);
		}
	}

	public function testTheClearStampIsEscapedOnceOnThePageAndPlainInTheRefresh(): void
	{
		$answers = ['GetResolverStats' => ['lastClear' => ['ip' => 'a & b', 'dnsbl' => 'c & d']] + self::resolverStats()];

		$page = $this->runWidget([], [], $answers)['stdout'];
		$this->assertStringContainsString("\nLast clear: a &amp; b\"", $page);
		$this->assertStringContainsString("\nLast clear: c &amp; d\"", $page);
		$this->assertStringContainsString('_BR_Last clear: a & b||title', $this->runWidget(['getNewWidget' => '1'], [], $answers)['stdout']);
	}

	/**
	 * Scenario: the widget tells a Core outage apart from a missing database.
	 * Given a Core that does not answer GetDNSBLStats,
	 * When the dashboard renders the widget,
	 * Then the DNSBL count is Unknown because Core is unavailable, and the widget does not send the user to rebuild a database.
	 */
	public function testTheWidgetBlamesCoreNotTheDatabaseWhenCoreDoesNotAnswer(): void
	{
		$run = $this->runWidget([], [], ['GetResolverStats' => self::resolverStats()]);

		$this->assertContains(['GetDNSBLStats', []], $run['calls']);
		$this->assertStringContainsString('The pfBlockerNG service did not give the DNSBL statistics', $run['stdout']);
		$this->assertStringNotContainsString("is missing; use 'Run Now'", $run['stdout']);
	}

	/**
	 * Scenario: the Alerts statistics list the DNSBL groups Core serves.
	 * Given Core's DNSBL groups,
	 * When the DNSBL statistics are collected for all time,
	 * Then the group sizes and block counters are Core's, the disabled group labelled.
	 */
	public function testTheAlertsStatisticsListTheGroupsCoreServes(): void
	{
		$asked = [];
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params) use (&$asked): array {
			$asked[] = $method;
			return $method === 'GetDNSBLStats' ? ['status' => 200, 'body' => self::dnsblStats(), 'error' => NULL] : ['status' => 0, 'body' => NULL, 'error' => 'down'];
		};
		require_once __DIR__ . '/PageStatementLoader.php';
		$log = "{$this->dir}/dnsbl.log";
		file_put_contents($log, '');
		$GLOBALS['pfb_test_core_body'] = pfb_test_core_logs($log);
		$code = pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_alerts.php', '// Collect Alert Statistics', "if (\$stats_data) {\n\t\$stats_payload = [");
		$scope = pfb_test_page_eval($code, [
			'stats_data' => TRUE, 'alert_summary' => TRUE, 'alert_view' => 'dnsbl_stat', 'alert_log' => $log, 'stats_since' => NULL,
			'pfbdnsblstat' => [], 'pfbdnsblreplystat' => [], 'pfbblockstat' => [], 'pfbpermitstat' => [], 'pfbmatchstat' => [], 'local_hosts' => [],
			'pfb' => $GLOBALS['pfb'] + ['cut' => 'cut', 'grep' => 'grep', 'sed' => 'sed', 'awk' => 'awk'],
		]);
		$stats = $scope['alert_stats']['dnsbl_stat'];

		$this->assertSame(['GetDNSBLStats'], $asked);
		$this->assertSame(['DNSBL_Ads' => 120, 'Upstream' => 0, 'DNSBL_Off&emsp;(Disabled)' => 0], array_map('intval', $stats['dnsblgptotal']));
		$this->assertSame(['DNSBL_Ads' => 7, 'Upstream' => 4, 'DNSBL_Off&emsp;(Disabled)' => 1], array_map('intval', $stats['dnsblgpblock']));
	}

	/** Metrics, run in this process: DNSBL running, the export and client-IP reporting on, the publication folder ready. */
	private function metricsBox(): void
	{
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], [
			'dnsbl' => PfbToggle::On, 'pfb_dns' => PfbToggle::On, 'enable' => PfbToggle::On,
			'metrics_enabled' => "{$this->dir}/etc/pfb_metrics_enabled", 'metrics_lock' => "{$this->dir}/etc/pfb_metrics.lock",
			'metrics_dir_missing' => "{$this->dir}/etc/dir_missing", 'metrics_sentinel_missing' => "{$this->dir}/etc/sentinel_missing",
			'log' => "{$this->dir}/pfblockerng.log", 'errlog' => "{$this->dir}/error.log",
		]);
		$GLOBALS['config'] = [];
		config_set_path('installedpackages/pfblockerng/config/0', ['enable_cb' => 'on', 'pfb_metrics_export' => 'on', 'pfb_metrics_client_ip' => 'on']);
		touch($GLOBALS['pfb']['metrics_enabled']);
	}

	/**
	 * Scenario: the metrics job exports the statistics Core serves, and the client epochs Core granted them under.
	 * Given Core granting client addresses under one epoch in both databases,
	 * When the job collects,
	 * Then the DNSBL groups and the Resolver queries are Core's, and the epochs are kept per database for the publication.
	 */
	public function testTheMetricsJobCollectsTheStatisticsCoreServes(): void
	{
		$this->metricsBox();
		$core = static fn (string $method, array $params): array => match ($method) {
			'GetDNSBLStats' => ['status' => 200, 'body' => self::dnsblStats(self::EPOCH), 'error' => NULL],
			'GetResolverStats' => ['status' => 200, 'body' => self::resolverStats(self::EPOCH), 'error' => NULL],
			default => ['status' => 0, 'body' => NULL, 'error' => 'down'],
		};
		$GLOBALS['pfb_test_core_call'] = $core;

		$s = pfb_metrics_collect($core);

		$this->assertTrue($s['source_up']['dnsbl_db'] && $s['source_up']['resolver_db'], json_encode($s['source_up']));
		$this->assertSame(['Upstream' => 4, 'DNSBL_Ads' => 7, 'DNSBL_Off' => 1], array_column($s['dnsbl_groups'], 'counter', 'group'));
		$this->assertSame(42, $s['resolver_queries']);
		$this->assertSame(['dnsbl' => self::EPOCH, 'resolver' => self::EPOCH], $s['client_policy_epochs']);
		$this->assertStringContainsString('client_ip="198.51.100.7"', pfb_metrics_render($s));
	}

	/**
	 * Scenario: client-IP reporting turned off during collection.
	 * Given a job that collected client addresses under Core's epochs, and a published file from an earlier run,
	 * When Core no longer validates those epochs at publication (the owner turned reporting off meanwhile),
	 * Then nothing is published and the earlier file is removed; while Core still validates them, the file is published.
	 * Core is asked under the publication lock, with the epochs per database.
	 */
	public function testClientIpTurnedOffDuringCollectionIsRevalidatedBeforePublication(): void
	{
		$this->metricsBox();
		$valid = FALSE;
		$validations = [];
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params) use (&$valid, &$validations): array {
			if ($method === 'ValidateClientEpochs') {
				$free = pfb_metrics_lock(0.0);
				if ($free !== FALSE) {
					fclose($free);
				}
				$validations[] = [$params, $free === FALSE];
				return ['status' => 200, 'body' => ['valid' => $valid], 'error' => NULL];
			}
			return match ($method) {
				'GetDNSBLStats' => ['status' => 200, 'body' => self::dnsblStats(self::EPOCH), 'error' => NULL],
				'GetResolverStats' => ['status' => 200, 'body' => self::resolverStats(self::EPOCH), 'error' => NULL],
				default => ['status' => 0, 'body' => NULL, 'error' => 'down'],
			};
		};
		$s = pfb_metrics_collect($GLOBALS['pfb_test_core_call']);
		$body = pfb_metrics_render($s);
		$this->assertStringContainsString('client_ip="', $body, 'before: the body carries client addresses');
		file_put_contents("{$this->dir}/node/pfblockerng.prom", 'earlier');

		$this->assertFalse(pfb_metrics_publish($body, "{$this->dir}/node", 10.0, $s['client_policy_epochs']));
		$this->assertFileDoesNotExist("{$this->dir}/node/pfblockerng.prom");

		$valid = TRUE;
		$this->assertTrue(pfb_metrics_publish($body, "{$this->dir}/node", 10.0, $s['client_policy_epochs']));
		$this->assertSame($body, file_get_contents("{$this->dir}/node/pfblockerng.prom"));

		$asked = [['epochs' => ['dnsbl' => self::EPOCH, 'resolver' => self::EPOCH]], TRUE];
		$this->assertSame([$asked, $asked], $validations, 'each publication asks Core once, with the lock held');
	}
}
