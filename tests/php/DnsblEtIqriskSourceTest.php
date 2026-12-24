<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #5638: an ET IQRisk feed (iprepdata.txt in its URL) belongs in an IPv4 group. In a DNSBL group its download
 * was refused on every Update. The DNSBL group page now refuses such an enabled Source and names its row, and an
 * Update that finds one already saved (an older config, a sync from another node) skips it before its download with
 * one line on the error log, while the group's other Sources load as before. A scheduled check skips it the same way
 * and writes that line on the normal log only, so a later check does not repeat it on the error log. No Update pass
 * starts. The group's one failed-download entry closes only when it names this header and no other enabled row of the
 * group still has a .fail mark. The .fail mark goes, unless another enabled row of any DNSBL group that is not an
 * ET IQRisk Source has this header: the two rows share one .fail file, so the mark stays and the failed-download
 * entry stays open. An ET row does not count, or two ET rows would keep the mark and every tick would be due. The
 * list files stay, because they are named by the header and another row may share them, and so does an old .update
 * marker, which nothing reads for a skipped row. The page, the Update and the download step
 * tell the feed by one test, so they cannot disagree.
 *
 * The page and the Update loop carry top-level execution, so their regions are eval-extracted from the real source.
 */
final class DnsblEtIqriskSourceTest extends TestCase
{
	// Address hosts: the page's URL check resolves a host name, and these tests make no lookup.
	private const ET_URL = 'https://192.0.2.10/0123456789abcdef/reputation/iprepdata.txt.gz';
	private const DNSBL_URL = 'https://192.0.2.11/hosts.txt';

	private static string $rowHead = '';

	private array $savedPost = [];
	private mixed $savedPfb = NULL;
	private string $log = '';
	private string $errlog = '';

	public static function setUpBeforeClass(): void
	{
		$page = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_category_edit.php');
		self::assertNotSame('', $page);
		if (!function_exists('pfb_category_oracle_et_iqrisk_state_loop')) {
			self::assertSame(1, preg_match(
				'/(foreach \(\$_POST as \$key => \$value\) \{.*\})\s*foreach \(pfb_adv_alias_field_errors\(\$_POST\) as \$pfb_alias_error\)/s',
				$page,
				$m
			), 'the source state loop of the group page was not found');
			eval('function pfb_category_oracle_et_iqrisk_state_loop(string $type): array {'
				. ' global $pfb; $input_errors = array(); $line = 1;' . $m[1] . ' return $input_errors; }');
		}

		$apply = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		self::assertIsString($apply);
		$start = strpos($apply, "\t\t\t\t\t\t\t// Empty header field validation check\n");
		self::assertNotFalse($start, 'the head of the DNSBL Source loop was not found');
		$end = strpos($apply, "\t\t\t\t\t\t\t\$rev_format\t= FALSE;", $start);
		self::assertNotFalse($end, 'the end of the head of the DNSBL Source loop was not found');
		self::$rowHead = substr($apply, $start, $end - $start);
	}

	protected function setUp(): void
	{
		$this->savedPost = $_POST;
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$_POST = [];
		$this->log = (string) tempnam(sys_get_temp_dir(), 'pfb_et_log_');
		$this->errlog = (string) tempnam(sys_get_temp_dir(), 'pfb_et_err_');
		$GLOBALS['pfb']['log'] = $this->log;
		$GLOBALS['pfb']['errlog'] = $this->errlog;
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
	}

	protected function tearDown(): void
	{
		$_POST = $this->savedPost;
		$GLOBALS['pfb'] = $this->savedPfb;
		@unlink($this->log);
		@unlink($this->errlog);
	}

	/** @return list<string> the errors the group page's source checks give for one source row */
	private function pageErrors(string $type, string $state, string $url, string $header = 'ETIQRisk'): array
	{
		$_POST = ['format-0' => 'auto', 'state-0' => $state, 'url-0' => $url, 'header-0' => $header];
		return pfb_category_oracle_et_iqrisk_state_loop($type);
	}

	/**
	 * DNSBL groups the skip reads when it decides whether this header is still in use.
	 *
	 * @param list<array<string, mixed>> $groups
	 */
	private function withDnsblGroups(array $groups, callable $body): mixed
	{
		$saved = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		config_set_path('installedpackages/pfblockerngdnsbl/config', $groups);
		try {
			return $body();
		} finally {
			if ($saved === NULL) {
				unset($GLOBALS['config']);
			} else {
				$GLOBALS['config'] = $saved;
			}
		}
	}

	/** @return list<string> the errors that name an ET IQRisk feed */
	private static function etErrors(array $errors): array
	{
		return array_values(array_filter($errors, static fn (string $e): bool => str_contains($e, 'ET IQRisk')));
	}

	public function testTheDnsblGroupPageRefusesAnEnabledEtIqriskSourceAndNamesItsRow(): void
	{
		$errors = self::etErrors($this->pageErrors('DNSBL', 'Enabled', self::ET_URL));

		$this->assertSame(['DNSBL Source Definitions, Line 1: the ET IQRisk feed [ ETIQRisk ] belongs in an IPv4 group.'
			. ' Add it as a Source of an IPv4 group, or disable or remove this row.'], $errors);
	}

	/** @return array<string, array{string, string, string}> */
	public static function acceptedSourceProvider(): array
	{
		return [
			'a disabled ET IQRisk row of a DNSBL group' => ['DNSBL', 'Disabled', self::ET_URL],
			'an ET IQRisk row of an IPv4 group'         => ['IPv4', 'Enabled', self::ET_URL],
			'another DNSBL Source'                      => ['DNSBL', 'Enabled', self::DNSBL_URL],
		];
	}

	#[DataProvider('acceptedSourceProvider')]
	public function testOtherSourcesAreNotRefusedAsEtIqrisk(string $type, string $state, string $url): void
	{
		$this->assertSame([], self::etErrors($this->pageErrors($type, $state, $url)));
	}

	/**
	 * Run the head of the DNSBL Source loop over $rows.
	 * @param list<array<string, string>> $rows
	 * @return list<string> the headers of the rows that go on to their download
	 */
	private function dnsblRowsGoingOn(array $rows): array
	{
		global $pfb;
		$logtab = '';
		$going = [];
		// The region's own 'continue' skips a row, as in the loop it comes from.
		eval('foreach ($rows as $key => $row) { if (!empty($row[\'url\']) && $row[\'state\'] != \'Disabled\') {'
			. self::$rowHead . ' $going[] = $header; } }');
		return $going;
	}

	public function testAnUpdateSkipsASavedEtIqriskSourceOfADnsblGroupBeforeItsDownloadAndLoadsTheOthers(): void
	{
		$rows = [
			['url' => self::ET_URL, 'state' => 'Enabled', 'header' => 'ETIQRisk', 'format' => 'auto'],
			['url' => self::DNSBL_URL, 'state' => 'Enabled', 'header' => 'Hosts', 'format' => 'auto'],
		];

		$this->assertSame(['Hosts'], $this->dnsblRowsGoingOn($rows), 'the ET IQRisk Source is skipped, the other one goes on');
		$errlog = (string) file_get_contents($this->errlog);
		$this->assertSame(1, substr_count($errlog, 'ET IQRisk'), "one line says why: {$errlog}");
		$this->assertStringContainsString('[ ETIQRisk ]', $errlog);
		$this->assertStringContainsString('belongs in an IPv4 group', $errlog);
		$this->assertStringContainsString('belongs in an IPv4 group', (string) file_get_contents($this->log));
	}

	public function testAnUpdateClearsTheFailedDownloadMarkOfTheEtIqriskSourceItSkips(): void
	{
		global $pfb;
		$dir = sys_get_temp_dir() . '/pfb_et_fail_' . getmypid() . '_' . uniqid();
		mkdir($dir, 0755, TRUE);
		$pfb['dnsdir'] = $dir;
		// Before this fix, each Update dropped the download and marked it failed (yellow on the group page).
		touch("{$dir}/ETIQRisk.fail");
		touch("{$dir}/Hosts.fail");
		$rows = [
			['url' => self::ET_URL, 'state' => 'Enabled', 'header' => 'ETIQRisk', 'format' => 'auto'],
			['url' => self::DNSBL_URL, 'state' => 'Enabled', 'header' => 'Hosts', 'format' => 'auto'],
		];

		$this->dnsblRowsGoingOn($rows);
		$et_left = file_exists("{$dir}/ETIQRisk.fail");
		$other_left = file_exists("{$dir}/Hosts.fail");
		rmdir_recursive($dir);

		$this->assertFalse($et_left, 'the skipped Source is not a failed download, and its mark would retry every tick');
		$this->assertTrue($other_left, 'the mark of a Source that goes on to its download is left to that download');
	}

	public function testACustomListRowIsNotTakenForAnEtIqriskFeed(): void
	{
		$rows = [['url' => 'iprepdata.txt', 'state' => 'Enabled', 'header' => 'Mine_custom', 'custom' => 'x', 'format' => 'auto']];

		$this->assertSame(['Mine_custom'], $this->dnsblRowsGoingOn($rows));
	}

	/** @return array<string, array{string, bool}> */
	public static function feedUrlProvider(): array
	{
		return [
			'an ET IQRisk download'        => [self::ET_URL, TRUE],
			'its plain name'               => ['https://192.0.2.12/iprepdata.txt', TRUE],
			'another feed'                 => [self::DNSBL_URL, FALSE],
			'a name that only starts so'   => ['https://192.0.2.12/iprepdata.tx', FALSE],
		];
	}

	/** The page and the Update use the test the download step and the IP loop use. */
	#[DataProvider('feedUrlProvider')]
	public function testOneTestTellsAnEtIqriskFeed(string $url, bool $et): void
	{
		$this->assertSame($et, pfb_feed_url_is_et_iqrisk($url));
		$this->assertSame($et ? 1 : 0, count(self::etErrors($this->pageErrors('DNSBL', 'Enabled', $url))));
		$going = $this->dnsblRowsGoingOn([['url' => $url, 'state' => 'Enabled', 'header' => 'Row', 'format' => 'auto']]);
		$this->assertSame($et ? [] : ['Row'], $going);
	}

	public function testNoOtherPlaceTellsAnEtIqriskFeedItsOwnWay(): void
	{
		$root = dirname(__DIR__, 2) . '/src/usr/local';
		$files = array_merge(glob("{$root}/pkg/pfblockerng/*.inc") ?: [], glob("{$root}/www/pfblockerng/*.php") ?: []);
		$found = [];
		foreach ($files as $file) {
			$lines = file($file) ?: [];
			foreach ($lines as $n => $text) {
				if (preg_match("/(strpos|str_contains)\\([^;]*'iprepdata\\.txt'/", $text) === 1) {
					$in = $n > 0 && str_contains($lines[$n - 1], 'function pfb_feed_url_is_et_iqrisk(');
					$found[] = $in ? 'pfb_feed_url_is_et_iqrisk()' : basename($file) . ':' . ($n + 1);
				}
			}
		}
		$this->assertSame(['pfb_feed_url_is_et_iqrisk()'], $found, 'only pfb_feed_url_is_et_iqrisk() tests the URL; each place calls it');
	}

	/**
	 * Run the row region of the scheduled change check (pfblockerng_sync_cron()) for one enabled Source.
	 *
	 * @param array{custom?:string, widget_header?:string, staged?:bool, siblings?:list<array{header:string, state?:string, url?:string, fail?:bool}>} $extra
	 *        custom: the row is a Custom List. widget_header: the group's failed-download entry names this header.
	 *        staged: the row and another feed already have a list on disk.
	 *        siblings: the group's other rows. fail: that row has a .fail mark.
	 * @return array{checked:int, pending:bool, fail_left:bool, update_cron:bool, err_skip_lines:int, log_skip_lines:int, widget_open:bool, staged_left:array<string,bool>, other_left:bool}
	 */
	private function scheduledCheck(bool $is_dnsbl, string $url, array $extra = []): array
	{
		global $pfb;
		$src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_cron.inc');
		$this->assertSame(1, preg_match("/(\\t+if \\(\\\$row\\['state'\\] == 'Hold' && file_exists\\(.*?\\n\\t+if \\(\\\$force_all\\) \\{.*?\\n\\t+\\}\\n)/s",
			$src, $m), 'the row region of the scheduled change check was not found');
		$dir = sys_get_temp_dir() . '/pfb_et_cron_' . getmypid() . '_' . uniqid();
		foreach (['folder', 'orig', 'state', 'db'] as $sub) {
			mkdir("{$dir}/{$sub}", 0755, TRUE);
		}
		$pfb['update_cron'] = FALSE;
		$pfb['scheduled_selected_ids'] = [];
		$header = 'ETIQRisk';
		$aliasname = 'Ads';
		$list = ['aliasname' => $aliasname, 'action' => 'unbound'];
		$feed_id = ($is_dnsbl ? 'dnsbl:' : 'ipv4:') . $header;
		$pfbfolder = "{$dir}/folder";
		$pfborig = "{$dir}/orig";
		$state_dir = "{$dir}/state";
		$pfb['dnsdir'] = $is_dnsbl ? $pfbfolder : "{$dir}/dns";
		$pfb['dbdir'] = "{$dir}/db";
		// A failed-download mark left by an Update from before this fix.
		touch("{$pfbfolder}/{$header}.fail");
		$suffixes = ['.txt', '.update', '.bk', '_v4.ip', '_v6.ip'];
		if (!empty($extra['staged'])) {
			foreach ($suffixes as $suffix) {
				touch("{$pfbfolder}/{$header}{$suffix}");
				touch("{$pfbfolder}/Hosts{$suffix}");
			}
			// Not a staged list: a wide unlink of this header must not take it, nor a longer header.
			touch("{$pfbfolder}/{$header}.extra");
			touch("{$pfbfolder}/{$header}X.txt");
		}
		if (isset($extra['widget_header'])) {
			$alias = 'DNSBL_' . $aliasname;
			pfb_dnsbl_download_ledger_update(FALSE, $alias,
				"[ {$alias} - {$extra['widget_header']} ] Download FAIL", $pfb['dbdir']);
		}
		$this->assertTrue(pfb_schedule_state_set_pending([$feed_id => 1000], $state_dir));
		$scheduled_runtime = TRUE;
		$force_all = FALSE;
		$pending_ids = [$feed_id => TRUE];
		$row = ['header' => $header, 'state' => 'Enabled', 'url' => $url, 'format' => 'auto'];
		if (isset($extra['custom'])) {
			$row['custom'] = $extra['custom'];
		}
		$list['row'] = [$row];
		foreach ($extra['siblings'] ?? [] as $sibling) {
			$sib_header = $sibling['header'];
			$list['row'][] = [
				'header' => $sib_header,
				'state'  => $sibling['state'] ?? 'Enabled',
				'url'    => $sibling['url'] ?? self::DNSBL_URL,
				'format' => 'auto',
			];
			if (!empty($sibling['fail'])) {
				touch("{$pfbfolder}/{$sib_header}.fail");
			}
		}
		$vtype = '_v4';
		$srcint = FALSE;
		$checked = 0;
		$check = static function () use (&$checked): void {
			$checked++;
		};
		$err_before = substr_count((string) file_get_contents($this->errlog), 'skipped, not downloaded');
		$log_before = substr_count((string) file_get_contents($this->log), 'skipped, not downloaded');
		eval("foreach ([0] as \$pfb_test_iter) {\n{$m[1]}\n}\n");
		$state = pfb_schedule_state_read($state_dir);
		$fail_left = file_exists("{$pfbfolder}/{$header}.fail");
		$alias = 'DNSBL_' . $aliasname;
		$ledger = pfb_sync_status_read_all($pfb['dbdir']);
		$staged_left = [];
		foreach ($suffixes as $suffix) {
			$staged_left[$suffix] = file_exists("{$pfbfolder}/{$header}{$suffix}");
		}
		$other_left = file_exists("{$pfbfolder}/{$header}.extra") && file_exists("{$pfbfolder}/{$header}X.txt");
		foreach ($suffixes as $suffix) {
			$other_left = $other_left && file_exists("{$pfbfolder}/Hosts{$suffix}");
		}
		$update_cron = $pfb['update_cron'] === TRUE;
		$err_skip_lines = substr_count((string) file_get_contents($this->errlog), 'skipped, not downloaded') - $err_before;
		$log_skip_lines = substr_count((string) file_get_contents($this->log), 'skipped, not downloaded') - $log_before;
		$widget_open = isset($ledger['dnsbl'][$alias]['download']);
		rmdir_recursive($dir);
		return [
			'checked' => $checked,
			'pending' => array_key_exists('pending_occurrence', $state['items'][$feed_id] ?? []),
			'fail_left' => $fail_left,
			'update_cron' => $update_cron,
			'err_skip_lines' => $err_skip_lines,
			'log_skip_lines' => $log_skip_lines,
			'widget_open' => $widget_open,
			'staged_left' => $staged_left,
			'other_left' => $other_left,
		];
	}

	public function testTheScheduledCheckDoesNotContactAnEtIqriskSourceOfADnsblGroup(): void
	{
		$result = $this->scheduledCheck(TRUE, self::ET_URL);

		$this->assertSame(0, $result['checked'], 'the Update skips it, so the scheduled check does not download it either');
		$this->assertFalse($result['pending'], 'its scheduled run ends, as it would load nothing');
		$this->assertFalse($result['fail_left'], 'its failed-download mark goes, as a Hold row\'s does, so the tick stops retrying it');
	}

	/** @return array<string, array{bool, string}> */
	public static function scheduledCheckedProvider(): array
	{
		return [
			'an ET IQRisk Source of an IPv4 group' => [FALSE, self::ET_URL],
			'another DNSBL Source'                 => [TRUE, self::DNSBL_URL],
		];
	}

	#[DataProvider('scheduledCheckedProvider')]
	public function testTheScheduledCheckStillChecksOtherSources(bool $is_dnsbl, string $url): void
	{
		$result = $this->scheduledCheck($is_dnsbl, $url);
		$this->assertSame(1, $result['checked']);
		$this->assertTrue($result['fail_left'], 'a Source that is checked keeps its mark until its download');
	}

	public function testTheScheduledCheckClosesTheWidgetEntryThatNamesThisHeaderAndLogsTheSkipOnce(): void
	{
		$result = $this->scheduledCheck(TRUE, self::ET_URL, ['widget_header' => 'ETIQRisk']);

		$this->assertFalse($result['widget_open'], 'the failed-download entry that names this header is closed');
		$this->assertSame(0, $result['err_skip_lines'], 'a scheduled check does not repeat the skip on the error log');
		$this->assertSame(1, $result['log_skip_lines'], 'the skip line stays on the normal log');
		$this->assertFalse($result['update_cron'], 'the check does not start an Update pass');
		$this->assertSame(0, $result['checked'], 'closing the entry does not download the feed');
	}

	public function testTheScheduledCheckLeavesTheWidgetEntryOfAnotherFeedInTheGroup(): void
	{
		$result = $this->scheduledCheck(TRUE, self::ET_URL, ['widget_header' => 'Hosts']);

		$this->assertTrue($result['widget_open'], 'an entry that names another feed of the same group stays open');
		$this->assertFalse($result['update_cron'], 'the check does not start an Update pass');
		$this->assertSame(0, $result['err_skip_lines'], 'a scheduled check does not repeat the skip on the error log');
		$this->assertSame(1, $result['log_skip_lines'], 'the skip line stays on the normal log');
	}

	public function testTheScheduledCheckLeavesTheWidgetOpenWhenAnotherEnabledRowFailed(): void
	{
		$result = $this->scheduledCheck(TRUE, self::ET_URL, [
			'widget_header' => 'ETIQRisk',
			'siblings' => [
				['header' => 'Hosts', 'state' => 'Enabled', 'url' => self::DNSBL_URL, 'fail' => TRUE],
			],
		]);

		$this->assertTrue($result['widget_open'], 'the group still has a failed download, so its one entry stays open');
		$this->assertSame(0, $result['checked'], 'leaving the entry open does not download the ET feed');
	}

	public function testTheScheduledCheckDoesNotCloseTheWidgetWhenTheEntryNamesALongerHeader(): void
	{
		$result = $this->scheduledCheck(TRUE, self::ET_URL, [
			'widget_header' => 'ETIQRisk2',
			'siblings' => [
				['header' => 'ETIQRisk2', 'state' => 'Enabled', 'url' => self::DNSBL_URL],
			],
		]);

		$this->assertTrue($result['widget_open'], 'ETIQRisk2 only starts with this header; the entry that names it stays open');
	}

	public function testTheScheduledCheckClosesTheWidgetWhenALongerHeaderDidNotFail(): void
	{
		$result = $this->scheduledCheck(TRUE, self::ET_URL, [
			'widget_header' => 'ETIQRisk',
			'siblings' => [
				['header' => 'ETIQRisk2', 'state' => 'Enabled', 'url' => self::DNSBL_URL],
			],
		]);

		$this->assertFalse($result['widget_open'], 'the entry names this header, and ETIQRisk2 has no failed-download mark');
	}

	public function testTheScheduledCheckClosesTheWidgetWhenOnlyADisabledRowFailed(): void
	{
		$result = $this->scheduledCheck(TRUE, self::ET_URL, [
			'widget_header' => 'ETIQRisk',
			'siblings' => [
				['header' => 'Hosts', 'state' => 'Disabled', 'url' => self::DNSBL_URL, 'fail' => TRUE],
			],
		]);

		$this->assertFalse($result['widget_open'], 'a disabled row is not an enabled download, so the entry that names this header closes');
	}

	/** @return list<array<string, mixed>> this header once enabled; a disabled row and a disabled group reuse it */
	private function onlyThisEnabledHeader(): array
	{
		return [
			[
				'aliasname' => 'Ads',
				'action' => 'unbound',
				'row' => [
					['header' => 'ETIQRisk', 'state' => 'Enabled', 'url' => self::ET_URL],
					['header' => 'ETIQRisk', 'state' => 'Disabled', 'url' => self::DNSBL_URL],
				],
			],
			[
				'aliasname' => 'Off',
				'action' => 'Disabled',
				'row' => [
					['header' => 'ETIQRisk', 'state' => 'Enabled', 'url' => self::DNSBL_URL],
				],
			],
		];
	}

	/** @return list<array<string, mixed>> this header, and another DNSBL group that also uses it */
	private function headerSharedWithAnotherGroup(): array
	{
		return [
			[
				'aliasname' => 'Ads',
				'action' => 'unbound',
				'row' => [
					['header' => 'ETIQRisk', 'state' => 'Enabled', 'url' => self::ET_URL],
				],
			],
			[
				'aliasname' => 'Other',
				'action' => 'unbound',
				'row' => [
					['header' => 'ETIQRisk', 'state' => 'Enabled', 'url' => self::DNSBL_URL],
				],
			],
		];
	}

	public function testTheScheduledCheckKeepsTheStagedListAndDropsTheFailedDownloadMark(): void
	{
		$result = $this->withDnsblGroups($this->onlyThisEnabledHeader(), fn () => $this->scheduledCheck(TRUE, self::ET_URL, ['staged' => TRUE]));

		foreach (['.txt', '.bk', '_v4.ip', '_v6.ip'] as $suffix) {
			$this->assertTrue($result['staged_left'][$suffix], "the list named by this header stays ({$suffix})");
		}
		$this->assertFalse($result['fail_left'], 'the failed-download mark goes');
		$this->assertTrue($result['other_left'], 'another feed, and a file that is not this list, stay on disk');
	}

	public function testTheScheduledCheckKeepsTheSharedListWhenAnotherDnsblGroupHasThatHeader(): void
	{
		$result = $this->withDnsblGroups(
			$this->headerSharedWithAnotherGroup(),
			fn () => $this->scheduledCheck(TRUE, self::ET_URL, ['staged' => TRUE])
		);

		$this->assertTrue($result['staged_left']['.txt'], 'the shared list stays');
		$this->assertTrue($result['fail_left'], 'that other row is not an ET IQRisk Source, so the shared .fail mark stays');
	}

	/**
	 * @param list<array<string, mixed>> $groups
	 * @return array{left:array<string, bool>, other:bool}
	 */
	private function updateSkipFiles(array $groups): array
	{
		return $this->withDnsblGroups($groups, function (): array {
			global $pfb;
			$dir = sys_get_temp_dir() . '/pfb_et_stage_' . getmypid() . '_' . uniqid();
			mkdir($dir, 0755, TRUE);
			$pfb['dnsdir'] = $dir;
			$suffixes = ['.txt', '.update', '.bk', '.fail', '_v4.ip', '_v6.ip'];
			foreach (['ETIQRisk', 'Hosts'] as $name) {
				foreach ($suffixes as $suffix) {
					touch("{$dir}/{$name}{$suffix}");
				}
			}
			touch("{$dir}/ETIQRisk.extra");
			touch("{$dir}/ETIQRiskX.txt");
			$rows = [
				['url' => self::ET_URL, 'state' => 'Enabled', 'header' => 'ETIQRisk', 'format' => 'auto'],
				['url' => self::DNSBL_URL, 'state' => 'Enabled', 'header' => 'Hosts', 'format' => 'auto'],
			];

			$this->dnsblRowsGoingOn($rows);
			$left = [];
			foreach ($suffixes as $suffix) {
				$left[$suffix] = file_exists("{$dir}/ETIQRisk{$suffix}");
			}
			$other = file_exists("{$dir}/ETIQRisk.extra") && file_exists("{$dir}/ETIQRiskX.txt");
			foreach ($suffixes as $suffix) {
				$other = $other && file_exists("{$dir}/Hosts{$suffix}");
			}
			rmdir_recursive($dir);

			return ['left' => $left, 'other' => $other];
		});
	}

	public function testAnUpdateKeepsTheStagedListAndDropsTheFailedDownloadMark(): void
	{
		$found = $this->updateSkipFiles($this->onlyThisEnabledHeader());

		foreach (['.txt', '.bk', '_v4.ip', '_v6.ip'] as $suffix) {
			$this->assertTrue($found['left'][$suffix], "the Update leaves the list named by this header ({$suffix})");
		}
		$this->assertFalse($found['left']['.fail'], 'the failed-download mark goes');
		$this->assertTrue($found['other'], 'another feed, and a file that is not this list, stay on disk');
	}

	public function testAnUpdateKeepsTheSharedListWhenAnotherDnsblGroupHasThatHeader(): void
	{
		$found = $this->updateSkipFiles($this->headerSharedWithAnotherGroup());

		$this->assertTrue($found['left']['.txt'], 'the shared list stays');
		$this->assertTrue($found['left']['.fail'], 'that other row is not an ET IQRisk Source, so the shared .fail mark stays');
		$this->assertTrue($found['other'], 'another feed, and a file that is not this list, stay on disk');
	}

	/** print_input_errors() escapes each error, so the page stores the header raw and the box escapes it once. */
	public function testTheDnsblGroupPageShowsTheEtHeaderEscapedOnce(): void
	{
		$header = 'A<B&C"D';
		$errors = self::etErrors($this->pageErrors('DNSBL', 'Enabled', self::ET_URL, $header));

		$this->assertCount(1, $errors);
		$this->assertStringContainsString('[ A<B&C"D ]', $errors[0], 'the stored error keeps the header raw');
		$shown = htmlspecialchars($errors[0]);
		$this->assertStringContainsString('[ A&lt;B&amp;C&quot;D ]', $shown, "the box shows the header once: {$shown}");
		$this->assertStringNotContainsString('&amp;lt;', $shown);
		$this->assertStringNotContainsString('&amp;amp;', $shown);
	}

	public function testTheScheduledCheckStillChecksACustomListWhoseUrlNamesTheEtFile(): void
	{
		$result = $this->scheduledCheck(TRUE, 'iprepdata.txt', ['custom' => 'x']);

		$this->assertSame(1, $result['checked'], 'a Custom List is not an ET IQRisk feed');
		$this->assertTrue($result['fail_left'], 'its failed-download mark stays for its own download');
		$this->assertSame(0, $result['err_skip_lines'], 'it is not reported as a skipped ET feed');
		$this->assertSame(0, $result['log_skip_lines'], 'it is not reported as a skipped ET feed');
	}

	/** @return array<string, array{bool}> */
	public static function sharedHeaderOrderProvider(): array
	{
		return [
			'the ET row first'   => [TRUE],
			'the other row first' => [FALSE],
		];
	}

	/**
	 * One enabled group whose rows share a header. $et_first puts the ET IQRisk Source ahead of the other row.
	 *
	 * @return list<array<string, string>>
	 */
	private function sharedHeaderRows(bool $et_first): array
	{
		$et = ['url' => self::ET_URL, 'state' => 'Enabled', 'header' => 'ETIQRisk', 'format' => 'auto'];
		$other = ['url' => self::DNSBL_URL, 'state' => 'Enabled', 'header' => 'ETIQRisk', 'format' => 'auto'];
		return $et_first ? [$et, $other] : [$other, $et];
	}

	/** @return list<array<string, string>> two enabled ET IQRisk Sources, one header */
	private function twoEtRows(): array
	{
		$row = ['url' => self::ET_URL, 'state' => 'Enabled', 'header' => 'ETIQRisk', 'format' => 'auto'];
		return [$row, $row];
	}

	/**
	 * Run the scheduled-check row region once per row, in order. The rows are the group, and the config.
	 *
	 * @param list<array<string, string>> $rows
	 * @return array{checked_urls:list<string>, fail_left:bool, widget_open:bool, update_cron:bool, selected:list<string>}
	 */
	private function scheduledRows(array $rows): array
	{
		return $this->withDnsblGroups([
			['aliasname' => 'Ads', 'action' => 'unbound', 'row' => $rows],
		], function () use ($rows): array {
			global $pfb;
			$src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_cron.inc');
			$this->assertSame(1, preg_match("/(\\t+if \\(\\\$row\\['state'\\] == 'Hold' && file_exists\\(.*?\\n\\t+if \\(\\\$force_all\\) \\{.*?\\n\\t+\\}\\n)/s",
				$src, $m), 'the row region of the scheduled change check was not found');
			$dir = sys_get_temp_dir() . '/pfb_et_share_' . getmypid() . '_' . uniqid();
			foreach (['folder', 'orig', 'db'] as $sub) {
				mkdir("{$dir}/{$sub}", 0755, TRUE);
			}
			$pfbfolder = "{$dir}/folder";
			$pfborig = "{$dir}/orig";
			$pfb['dnsdir'] = $pfbfolder;
			$pfb['dbdir'] = "{$dir}/db";
			$pfb['update_cron'] = FALSE;
			$pfb['scheduled_selected_ids'] = [];
			touch("{$pfbfolder}/ETIQRisk.fail");
			pfb_dnsbl_download_ledger_update(FALSE, 'DNSBL_Ads', '[ DNSBL_Ads - ETIQRisk ] Download FAIL', $pfb['dbdir']);
			$list = ['aliasname' => 'Ads', 'action' => 'unbound', 'row' => $rows];
			$is_dnsbl = TRUE;
			$scheduled_runtime = TRUE;
			$force_all = FALSE;
			$pending_ids = [];
			$vtype = '_v4';
			$srcint = FALSE;
			$state_dir = "{$dir}/state";
			$checked_urls = [];
			$check = static function ($feed_id, $header, $url) use (&$checked_urls): void {
				$checked_urls[] = $url;
			};
			foreach ($rows as $row) {
				$header = (string) $row['header'];
				$feed_id = 'dnsbl:' . $header;
				eval("foreach ([0] as \$pfb_test_iter) {\n{$m[1]}\n}\n");
			}
			$fail_left = file_exists("{$pfbfolder}/ETIQRisk.fail");
			$ledger = pfb_sync_status_read_all($pfb['dbdir']);
			$widget_open = isset($ledger['dnsbl']['DNSBL_Ads']['download']);
			$update_cron = $pfb['update_cron'] === TRUE;
			$selected = array_keys($pfb['scheduled_selected_ids']);
			rmdir_recursive($dir);
			return [
				'checked_urls' => $checked_urls,
				'fail_left'    => $fail_left,
				'widget_open'  => $widget_open,
				'update_cron'  => $update_cron,
				'selected'     => $selected,
			];
		});
	}

	/**
	 * @param list<array<string, string>> $rows
	 * @return array{going:list<string>, fail_left:bool, update_cron:bool}
	 */
	private function updateRows(array $rows): array
	{
		return $this->withDnsblGroups([
			['aliasname' => 'Ads', 'action' => 'unbound', 'row' => $rows],
		], function () use ($rows): array {
			global $pfb;
			$dir = sys_get_temp_dir() . '/pfb_et_ushare_' . getmypid() . '_' . uniqid();
			mkdir($dir, 0755, TRUE);
			$pfb['dnsdir'] = $dir;
			$pfb['update_cron'] = FALSE;
			touch("{$dir}/ETIQRisk.fail");
			$going = $this->dnsblRowsGoingOn($rows);
			$fail_left = file_exists("{$dir}/ETIQRisk.fail");
			$update_cron = $pfb['update_cron'] === TRUE;
			rmdir_recursive($dir);
			return ['going' => $going, 'fail_left' => $fail_left, 'update_cron' => $update_cron];
		});
	}

	#[DataProvider('sharedHeaderOrderProvider')]
	public function testTheScheduledCheckKeepsTheSharedFailMarkAndStillChecksTheOtherRow(bool $et_first): void
	{
		$result = $this->scheduledRows($this->sharedHeaderRows($et_first));

		$this->assertSame([self::DNSBL_URL], $result['checked_urls'], 'the other row shares this header, so its retry still runs');
		$this->assertSame(['dnsbl:ETIQRisk'], $result['selected'], 'the retry is the shared .fail mark, not a pending check');
		$this->assertTrue($result['fail_left'], 'the shared .fail mark stays');
		$this->assertTrue($result['widget_open'], 'the failed-download entry that names this header stays open');
	}

	public function testTheScheduledCheckDropsTheFailMarkWhenOnlyEtRowsShareTheHeader(): void
	{
		$result = $this->scheduledRows($this->twoEtRows());

		$this->assertSame([], $result['checked_urls'], 'neither ET row is checked');
		$this->assertSame([], $result['selected'], 'no pass is selected');
		$this->assertFalse($result['update_cron'], 'no Update pass is dispatched');
		$this->assertFalse($result['fail_left'], 'two ET rows do not keep the shared .fail mark');
	}

	#[DataProvider('sharedHeaderOrderProvider')]
	public function testAnUpdateKeepsTheSharedFailMarkAndStillTakesTheOtherRow(bool $et_first): void
	{
		$found = $this->updateRows($this->sharedHeaderRows($et_first));

		$this->assertSame(['ETIQRisk'], $found['going'], 'the row that is not an ET IQRisk Source still goes on');
		$this->assertTrue($found['fail_left'], 'the shared .fail mark stays');
	}

	public function testAnUpdateDropsTheFailMarkWhenOnlyEtRowsShareTheHeader(): void
	{
		$found = $this->updateRows($this->twoEtRows());

		$this->assertSame([], $found['going'], 'neither ET row goes on to a download');
		$this->assertFalse($found['update_cron'], 'no Update pass is dispatched');
		$this->assertFalse($found['fail_left'], 'two ET rows do not keep the shared .fail mark');
	}
}
