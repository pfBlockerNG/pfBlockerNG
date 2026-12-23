<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #5638: an ET IQRisk feed (iprepdata.txt in its URL) belongs in an IPv4 group. In a DNSBL group its download
 * was refused on every Update. The DNSBL group page now refuses such an enabled Source and names its row, and an
 * Update that finds one already saved (an older config, a sync from another node) skips it before its download with
 * one log line, while the group's other Sources load as before. The page, the Update and the download step tell the
 * feed by one test, so they cannot disagree.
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
	 * @return array{checked: int, pending: bool, fail_left: bool}
	 */
	private function scheduledCheck(bool $is_dnsbl, string $url): array
	{
		global $pfb;
		$src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_cron.inc');
		$this->assertSame(1, preg_match("/(\\t+if \\(\\\$row\\['state'\\] == 'Hold' && file_exists\\(.*?\\n\\t+if \\(\\\$force_all\\) \\{.*?\\n\\t+\\}\\n)/s",
			$src, $m), 'the row region of the scheduled change check was not found');
		$dir = sys_get_temp_dir() . '/pfb_et_cron_' . getmypid() . '_' . uniqid();
		foreach (['folder', 'orig', 'state'] as $sub) {
			mkdir("{$dir}/{$sub}", 0755, TRUE);
		}
		$pfb['update_cron'] = FALSE;
		$pfb['scheduled_selected_ids'] = [];
		$header = 'ETIQRisk';
		$feed_id = ($is_dnsbl ? 'dnsbl:' : 'ipv4:') . $header;
		$pfbfolder = "{$dir}/folder";
		$pfborig = "{$dir}/orig";
		$state_dir = "{$dir}/state";
		$pfb['dnsdir'] = $is_dnsbl ? $pfbfolder : "{$dir}/dns";
		// A failed-download mark left by an Update from before this fix.
		touch("{$pfbfolder}/{$header}.fail");
		$this->assertTrue(pfb_schedule_state_set_pending([$feed_id => 1000], $state_dir));
		$scheduled_runtime = TRUE;
		$force_all = FALSE;
		$pending_ids = [$feed_id => TRUE];
		$row = ['header' => $header, 'state' => 'Enabled', 'url' => $url, 'format' => 'auto'];
		$vtype = '_v4';
		$srcint = FALSE;
		$checked = 0;
		$check = static function () use (&$checked): void {
			$checked++;
		};
		eval("foreach ([0] as \$pfb_test_iter) {\n{$m[1]}\n}\n");
		$state = pfb_schedule_state_read($state_dir);
		$fail_left = file_exists("{$pfbfolder}/{$header}.fail");
		rmdir_recursive($dir);
		return [
			'checked' => $checked,
			'pending' => array_key_exists('pending_occurrence', $state['items'][$feed_id] ?? []),
			'fail_left' => $fail_left,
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
}
