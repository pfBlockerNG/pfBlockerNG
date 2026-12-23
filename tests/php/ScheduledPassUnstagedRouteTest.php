<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A limited scheduled pass rebuilds a row with nothing staged, but it still respects the feed's
 * schedule:
 * - a row that is not due is rebuilt from its previous download ('.orig'), never fetched;
 * - a row that is not due and has neither a staged list nor a previous download (a RAM-disk boot
 *   wipes both) is fetched, as a full pass would, so the pass never publishes without it; while
 *   today's download failures have reached the Download Failure Threshold it is not fetched;
 * - a Hold row with nothing staged is rebuilt from its previous download only ("download once,
 *   never again"); with none it has no copy left to hold, so it is fetched once like any other row,
 *   due or not, and held again once staged;
 * - a row with neither a staged list nor a previous download is not fetched while today's download
 *   failures have reached the threshold, also when the pass selected it (cron selects a feed whose
 *   last download failed);
 * - a Custom_List is rebuilt from the configuration, which fetches nothing;
 * - a staged row keeps the routing it had: a staged Hold row still takes a GeoIP or ASN database
 *   refresh, and a staged row that is not due stays as it is.
 *
 * The row-selection and download-routing regions of the DNSBL and IP loops live inside
 * sync_package_pfblockerng() and are eval-extracted verbatim from the real source (house
 * precedent: DnsblFeedLineRoutingTest). The route is read from the line each row logs, and checked
 * against the reuse decision the download branch takes.
 */
final class ScheduledPassUnstagedRouteTest extends TestCase
{
	/** @var array<string, string> loop => region */
	private static array $regions = [];

	private string $dir = '';
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		if ($src === FALSE) {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_apply.inc');
		}
		$patterns = [
			'dnsbl' => '/(\t+\$txt_exists\t= file_exists\("\{\$pfbfolder\}\/\{\$header\}\.txt"\);\n.*?\$downloaded_fresh = FALSE;\n)/s',
			'ip'    => '/(\t+\$scheduled_family = .*?\$downloaded_fresh = FALSE;\n)/s',
		];
		foreach ($patterns as $loop => $pattern) {
			if (!preg_match($pattern, $src, $m)) {
				throw new RuntimeException("test bootstrap: {$loop} routing region not found");
			}
			// The region ends inside the rebuild branch it opens: close it after marking the row as routed.
			self::$regions[$loop] = "foreach ([0] as \$pfb_test_iter) {\n{$m[1]}\n\$reached = TRUE;\n}\n}\n";
		}
	}

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_sched_route_' . getmypid() . '_' . uniqid();
		foreach (['folder', 'orig'] as $sub) {
			mkdir("{$this->dir}/{$sub}", 0755, TRUE);
		}
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['dbdir'] = $this->dir;
		$GLOBALS['pfb']['skipfeed'] = 2;
		// A limited scheduled pass on which only the feed "due" is due.
		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		$GLOBALS['pfb']['scheduled_selected_ids'] = ['dnsbl:due' => TRUE, 'ipv4:due_v4' => TRUE];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/**
	 * Route one row through the region.
	 *
	 * @param array{state?: ?string, orig?: bool, custom?: bool, failures?: int, staged?: bool, format?: string,
	 *              rowFiles?: list<string>, dbFiles?: list<string>, script?: bool} $o
	 * @return array{route: string, log: string, script: mixed} route: 'exists' (kept as staged), 'reload',
	 *         'download', 'rebuilt' (a Custom_List) or 'skipped'
	 */
	private function routeRow(string $loop, string $header, array $o = []): array
	{
		global $pfb, $pfbarr;
		$o += ['state' => 'Enabled', 'orig' => FALSE, 'custom' => FALSE, 'failures' => 0, 'staged' => FALSE,
			'format' => 'auto', 'rowFiles' => [], 'dbFiles' => [], 'script' => FALSE];
		$alias = $loop === 'dnsbl' ? 'DNSBL_Test' : 'pfB_Test_v4';
		@unlink($pfb['errlog']);
		for ($i = 0; $i < $o['failures']; $i++) {
			file_put_contents($pfb['errlog'], date('Y-m-d H:i:s') . "  [ {$alias} - {$header} ] Download FAIL\n", FILE_APPEND);
		}
		$pfbfolder = "{$this->dir}/folder";
		$pfborig = "{$this->dir}/orig";
		if ($o['orig']) {
			file_put_contents("{$pfborig}/{$header}.orig", $loop === 'dnsbl' ? "example.com\n" : "198.51.100.1\n");
		}
		if ($o['staged']) {
			// An empty DNSBL list is a current-generation staging file.
			file_put_contents("{$pfbfolder}/{$header}.txt", $loop === 'dnsbl' ? '' : "198.51.100.1\n");
		}
		foreach ($o['rowFiles'] as $ext) {
			touch("{$pfbfolder}/{$header}{$ext}");
		}
		foreach ($o['dbFiles'] as $file) {
			touch("{$pfb['dbdir']}/{$file}");
		}
		$custom = $o['custom'];
		$row = ['header' => $header, 'state' => $o['state'], 'format' => $o['format'], 'url' => 'https://203.0.113.10/list.txt'];
		$list = ['vtype' => '_v4', 'action' => 'Deny'];
		$pfbarr = ['aaddrnot_in' => '', 'aaddrnot_out' => ''];
		$pfbreuse = '';
		$logtab = '';
		$mode = 'deny';
		$logging_type = '1';
		$filter_top1m = NULL;
		$script = $o['script'] ? "{$this->dir}/pre.sh" : FALSE;
		$pfb_row_script_pre = $pfb_script_pre = $script;
		$pfb_row_script_post = $pfb_script_post = FALSE;
		$lists_dnsbl_all = $pfb_py_feeds = $pfb_alias_lists_all = [];
		$alias_cnt = 0;
		$reached = FALSE;
		@unlink($pfb['log']);
		eval(self::$regions[$loop]);
		$log = (string) @file_get_contents($pfb['log']);
		$kept = $loop === 'dnsbl' ? $pfb_row_script_pre : $pfb_script_pre;
		if (str_contains($log, "[ {$header} ] exists.") || str_contains($log, "[ {$header} ] static hold.")) {
			return ['route' => 'exists', 'log' => $log, 'script' => $kept];
		}
		if (!$reached) {
			return ['route' => 'skipped', 'log' => $log, 'script' => $kept];
		}
		if ($custom) {
			return ['route' => 'rebuilt', 'log' => $log, 'script' => $kept];
		}
		$reuse = $loop === 'dnsbl'
			? $pfbreuse_effective && file_exists("{$pfborig}/{$header}.orig")
			: pfb_ip_reuse_skip_active($pfbreuse_on, $orig_exists_if_reused, FALSE);
		$route = str_contains($log, "[ {$header} ] Reload") ? 'reload' : 'download';
		if ($route === 'download') {
			$this->assertStringContainsString("[ {$header} ] Downloading update", $log, 'a routed row logs its route');
		}
		$this->assertSame($route === 'reload', $reuse, 'the download branch takes the route the row logged');
		return ['route' => $route, 'log' => $log, 'script' => $kept];
	}

	private function route(string $loop, string $header, string $state, bool $orig, bool $custom = FALSE): string
	{
		return $this->routeRow($loop, $header, ['state' => $state, 'orig' => $orig, 'custom' => $custom])['route'];
	}

	/** @return array<string, array{string, string, string, bool, bool, string}> */
	public static function routeProvider(): array
	{
		return [
			// loop, header, state, .orig present, Custom_List => route
			'DNSBL Hold row not due, with its download'        => ['dnsbl', 'later', 'Hold', TRUE, FALSE, 'reload'],
			'DNSBL feed not due, with its download'            => ['dnsbl', 'later', 'Enabled', TRUE, FALSE, 'reload'],
			'DNSBL feed not due, never downloaded'             => ['dnsbl', 'later', 'Enabled', FALSE, FALSE, 'download'],
			'DNSBL Hold row not due, never downloaded'         => ['dnsbl', 'later', 'Hold', FALSE, FALSE, 'download'],
			'DNSBL Custom_List not due'                        => ['dnsbl', 'later', 'Enabled', FALSE, TRUE, 'rebuilt'],
			'DNSBL due feed, with its download'                => ['dnsbl', 'due', 'Enabled', TRUE, FALSE, 'download'],
			'DNSBL due Hold row, with its download'            => ['dnsbl', 'due', 'Hold', TRUE, FALSE, 'reload'],
			'DNSBL due Hold row, never downloaded'             => ['dnsbl', 'due', 'Hold', FALSE, FALSE, 'download'],
			'DNSBL due feed, never downloaded'                 => ['dnsbl', 'due', 'Enabled', FALSE, FALSE, 'download'],
			'IPv4 Hold row not due, with its download'         => ['ip', 'later_v4', 'Hold', TRUE, FALSE, 'reload'],
			'IPv4 feed not due, with its download'             => ['ip', 'later_v4', 'Enabled', TRUE, FALSE, 'reload'],
			'IPv4 feed not due, never downloaded'              => ['ip', 'later_v4', 'Enabled', FALSE, FALSE, 'download'],
			'IPv4 Hold row not due, never downloaded'          => ['ip', 'later_v4', 'Hold', FALSE, FALSE, 'download'],
			'IPv4 Custom_List not due'                         => ['ip', 'later_v4', 'Enabled', FALSE, TRUE, 'rebuilt'],
			'IPv4 due feed, with its download'                 => ['ip', 'due_v4', 'Enabled', TRUE, FALSE, 'download'],
			'IPv4 due Hold row, with its download'             => ['ip', 'due_v4', 'Hold', TRUE, FALSE, 'reload'],
			'IPv4 due Hold row, never downloaded'              => ['ip', 'due_v4', 'Hold', FALSE, FALSE, 'download'],
			'IPv4 due feed, never downloaded'                  => ['ip', 'due_v4', 'Enabled', FALSE, FALSE, 'download'],
		];
	}

	#[DataProvider('routeProvider')]
	public function testALimitedPassRoutesAnUnstagedRowByItsSchedule(string $loop, string $header, string $state, bool $orig, bool $custom, string $expected): void
	{
		$this->assertSame($expected, $this->route($loop, $header, $state, $orig, $custom));
	}

	/** @return array<string, array{string, string}> */
	public static function loopProvider(): array
	{
		return ['DNSBL' => ['dnsbl', 'later'], 'IPv4' => ['ip', 'later_v4']];
	}

	#[DataProvider('loopProvider')]
	public function testAnUnstagedRowWithNoDownloadSaysWhyItIsFetchedOrNot(string $loop, string $header): void
	{
		$this->assertStringContainsString("[ {$header} ] not due, nothing staged and no previous download: fetching it.",
			$this->routeRow($loop, $header)['log']);
		$hold = $this->routeRow($loop, $header, ['state' => 'Hold'])['log'];
		$this->assertStringContainsString("[ {$header} ] not due, nothing staged and no previous download: fetching it.", $hold,
			'a Hold row with no copy left is fetched like any other row');
		$this->assertStringNotContainsString('waits for a full pass', $hold);
	}

	#[DataProvider('loopProvider')]
	public function testAnUnstagedRowAtTheFailureThresholdIsNotFetched(string $loop, string $header): void
	{
		$result = $this->routeRow($loop, $header, ['failures' => 2]);
		$this->assertSame('skipped', $result['route']);
		$this->assertStringContainsString("[ {$header} ] not due, download failure threshold reached: not fetched.", $result['log']);
		$this->assertSame('download', $this->routeRow($loop, $header, ['failures' => 1])['route'], 'under the threshold it is fetched');
	}

	/** @return array<string, array{string, string}> */
	public static function dueLoopProvider(): array
	{
		return ['DNSBL' => ['dnsbl', 'due'], 'IPv4' => ['ip', 'due_v4']];
	}

	#[DataProvider('dueLoopProvider')]
	public function testADueUnstagedHoldRowWithNoDownloadIsFetchedOnceThenHeld(string $loop, string $header): void
	{
		$result = $this->routeRow($loop, $header, ['state' => 'Hold']);
		$this->assertSame('download', $result['route'], 'a Hold row with no copy left is downloaded once');
		$this->assertStringNotContainsString('waits for a full pass', $result['log']);
		$this->assertStringNotContainsString('not due', $result['log']);
		$this->assertSame('exists', $this->routeRow($loop, $header, ['state' => 'Hold', 'staged' => TRUE, 'orig' => TRUE])['route'],
			'once staged, it is held again');
	}

	#[DataProvider('dueLoopProvider')]
	public function testADueUnstagedRowAtTheFailureThresholdIsNotFetched(string $loop, string $header): void
	{
		// Cron selects a feed whose last download failed, also once the threshold is reached.
		$result = $this->routeRow($loop, $header, ['failures' => 2, 'rowFiles' => ['.fail']]);
		$this->assertSame('skipped', $result['route']);
		$this->assertStringContainsString("[ {$header} ] download failure threshold reached: not fetched.", $result['log']);
		$this->assertSame('download', $this->routeRow($loop, $header, ['failures' => 1, 'rowFiles' => ['.fail']])['route'],
			'under the threshold it is fetched');
	}

	#[DataProvider('dueLoopProvider')]
	public function testADueUnstagedRowWithNoDownloadIsFetchedWithoutANotDueLine(string $loop, string $header): void
	{
		$result = $this->routeRow($loop, $header);
		$this->assertSame('download', $result['route']);
		$this->assertStringNotContainsString('not due', $result['log']);
	}

	#[DataProvider('loopProvider')]
	public function testAnUnstagedCustomListIsRebuiltPastTheThreshold(string $loop, string $header): void
	{
		$this->assertSame('rebuilt', $this->routeRow($loop, $header, ['custom' => TRUE, 'failures' => 2])['route']);
	}

	#[DataProvider('loopProvider')]
	public function testAnUnstagedRowWithNoStateIsRouted(string $loop, string $header): void
	{
		$this->assertSame('download', $this->routeRow($loop, $header, ['state' => NULL])['route']);
	}

	#[DataProvider('loopProvider')]
	public function testAnUnstagedRowThatIsNotDueKeepsItsScripts(string $loop, string $header): void
	{
		$result = $this->routeRow($loop, $header, ['orig' => TRUE, 'script' => TRUE]);
		$this->assertSame("{$this->dir}/pre.sh", $result['script'], 'the rebuild runs the row\'s scripts on its previous download');
	}

	/** @return array<string, array{array<string, mixed>, string}> */
	public static function stagedIpProvider(): array
	{
		return [
			'not due, with an update flag'                   => [['rowFiles' => ['.update']], 'exists'],
			'Hold, due, no flag'                             => [['state' => 'Hold', 'header' => 'due_v4'], 'exists'],
			'Hold, due, a failed download'                   => [['state' => 'Hold', 'header' => 'due_v4', 'rowFiles' => ['.fail']], 'download'],
			'Hold GeoIP, due, a GeoIP database refresh'      => [['state' => 'Hold', 'header' => 'due_v4', 'format' => 'geoip', 'dbFiles' => ['geoip.update']], 'download'],
			'Hold ASN, due, an ASN database refresh'         => [['state' => 'Hold', 'header' => 'due_v4', 'format' => 'asn', 'dbFiles' => ['asn.update']], 'download'],
			'Hold GeoIP, full pass, a GeoIP database refresh' => [['state' => 'Hold', 'header' => 'later_v4', 'format' => 'geoip', 'dbFiles' => ['geoip.update'], 'full' => TRUE], 'download'],
		];
	}

	/** @param array<string, mixed> $o */
	#[DataProvider('stagedIpProvider')]
	public function testAStagedIpRowKeepsItsRouting(array $o, string $expected): void
	{
		if (!empty($o['full'])) {
			$GLOBALS['pfb']['scheduled_runtime_cron'] = FALSE;
		}
		$header = $o['header'] ?? 'later_v4';
		unset($o['header'], $o['full']);
		$this->assertSame($expected, $this->routeRow('ip', $header, ['staged' => TRUE, 'orig' => TRUE] + $o)['route']);
	}

	/** @return array<string, array{array<string, mixed>, string}> */
	public static function stagedDnsblProvider(): array
	{
		return [
			'Hold, due, no flag'           => [[], 'exists'],
			'Hold, due, a failed download' => [['rowFiles' => ['.fail']], 'download'],
		];
	}

	/** @param array<string, mixed> $o */
	#[DataProvider('stagedDnsblProvider')]
	public function testAStagedDnsblHoldRowKeepsItsRouting(array $o, string $expected): void
	{
		$this->assertSame($expected, $this->routeRow('dnsbl', 'due', ['state' => 'Hold', 'staged' => TRUE, 'orig' => TRUE] + $o)['route']);
	}

	public function testAFullPassRoutesAnUnstagedRowAsBefore(): void
	{
		$GLOBALS['pfb']['scheduled_runtime_cron'] = FALSE;
		$this->assertSame('download', $this->route('dnsbl', 'later', 'Enabled', TRUE));
		$this->assertSame('download', $this->route('ip', 'later_v4', 'Enabled', TRUE));
		$this->assertSame('reload', $this->route('dnsbl', 'held', 'Hold', TRUE), 'a Hold row with its download is never fetched again');
		$this->assertSame('reload', $this->route('ip', 'held_v4', 'Hold', TRUE), 'a Hold row with its download is never fetched again');
		$this->assertSame('download', $this->route('dnsbl', 'fresh', 'Hold', FALSE), 'a full pass downloads a Hold row it has nothing of');
		$this->assertSame('download', $this->route('ip', 'fresh_v4', 'Hold', FALSE), 'a full pass downloads a Hold row it has nothing of');
		$this->assertSame('download', $this->routeRow('dnsbl', 'fresh', ['failures' => 2])['route'], 'a full pass keeps its download at the threshold');
		$this->assertSame('download', $this->routeRow('ip', 'fresh_v4', ['failures' => 2])['route'], 'a full pass keeps its download at the threshold');
	}

	/** A staged list whose own steps an ended Update did not finish is built again from its download, with its scripts, due or not. */
	public function testAnUnfinishedIpRowIsBuiltAgainFromItsDownload(): void
	{
		global $pfb;
		$pfb['denydir'] = "{$this->dir}/folder";
		$pfb['snapdir'] = "{$this->dir}/snap";
		file_put_contents("{$this->dir}/pfb_ip_unapplied", "pfB_Test_v4\n");
		foreach (['later_v4', 'due_v4'] as $header) {
			$row = $this->routeRow('ip', $header, ['staged' => TRUE, 'orig' => TRUE, 'script' => TRUE]);
			$this->assertSame('reload', $row['route'], $row['log']);
			$this->assertNotFalse($row['script'], "{$header}: the list is built with its scripts");
		}
	}
}
