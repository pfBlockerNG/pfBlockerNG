<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

// The icon-decision block builds the DNSBL status line with the widget include's helper.
require_once __DIR__ . '/../../src/usr/local/www/widgets/include/widget-pfblockerng.inc';

/**
 * ADR-61 Phase 6 — golden oracles for the LEDGER-DRIVEN dashboard-widget icon/
 * report logic, superseding Phase 1's frozen-old-behavior pins (scaffolding,
 * not a permanent contract -- Phase 1's own handoff flagged this explicitly).
 *
 * The widget file (src/usr/local/www/widgets/widgets/pfblockerng.widget.php)
 * carries top-level page execution and cannot be require()d off-appliance, so
 * — like WidgetAliasHiddenTest/WidgetSortTableTest — this suite eval-extracts
 * the REAL shipped source (the icon-decision block verbatim, and the whole
 * pfBlockerNG_get_failed() function verbatim) rather than reimplementing the
 * logic. No production file is modified.
 *
 * Coverage (ADR-61 SS2.5 / SS4 items 1-3):
 *   (a) IP icon    — disabled (unchanged, red); enabled+no open entries (green);
 *                     enabled+dedup-only entry (yellow, dedup wording preserved);
 *                     enabled+non-dedup entry, e.g. an apply-stage failure
 *                     (yellow, regardless of enable_dup -- the asymmetry this
 *                     ADR retires).
 *   (b) DNSBL icon — each "is it live" gate off (unchanged, red), both with and
 *                     without an open dnsbl entry present (an open entry never
 *                     turns the red branch yellow, but its wording DOES still
 *                     distinguish "errors remain" from a clean disable); live+no
 *                     open entries (green); live+an open PHP entry (yellow);
 *                     live+only a Python-side entry (yellow, merged).
 *   (c) pfBlockerNG_get_failed() — a recognized (pfB_/DNSBL_-prefixed) item
 *                     builds the alias-editor deep link; a Python-side (file-
 *                     path) item renders as plain text, no link attempted, no
 *                     crash; an empty ledger falls back to the MaxMind version
 *                     line exactly as today; the "Clear Failed Downloads" icon
 *                     renders once, whatever row it is on, when a listed entry
 *                     is one the click closes or while error.log counts a
 *                     download failure today (issue #5210); else an apply-only
 *                     or Python-only list renders without it, and an empty
 *                     list with such a count shows the count line with it.
 *   (d) pfBlockerNG_clearfailed() — issue #999: the "Clear Failed Downloads"
 *                     icon closes every open PHP-owned ledger entry (facility
 *                     'ip' and 'dnsbl' alike, single or multiple) except stage
 *                     'apply' (the tick's apply reconciliation retries an apply
 *                     only while its entry is open), never touches the
 *                     Python-owned ledger, and is a safe no-op on an empty or
 *                     corrupt ledger.
 */
final class PfbWidgetOracleTest extends TestCase
{
	private const ICON_GREEN  = 'fa-solid fa-check-circle text-success';
	private const ICON_YELLOW = 'fa-solid fa-exclamation-circle text-warning';
	private const ICON_RED    = 'fa-solid fa-times-circle text-danger';
	private static string $iconRegion;

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(
			dirname(__DIR__, 2) . '/src/usr/local/www/widgets/widgets/pfblockerng.widget.php'
		);
		if ($src === false) {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng.widget.php');
		}

		if (!function_exists('pfb_widget_oracle_status')) {
			$start = strpos($src, "\tif (\$pfb['enable'] === PfbToggle::On) {");
			$end = strpos($src, "\t\$stats = array();", $start === false ? 0 : $start);
			if ($start === false || $end === false || $end <= $start) {
				throw new RuntimeException('test bootstrap: icon-status block not found in widget source');
			}
			self::$iconRegion = substr($src, $start, $end - $start);
			eval(
				'function pfb_widget_oracle_status(array $pfb): array { ' . self::$iconRegion
				. ' return [$pfb_status, $pfb_msg, $dnsbl_status, $dnsbl_msg]; }'
			);
		}

		// The two entry points must exist; a helper they share is taken when the source defines one, so a missing
		// helper fails the test that reaches it, by name, rather than the whole class.
		foreach (['pfBlockerNG_get_failed' => TRUE, 'pfBlockerNG_clearfailed' => TRUE, 'pfBlockerNG_dismissable' => FALSE] as $fn => $required) {
			if (function_exists($fn)) {
				continue;
			}
			if (!preg_match("/function\\s+{$fn}\\s*\\([^)]*\\).*?\\n\\}/s", $src, $m)) {
				if ($required) {
					throw new RuntimeException("test bootstrap: {$fn}() not found in widget source");
				}
				continue;
			}
			eval($m[0]);
		}
	}

	public function testIconExtractionUsesExecutableBoundaryNotProductionComment(): void
	{
		$this->assertStringStartsWith("\tif (\$pfb['enable'] === PfbToggle::On)", self::$iconRegion);
		$this->assertStringNotContainsString('Status indicator if pfBlockerNG is enabled/disabled', self::$iconRegion);
	}

	private string $dir;

	/** Saved $GLOBALS['pfb']/['config'], restored in tearDown (repo convention). */
	private bool $hadPfb = false;
	private mixed $savedPfb = null;
	private bool $hadConfig = false;
	private mixed $savedConfig = null;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_widget_oracle_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);

		$this->hadPfb   = array_key_exists('pfb', $GLOBALS);
		$this->savedPfb = $GLOBALS['pfb'] ?? null;
		$this->hadConfig   = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? null;
		// The widget's wiring check (pfb_unbound_py_module_wired()) reads the GLOBAL $pfb, not the
		// eval-extracted function's parameter, so point it at the same fixture directory.
		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
	}

	protected function tearDown(): void
	{
		foreach (glob($this->dir . '/*') ?: [] as $file) {
			@unlink($file);
		}
		@rmdir($this->dir);

		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->savedPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
		unset($GLOBALS['pfb_test_valid_pids']);
	}

	/** @return array<string,mixed> */
	private function basePfb(): array
	{
		return [
			'enable'         => PfbToggle::On,
			'dnsbl'          => PfbToggle::On,
			'unbound_state'  => PfbToggle::On,
			'dbdir'          => $this->dir,	// PHP-owned ledger (pfb_sync_status.json)
			'dnsbldir'       => $this->dir,	// Python-owned ledger (pfb_py_status.json)
			'errlog'         => $this->dir . '/error.log',	// pfb_failures(): no file, no failure counted
			'dnsbl_vip4'     => '198.51.100.1',
			'dnsbl_port'     => '8080',
			'dnsbl_port_ssl' => '8443',
			'dnsbl_vip_demand' => TRUE,	// issue #3539: a block answers with the VIP
			'config'         => [],
		];
	}

	private function writeUnboundConf(bool $referencesPfbUnbound): void
	{
		file_put_contents(
			$this->dir . '/unbound.conf',
			$referencesPfbUnbound ? "python:\n\tpython-script: pfb_unbound.py\n" : "# no python module\n"
		);
	}

	private function writePyStatusFile(array $entries): void
	{
		file_put_contents($this->dir . '/pfb_py_status.json', json_encode($entries));
	}

	// -----------------------------------------------------------------------
	// (a) IP icon.
	// -----------------------------------------------------------------------

	public function testIpDisabledIsRed(): void
	{
		$pfb = $this->basePfb();
		$pfb['enable'] = PfbToggle::Off;

		[$status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_RED, $status);
		$this->assertSame('pfBlockerNG is Disabled.', $msg);
	}

	public function testIpDisabledStaysRedEvenWithAnOpenIpEntry(): void
	{
		// Semantics #1: the red/green "is it running" gate is untouched by the
		// ledger -- a disabled facility must never read as yellow just because
		// a stale entry is still open.
		$pfb = $this->basePfb();
		$pfb['enable'] = PfbToggle::Off;
		pfb_sync_status_open('ip', 'pfB_Stale_v4', 'apply', 'stale entry', $this->dir);

		[$status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_RED, $status);
		$this->assertSame('pfBlockerNG is Disabled.', $msg);
	}

	public function testIpEnabledNoOpenEntriesIsGreen(): void
	{
		$pfb = $this->basePfb();

		[$status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_GREEN, $status);
		$this->assertSame('pfBlockerNG is Active.', $msg);
	}

	public function testIpEnabledDedupOnlyEntryIsYellowWithDedupWording(): void
	{
		$pfb = $this->basePfb();
		pfb_sync_status_open('ip', 'dedup', 'dedup', 'Database Sanity check [ FAILED ]', $this->dir);

		[$status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_YELLOW, $status);
		$this->assertStringContainsString("'Force' set to 'Parse'", $msg, 'the dedup branch names its Parse remedy');
	}

	public function testIpEnabledNonDedupEntryIsYellowRegardlessOfEnableDup(): void
	{
		// The exact asymmetry this ADR targets: a real apply-stage failure must
		// turn the row yellow even though enable_dup was never turned on.
		$pfb = $this->basePfb();
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'apply', '[pfctl] op=replace table=pfB_Example_v4 failed (rc=1)', $this->dir);

		[$status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_YELLOW, $status);
		$this->assertSame('pfBlockerNG has 1 open issue(s). See the Failed Downloads list below.', $msg);
	}

	public function testIpAliasLiterallyNamedDedupIsNotMisclassifiedAsTheDedupSentinel(): void
	{
		// The dedup-sanity sentinel key is (item='dedup', stage='dedup') -- an admin's
		// own alias/feed named "dedup" opens a DIFFERENT stage (e.g. 'download') under
		// the SAME item string. Classifying by item alone would wrongly show the
		// dedup-specific wording for what is really an unrelated download failure.
		$pfb = $this->basePfb();
		pfb_sync_status_open('ip', 'dedup', 'download', 'HTTP 404', $this->dir);

		[$status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_YELLOW, $status);
		$this->assertSame(
			'pfBlockerNG has 1 open issue(s). See the Failed Downloads list below.',
			$msg,
			'a real download failure for an alias named "dedup" must not be mistaken for the dedup-sanity sentinel'
		);
	}

	// -----------------------------------------------------------------------
	// (b) DNSBL icon — each "is it live" gate, individually off -> red.
	// -----------------------------------------------------------------------

	/** A baseline $pfb that is fully "live" for the DNSBL check, no open entries. */
	private function liveDnsblPfb(): array
	{
		$pfb = $this->basePfb();
		$this->writeUnboundConf(TRUE);
		return $pfb;
	}

	public function testDnsblEnableOffIsRed(): void
	{
		$pfb = $this->liveDnsblPfb();
		$pfb['enable'] = PfbToggle::Off;

		[, , $status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_RED, $status);
		$this->assertSame('DNSBL is Disabled.', $msg);
	}

	public function testDnsblToggleOffIsRed(): void
	{
		$pfb = $this->liveDnsblPfb();
		$pfb['dnsbl'] = PfbToggle::Off;

		[, , $status] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_RED, $status);
	}

	public function testDnsblUnboundStateOffIsRed(): void
	{
		$pfb = $this->liveDnsblPfb();
		$pfb['unbound_state'] = PfbToggle::Off;

		[, , $status] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_RED, $status);
	}

	public function testDnsblUnboundConfMissingPyReferenceIsRed(): void
	{
		$pfb = $this->liveDnsblPfb();
		$this->writeUnboundConf(FALSE);	// present, but no pfb_unbound.py reference

		[, , $status] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_RED, $status);
	}

	public function testDnsblUnboundConfAbsentIsRed(): void
	{
		$pfb = $this->liveDnsblPfb();
		unlink($this->dir . '/unbound.conf');

		[, , $status] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_RED, $status);
	}

	public function testDnsblDisabledIsRedWithPlainWordingWhenNoOpenEntries(): void
	{
		// Before-state for the pair below: disabled + a clean ledger keeps the
		// plain "Disabled." wording (Semantics #1: never yellow, but wording still
		// distinguishes "nothing open" from "something open" while disabled).
		$pfb = $this->liveDnsblPfb();
		$pfb['enable'] = PfbToggle::Off;

		[, , $status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_RED, $status);
		$this->assertSame('DNSBL is Disabled.', $msg);
	}

	public function testDnsblDisabledStaysRedButShowsErrorsWordingWithAnOpenDnsblEntry(): void
	{
		// Semantics #1: an open entry must never leak a yellow read into a
		// genuinely-disabled facility -- but the disabled message DOES still
		// distinguish "errors remain" from a clean disable, now sourced from the
		// merged ledger instead of py_error.log's filesize (which the widget no
		// longer reads at all).
		$pfb = $this->liveDnsblPfb();
		$pfb['enable'] = PfbToggle::Off;
		pfb_sync_status_open('dnsbl', 'dnsbl', 'apply', 'stale dnsbl entry', $this->dir);

		[, , $status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_RED, $status);
		$this->assertSame('DNSBL is Disabled with errors! See the Failed Downloads list below.', $msg);
	}

	// -----------------------------------------------------------------------
	// (b) DNSBL icon — live states.
	// -----------------------------------------------------------------------

	public function testDnsblLiveNoOpenEntriesIsGreen(): void
	{
		$pfb = $this->liveDnsblPfb();

		[, , $status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_GREEN, $status);
		$this->assertSame('DNSBL is Active on vip: 198.51.100.1 ports: 8080 & 8443', $msg);
	}

	public function testDnsblLiveWithoutVipDemandStatesNeitherVipNorPorts(): void
	{
		// Live DNSBL names its VIP and ports only while a block answers with it.
		$pfb = $this->liveDnsblPfb();
		[, , , $with_demand] = pfb_widget_oracle_status($pfb);
		$this->assertSame('DNSBL is Active on vip: 198.51.100.1 ports: 8080 & 8443', $with_demand);

		$pfb['dnsbl_vip_demand'] = FALSE;
		[, , $status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_GREEN, $status, 'DNSBL is just as active');
		$this->assertSame('DNSBL is Active.', $msg);
		$this->assertStringNotContainsString('vip:', $msg);
	}

	public function testDnsblLiveTreatsAnAbsentDemandFactAsNoDemand(): void
	{
		$pfb = $this->liveDnsblPfb();
		unset($pfb['dnsbl_vip_demand']);

		[, , , $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame('DNSBL is Active.', $msg);
	}

	public function testDnsblLiveWithOpenPhpEntryIsYellow(): void
	{
		$pfb = $this->liveDnsblPfb();
		pfb_sync_status_open('dnsbl', 'dnsbl', 'apply', 'DNSBL apply not converged', $this->dir);

		[, , $status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_YELLOW, $status);
		$this->assertSame('DNSBL has 1 open issue(s). See the Failed Downloads list below.', $msg);
	}

	public function testDnsblLiveWithOnlyAPythonSideEntryIsYellow(): void
	{
		// No py_error.log content anywhere -- the OLD monotonic filesize trigger
		// would have missed this entirely; the merged ledger read catches it.
		$pfb = $this->liveDnsblPfb();
		$this->writePyStatusFile([
			['facility' => 'dnsbl', 'item' => 'pfb_py_zone.txt', 'stage' => 'parse', 'message' => 'Failed to load: pfb_py_zone.txt: boom', 'first_seen' => 1, 'last_seen' => 1],
		]);

		[, , $status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_YELLOW, $status);
		$this->assertSame('DNSBL has 1 open issue(s). See the Failed Downloads list below.', $msg);
	}

	/** config.xml as a proxy-On apply leaves it (issue #3515): a Resolver snapshot, and the proxy's pid file state. */
	private function enterProxyMode(bool $proxyUp): void
	{
		$keys = [];
		foreach (['active_interface' => 'lan', 'enablessl' => null, 'custom_options' => null] as $key => $value) {
			$keys[$key] = ['present' => $value !== null, 'value' => $value];
		}
		$GLOBALS['config'] = [];
		// The proxy hosts the module only while DNSBL is on: the widget's own $pfb is the one the predicates read.
		$GLOBALS['pfb']['enable'] = $GLOBALS['pfb']['dnsbl'] = PfbToggle::On;
		config_set_path(
			'installedpackages/pfblockerngdns/config/0/pfb_dns_saved',
			base64_encode((string) json_encode($keys))
		);
		$GLOBALS['pfb_test_valid_pids'] = ['/var/run/pfb_dns_proxy.pid' => $proxyUp];
	}

	public function testDnsblProxyModeIsGreenWhileTheProxyRunsEvenThoughUnboundConfNeverNamesThePythonModule(): void
	{
		$pfb = $this->liveDnsblPfb();
		$this->writeUnboundConf(FALSE);	// the proxy hosts the module: Unbound's conf has no pfb_unbound.py
		$this->enterProxyMode(false);
		[, , $status] = pfb_widget_oracle_status($pfb);
		$this->assertSame(self::ICON_RED, $status, 'before-state: the proxy is down');

		$this->enterProxyMode(true);
		[, , $status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_GREEN, $status);
		$this->assertSame('DNSBL is Active on vip: 198.51.100.1 ports: 8080 & 8443', $msg);
	}

	public function testDnsblProxyModeIsRedWhileTheProxyIsDownEvenIfUnboundConfNamesThePythonModule(): void
	{
		$pfb = $this->liveDnsblPfb();	// unbound.conf references pfb_unbound.py
		$this->enterProxyMode(false);

		[, , $status] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_RED, $status);
	}

	public function testDnsblWithoutTheProxyStillReadsUnboundConfAndIgnoresALiveProxyPid(): void
	{
		$pfb = $this->liveDnsblPfb();
		$this->writeUnboundConf(FALSE);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_valid_pids'] = ['/var/run/pfb_dns_proxy.pid' => true];

		[, , $status] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_RED, $status);
	}

	// -----------------------------------------------------------------------
	// (c) pfBlockerNG_get_failed().
	// -----------------------------------------------------------------------

	/**
	 * The failed-downloads list still shows an open failure while the ledger file is locked.
	 */
	public function testFailedDownloadsStillListsAnOpenFailureWhileTheLedgerFileIsLocked(): void
	{
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'the download failed', $this->dir, static fn (): int => 1000);
		$handle = fopen($this->dir . '/pfb_sync_status.json', 'c+');
		$this->assertNotFalse($handle, 'expected to open the ledger file');
		$this->assertTrue(flock($handle, LOCK_EX), 'expected an exclusive lock on the ledger file');
		$html = '';
		try {
			// Same render as renderFailed(), with log paths set so the page output is kept.
			$pfb = $this->basePfb();
			$pfb['maxfails'] = 3;
			$pfb['log'] = $this->dir . '/pfblockerng.log';
			$pfb['errlog'] = $this->dir . '/error.log';
			$GLOBALS['pfb'] = $pfb;
			$GLOBALS['config'] = ['installedpackages' => []];
			ob_start();
			pfBlockerNG_get_failed();
			$html = (string) ob_get_clean();
		} finally {
			flock($handle, LOCK_UN);
			fclose($handle);
		}

		$this->assertStringContainsString(
			'the download failed',
			$html,
			'expected the open failure in the failed-downloads list, actual ' . $html
		);
	}

	public function testGetFailedEmptyLedgerShowsMaxmindFallback(): void
	{
		$pfb = $this->basePfb();
		$pfb['maxfails'] = 3;
		$GLOBALS['pfb'] = $pfb;

		ob_start();
		pfBlockerNG_get_failed();
		$html = ob_get_clean();

		$this->assertStringContainsString('MaxMind:', $html, 'an empty ledger must fall back to the MaxMind version line');
		$this->assertStringNotContainsString('<ol', $html, 'an empty ledger must not render the issues list');
	}

	public function testGetFailedRecognizedAliasBuildsDeepLink(): void
	{
		$GLOBALS['config'] = [
			'installedpackages' => [
				'pfblockernglistsv4' => [
					'config' => [
						0 => ['aliasname' => 'Example'],
					],
				],
			],
		];
		$pfb = $this->basePfb();
		$pfb['maxfails'] = 3;
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'apply', '[pfctl] op=replace table=pfB_Example_v4 failed (rc=1)', $this->dir);
		$GLOBALS['pfb'] = $pfb;

		ob_start();
		pfBlockerNG_get_failed();
		$html = ob_get_clean();

		$this->assertStringContainsString(
			'pfblockerng_category_edit.php?type=ipv4&act=edit&rowid=0',
			$html,
			'a recognized item must build the alias-editor deep link'
		);
		$this->assertStringContainsString('pfB_Example', $html);
	}

	public function testGetFailedRecognizedAliasBuildsDeepLinkEvenWhenMessageOmitsTheAliasText(): void
	{
		// The message is free-text and does NOT echo "pfB_Example" anywhere -- the link
		// must still be built from the structured 'item' field, not spliced into the
		// message by a substring match (which would silently find nothing here).
		$GLOBALS['config'] = [
			'installedpackages' => [
				'pfblockernglistsv4' => [
					'config' => [
						0 => ['aliasname' => 'Example'],
					],
				],
			],
		];
		$pfb = $this->basePfb();
		$pfb['maxfails'] = 3;
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'dedup', 'N open issue(s). See the report.', $this->dir);
		$GLOBALS['pfb'] = $pfb;

		ob_start();
		pfBlockerNG_get_failed();
		$html = ob_get_clean();

		$this->assertStringContainsString(
			'pfblockerng_category_edit.php?type=ipv4&act=edit&rowid=0',
			$html,
			'the deep link must appear even when the message text never mentions the alias'
		);
	}

	public function testGetFailedPythonSideEntryRendersAsPlainTextWithoutCrashing(): void
	{
		$GLOBALS['config'] = ['installedpackages' => []];
		$pfb = $this->basePfb();
		$pfb['maxfails'] = 3;
		$this->writePyStatusFile([
			['facility' => 'dnsbl', 'item' => 'pfb_py_zone.txt', 'stage' => 'parse', 'message' => 'Failed to load: pfb_py_zone.txt: boom', 'first_seen' => 1, 'last_seen' => 1],
		]);
		$GLOBALS['pfb'] = $pfb;

		ob_start();
		pfBlockerNG_get_failed();
		$html = ob_get_clean();

		$this->assertStringNotContainsString(
			'pfblockerng_category_edit.php',
			$html,
			'a Python-side file-path item must never attempt a deep link'
		);
		$this->assertStringContainsString('pfb_py_zone.txt', $html, 'the entry message must still render');
	}

	private function renderFailed(): string
	{
		$pfb = $this->basePfb();
		$pfb['maxfails'] = 3;
		$GLOBALS['pfb'] = $pfb;
		$GLOBALS['config'] = ['installedpackages' => []];

		ob_start();
		pfBlockerNG_get_failed();
		return (string) ob_get_clean();
	}

	public function testGetFailedApplyOnlyListRendersWithoutTheClearIcon(): void
	{
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'apply', 'ip apply failure msg', $this->dir);
		pfb_sync_status_open('dnsbl', 'dnsbl', 'apply', 'dnsbl apply failure msg', $this->dir);
		pfb_sync_status_open('dnsbl', 'dnsbl', 'publish', 'dnsbl refusal msg', $this->dir);

		$html = $this->renderFailed();

		$this->assertStringContainsString('dnsbl refusal msg', $html, 'the refused update must be listed');
		$this->assertStringContainsString('ip apply failure msg', $html, 'the ip apply entry must still be listed');
		$this->assertStringContainsString('dnsbl apply failure msg', $html, 'the dnsbl apply entry must still be listed');
		$this->assertSame(0, substr_count($html, 'pfblockerngackicon'), "the click leaves apply entries open, so no icon:\n{$html}");
	}

	public function testGetFailedPythonOnlyListRendersWithoutTheClearIcon(): void
	{
		$this->writePyStatusFile([
			['facility' => 'dnsbl', 'item' => 'pfb_py_zone.txt', 'stage' => 'parse', 'message' => 'Failed to load: pfb_py_zone.txt: boom', 'first_seen' => 1, 'last_seen' => 1],
		]);

		$html = $this->renderFailed();

		$this->assertStringContainsString('pfb_py_zone.txt', $html, 'the Python-side entry must still be listed');
		$this->assertSame(0, substr_count($html, 'pfblockerngackicon'), "the click never closes the Python-owned ledger, so no icon:\n{$html}");
	}

	/** @return array<string, array{string, string, string}> */
	public static function dismissableEntryProvider(): array
	{
		return [
			'an ip download failure'  => ['ip', 'pfB_Example_v4', 'download'],
			'a DNSBL script failure'  => ['dnsbl', 'DNSBL_Example', 'script'],
			'the dedup check'         => ['ip', 'dedup', 'dedup'],
			'a DNSBL download failure' => ['dnsbl', 'DNSBL_Example', 'download'],
		];
	}

	#[DataProvider('dismissableEntryProvider')]
	public function testGetFailedShowsTheClearIconOnceForAClosableEntryEvenBelowAnApplyRow(string $facility, string $item, string $stage): void
	{
		// Given the newest row is an apply entry the click cannot close, and an older row is one it can
		pfb_sync_status_open('ip', 'pfB_Other_v4', 'apply', 'ip apply failure msg', $this->dir, fn (): int => 200);
		pfb_sync_status_open($facility, $item, $stage, 'closable failure msg', $this->dir, fn (): int => 100);

		$html = $this->renderFailed();

		$this->assertLessThan(strpos($html, 'closable failure msg'), strpos($html, 'ip apply failure msg'), 'the apply row must be listed first');
		$this->assertSame(1, substr_count($html, 'pfblockerngackicon'), "one closable entry is listed, so the icon shows once:\n{$html}");
	}

	/** Write $lines to error.log, then render the list. */
	private function renderFailedWithErrlog(array $lines): string
	{
		file_put_contents($this->dir . '/error.log', $lines === [] ? '' : implode("\n", $lines) . "\n");
		return $this->renderFailed();
	}

	private static function failLine(string $date, string $feed): string
	{
		return "{$date} 10:00:00 [ pfB_Example - {$feed} ] Download FAIL";
	}

	/** @return array<string, array{0: string}> */
	public static function unclosableListProvider(): array
	{
		return ['only an apply entry' => ['apply'], 'only a pfb_unbound.py entry' => ['python']];
	}

	/**
	 * Issue #5210: a feed at its daily download failure count is reset by the widget's Clear Failed Downloads click.
	 * Given the list holds no entry the click closes, and error.log counts a download failure today,
	 * Then  the icon still shows, once.
	 */
	#[DataProvider('unclosableListProvider')]
	public function testTheClearIconShowsWhileAFeedHasDownloadFailuresTodayBesideAnUnclosableList(string $list): void
	{
		if ($list === 'apply') {
			pfb_sync_status_open('ip', 'pfB_Example_v4', 'apply', 'ip apply failure msg', $this->dir);
		} else {
			$this->writePyStatusFile([
				['facility' => 'dnsbl', 'item' => 'pfb_py_zone.txt', 'stage' => 'parse', 'message' => 'Failed to load: pfb_py_zone.txt: boom', 'first_seen' => 1, 'last_seen' => 1],
			]);
		}
		$this->assertSame(0, substr_count($this->renderFailedWithErrlog([]), 'pfblockerngackicon'), 'before-state: no failure counted, no icon');

		$html = $this->renderFailedWithErrlog([self::failLine(date('Y-m-d'), 'FeedA')]);

		$this->assertStringContainsString($list === 'apply' ? 'ip apply failure msg' : 'pfb_py_zone.txt', $html, 'the entry is still listed');
		$this->assertSame(1, substr_count($html, 'pfblockerngackicon'), "a failure counted today must leave a way to reset it:\n{$html}");
	}

	/**
	 * Issue #5210: Given an empty list and download failures counted today for two feeds,
	 * Then  the widget shows one line naming how many feeds are at their count, with the icon.
	 */
	public function testAnEmptyListWithDownloadFailuresTodayShowsTheCountLineWithTheClearIcon(): void
	{
		$today = date('Y-m-d');
		$html = $this->renderFailedWithErrlog([self::failLine($today, 'FeedA'), self::failLine($today, 'FeedA'), self::failLine($today, 'FeedB')]);

		$this->assertStringContainsString('2 feed(s) at their daily download failure count', $html, "the count line is missing:\n{$html}");
		$this->assertSame(1, substr_count($html, 'pfblockerngackicon'), "the count line carries the icon once:\n{$html}");
		$this->assertStringNotContainsString('MaxMind:', $html, 'the count line takes the place of the MaxMind line');
	}

	/** @return array<string, array{0: list<string>}> */
	public static function noFailureTodayProvider(): array
	{
		$earlier = date('Y-m-d', time() - 86400 * 2);
		return [
			'no error.log line' => [[]],
			'a failure of an earlier day' => [["{$earlier} 10:00:00 [ pfB_Example - FeedA ] Download FAIL"]],
			'a failure the click already reset' => [[date('Y-m-d') . ' 10:00:00 [ pfB_Example - FeedA ] Download Fail']],
		];
	}

	/**
	 * Issue #5210: Given an empty list and no download failure counted today,
	 * Then  the widget shows the MaxMind line and no icon, as before.
	 */
	#[DataProvider('noFailureTodayProvider')]
	public function testAnEmptyListWithoutADownloadFailureTodayKeepsTheMaxmindLine(array $lines): void
	{
		$html = $this->renderFailedWithErrlog($lines);

		$this->assertStringContainsString('MaxMind:', $html);
		$this->assertSame(0, substr_count($html, 'pfblockerngackicon'), "nothing to reset, so no icon:\n{$html}");
		$this->assertStringNotContainsString('daily download failure count', $html);
	}

	// -----------------------------------------------------------------------
	// (d) pfBlockerNG_clearfailed() — issue #999 coverage matrix.
	// -----------------------------------------------------------------------

	public function testClearfailedClosesASingleOpenIpEntry(): void
	{
		pfb_sync_status_open('ip', 'Example_v4', 'download', 'the download failed', $this->dir);
		$this->assertNotEmpty(pfb_sync_status_list_open($this->dir), 'before-state: the ip entry must be open');

		pfBlockerNG_clearfailed($this->dir);

		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'the ip entry must be closed after clearfailed');
	}

	public function testClearfailedClosesASingleOpenDnsblEntry(): void
	{
		pfb_sync_status_open('dnsbl', 'DNSBL_Example', 'download', 'DNSBL download failed', $this->dir);
		$this->assertNotEmpty(pfb_sync_status_list_open($this->dir), 'before-state: the dnsbl entry must be open');

		pfBlockerNG_clearfailed($this->dir);

		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'the dnsbl entry must be closed after clearfailed');
	}

	public function testClearfailedClosesAllEntriesAcrossBothFacilitiesNoPartialClear(): void
	{
		pfb_sync_status_open('ip', 'Example_v4', 'download', 'the download failed', $this->dir);
		pfb_sync_status_open('ip', 'dedup', 'dedup', 'Database Sanity check [ FAILED ]', $this->dir);
		pfb_sync_status_open('dnsbl', 'DNSBL_Example', 'script', 'DNSBL script failed', $this->dir);
		$this->assertCount(3, pfb_sync_status_list_open($this->dir), 'before-state: all three entries must be open');

		pfBlockerNG_clearfailed($this->dir);

		$this->assertSame(
			[],
			pfb_sync_status_list_open($this->dir),
			'every entry across both facilities must be closed, no partial-clear / key-collision left behind'
		);
	}

	public function testClearfailedLeavesApplyEntriesOpenForTheTicksApplyRetry(): void
	{
		// Given a table's apply entry and the DNSBL apply entry open beside a download entry
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'apply', '[pfctl] op=add failed', $this->dir);
		pfb_sync_status_open('dnsbl', 'dnsbl', 'apply', 'DNSBL apply not converged', $this->dir);
		pfb_sync_status_open('ip', 'Example_v4', 'download', 'the download failed', $this->dir);
		$this->assertCount(3, pfb_sync_status_list_open($this->dir), 'before-state: all three entries must be open');

		// When the icon is clicked
		pfBlockerNG_clearfailed($this->dir);

		// Then both apply entries stay: the tick's apply reconciliation (pfblockerng_tick()) replays the table from its
		// mirror, and re-settles the DNSBL apply, only while the entry is open. The download entry goes.
		$kept = array_map(fn (array $e): array => [$e['facility'], $e['item'], $e['stage']], pfb_sync_status_list_open($this->dir));
		sort($kept);
		$this->assertSame(
			[['dnsbl', 'dnsbl', 'apply'], ['ip', 'pfB_Example_v4', 'apply']],
			$kept,
			'Clear Failed must close the download entry and leave both apply entries open'
		);
	}

	public function testClearfailedOnEmptyLedgerIsASafeNoOp(): void
	{
		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'before-state: the ledger must start empty');

		pfBlockerNG_clearfailed($this->dir);

		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'an empty ledger must stay empty, no warning/exception');
	}

	public function testClearfailedNeverTouchesThePythonOwnedLedger(): void
	{
		// Same dir passed to pfBlockerNG_clearfailed() -- proves isolation against
		// the actual function under test, not an unrelated directory it never sees.
		file_put_contents(
			$this->dir . '/pfb_py_status.json',
			json_encode([
				['facility' => 'dnsbl', 'item' => 'pfb_py_zone.txt', 'stage' => 'parse', 'message' => 'boom', 'first_seen' => 1, 'last_seen' => 1],
			])
		);
		pfb_sync_status_open('ip', 'Example_v4', 'download', 'the download failed', $this->dir);

		pfBlockerNG_clearfailed($this->dir);

		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'the PHP-owned entry must be closed');
		$this->assertCount(
			1,
			pfb_py_sync_status_list_open($this->dir),
			'the python-owned entry must remain untouched -- PHP has no writer for that file'
		);
	}

	public function testClearfailedOnCorruptLedgerJsonDoesNotThrow(): void
	{
		file_put_contents($this->dir . '/pfb_sync_status.json', 'this is not json{{{');

		pfBlockerNG_clearfailed($this->dir);

		$this->assertSame(
			[],
			pfb_sync_status_list_open($this->dir),
			'a corrupt ledger file must read as empty (fail-open), never throw'
		);
	}
}
