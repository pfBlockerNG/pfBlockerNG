<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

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
 *                     line exactly as today; issue #4471: each item form Core
 *                     files names its feed or set, linking the group that holds
 *                     it, else shows the item itself as an escaped plain label;
 *                     the "Clear Failed Downloads" icon renders only when a listed
 *                     entry is one the click closes (an apply-only or decider-only
 *                     list renders without it), once, whatever row it is on.
 *   (d) pfBlockerNG_clearfailed() — issue #999: the "Clear Failed Downloads"
 *                     icon closes every open PHP-owned ledger entry (facility
 *                     'ip' and 'dnsbl' alike, single or multiple) except stage
 *                     'apply' (an open ip apply entry makes the next apply replace
 *                     its table; the quarter-hour maintenance reads the DNSBL apply
 *                     while its entry is open), never touches the decider's ledger,
 *                     and is a safe no-op on an empty or corrupt ledger.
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

		$start = strpos($src, "\tif (\$pfb['enable'] === PfbToggle::On) {");
		$end = strpos($src, "\t\$stats = array();", $start === false ? 0 : $start);
		if ($start === false || $end === false || $end <= $start) {
			throw new RuntimeException('test bootstrap: icon-status block not found in widget source');
		}
		self::$iconRegion = substr($src, $start, $end - $start);
		// PfbWidgetDnsblHostTest defines the same function from the same block: whichever class runs first does it
		if (!function_exists('pfb_widget_oracle_status')) {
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
		// The widget's host check (pfb_unbound_py_host_running()) reads the GLOBAL $pfb, not the eval-extracted function's
		// parameter: enterProxyMode() sets that one.
		// No Core answers unless a test says so (writePyStatusFile())
		$GLOBALS['pfb_test_core_call'] = static fn (): array => ['status' => 0, 'body' => NULL, 'error' => 'no Core here'];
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
		unset($GLOBALS['pfb_test_valid_pids'], $GLOBALS['pfb_test_core_call']);
	}

	/** @return array<string,mixed> */
	private function basePfb(): array
	{
		return [
			'enable'         => PfbToggle::On,
			'pfb_dns'        => PfbToggle::On,
			'dnsbl'          => PfbToggle::On,
			'unbound_state'  => PfbToggle::On,
			'dbdir'          => $this->dir, 'outpostdir' => $this->dir,	// PHP-owned ledger (pfb_sync_status.json)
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

	/** Core reports $entries as the decider's open ledger entries (GetDNSStatus's dnsbl.ledger, issue #4459). */
	private function writePyStatusFile(array $entries): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn (string $method): array => $method === 'GetDNSStatus'
		    ? ['status' => 200, 'error' => NULL, 'body' => ['instance' => str_repeat('a', 32), 'generation' => 1,
		        'outcome' => ['state' => 'serving', 'generation' => 1], 'status' => NULL,
		        'dnsbl' => ['entries' => 0, 'regex' => 0, 'rejects' => [], 'ledger' => $entries]]]
		    : ['status' => 0, 'body' => NULL, 'error' => 'no Core here'];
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

	/** A baseline $pfb that is fully "live" for the DNSBL check, no open entries: the DNS proxy hosts the module and runs. */
	private function liveDnsblPfb(): array
	{
		$this->enterProxyMode(true);
		return $this->basePfb();
	}

	/** @return array<string,array{string}> the parent switch DNSBL needs, turned off: pfB-DNS is one like the pfBlockerNG enable (issue #3770) */
	public static function dnsblParentSwitches(): array
	{
		return ['pfBlockerNG off' => ['enable'], 'pfB-DNS off' => ['pfb_dns']];
	}

	#[DataProvider('dnsblParentSwitches')]
	public function testDnsblParentSwitchOffIsRed(string $parent): void
	{
		$pfb = $this->liveDnsblPfb();
		$this->assertSame(self::ICON_GREEN, pfb_widget_oracle_status($pfb)[2], 'before: both parents on, DNSBL is live');
		$pfb[$parent] = PfbToggle::Off;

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

	#[DataProvider('dnsblParentSwitches')]
	public function testDnsblDisabledIsRedWithPlainWordingWhenNoOpenEntries(string $parent): void
	{
		// Before-state for the pair below: disabled + a clean ledger keeps the
		// plain "Disabled." wording (Semantics #1: never yellow, but wording still
		// distinguishes "nothing open" from "something open" while disabled).
		$pfb = $this->liveDnsblPfb();
		$pfb[$parent] = PfbToggle::Off;

		[, , $status, $msg] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_RED, $status);
		$this->assertSame('DNSBL is Disabled.', $msg);
	}

	#[DataProvider('dnsblParentSwitches')]
	public function testDnsblDisabledStaysRedButShowsErrorsWordingWithAnOpenDnsblEntry(string $parent): void
	{
		// Semantics #1: an open entry must never leak a yellow read into a
		// genuinely-disabled facility -- but the disabled message DOES still
		// distinguish "errors remain" from a clean disable, now sourced from the
		// merged ledger instead of py_error.log's filesize (which the widget no
		// longer reads at all).
		$pfb = $this->liveDnsblPfb();
		$pfb[$parent] = PfbToggle::Off;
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

	/** A box where pfB-DNS serves in Unbound mode (issue #4303: pfBlockerNG, pfB-DNS and the Resolver on), and the proxy's pid file state. */
	private function enterProxyMode(bool $proxyUp): void
	{
		$GLOBALS['config'] = [];
		// The proxy hosts the module only while pfBlockerNG, pfB-DNS and DNSBL are on: the widget's own $pfb is the one the predicates read.
		$GLOBALS['pfb']['enable'] = $GLOBALS['pfb']['pfb_dns'] = $GLOBALS['pfb']['dnsbl'] = $GLOBALS['pfb']['unbound_state'] = PfbToggle::On;
		$GLOBALS['pfb_test_valid_pids'] = [PFB_DNS_PROXY_PIDFILE => $proxyUp];
		pfb_test_core_hosts_dns($proxyUp);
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
		$this->assertSame('DNSBL is Active.', $msg);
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
		// pfB-DNS does not serve as this process's runtime switches say (issue #4303: Unbound mode serves by them), so the proxy hosts no module
		$GLOBALS['pfb']['pfb_dns'] = PfbToggle::Off;
		$GLOBALS['pfb_test_valid_pids'] = [PFB_DNS_PROXY_PIDFILE => true];
		pfb_test_core_hosts_dns(true);

		[, , $status] = pfb_widget_oracle_status($pfb);

		$this->assertSame(self::ICON_RED, $status);
	}

	// -----------------------------------------------------------------------
	// (c) pfBlockerNG_get_failed().
	// -----------------------------------------------------------------------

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

	// -----------------------------------------------------------------------
	// (c) pfBlockerNG_get_failed() — issue #4471: Core's items name their feed or set.
	// -----------------------------------------------------------------------

	/**
	 * Groups as the editors store them: a decoy group first, so the link's rowid proves which group matched.
	 *
	 * @return array<string,mixed>
	 */
	private static function coreGroupsConfig(): array
	{
		return [
			'installedpackages' => [
				'pfblockernglistsv4' => ['config' => [
					0 => ['aliasname' => 'Decoy', 'row' => [['header' => 'Other']]],
					1 => ['aliasname' => 'Example', 'row' => [['header' => 'Decoy4'], ['header' => 'Spamhaus']]],
				]],
				'pfblockernglistsv6' => ['config' => [
					0 => ['aliasname' => 'Decoy', 'row' => [['header' => 'Other']]],
					1 => ['aliasname' => 'Example6', 'row' => [['header' => 'Ipv6Feed']]],
				]],
				'pfblockerngdnsbl' => ['config' => [
					0 => ['aliasname' => 'Decoy', 'row' => [['header' => 'Other']]],
					1 => ['aliasname' => 'Ads', 'row' => [['header' => 'EasyPrivacy']]],
				]],
			],
		];
	}

	/** Render the failed list for one entry, filed as pfb_outpost_issues() files a Core issue (facility by resource). */
	private function renderCoreIssue(string $item, string $message, ?array $config = NULL): string
	{
		$GLOBALS['config'] = $config ?? self::coreGroupsConfig();
		$pfb = $this->basePfb();
		$pfb['maxfails'] = 3;
		$facility = str_starts_with($item, 'dnsbl/') || str_starts_with($item, 'feed/dnsbl:')
			|| str_starts_with($item, 'feed/blacklist:') || str_starts_with($item, 'feed/custom:dnsbl:') ? 'dnsbl' : 'ip';
		pfb_sync_status_open($facility, $item, 'core', $message, $this->dir);
		$GLOBALS['pfb'] = $pfb;

		ob_start();
		pfBlockerNG_get_failed();
		return (string) ob_get_clean();
	}

	/** @return array<string,array{string,string,string,string}> item, editor type, rowid, the label the link shows */
	public static function coreItemsWithAGroup(): array
	{
		return [
			'a DNSBL feed'              => ['feed/dnsbl:EasyPrivacy', 'dnsbl', '1', 'EasyPrivacy'],
			'an IPv4 feed'              => ['feed/ipv4:Spamhaus_v4', 'ipv4', '1', 'Spamhaus_v4'],
			'an IPv6 feed'              => ['feed/ipv6:Ipv6Feed_v6', 'ipv6', '1', 'Ipv6Feed_v6'],
			'an IPv4 group custom list' => ['feed/custom:ipv4:Example', 'ipv4', '1', 'Example_custom_v4'],
			'an IPv6 group custom list' => ['feed/custom:ipv6:Example6', 'ipv6', '1', 'Example6_custom_v6'],
			'a DNSBL group custom list' => ['feed/custom:dnsbl:Ads', 'dnsbl', '1', 'Ads_custom'],
			'an IPv4 set'               => ['ip-set/Example/ipv4', 'ipv4', '1', 'pfB_Example'],
			'an IPv6 set'               => ['ip-set/Example6/ipv6', 'ipv6', '1', 'pfB_Example6'],
		];
	}

	#[DataProvider('coreItemsWithAGroup')]
	public function testGetFailedCoreItemLinksTheGroupItNames(string $item, string $type, string $rowid, string $label): void
	{
		$html = $this->renderCoreIssue($item, 'rows_left_out: 2 rows are left out: the store cannot hold them');

		$link = '<a target="_blank" rel="noopener noreferrer" href="/pfblockerng/pfblockerng_category_edit.php?'
		    . "type={$type}&amp;act=edit&amp;rowid={$rowid}\" title=\"Click to view Alias\">{$label}</a>";
		$this->assertStringContainsString(
			"<li>{$link}: rows_left_out: 2 rows are left out: the store cannot hold them&emsp;",
			$html,
			"Core's item {$item} must name {$label} and link the editor of the group that holds it"
		);
	}

	/** @return array<string,array{string}> Core items no configured group answers: each shows as itself */
	public static function coreItemsWithoutAGroup(): array
	{
		return [
			'a set of a group no editor holds (DNSBL IPs)' => ['ip-set/DNSBLIP/ipv6'],
			'a set whose group is of the other family'     => ['ip-set/Example/ipv6'],
			'a DNSBL feed no group holds'                  => ['feed/dnsbl:Missing'],
			'an IPv4 feed no group holds'                  => ['feed/ipv4:Missing_v4'],
			'a custom list of no group'                    => ['feed/custom:ipv6:Nogroup'],
			'a Blacklist category feed'                    => ['feed/blacklist:ut1:adult'],
			'an aggregate set'                             => ['ip-aggregate/deny/ipv4'],
			'the DNSBL snapshot'                           => ['dnsbl/snapshot'],
			'the TOP1M body'                               => ['dnsbl/top1m'],
			'the SafeSearch body'                          => ['dnsbl/safesearch'],
			'the PSL body'                                 => ['dnsbl/psl'],
			'GeoIP'                                        => ['geoip'],
			"Core's own left-out count"                    => ['core-updater'],
			'the pending-changes marker'                   => ['pending-marker'],
		];
	}

	#[DataProvider('coreItemsWithoutAGroup')]
	public function testGetFailedCoreItemWithoutAGroupShowsTheItemAsAPlainLabel(string $item): void
	{
		$html = $this->renderCoreIssue($item, 'member_refused: 2 rows are left out');

		$this->assertStringContainsString(
			"<li>{$item}: member_refused: 2 rows are left out&emsp;",
			$html,
			"Core's item {$item} matches no group: it must still be named, as a plain label"
		);
		$this->assertStringNotContainsString('pfblockerng_category_edit.php', $html, "{$item} must not link a group");
	}

	public function testGetFailedCoreItemWithMarkupIsEscapedNeverLinked(): void
	{
		$html = $this->renderCoreIssue('feed/ipv4:"><script>x</script>', 'feed_failed: <b>boom</b>');

		$this->assertStringContainsString(
			'<li>feed/ipv4:&quot;&gt;&lt;script&gt;x&lt;/script&gt;: feed_failed: &lt;b&gt;boom&lt;/b&gt;&emsp;',
			$html,
			'an item is printable ASCII of Core\'s choosing: it must render escaped'
		);
		$this->assertStringNotContainsString('<script>', $html);
		$this->assertStringNotContainsString('pfblockerng_category_edit.php', $html);
	}

	/** @return array<string,array{string,string,string}> item, editor type, the custom list's name as Core files it */
	public static function coreCustomListFeedItems(): array
	{
		return [
			'a DNSBL group custom list' => ['feed/dnsbl:Ads_custom', 'dnsbl', 'Ads_custom'],
			'an IPv4 group custom list' => ['feed/ipv4:Example_custom_v4', 'ipv4', 'Example_custom_v4'],
			'an IPv6 group custom list' => ['feed/ipv6:Example6_custom_v6', 'ipv6', 'Example6_custom_v6'],
		];
	}

	#[DataProvider('coreCustomListFeedItems')]
	public function testGetFailedCoreCustomListFeedLinksItsGroup(string $item, string $type, string $label): void
	{
		// Core owns a group's custom list as feed "<group>_custom[_v4|_v6]" (stages.go issueResource): it is the group's
		// Amended 2026-12-07 (owner-authorized, #4471 review B1): Core names that feed only for a group whose custom list is
		// non-empty (dnsblset.go dnsblFeeds, ipsets.go), so the owning group now holds one; the shared setup stays as it was.
		$config = self::coreGroupsConfig();
		foreach (['pfblockernglistsv4', 'pfblockernglistsv6', 'pfblockerngdnsbl'] as $section) {
			$config['installedpackages'][$section]['config'][1]['custom'] = base64_encode("example.com\n");
		}
		$html = $this->renderCoreIssue($item, 'rows_left_out: 2 rows are left out: the store cannot hold them', $config);

		$link = '<a target="_blank" rel="noopener noreferrer" href="/pfblockerng/pfblockerng_category_edit.php?'
		    . "type={$type}&amp;act=edit&amp;rowid=1\" title=\"Click to view Alias\">{$label}</a>";
		$this->assertStringContainsString(
			"<li>{$link}: rows_left_out: 2 rows are left out: the store cannot hold them&emsp;",
			$html,
			"Core's item {$item} is its group's custom list: it must link that group"
		);
	}

	/** @return array<string,array{string,string,string,string}> section, editor type, feed-name suffix, item */
	public static function customNameOnAnotherGroupsHeaderItems(): array
	{
		return [
			'a DNSBL feed'  => ['pfblockerngdnsbl', 'dnsbl', '', 'feed/dnsbl:Foo_custom'],
			'an IPv4 feed'  => ['pfblockernglistsv4', 'ipv4', '_v4', 'feed/ipv4:Foo_custom_v4'],
		];
	}

	#[DataProvider('customNameOnAnotherGroupsHeaderItems')]
	public function testGetFailedCustomNameOfAGroupWithoutACustomListLinksTheHeadersGroup(
		string $section, string $type, string $suffix, string $item
	): void {
		// issue #4471 review B1: group Foo has no custom list, so Core builds no feed "Foo_custom<suffix>" for it
		// (dnsblset.go dnsblFeeds, ipsets.go); the feed of that name is the header a later group holds, and the
		// projection (pfb_core_feed_groups) gives it to that group. The widget must link that group, not Foo.
		$row = static fn(string $header): array => ['header' => $header, 'state' => 'Enabled', 'format' => 'auto',
			'url' => "http://ok.example/{$header}.txt"];
		$config = ['installedpackages' => [$section => ['config' => [
			0 => ['aliasname' => 'Foo', 'row' => [$row('Other')]],
			1 => ['aliasname' => 'Owner', 'row' => [$row('Foo_custom'), $row('Second')]],
		]]]];
		$html = $this->renderCoreIssue($item, 'feed_failed: download failed', $config);

		$link = '<a target="_blank" rel="noopener noreferrer" href="/pfblockerng/pfblockerng_category_edit.php?'
		    . "type={$type}&amp;act=edit&amp;rowid=1\" title=\"Click to view Alias\">Foo_custom{$suffix}</a>";
		$this->assertStringContainsString(
			"<li>{$link}: feed_failed: download failed&emsp;",
			$html,
			"{$item} is the header group 1 holds; group 0 Foo has no custom list, so the name is not Foo's"
		);
	}

	/** @return array<string,array{string}> items that name, verbatim, what a damaged or imported config stores */
	public static function hostileConfigItems(): array
	{
		return [
			'a feed row header' => ['feed/dnsbl:Evil"><script>x</script>'],
			'a custom list'     => ['feed/custom:dnsbl:Evil"><script>x</script>'],
			'a set'             => ['ip-set/Evil"><script>x</script>/ipv4'],
		];
	}

	#[DataProvider('hostileConfigItems')]
	public function testGetFailedHostileStoredNamesNeverLinkAndStayEscaped(string $item): void
	{
		// Groups the editors would refuse, as a config import can still store them: a scalar entry, a markup name and header
		$evil = 'Evil"><script>x</script>';
		$GLOBALS['config'] = ['installedpackages' => [
			'pfblockernglistsv4' => ['config' => ['not a group', ['aliasname' => $evil, 'row' => ['not a row', ['header' => $evil]]]]],
			'pfblockerngdnsbl'   => ['config' => ['not a group', ['aliasname' => $evil, 'row' => ['not a row', ['header' => $evil]]],
				['aliasname' => 'Ads', 'row' => [['header' => 'EasyPrivacy']]]]],
		]];
		$pfb = $this->basePfb();
		$pfb['maxfails'] = 3;
		$facility = str_starts_with($item, 'feed/dnsbl:') ? 'dnsbl' : 'ip';
		pfb_sync_status_open($facility, $item, 'core', 'feed_failed: boom', $this->dir);
		pfb_sync_status_open('dnsbl', 'feed/dnsbl:EasyPrivacy', 'core', 'feed_failed: fine', $this->dir);
		$GLOBALS['pfb'] = $pfb;

		ob_start();
		pfBlockerNG_get_failed();
		$html = (string) ob_get_clean();

		$this->assertStringContainsString(htmlspecialchars($item) . ': feed_failed: boom', $html, 'the hostile item is named, escaped');
		$this->assertStringNotContainsString('<script>', $html, 'no stored markup reaches the page');
		$this->assertSame(
			1,
			substr_count($html, 'pfblockerng_category_edit.php'),
			'only the well-formed group may be linked: a stored name with markup never matches'
		);
		$this->assertStringContainsString('type=dnsbl&amp;act=edit&amp;rowid=2" title="Click to view Alias">EasyPrivacy</a>', $html,
			'the scalar entries are skipped, and the good group behind them still links');
	}

	/** @return array<string,array{string,string,string}> facility, item, message of entries the package itself files */
	public static function packageOwnedItems(): array
	{
		return [
			'the dedup sanity check' => ['ip', 'dedup', 'Database Sanity check [ FAILED ]'],
			'the DNSBL apply'        => ['dnsbl', 'dnsbl', 'DNSBL apply not converged'],
			'an alias no group has'  => ['ip', 'pfB_Nowhere_v4', '[pfctl] op=replace table=pfB_Nowhere_v4 failed (rc=1)'],
		];
	}

	#[DataProvider('packageOwnedItems')]
	public function testGetFailedPackageOwnedItemStillShowsItsMessageAlone(string $facility, string $item, string $message): void
	{
		// The Core labelling is for Core's item forms only: the package's own entries render as before #4471
		$GLOBALS['config'] = self::coreGroupsConfig();
		$pfb = $this->basePfb();
		$pfb['maxfails'] = 3;
		pfb_sync_status_open($facility, $item, 'apply', $message, $this->dir);
		$GLOBALS['pfb'] = $pfb;

		ob_start();
		pfBlockerNG_get_failed();
		$html = (string) ob_get_clean();

		$this->assertStringContainsString('<li>' . htmlspecialchars($message) . '</li>', $html, "{$item} must show its message with no label");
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

		$html = $this->renderFailed();

		$this->assertStringContainsString('ip apply failure msg', $html, 'the ip apply entry must still be listed');
		$this->assertStringContainsString('dnsbl apply failure msg', $html, 'the dnsbl apply entry must still be listed');
		$this->assertSame(0, substr_count($html, 'pfblockerngackicon'), "the click leaves apply entries open, so no icon:\n{$html}");
	}

	public function testGetFailedDeciderOnlyListRendersWithoutTheClearIcon(): void
	{
		$this->writePyStatusFile([
			['facility' => 'dnsbl', 'item' => 'pfb_py_zone.txt', 'stage' => 'parse', 'message' => 'Failed to load: pfb_py_zone.txt: boom', 'first_seen' => 1, 'last_seen' => 1],
		]);

		$html = $this->renderFailed();

		$this->assertStringContainsString('pfb_py_zone.txt', $html, "the decider's entry must still be listed");
		$this->assertSame(0, substr_count($html, 'pfblockerngackicon'), "the click never closes the decider's ledger, so no icon:\n{$html}");
	}

	/** @return array<string, array{string, string, string}> */
	public static function dismissableEntryProvider(): array
	{
		return [
			'an ip download failure'   => ['ip', 'pfB_Example_v4', 'download'],
			'a DNSBL script failure'   => ['dnsbl', 'DNSBL_Example', 'script'],
			'the dedup check'          => ['ip', 'dedup', 'dedup'],
			"a Core issue (stage core)" => ['ip', 'ip-set/Example/ipv4', 'core'],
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
		pfb_sync_status_open('dnsbl', 'feed/dnsbl:Example', 'parse', 'rows_left_out: 2 rows are left out', $this->dir);
		$this->assertCount(3, pfb_sync_status_list_open($this->dir), 'before-state: all three entries must be open');

		pfBlockerNG_clearfailed($this->dir);

		$this->assertSame(
			[],
			pfb_sync_status_list_open($this->dir),
			'every entry across both facilities must be closed, no partial-clear / key-collision left behind'
		);
	}

	public function testClearfailedLeavesTheDnsblApplyEntryOpen(): void
	{
		// Given the DNSBL apply entry open beside a download entry
		pfb_sync_status_open('ip', 'Example_v4', 'download', 'the download failed', $this->dir);
		pfb_sync_status_open('dnsbl', 'dnsbl', 'apply', 'DNSBL apply not converged', $this->dir);
		$this->assertCount(2, pfb_sync_status_list_open($this->dir), 'before-state: both entries must be open');

		// When the icon is clicked
		pfBlockerNG_clearfailed($this->dir);

		// Then the DNSBL apply entry stays: the quarter-hour maintenance (pfblockerng_maintenance()) reads the DNSBL
		// apply again only while it is open. The download entry goes.
		$this->assertSame(
			[['dnsbl', 'dnsbl', 'apply']],
			array_map(fn (array $e): array => [$e['facility'], $e['item'], $e['stage']], pfb_sync_status_list_open($this->dir)),
			'Clear Failed must close the download entry and leave the DNSBL apply entry open'
		);
	}

	public function testClearfailedOnEmptyLedgerIsASafeNoOp(): void
	{
		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'before-state: the ledger must start empty');

		pfBlockerNG_clearfailed($this->dir);

		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'an empty ledger must stay empty, no warning/exception');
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
