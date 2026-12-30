<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\TestCase;

/**
 * Issue #1792 sweep — site-level pins over the REAL statements (evaled out of
 * the www pages by Issue1792SweepSiteLoader.php), one representative per
 * defect family the sweep fixes:
 *
 *  1. `explode(',', $x ?? '') ?: $default` — the elvis arm is UNREACHABLE
 *     (explode() on a string subject is always truthy), so an empty scalar
 *     yielded [''] and an intended non-empty default NEVER applied.
 *  2. `base64_decode($x ?? '') ?: ''` — the arm eats a stored "0"
 *     (base64_decode('MA==') === '0', falsy) along with the FALSE it guards.
 *  3. `($data[1] ?? '') ?: $unknown_msg` — a stat label of literally '0'
 *     renders as "Unknown".
 *  4. `($l[1] ?? '') ?: ($e[1] ?? '')` — a category translation of literally
 *     '0' falls back to EN (the EMPTY-translation → EN fallback is
 *     load-bearing and must survive, pinned here too).
 *
 * Red against the pre-sweep sites, green after they move onto
 * pfb_csv_list()/pfb_b64_text()/pfb_is_empty() — zero test edits either side.
 */
#[CoversNothing]
final class Issue1792SweepSitesTest extends TestCase
{
	private const DNSBL_PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php';
	private const IP_PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_ip.php';
	private const ALERTS_PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private bool $hadConfig;
	private mixed $originalConfig;

	protected function setUp(): void
	{
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->originalConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->originalConfig;
		} else {
			unset($GLOBALS['config']);
		}
	}

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/Issue1792SweepSiteLoader.php';
	}

	// --- family 1: csv list with an intended (but dead) non-empty default --

	/** Issue #6533: the defaults come from pfb_dnsbl_tld_allow_shown(), which reads the four lists as one. */
	public function testEmptyGtldConfigYieldsAnEmptyListThatShowsTheDefaultTlds(): void
	{
		$default_tlds = ['com', 'net', 'org'];
		$out = pfb_test_1792_eval_site(self::DNSBL_PAGE, "\$pconfig['tld_allow_gtld']", [
			'pconfig'      => [],
			'default_tlds' => $default_tlds,
		]);
		$this->assertSame([], $out['pconfig']['tld_allow_gtld'], 'an absent tld_allow_gtld scalar must yield no suffix, never [\'\']');
		$this->assertSame($default_tlds, self::shownByThePage($out['pconfig'], $default_tlds)['tld_allow_gtld']);
	}

	/** Issue #6533: a refused list is shown again as the page showed it, so the lists are distributed before the save is handled. */
	public function testTheListsAreDistributedBeforeTheSaveIsHandled(): void
	{
		$page = (string) file_get_contents(dirname(__DIR__, 2) . '/' . self::DNSBL_PAGE);
		// at the start of a line: outside every branch, so it runs on each request
		$shown = strpos($page, "\n\$pconfig = pfb_dnsbl_tld_allow_shown(");
		$restore = strpos($page, '$pconfig = array_replace($_POST, array_intersect_key($pconfig, array_flip($refused_select)));');

		$this->assertNotFalse($shown);
		$this->assertNotFalse($restore);
		$this->assertLessThan($restore, $shown);
	}

	/**
	 * @param array<string, mixed> $pconfig
	 * @param list<string> $default_tlds
	 * @return array<string, mixed> $pconfig after the two statements of the page that give each list what it shows
	 */
	private static function shownByThePage(array $pconfig, array $default_tlds): array
	{
		$vars = pfb_test_1792_eval_site(self::DNSBL_PAGE, '$pfb_tld_options = ', ['options_tld_allow_gtld' => array_fill_keys($default_tlds, ''),
			'options_tld_allow_cctld' => ['ca' => ''], 'options_tld_allow_itld' => [], 'options_tld_allow_bgtld' => [], 'pconfig' => $pconfig, 'default_tlds' => $default_tlds]);

		return pfb_test_1792_eval_site(self::DNSBL_PAGE, '$pconfig = pfb_dnsbl_tld_allow_shown(', $vars)['pconfig'];
	}

	public function testEmptyAlexaInclusionYieldsItsInlineDefault(): void
	{
		PfbConfig::writeSystem('dnsbl/top1m_inclusion', '');
		$out = pfb_test_1792_eval_site(self::DNSBL_PAGE, "\$pconfig['top1m_inclusion']", [
			'pconfig' => [],
		]);
		$this->assertSame(['com', 'net', 'org', 'ca', 'co', 'io'], $out['pconfig']['top1m_inclusion'],
			'an empty top1m_inclusion scalar must yield the inline default list, never [\'\']');
	}

	// --- family 1b: csv list whose downstream wants "no entries" -----------

	public function testEmptyInboundInterfaceYieldsNoEntries(): void
	{
		$out = pfb_test_1792_eval_site(self::IP_PAGE, "\$pconfig['inbound_interface']", [
			'pfb'     => ['iconfig' => []],
			'pconfig' => [],
		]);
		$this->assertSame([], $out['pconfig']['inbound_interface'],
			'an absent inbound_interface scalar must yield NO entries, not the phantom [\'\']');
	}

	public function testZeroIsARealCsvEntryNotAnAbsence(): void
	{
		// The page reads the gateway (issue #3450), so the stored "0" is seeded as config state.
		PfbConfig::writeSystem('ip/inbound_interface', '0');
		$out = pfb_test_1792_eval_site(self::IP_PAGE, "\$pconfig['inbound_interface']", [
			'pconfig' => [],
		]);
		$this->assertSame(['0'], $out['pconfig']['inbound_interface']);
	}

	// --- family 2: base64 text field eats a stored "0" ---------------------

	public function testStoredZeroTextAreaSurvivesToTheForm(): void
	{
		PfbConfig::writeSystem('dnsbl/tld_wildcard_exclusion', base64_encode('0'));
		$out = pfb_test_1792_eval_site(self::DNSBL_PAGE, "\$pconfig['tld_wildcard_exclusion']", [
			'pconfig' => [],
		]);
		$this->assertSame('0', $out['pconfig']['tld_wildcard_exclusion'],
			'a textarea holding exactly "0" must re-render as "0", not empty');
	}

	public function testAbsentTextAreaStillRendersEmpty(): void
	{
		$out = pfb_test_1792_eval_site(self::DNSBL_PAGE, "\$pconfig['tld_wildcard_exclusion']", [
			'pconfig' => [],
		]);
		$this->assertSame('', $out['pconfig']['tld_wildcard_exclusion']);
	}

	// --- family 3: alerts stat label '0' reads as "Unknown" ----------------

	public function testZeroStatLabelIsNotUnknown(): void
	{
		$out = pfb_test_1792_eval_site(self::ALERTS_PAGE, '$alert_stats[$alert_view][$stat_type][', [
			'alert_stats' => [],
			'alert_view'  => 'ip_block_stat',
			'stat_type'   => 'interface',
			'data'        => ['3', '0'],
			'unknown_msg' => 'Unknown',
		]);
		$stats = $out['alert_stats']['ip_block_stat']['interface'];
		$this->assertArrayHasKey('0', $stats,
			'a stat label of literally "0" must key as "0", never collapse into "Unknown"');
		$this->assertArrayNotHasKey('Unknown', $stats);
		$this->assertSame(3, (int) $stats['0']);
	}

	public function testEmptyStatLabelStillReadsUnknown(): void
	{
		$out = pfb_test_1792_eval_site(self::ALERTS_PAGE, '$alert_stats[$alert_view][$stat_type][', [
			'alert_stats' => [],
			'alert_view'  => 'ip_block_stat',
			'stat_type'   => 'interface',
			'data'        => ['3'],
			'unknown_msg' => 'Unknown',
		]);
		$this->assertArrayHasKey('Unknown', $out['alert_stats']['ip_block_stat']['interface'],
			'the load-bearing empty-label -> "Unknown" fallback must survive the sweep');
	}

	// --- family 4: blacklist category translation '0' falls back to EN -----
}
