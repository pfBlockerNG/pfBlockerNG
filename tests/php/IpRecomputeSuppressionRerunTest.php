<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A recompute republishes each Deny list whose result changed from its snapshot, which is taken before Suppression,
 * so the rows Suppression removed are back in that list until Suppression runs again. A list removal, a GeoIP IPv4
 * Deny update and a Deny priority change start a recompute through pfb_ip_recompute_request(), which turns
 * Suppression on for the pass when it is enabled, as a Deny feed update does.
 *
 * Each scenario runs the steps of an Update in order on real files: pfb_recompute (pMax 2), the pMax follow-up
 * (reputation_pmax), then the Suppression step for each list when pfb_ip_suppress_body_for_vtype() says it runs.
 * Addresses: RFC 5737.
 */
#[CoversFunction('pfb_ip_recompute_request')]
final class IpRecomputeSuppressionRerunTest extends TestCase
{
	private const PKG = __DIR__ . '/../../src/usr/local/pkg/pfblockerng';
	private const SUPPRESSED = '192.0.2.50';

	private string $root;

	protected function setUp(): void
	{
		$iprange = trim((string) shell_exec('command -v iprange'));
		if ($iprange === '') {
			$this->markTestSkipped('iprange is not installed');
		}
		$this->root = sys_get_temp_dir() . '/pfb_supp_rerun_' . getmypid() . '_' . uniqid();
		foreach (array('deny', 'snap', 'tmp', 'gen') as $d) {
			$this->assertTrue(mkdir("{$this->root}/{$d}", 0777, TRUE));
		}
		file_put_contents("{$this->root}/suppression.txt", self::SUPPRESSED . "/32\n");
		touch("{$this->root}/customlists");
	}

	protected function tearDown(): void
	{
		if (isset($this->root)) {
			rmdir_recursive($this->root);
		}
	}

	/** Run $steps (shell) with pfblockerng.sh sourced and the paths of this scenario. */
	private function sh(string $steps): void
	{
		$r = $this->root;
		$script = 'PFB_SOURCED=1; . ' . escapeshellarg(self::PKG . '/pfblockerng.sh') . "\n"
		    . "pfbdeny='{$r}/deny/'; pfbsnap='{$r}/snap/'; pfbmatchgen='{$r}/gen/'; tmpdir='{$r}/tmp'\n"
		    . "masterfile='{$r}/master'; mastercat='{$r}/mastercat'; errorlog='{$r}/err.log'\n"
		    . "pfbcustomlists='{$r}/customlists'; pfbsuppression='{$r}/suppression.txt'\n"
		    . "tempfile='{$r}/tmp/t1'; tempfile2='{$r}/tmp/t2'; dupfile='{$r}/tmp/t3'; dedupfile='{$r}/tmp/t4'; addfile='{$r}/tmp/t5'\n"
		    . "ip_placeholder='240.0.0.0'; ip_placeholder3='240.0.0'; now='now'; dedup='off'\n"
		    . 'pathaggregate="$(command -v iprange)"' . "\n"
		    . $steps;
		exec('sh -c ' . escapeshellarg($script) . ' 2>&1', $out, $rc);
		$this->assertSame(0, $rc, implode("\n", $out));
	}

	/** One Update: recompute of $lists (priority order, name => snapshot rows), pMax follow-up, Suppression. */
	private function update(array $lists, bool $suppression_runs): void
	{
		$members = '';
		foreach ($lists as $name => $rows) {
			file_put_contents("{$this->root}/snap/{$name}.snap", implode("\n", $rows) . "\n");
			$members .= "{$this->root}/snap/{$name}.snap\n";
		}
		file_put_contents("{$this->root}/members", $members);
		$suppress = '';
		if ($suppression_runs) {
			foreach (array_keys($lists) as $name) {
				$suppress .= "( alias='{$name}'; max='{$this->root}/deny'; suppress ) > /dev/null\n";
			}
		}
		$this->sh("pfb_recompute recompute v4 '{$this->root}/members' '{$this->root}/counts' off pmax 2 > /dev/null || exit 1\n"
		    . "( rm -f \"\$dedupfile\" \"\$addfile\"; max=2; count=0; countb=0; reputation_pmax ) > /dev/null || exit 1\n"
		    . $suppress);
	}

	/** Whether the Suppression step runs for an unchanged feed on a pass whose recompute ran, given $pass. */
	private function suppressionRuns(array $pass): bool
	{
		return pfb_ip_suppress_body_for_vtype($pass['supp'] === PfbToggle::On, '_v4', $pass['supp_update'], TRUE,
		    FALSE, $pass['repcheck'], FALSE);
	}

	private function rows(string $name): array
	{
		return file("{$this->root}/deny/{$name}.txt", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: array();
	}

	/** The lists of the first Update, and of the Update after the trigger: list Other's result changes. */
	public static function triggers(): array
	{
		$feed  = array('198.51.100.1', '198.51.100.2');
		$other = array('198.51.100.3', self::SUPPRESSED, '203.0.113.9');
		return array(
			'list removal'         => array(array('Feed_v4' => $feed, 'Other_v4' => $other), array('Other_v4' => $other)),
			'Deny priority change' => array(array('Feed_v4' => $feed, 'Other_v4' => $other), array('Other_v4' => $other, 'Feed_v4' => $feed)),
			'GeoIP IPv4 Deny'      => array(array('Geo_v4' => array('198.51.100.1'), 'Other_v4' => $other),
			                                array('Geo_v4' => $feed, 'Other_v4' => $other)),
		);
	}

	#[DataProvider('triggers')]
	public function testASuppressedAddressStaysOutAfterTheRecomputeATriggerStarts(array $first, array $second): void
	{
		// A feed update: Suppression runs on this pass.
		$this->update($first, TRUE);
		$this->assertNotContains(self::SUPPRESSED, $this->rows('Other_v4'), 'precondition: suppressed after the feed update');
		$before = $this->rows('Other_v4');

		$pass = array('repcheck' => FALSE, 'supp_update' => FALSE, 'supp' => PfbToggle::On);
		pfb_ip_recompute_request($pass, TRUE);
		$this->update($second, $this->suppressionRuns($pass));

		$this->assertNotSame($before, $this->rows('Other_v4'), "precondition: the recompute changed the list's rows");
		$this->assertNotContains(self::SUPPRESSED, $this->rows('Other_v4'), 'the suppressed address stays out');
	}

	public function testARecomputeRequestLeavesSuppressionOffWhenSuppressionIsDisabled(): void
	{
		$pass = array('repcheck' => FALSE, 'supp_update' => FALSE, 'supp' => PfbToggle::Off);

		pfb_ip_recompute_request($pass, TRUE);

		$this->assertTrue($pass['repcheck'], 'the request starts the recompute');
		$this->assertFalse($pass['supp_update']);
	}

	/** The apply source from $start to $end. */
	private function block(string $start, string $end): string
	{
		$source = (string) file_get_contents(self::PKG . '/pfblockerng_apply.inc');
		$from = strpos($source, $start);
		$this->assertNotFalse($from, "missing apply block start: {$start}");
		$to = strpos($source, $end, $from + strlen($start));
		$this->assertNotFalse($to, "missing apply block end: {$end}");
		return substr($source, $from, $to - $from);
	}

	public function testListRemovalGeoipDenyUpdateAndPriorityChangeRequestTheRecompute(): void
	{
		// Each site is a Deny list change: the GeoIP one sits inside its own Deny folder check.
		$sites = array(
			'list removal'         => array($this->block('pfb_ip_recompute_forget_header(', '$pfb[\'summary\'] = $pfb[\'remove\'] = TRUE;'), 'pfb_ip_recompute_request($pfb, TRUE);'),
			'GeoIP IPv4 Deny'      => array($this->block('// A changed Deny continent starts the recompute. IPv6 does so only with De-Duplication on.', '// Collect updated alias lists'), 'pfb_ip_recompute_request($pfb, $pfbadv);'),
			'Deny priority change' => array($this->block('if (pfb_ip_recompute_order_changed(', 'break;'), 'pfb_ip_recompute_request($pfb, TRUE);'),
		);
		foreach ($sites as $name => [$code, $call]) {
			$this->assertSame(1, substr_count($code, $call), "{$name}: the recompute goes through {$call}");
			$this->assertSame(0, substr_count($code, '$pfb[\'repcheck\'] = TRUE;'), "{$name}: no bare recompute flag");
		}
	}
}
