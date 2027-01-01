<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/CheckListedStandIn.php';

/**
 * Pin convert_ip_log()'s Unlock/Lock icon render-eligibility gate (issue
 * #1412 -- ADR-53 parity for the Alerts page's temporary IP Unlock/Block Again
 * action).
 *
 * BEHAVIOUR CHANGE (#1412): before this change the gate was
 * ``$rtype == 'Block' && ($mask_suppression || $mask_unlock)`` -- both flags
 * were computed ONLY ``if ($pfb_ipv4)`` (an IPv6 Block row got neither, so
 * the icon NEVER rendered for v6) and, for v4, TRUE only for an exact /32 or
 * /24 mask, or a mask strictly narrower than /24 (any BROADER mask, e.g.
 * /16, got neither flag either). The icon's id/title also embedded
 * $eval_ip -- the feed's (possibly CIDR) matched entry -- instead of the
 * exact alerted host, and the "already unlocked" check
 * (``isset($ip_unlock[$eval_ip])``) was keyed the same wrong way.
 *
 * The gate is now ``$rtype == 'Block' && !$pfb_geoip`` -- the exact
 * eligibility the Suppression icon already uses (any family, any mask,
 * GeoIP rows excluded) -- and the icon embeds $host (the exact alerted
 * host), with $ip_unlock keyed by that same $host (matching how the
 * ip_remove handler now stores it).
 *
 * The page's functions are loaded off the appliance (AlertsPageLoader.php), and
 * Core is stood in for by the feed files each test writes (CheckListedStandIn.php).
 */
#[CoversFunction('convert_ip_log')]
final class AlertsIpUnlockIconTest extends TestCase
{
	private string $tmpDir;
	private string $denydir;
	private string $nativedir;
	private string $ccdir;
	private string $etdir;
	private string $aliasdir;
	private string $matchdir;
	private string $matchgendir;

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	protected function setUp(): void
	{
		foreach ([
			'pfb', 'continents', 'filterfieldsarray', 'clists', 'ip_unlock', 'counter',
			'pfbentries', 'skipcount', 'dup', 'ipfilterlimit', 'ipfilterlimitentries', 'config',
		] as $g) {
			$this->savedGlobals[$g] = $GLOBALS[$g] ?? null;
		}

		$this->tmpDir    = sys_get_temp_dir() . '/pfb_ip_unlock_icon_' . bin2hex(random_bytes(6));
		$this->denydir   = "{$this->tmpDir}/deny";
		$this->nativedir = "{$this->tmpDir}/native";
		$this->ccdir     = "{$this->tmpDir}/geoip";
		$this->etdir     = "{$this->tmpDir}/et";
		$this->aliasdir  = "{$this->tmpDir}/alias";
		$this->matchdir  = "{$this->tmpDir}/match";
		$this->matchgendir = "{$this->matchdir}/generated";
		foreach ([
			$this->denydir, $this->nativedir, $this->ccdir, $this->etdir, $this->aliasdir,
			$this->matchdir, $this->matchgendir,
		] as $d) {
			mkdir($d, 0777, TRUE);
		}

		$GLOBALS['pfb'] = [
			'grep'             => '/usr/bin/grep',
			'denydir'          => $this->denydir,
			'nativedir'        => $this->nativedir,
			'permitdir'        => "{$this->tmpDir}/permit",
			'matchdir'         => $this->matchdir,
			'matchgendir'      => $this->matchgendir,
			'etdir'            => $this->etdir,
			'ccdir'            => $this->ccdir,
			'aliasdir'         => $this->aliasdir,
			'filterlogentries' => FALSE,
			'asn_reporting'    => 'disabled',
			'supp'             => '',	// PfbToggle::Off -- suppression-list lookup skipped
		];
		$GLOBALS['continents'] = array_flip(array(
			'pfB_Africa', 'pfB_Antarctica', 'pfB_Asia', 'pfB_Europe',
			'pfB_NAmerica', 'pfB_Oceania', 'pfB_SAmerica', 'pfB_Top',
		));
		$GLOBALS['filterfieldsarray'] = [];
		$GLOBALS['clists']              = ['ipwhitelist4' => [], 'ipwhitelist6' => []];
		$GLOBALS['ip_unlock']           = [];
		$GLOBALS['counter']             = ['Block' => 0];
		$GLOBALS['pfbentries']          = 1000;
		$GLOBALS['skipcount']           = 0;
		$GLOBALS['dup']                 = ['Block' => 0];
		$GLOBALS['ipfilterlimit']       = FALSE;
		$GLOBALS['ipfilterlimitentries'] = 0;

		$GLOBALS['config'] = [];
		foreach (['ipv4', 'ipv6'] as $gtype) {
			config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS[$gtype] . '/config', [['id' => 'a', 'name' => 'Mine_custom', 'text' => ''], ['id' => 'b', 'name' => 'My_custom', 'url' => 'https://my.example/'],
				['id' => 'c', 'name' => 'MyBlock', 'text' => '']]);
		}
		$GLOBALS['pfb_test_core_call'] = pfb_test_core_listed($this->denydir, $this->matchdir, $this->ccdir);
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
		$memo = &pfb_ip_render_memo();
		$memo = [];

		foreach ($this->savedGlobals as $g => $v) {
			if ($v === null) {
				unset($GLOBALS[$g]);
			} else {
				$GLOBALS[$g] = $v;
			}
		}

		rmdir_recursive($this->tmpDir);
	}

	/**
	 * Build a raw, PRE-reorder $fields row.
	 *
	 * issue #1369: 22 elements (0-21) -- convert_ip_log() silently skips any other field count.
	 */
	private function rawFields(array $overrides): array
	{
		$base = [
			0  => '2026-07-17 00:00:00',	// Date/Timestamp
			1  => 'rule1',			// Rulenum
			2  => 'em0',			// Real Interface
			3  => 'WAN',			// Friendly Interface name
			4  => 'block',			// Action
			5  => 4,			// Version
			6  => 'tcp',			// Protocol ID
			7  => 'TCP',			// Protocol
			8  => '192.0.2.11',		// SRC IP
			9  => '198.51.100.1',		// DST IP
			10 => '12345',			// SRC Port
			11 => '443',			// DST Port
			12 => 'in',			// Direction
			13 => 'US',			// GeoIP code
			14 => 'pfB_Default_v4',	// IP Alias Name
			15 => '192.0.2.11',		// IP evaluated
			16 => 'DefaultFeed',		// Feed Name
			17 => '',			// gethostbyaddr resolved hostname
			18 => '',			// Client Hostname
			19 => 'Unknown',		// ASN
			20 => '',			// ASN Domain (issue #1369)
			21 => '',			// ASN Name (issue #1369)
		];
		return array_replace($base, $overrides);
	}

	/** Render one row via the real page function, capturing its printed HTML. */
	private function render(array $rawFields, string $rtype): string
	{
		$GLOBALS['dup'][$rtype]     = 0;
		$GLOBALS['counter'][$rtype] = 0;
		$GLOBALS['ipfilterlimit']   = FALSE;

		ob_start();
		convert_ip_log('non_unified', $rawFields, '', $rtype);
		return (string) ob_get_clean();
	}

	/**
	 * Broad v4 mask (/16) -- the retired gate required an exact /32 or /24;
	 * ANY other v4 mask (narrower OR broader) got neither $mask_suppression
	 * nor $mask_unlock, so the icon never rendered. The evaluated entry
	 * (198.51.0.0/16) also differs from the alerted host -- pins that the
	 * icon embeds the EXACT host, never the feed's covering CIDR.
	 */
	public function testV4BroadMaskBlockRowRendersUnlockIconWithExactHost(): void
	{
		file_put_contents("{$this->denydir}/BroadFeed.txt", "198.51.0.0/16\n");

		$fields = $this->rawFields([
			8 => '198.51.5.9', 15 => '198.51.0.0/16',
			14 => 'pfB_Deny_v4', 16 => 'BroadFeed',
		]);

		$html = $this->render($fields, 'Block');

		$this->assertStringContainsString(
			'IPULCK|198.51.5.9|pfB_Deny_v4',
			$html,
			"expected the Unlock icon for a v4 host evaluated against a /16 mask -- the retired "
				. "mask_suppression/mask_unlock gate only accepted /32 or /24, got:\n{$html}"
		);
		$this->assertStringNotContainsString(
			'IPULCK|198.51.0.0',
			$html,
			"the Unlock icon must embed the EXACT alerted host (198.51.5.9), never the feed's "
				. "covering CIDR (198.51.0.0/16), got:\n{$html}"
		);
	}

	/** Exact /32 -- the ONE shape the retired gate already accepted; must keep working. */
	public function testV4Slash32BlockRowStillRendersUnlockIcon(): void
	{
		file_put_contents("{$this->denydir}/ExactFeed.txt", "192.0.2.11\n");

		$fields = $this->rawFields([
			8 => '192.0.2.11', 15 => '192.0.2.11',
			14 => 'pfB_Exact_v4', 16 => 'ExactFeed',
		]);

		$html = $this->render($fields, 'Block');

		$this->assertStringContainsString(
			'IPULCK|192.0.2.11|pfB_Exact_v4',
			$html,
			"expected the Unlock icon to still render for an exact /32 v4 host (unchanged legacy "
				. "shape), got:\n{$html}"
		);
	}

	/**
	 * IPv6 -- $mask_suppression/$mask_unlock were computed ONLY
	 * ``if ($pfb_ipv4)``, so a v6 Block row got neither flag and the icon
	 * NEVER rendered, regardless of mask. The evaluated entry is a /48 CIDR
	 * (broad, mirroring the v4 broad-mask case) to also confirm the icon
	 * embeds the exact host, not the CIDR.
	 */
	public function testV6BlockRowRendersUnlockIconWithExactHost(): void
	{
		file_put_contents("{$this->denydir}/V6Feed.txt", "2001:db8:dead::/48\n");

		$fields = $this->rawFields([
			5 => 6, 8 => '2001:db8:dead::5', 9 => '2001:db8:2::1',
			15 => '2001:db8:dead::/48',
			14 => 'pfB_Deny_v6', 16 => 'V6Feed',
		]);

		$html = $this->render($fields, 'Block');

		$this->assertStringContainsString(
			'IPULCK|2001:db8:dead::5|pfB_Deny_v6',
			$html,
			"expected the Unlock icon for a v6 host -- the retired gate was wired only for "
				. "\$pfb_ipv4 and never rendered for ANY v6 row, got:\n{$html}"
		);
		$this->assertStringNotContainsString(
			'IPULCK|2001:db8:dead::/48',
			$html,
			"the Unlock icon must embed the EXACT alerted v6 host, never the feed's covering "
				. "/48, got:\n{$html}"
		);
	}

	/**
	 * GeoIP rows stay excluded -- same "maintainer constraint" the
	 * Suppression icon already enforces (parity is the point of #1412).
	 */
	public function testGeoipBlockRowDoesNotRenderUnlockIcon(): void
	{
		file_put_contents("{$this->ccdir}/pfB_Top.txt", "198.51.100.90\n");

		$fields = $this->rawFields([
			8 => '198.51.100.90', 15 => '198.51.100.90',
			14 => 'pfB_Top_v4', 16 => 'CountryFeedOld',
		]);

		$html = $this->render($fields, 'Block');

		$this->assertStringNotContainsString('IPULCK|198.51.100.90', $html);
		$this->assertStringNotContainsString('IPLCK|198.51.100.90', $html);
	}

	/**
	 * An unlock and an Exempt group leave every list of the GeoIP tab as it is, Proxy and Satellite included, so the page offers neither for one.
	 * It offers the Permit aliases, whatever the size of the entry.
	 */
	public function testTheListsOfTheGeoipTabOfferAPermitAliasAlone(): void
	{
		$page = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		$this->assertSame(1, preg_match('/^\$continents\s*=.*;$/m', $page, $line), 'where the page sets its list');
		$lists = $this->savedGlobals['pfb']['continents'];
		$GLOBALS['continents'] = (static function (array $pfb) use ($line): array {
			eval($line[0]);
			return $continents;
		})(['continents' => $lists]);

		$this->assertContains('pfB_PS', $lists);
		file_put_contents("{$this->denydir}/Listed.txt", "192.0.2.11\n192.0.2.0/24\n192.0.0.0/16\n2001:db8::5\n");
		$GLOBALS['clists'] = array_fill_keys(['ipwhitelist4', 'ipwhitelist6'], ['options' => ['pfB_Allowed']]);
		foreach ([['_v4', []], ['_v4', [15 => '192.0.2.0/24']], ['_v4', [15 => '192.0.0.0/16']], ['_v6', [5 => 6, 8 => '2001:db8::5', 9 => '2001:db8:2::1', 15 => '2001:db8::5']]] as [$family, $row]) {
			$this->assertStringContainsString('PFBIPSUP|', $this->render($this->rawFields($row + [14 => "pfB_Feeds{$family}", 16 => 'Listed']), 'Block'), 'a feed');
			foreach ($lists as $alias) {
				$html = $this->render($this->rawFields($row + [14 => $alias . $family, 16 => 'Listed']), 'Block');
				$this->assertStringContainsString($alias . $family, $html, 'the row is shown');
				$this->assertDoesNotMatchRegularExpression('/IPULCK\||IPLCK\||PFBIPSUP\|/', $html, $alias . $family);
				$this->assertStringContainsString('PFBIPWHITE|' . ($row[8] ?? '192.0.2.11') . '|pfB_Allowed', $html, $alias . $family . ' by ' . ($row[15] ?? 'an address'));
			}
		}
	}

	/**
	 * Issue #4718: no Unlock covers Custom List entries, nor a Suppression typed ones, so a row that names one offers neither, also
	 * while the host is unlocked through a feed of another table, and in the row of the Deny aggregate.
	 *
	 * @param array<int, mixed> $row
	 */
	#[DataProvider('customListRows')]
	public function testACustomListRowOffersNoUnlockAndNoSuppress(string $entry, string $list, array $row): void
	{
		file_put_contents("{$this->denydir}/{$list}.txt", "{$entry}\n");
		file_put_contents("{$this->aliasdir}/pfB_Mine_v4.txt", "192.0.2.0/24\n");
		file_put_contents("{$this->aliasdir}/pfB_Mine_v6.txt", "2001:db8::/32\n");
		file_put_contents("{$this->aliasdir}/{$row[14]}.txt", "{$entry}\n");
		$fields = $this->rawFields($row + [15 => $entry, 16 => $list]);

		foreach ([[], [$row[8] => [$row[14]]]] as $unlocked) {
			$GLOBALS['ip_unlock'] = $unlocked;
			$html = $this->render($fields, 'Block');
			$this->assertStringContainsString($list, $html, 'the row is shown');
			foreach (['IPULCK|', 'IPLCK|', 'PFBIPSUP|'] as $icon) {
				$this->assertStringNotContainsString($icon, $html);
			}
		}
	}

	public static function customListRows(): array
	{
		return [
			'an address' => ['192.0.2.11', 'Mine_custom_v4', [8 => '192.0.2.11', 14 => 'pfB_Mine_v4']],
			'a source of any name' => ['192.0.2.11', 'MyBlock_v4', [8 => '192.0.2.11', 14 => 'pfB_Mine_v4']],
			'a range' => ['192.0.2.0/24', 'Mine_custom_v4', [8 => '192.0.2.11', 14 => 'pfB_Mine_v4']],
			'IPv6' => ['2001:db8::5', 'Mine_custom_v6', [5 => 6, 8 => '2001:db8::5', 9 => '2001:db8:2::1', 14 => 'pfB_Mine_v6']],
			'the Deny aggregate' => ['192.0.2.11', 'Mine_custom_v4', [8 => '192.0.2.11', 14 => 'pfB_Deny_Aggregated_v4']],
		];
	}

	/** Issue #4718: a list the host has moved to since the alert decides, not the one the log names. */
	public function testARowWhoseAddressIsInACustomListNowOffersNoUnlock(): void
	{
		file_put_contents("{$this->denydir}/Mine_custom_v4.txt", "192.0.2.11\n");
		file_put_contents("{$this->aliasdir}/pfB_Mine_v4.txt", "192.0.2.11\n");
		$html = $this->render($this->rawFields([14 => 'pfB_Mine_v4', 16 => 'OldFeed_v4']), 'Block');
		$this->assertStringContainsString('Mine_custom_v4', $html);
		$this->assertStringNotContainsString('IPULCK|', $html);
		$this->assertStringNotContainsString('PFBIPSUP|', $html);
	}

	/** Issue #4718: a downloaded feed whose name ends in _custom is no Custom Source. */
	public function testAFeedNamedLikeACustomListKeepsItsIcons(): void
	{
		file_put_contents("{$this->denydir}/My_custom_v4.txt", "192.0.2.11\n");
		file_put_contents("{$this->aliasdir}/pfB_Group_v4.txt", "192.0.2.11\n");
		$html = $this->render($this->rawFields([14 => 'pfB_Group_v4', 16 => 'My_custom_v4']), 'Block');
		$this->assertStringContainsString('IPULCK|192.0.2.11|pfB_Group_v4', $html);
		$this->assertStringContainsString('PFBIPSUP|add|192.0.2.11', $html);
	}

	/** Issue #4718: an IP an Exempt group already holds can still be taken off it from a Custom List row. */
	public function testACustomListRowStillOffersToRemoveItsExemptEntry(): void
	{
		file_put_contents("{$this->denydir}/Mine_custom_v4.txt", "192.0.2.11\n");
		file_put_contents("{$this->aliasdir}/pfB_Mine_v4.txt", "192.0.2.11\n");
		$GLOBALS['clists']['ipexempt4'] = ['Mine' => ['group' => 0, 'data' => ['192.0.2.11' => "192.0.2.11\r\n"]]];
		$html = $this->render($this->rawFields([14 => 'pfB_Mine_v4', 16 => 'Mine_custom_v4']), 'Block');
		$this->assertStringContainsString('delete_ip|192.0.2.11', $html);
		$this->assertStringNotContainsString('IPULCK|', $html);
	}

	/** Issue #4718: an IP a Permit alias already holds can still be taken off it from a Custom List row. */
	public function testACustomListRowStillOffersToRemoveItsPermitEntry(): void
	{
		file_put_contents("{$this->denydir}/Mine_custom_v4.txt", "192.0.2.11\n");
		file_put_contents("{$this->aliasdir}/pfB_Mine_v4.txt", "192.0.2.11\n");
		$GLOBALS['clists']['ipwhitelist4'] = ['Allowed' => ['data' => ['192.0.2.11' => "192.0.2.11\r\n"]]];
		$html = $this->render($this->rawFields([14 => 'pfB_Mine_v4', 16 => 'Mine_custom_v4']), 'Block');
		$this->assertStringContainsString('delete_ipwhitelist|192.0.2.11|Allowed', $html);
		$this->assertStringNotContainsString('IPULCK|', $html);
	}

	/** Non-Block rows (Match, Permit, ...) stay excluded -- $rtype gate, FALSE arm. */
	public function testMatchRowDoesNotRenderUnlockIcon(): void
	{
		file_put_contents("{$this->matchdir}/Ads_v4.txt", "198.51.100.77\n");

		$fields = $this->rawFields([
			4 => 'match', 8 => '198.51.100.77', 15 => '198.51.100.77',
			14 => 'pfB_Ads_v4', 16 => 'Ads_v4',
		]);

		$html = $this->render($fields, 'Match');

		$this->assertStringNotContainsString('IPULCK|198.51.100.77', $html);
		$this->assertStringNotContainsString('IPLCK|198.51.100.77', $html);
	}

	/**
	 * Already-unlocked -- the "is this row's host currently unlocked" check
	 * must key on the SAME token the ip_remove handler now stores ($host),
	 * not $eval_ip. Re-locking a host must render the "IPLCK" (re-lock) icon,
	 * not "IPULCK".
	 */
	public function testAlreadyUnlockedHostRendersRelockIconKeyedByHost(): void
	{
		file_put_contents("{$this->denydir}/ExactFeed.txt", "192.0.2.11\n");
		$GLOBALS['ip_unlock'] = ['192.0.2.11' => ['pfB_Other_v4', 'pfB_Exact_v4']];	// issue #4716: unlocked in both

		$fields = $this->rawFields([
			8 => '192.0.2.11', 15 => '192.0.2.11',
			14 => 'pfB_Exact_v4', 16 => 'ExactFeed',
		]);

		$html = $this->render($fields, 'Block');

		$this->assertStringContainsString(
			'IPLCK|192.0.2.11|pfB_Exact_v4',
			$html,
			"expected the Block Again icon for a host present in \$ip_unlock (keyed by the exact "
				. "host), got:\n{$html}"
		);
		$this->assertStringNotContainsString('IPULCK|192.0.2.11|', $html);
	}

	public function testHostUnlockedInAnotherTableStillRendersUnlockIconForThisRow(): void
	{
		file_put_contents("{$this->denydir}/ExactFeed.txt", "192.0.2.11\n");
		// The host is unlocked in a DIFFERENT table -- this row's table is not.
		$GLOBALS['ip_unlock'] = ['192.0.2.11' => ['pfB_Other_v4']];

		$fields = $this->rawFields([
			8 => '192.0.2.11', 15 => '192.0.2.11',
			14 => 'pfB_Exact_v4', 16 => 'ExactFeed',
		]);

		$html = $this->render($fields, 'Block');

		$this->assertStringContainsString(
			'IPULCK|192.0.2.11|pfB_Exact_v4',
			$html,
			"expected the Unlock icon for this row's table when the host's \$ip_unlock entry "
				. "belongs to a DIFFERENT table, got:\n{$html}"
		);
		$this->assertStringNotContainsString('IPLCK|192.0.2.11|', $html);
	}
}
