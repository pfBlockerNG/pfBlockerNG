<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4071, #4303 -- where the bouncer, a module of pfBlockerNG Core, is applied and removed (docs/specs/crowdsec-integration.md, D4).
 *
 *   - the installer applies it once the package's services are registered;
 *   - removal kills both of its tables (Core, which stops with the package, keeps them) and removes its rules mark;
 *   - the Settings page is covered by the package's page privilege;
 *   - both CrowdSec pages print the same tab rows (pfb_crowdsec_display_tabs()): pfBlockerNG's top row with IP selected, the IP row
 *     with CrowdSec selected (#4749), the Settings/Status row with the page's own selected, and the pending-changes box.
 *
 * The pass and the installer cannot run off-appliance, so their wiring is read from source; the teardown runs for real.
 */
#[CoversFunction('pfb_crowdsec_teardown')]
#[CoversFunction('pfb_crowdsec_display_tabs')]
final class CrowdsecWiringTest extends TestCase
{
	private const PKG = __DIR__ . '/../../src/usr/local/pkg';

	private string $dir = '';
	private mixed $savedPfb;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_crowdsec_wiring_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['pfb_test_mwexec'] = [];
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
		$GLOBALS['pfb'] = $this->savedPfb;
		unset($GLOBALS['pfb_test_mwexec'], $GLOBALS['pfb_test_top_tabs'], $GLOBALS['pfb_test_info_boxes'], $GLOBALS['pfb_test_allowed_pages']);
	}

	private static function source(string $path): string
	{
		$text = file_get_contents(self::PKG . "/{$path}");
		self::assertIsString($text, $path);
		return $text;
	}

	public function testTheInstallerAppliesTheDecisionOnceTheServicesAreRegistered(): void
	{
		$install = self::source('pfblockerng/pfblockerng_install.inc');
		$register = strpos($install, 'pfb_package_services_register(');
		$restart = strpos($install, "restart_service('pfb_core')");
		$call = strpos($install, 'pfb_crowdsec_resync(tellCore: FALSE);');
		$this->assertNotFalse($register);
		$this->assertNotFalse($call, 'install and upgrade apply the decision');
		$this->assertGreaterThan($register, $call);
		$this->assertNotFalse($restart);
		$this->assertGreaterThan($restart, $call, '#4386: the Core just started reads the settings itself');
		$stale = strpos($install, "unlink_if_exists(\$pfb['core_settings_failed']);");
		$this->assertNotFalse($stale, 'a failure from before the upgrade is not shown after it');
		$this->assertLessThan($restart, $stale);
	}

	public function testRemovalTearsTheBouncerDown(): void
	{
		$inc = self::source('pfblockerng/pfblockerng.inc');
		$hook = substr($inc, (int) strpos($inc, 'function pfblockerng_php_pre_deinstall_command('));
		$this->assertStringContainsString('pfb_crowdsec_teardown();', substr($hook, 0, (int) strpos($hook, "\n}\n")));
	}

	public function testTheTeardownKillsBothTablesAndRemovesTheRulesMark(): void
	{
		// The bouncer stopped with Core, which keeps its tables (#4303): the teardown empties them
		$GLOBALS['pfb']['pfctl'] = '/opt/pf ctl';
		$GLOBALS['pfb']['crowdsec_rules_mark'] = "{$this->dir}/crowdsec_rules.on";
		touch($GLOBALS['pfb']['crowdsec_rules_mark']);
		file_put_contents("{$this->dir}/unrelated", "kept\n");

		pfb_crowdsec_teardown();

		$this->assertSame(["'/opt/pf ctl' -t 'crowdsec_v4' -T kill", "'/opt/pf ctl' -t 'crowdsec_v6' -T kill"], $GLOBALS['pfb_test_mwexec']);
		$this->assertSame(['unrelated'], array_values(array_diff(scandir($this->dir), ['.', '..'])), 'only the rules mark goes');
	}

	/** @return list<string> the top row's links after the shared tail is added */
	private static function tail(?bool $provenance_ok, bool $software_allowed): array
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['pkg_mgr_installed.php' => $software_allowed];
		$tabs = [[gettext('Sync'), FALSE, '/pfblockerng/pfblockerng_sync.php']];
		pfb_software_add_tab($tabs, FALSE, $provenance_ok);
		unset($GLOBALS['pfb_test_allowed_pages']);
		return array_column($tabs, 2);
	}

	/** #4749: CrowdSec is a subtab of IP, so the top rows' shared tail adds Software alone. */
	public function testNoTopRowGetsACrowdsecTab(): void
	{
		$this->assertSame(['/pfblockerng/pfblockerng_sync.php', '/pfblockerng/pfblockerng_software.php'], self::tail(TRUE, TRUE));
		$this->assertSame(['/pfblockerng/pfblockerng_sync.php'], self::tail(FALSE, TRUE));
		$this->assertSame(['/pfblockerng/pfblockerng_sync.php'], self::tail(TRUE, FALSE));
	}

	/** @return list<string> the sources that may hold an IP subtab row */
	private static function ipRowFiles(): array
	{
		return array_merge(glob(__DIR__ . '/../../src/usr/local/www/pfblockerng/*.php') ?: [],
		    [self::PKG . '/pfblockerng/pfblockerng_geoip.inc', self::PKG . '/pfblockerng/pfblockerng_crowdsec.inc']);
	}

	/** #4749: the GeoIP pages on disk get theirs from pfb_geoip_refresh_navigation() (GeoipNavigationUpgradeTest). */
	public function testEveryIpSubtabRowEndsWithCrowdsec(): void
	{
		$rows = 0;
		foreach (self::ipRowFiles() as $file) {
			$text = (string) file_get_contents($file);
			$found = preg_match_all("~\\\$tab_array\\[\\]\\s*=\\s*array\\(gettext\\('Reputation'\\).*\\n(.*)~", $text, $m);
			$rows += (int) $found;
			foreach ($m[1] as $next) {
				$this->assertMatchesRegularExpression("~array\\(gettext\\('CrowdSec'\\),\\s*(FALSE|TRUE),\\s*('/pfblockerng/pfblockerng_crowdsec\\.php'|PFB_CROWDSEC_PAGE)\\)~",
					$next, basename($file) . ': CrowdSec follows Reputation');
			}
		}
		$this->assertSame(5, $rows, 'IP, the category pages, the editor, Reputation, and the CrowdSec pages themselves');
	}

	/** #4853: IP > General, the page the IP tab opens, is the first subtab of every IP row, and selected on its own page only. */
	public function testEveryIpSubtabRowStartsWithGeneral(): void
	{
		$rows = 0;
		foreach (self::ipRowFiles() as $file) {
			$text = (string) file_get_contents($file);
			$rows += (int) preg_match_all("~(.*)\\n\\s*\\\$tab_array\\[\\]\\s*=\\s*array\\(gettext\\('IPv4'\\).*pfblockerng_category~", $text, $m);
			$selected = basename($file) === 'pfblockerng_ip.php' ? 'TRUE' : 'FALSE';
			foreach ($m[1] as $previous) {
				$this->assertMatchesRegularExpression("~array\\(gettext\\('General'\\),\\s*{$selected},\\s*'/pfblockerng/pfblockerng_ip\\.php'\\)~",
					$previous, basename($file) . ': General comes before IPv4');
			}
		}
		$this->assertSame(5, $rows, 'IP, the category pages, the editor, Reputation, and the CrowdSec pages themselves');
	}

	public function testEveryPageWithATopRowAddsTheSharedTail(): void
	{
		// The GeoIP pages are generated from pfblockerng_geoip.inc's templates, and the ones on disk already call the tail
		// and the CrowdSec pages' shared helper holds their row
		$checked = 0;
		foreach (self::ipRowFiles() as $file) {
			$text = (string) file_get_contents($file);
			$rows = preg_match_all("~\\\$tab_array\\[\\]\\s*=\\s*array\\(gettext\\('Sync'\\)~", $text);
			if ($rows === 0) {
				continue;
			}
			$checked++;
			$this->assertSame($rows, substr_count($text, 'pfb_software_add_tab($tab_array'), basename($file) . ': every top row ends with the shared tail');
		}
		$this->assertGreaterThanOrEqual(17, $checked, 'vacuity guard: the package pages were read');
	}

	/** @return iterable<string, array{string, string, string, bool}> the page, its selected subtab's name, the Alerts default view, whether changes are pending */
	public static function tabRows(): iterable
	{
		yield 'Settings'                    => ['/pfblockerng/pfblockerng_crowdsec.php', 'Settings', '', FALSE];
		yield 'Status'                      => ['/pfblockerng/pfblockerng_crowdsec_status.php', 'Status', '', FALSE];
		yield 'Settings, a default view, pending changes' => ['/pfblockerng/pfblockerng_crowdsec.php', 'Settings', 'unified', TRUE];
		yield 'Status, a default view, pending changes'   => ['/pfblockerng/pfblockerng_crowdsec_status.php', 'Status', 'unified', TRUE];
	}

	#[DataProvider('tabRows')]
	public function testBothPagesPrintTheTopRowTheIpRowTheirSubtabsAndThePendingBoxInThatOrder(string $page, string $subtab, string $view, bool $pending): void
	{
		$GLOBALS['pfb']['config_global'] = $view === '' ? [] : ['pfbpageload' => $view];
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pfb_pending_changes";
		if ($pending) {
			file_put_contents($GLOBALS['pfb']['pending_marker'], 'v1');
		}
		$GLOBALS['pfb_test_top_tabs'] = [];
		$GLOBALS['pfb_test_info_boxes'] = [];
		$GLOBALS['pfb_test_allowed_pages'] = ['pkg_mgr_installed.php' => FALSE];

		pfb_crowdsec_display_tabs($page);

		$top = [['General', FALSE, '/pfblockerng/pfblockerng_general.php'], ['IP', TRUE, '/pfblockerng/pfblockerng_ip.php'],
			['DNS', FALSE, '/pfblockerng/pfblockerng_dns_general.php'], ['Update', FALSE, '/pfblockerng/pfblockerng_update.php'],
			['Reports', FALSE, '/pfblockerng/pfblockerng_alerts.php' . ($view === '' ? '' : "?view={$view}")],
			['Feeds', FALSE, '/pfblockerng/pfblockerng_feeds.php'], ['Logs', FALSE, '/pfblockerng/pfblockerng_log.php'],
			['Diagnostics', FALSE, '/pfblockerng/pfblockerng_diagnostics.php'],
			['Sync', FALSE, '/pfblockerng/pfblockerng_sync.php']];
		$ip = [['General', FALSE, '/pfblockerng/pfblockerng_ip.php'],
			['IPv4', FALSE, '/pfblockerng/pfblockerng_category.php?type=ipv4'], ['IPv6', FALSE, '/pfblockerng/pfblockerng_category.php?type=ipv6'],
			['GeoIP', FALSE, '/pfblockerng/pfblockerng_category.php?type=geoip'], ['Reputation', FALSE, '/pfblockerng/pfblockerng_reputation.php'],
			['CrowdSec', TRUE, '/pfblockerng/pfblockerng_crowdsec.php']];
		$sub = [['Settings', $subtab === 'Settings', '/pfblockerng/pfblockerng_crowdsec.php'],
			['Status', $subtab === 'Status', '/pfblockerng/pfblockerng_crowdsec_status.php']];
		// Each row with the number of info boxes shown before it: the pending-changes box follows the rows, as on the other IP pages
		$this->assertSame([[$top, 0], [$ip, 0], [$sub, 0]], $GLOBALS['pfb_test_top_tabs']);
		$this->assertCount($pending ? 1 : 0, $GLOBALS['pfb_test_info_boxes']);
	}

	public function testEachPageHandsItsOwnPageToTheTabHelperAfterAnyInputErrors(): void
	{
		$www = __DIR__ . '/../../src/usr/local/www/pfblockerng';
		$settings = (string) file_get_contents("{$www}/pfblockerng_crowdsec.php");
		$status = (string) file_get_contents("{$www}/pfblockerng_crowdsec_status.php");

		$this->assertSame(1, substr_count($settings, 'pfb_crowdsec_display_tabs(PFB_CROWDSEC_PAGE);'));
		$this->assertSame(1, substr_count($status, 'pfb_crowdsec_display_tabs(PFB_CROWDSEC_STATUS_PAGE);'));
		$this->assertSame(0, substr_count($settings . $status, 'display_top_tabs('), 'the rows are printed by the helper only');
		$this->assertLessThan(strpos($settings, 'pfb_crowdsec_display_tabs('), strpos($settings, 'print_input_errors('),
		    'the Settings page prints its input errors above the tabs');
	}

	public function testTheSettingsPageIsCoveredByThePackagePrivilege(): void
	{
		$priv = (string) file_get_contents(__DIR__ . '/../../src/etc/inc/priv/pfblockerng.priv.inc');
		$this->assertStringContainsString("\$priv_list['page-firewall-pfblockerng']['match'][] = \"pfblockerng/pfblockerng_crowdsec.php\";", $priv);
	}

	public function testTheStatusPageAndItsQueriesAreCoveredByThePackagePrivilege(): void
	{
		// issue #4073: the Status subtab pages its tables and runs its lookup through the query string
		$priv = (string) file_get_contents(__DIR__ . '/../../src/etc/inc/priv/pfblockerng.priv.inc');
		$this->assertStringContainsString("\$priv_list['page-firewall-pfblockerng']['match'][] = \"pfblockerng/pfblockerng_crowdsec_status.php*\";", $priv);
	}
}
