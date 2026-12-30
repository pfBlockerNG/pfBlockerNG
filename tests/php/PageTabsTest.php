<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issue #6353 -- the rows of tabs and the title of every page: each page shows the same top row with its own tab selected, and the
 * pages of one area the same second row. GeoipNavigationUpgradeTest has the rows
 * in the GeoIP pages that a former version wrote.
 */
#[CoversNothing]
final class PageTabsTest extends TestCase
{
	private const WWW = 'src/usr/local/www/pfblockerng';
	private const TOP = ['General' => 'general.php', 'IP' => 'ip.php', 'DNS' => 'dns_general.php', 'Update' => 'update.php',
		'Reports' => 'alerts.php?view=unified', 'Feeds' => 'feeds.php', 'Logs' => 'log.php', 'Diagnostics' => 'diagnostics.php', 'Sync' => 'sync.php'];
	private const IP = ['General' => 'ip.php', 'IPv4' => 'category.php?type=ipv4', 'IPv6' => 'category.php?type=ipv6',
		'GeoIP' => 'category.php?type=geoip', 'Reputation' => 'reputation.php', 'CrowdSec' => 'crowdsec.php'];
	private const GEOIP = ['GeoIP' => 'category.php?type=geoip', 'Top Spammers' => 'Top_Spammers.php', 'Africa' => 'Africa.php', 'Antarctica' => 'Antarctica.php',
		'Asia' => 'Asia.php', 'Europe' => 'Europe.php', 'North America' => 'North_America.php', 'Oceania' => 'Oceania.php',
		'South America' => 'South_America.php', 'Proxy and Satellite' => 'Proxy_and_Satellite.php'];
	private const DNS = ['General' => 'dns_general.php', 'Status' => 'dns_status.php', 'DNSBL' => 'dnsbl.php', 'DNSBL Groups' => 'category.php?type=dnsbl',
		'DNSBL Category' => 'blacklist.php', 'DNSBL SafeSearch' => 'safesearch.php', 'User Groups' => 'user_groups.php', 'Group Policies' => 'group_policies.php'];
	private const UPDATE = ['Run' => 'update.php', 'Hooks' => 'hooks.php', 'Edit Hooks' => 'edit_hooks.php', 'Edit List Scripts' => 'edit_list_scripts.php'];
	private const FEEDS = ['IPv4' => 'feeds.php?type=ipv4', 'IPv6' => 'feeds.php?type=ipv6', 'DNSBL' => 'feeds.php?type=dnsbl', 'Credentials' => 'credentials.php'];

	private array $prior;

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'pfb_test_top_tabs', 'pfb_test_info_boxes', 'pfb_test_allowed_pages'] as $name) {
			$this->prior[$name] = $GLOBALS[$name] ?? NULL;
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['config_global'] = ['pfbpageload' => 'unified'];
		$GLOBALS['pfb']['pending_marker'] = sys_get_temp_dir() . '/pfb_no_pending_changes_' . bin2hex(random_bytes(6));
		$GLOBALS['pfb_test_top_tabs'] = $GLOBALS['pfb_test_info_boxes'] = $GLOBALS['pfb_test_allowed_pages'] = [];
	}

	protected function tearDown(): void
	{
		foreach ($this->prior as $name => $value) {
			if ($value === NULL) {
				unset($GLOBALS[$name]);
			} else {
				$GLOBALS[$name] = $value;
			}
		}
	}

	/** @return iterable<string, array{string, list<string>, list<array{array<string, string>, string}>, array<string, string>, bool}> the page, its title, its rows with the selected tab, what the page has set, whether it offers the wizard */
	public static function pages(): iterable
	{
		yield 'General' => ['general', [], [[self::TOP, 'General']], [], TRUE];
		yield 'IP' => ['ip', ['IP', 'General'], [[self::TOP, 'IP'], [self::IP, 'General']], [], FALSE];
		foreach (['ipv4' => 'IPv4', 'ipv6' => 'IPv6', 'geoip' => 'GeoIP'] as $gtype => $type) {
			yield "{$type} groups" => ['category', ['IP', $type], [[self::TOP, 'IP'], [self::IP, $type]], ['gtype' => $gtype], FALSE];
		}
		yield 'Reputation' => ['reputation', ['IP', 'Reputation'], [[self::TOP, 'IP'], [self::IP, 'Reputation']], [], FALSE];
		foreach (array_keys(self::GEOIP) as $continent) {
			if ($continent !== 'GeoIP') {
				yield "GeoIP {$continent}" => ['geoip', ['IP', 'GeoIP', $continent], [[self::TOP, 'IP'], [self::GEOIP, $continent]], ['continent_display' => $continent, 'continent_en' => str_replace(' ', '_', $continent)], FALSE];
			}
		}
		yield 'DNSBL groups' => ['category', ['DNS', 'DNSBL Groups'], [[self::TOP, 'DNS'], [self::DNS, 'DNSBL Groups']], ['gtype' => 'dnsbl'], FALSE];
		foreach (['ipv4' => 'IPv4', 'ipv6' => 'IPv6'] as $gtype => $type) {
			yield "{$type} group editor" => ['category_edit', ['IP', $type], [[self::TOP, 'IP'], [self::IP, $type]], ['gtype' => $gtype], FALSE];
		}
		yield 'DNSBL group editor' => ['category_edit', ['DNS', 'DNSBL Groups'], [[self::TOP, 'DNS'], [self::DNS, 'DNSBL Groups']], ['gtype' => 'dnsbl'], FALSE];
		yield 'DNS' => ['dns_general', ['DNS', 'General'], [[self::TOP, 'DNS'], [self::DNS, 'General']], [], TRUE];
		yield 'DNS status' => ['dns_status', ['DNS', 'Status'], [[self::TOP, 'DNS'], [self::DNS, 'Status']], [], FALSE];
		yield 'DNSBL' => ['dnsbl', ['DNS', 'DNSBL'], [[self::TOP, 'DNS'], [self::DNS, 'DNSBL']], [], FALSE];
		yield 'DNSBL Category' => ['blacklist', ['DNS', 'DNSBL Category'], [[self::TOP, 'DNS'], [self::DNS, 'DNSBL Category']], [], FALSE];
		yield 'SafeSearch' => ['safesearch', ['DNS', 'DNSBL SafeSearch'], [[self::TOP, 'DNS'], [self::DNS, 'DNSBL SafeSearch']], [], FALSE];
		yield 'User Groups' => ['user_groups', ['DNS', 'User Groups'], [[self::TOP, 'DNS'], [self::DNS, 'User Groups']], [], FALSE];
		yield 'Group Policies' => ['group_policies', ['DNS', 'Group Policies'], [[self::TOP, 'DNS'], [self::DNS, 'Group Policies']], [], FALSE];
		yield 'Update' => ['update', ['Update'], [[self::TOP, 'Update'], [self::UPDATE, 'Run']], [], FALSE];
		yield 'Hooks' => ['hooks', ['Update', 'Hooks'], [[self::TOP, 'Update'], [self::UPDATE, 'Hooks']], [], FALSE];
		yield 'Edit Hooks' => ['edit_hooks', ['Update', 'Edit Hooks'], [[self::TOP, 'Update'], [self::UPDATE, 'Edit Hooks']], [], FALSE];
		yield 'Edit List Scripts' => ['edit_list_scripts', ['Update', 'Edit List Scripts'], [[self::TOP, 'Update'], [self::UPDATE, 'Edit List Scripts']], [], FALSE];
		yield 'Reports' => ['alerts', ['Alerts'], [[self::TOP, 'Reports'], NULL], [], FALSE];
		foreach (['ipv4' => 'IPv4', 'ipv6' => 'IPv6', 'dnsbl' => 'DNSBL'] as $gtype => $type) {
			yield "{$type} feeds" => ['feeds', ['Feeds', $type], [[self::TOP, 'Feeds'], [self::FEEDS, $type]], ['gtype' => $gtype], FALSE];
			yield "{$type} feed" => ['feed_edit', ['Feeds', $type, 'Edit'], [[self::TOP, 'Feeds'], [self::FEEDS, $type]], ['gtype' => $gtype, 'id' => 'x'], FALSE];
		}
		yield 'a new feed' => ['feed_edit', ['Feeds', 'IPv4', 'Add'], [[self::TOP, 'Feeds'], [self::FEEDS, 'IPv4']], ['gtype' => 'ipv4', 'id' => ''], FALSE];
		yield 'Credentials' => ['credentials', ['Feeds', 'Credentials'], [[self::TOP, 'Feeds'], [self::FEEDS, 'Credentials']], [], FALSE];
		yield 'Logs' => ['log', ['Log Browser'], [[self::TOP, 'Logs']], [], FALSE];
		yield 'Diagnostics' => ['diagnostics', ['Diagnostics'], [[self::TOP, 'Diagnostics']], [], FALSE];
		yield 'Sync' => ['sync', ['Sync'], [[self::TOP, 'Sync']], [], FALSE];
		yield 'Software' => ['software', ['Software'], [[self::TOP, '']], [], FALSE];
		yield 'CrowdSec' => ['crowdsec', ['IP', 'CrowdSec', 'Settings'], [[self::TOP, 'IP'], [self::IP, 'CrowdSec'],
			[['Settings' => 'crowdsec.php', 'Status' => 'crowdsec_status.php'], 'Settings']], [], FALSE];
		yield 'CrowdSec status' => ['crowdsec_status', ['IP', 'CrowdSec', 'Status'], [[self::TOP, 'IP'], [self::IP, 'CrowdSec'],
			[['Settings' => 'crowdsec.php', 'Status' => 'crowdsec_status.php'], 'Status']], [], FALSE];
	}

	#[DataProvider('pages')]
	public function testAPageShowsItsTitleAndItsRowsOfTabs(string $page, array $title, array $rows, array $vars, bool $wizard): void
	{
		$scope = $this->shown($page, $vars);
		$this->assertSame(['Firewall', 'pfBlockerNG', ...$title], $scope['pgtitle']);
		$this->assertCount(count($rows), $GLOBALS['pfb_test_top_tabs']);
		foreach ($rows as $i => $row) {
			if ($row !== NULL) {
				$expected = self::row(...$row);
				if ($i === 0 && $wizard) {
					$expected[] = ['Wizard', FALSE, '/wizard.php?xml=pfblockerng_wizard.xml'];
				}
				$this->assertSame($expected, $GLOBALS['pfb_test_top_tabs'][$i][0]);
			}
		}
	}

	public function testAUserWhoMayNotOpenTheWizardHasNoTabForIt(): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = ['/wizard.php?xml=pfblockerng_wizard.xml' => FALSE];
		pfb_display_top_tabs('general', TRUE);
		$this->assertSame(self::row(self::TOP, 'General'), $GLOBALS['pfb_test_top_tabs'][0][0]);
	}

	/** With a package of this project's repository, the Software tab stands before the Wizard tab, and its own page selects it. */
	public function testTheSoftwareTabIsInTheTopRow(): void
	{
		$pkg = (string) tempnam(sys_get_temp_dir(), 'pfb_pkg_');
		file_put_contents($pkg, "#!/bin/sh\ncase \"$*\" in *%n*) echo pfSense-pkg-pfBlockerNG ;; *) echo pfblockerng ;; esac\n");
		chmod($pkg, 0700);
		$code = 'define("PFB_PKG_BIN", ' . var_export($pkg, TRUE) . '); require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ';
			$GLOBALS["pfb"]["config_global"] = []; $GLOBALS["pfb_test_top_tabs"] = $GLOBALS["pfb_test_allowed_pages"] = [];
			foreach (["software" => FALSE, "general" => TRUE] as $active => $wizard) { pfb_display_top_tabs($active, $wizard); }
			echo json_encode(array_map(fn($row) => array_slice($row[0], 9), $GLOBALS["pfb_test_top_tabs"]));';
		exec(PHP_BINARY . ' -r ' . escapeshellarg($code), $out, $status);
		unlink($pkg);
		$this->assertSame(0, $status);
		$software = ['Software', TRUE, '/pfblockerng/pfblockerng_software.php'];
		$this->assertSame([[$software], [array_replace($software, [1 => FALSE]), ['Wizard', FALSE, '/wizard.php?xml=pfblockerng_wizard.xml']]], json_decode((string) end($out), TRUE));
	}

	/** Every page of the folder has a title and is listed above, so a new page cannot miss the row. */
	public function testEveryPageWithATitleIsCovered(): void
	{
		$titled = ['geoip', 'reputation'];	// their pages are written on the firewall
		foreach (glob(dirname(__DIR__, 2) . '/' . self::WWW . '/pfblockerng_*.php') ?: [] as $file) {
			if (str_contains((string) file_get_contents($file), '$pgtitle')) {
				$titled[] = substr(basename($file, '.php'), strlen('pfblockerng_'));
			}
		}
		$covered = array_unique(array_column(iterator_to_array(self::pages(), FALSE), 0));
		$covered[] = 'threats';	// opens in a tab of its own and has no rows
		sort($covered);
		sort($titled);
		$this->assertSame($covered, $titled);
	}

	/** What the page does from its title to the end of its tabs, without printing its head. */
	private function shown(string $page, array $vars): array
	{
		$path = in_array($page, ['geoip', 'reputation'], TRUE) ? "src/usr/local/pkg/pfblockerng/pfblockerng_{$page}_page.inc" : self::WWW . "/pfblockerng_{$page}.php";
		$source = pfb_test_page_source($path);
		$from = (int) strpos($source, "\n\$pgtitle = ");
		$this->assertGreaterThan(0, $from);
		$this->assertSame(1, preg_match('/^.*\b(?:display_top_tabs|pfb_\w*display\w*_tabs)\([^\n]*/s', substr($source, $from), $head), "{$page} prints tabs");
		$code = str_replace("include_once('head.inc');", '', $head[0]);
		$code .= str_repeat('}', substr_count($code, '{') - substr_count($code, '}'));	// the last row may stand in an else
		if ($page === 'category') {	// names what it shows in the address
			$code = pfb_test_page_region($path, "switch (\$gtype) {\n", '$pfb_groups_changed = FALSE;') . pfb_test_page_region($path, "\n\$pg", '$pgtitle = ') . $code;
		}
		$defaults = ['input_errors' => [], 'savemsg' => NULL, 'log_error' => NULL, 'pfb' => $GLOBALS['pfb'], 'variant' => FALSE, 'act' => '', 'pfb_wizard' => FALSE,
			'pg_url' => '', 'list_url' => '', 'pfb_webgui_dark' => FALSE, 'pfb_eh_state' => ['notice' => NULL, 'errors' => []], 'alert_view' => 'alert', 'editing' => FALSE,
			'pfb_els_state' => ['notice' => NULL, 'errors' => []],
			'active' => array_fill_keys(['alerts', 'unified', 'dnsbl', 'dnsbl_reply_stat', 'ip_block', 'ip_permit', 'ip_match', 'reply'], FALSE)];
		ob_start();
		try {
			return pfb_test_page_eval($code, $vars + $defaults);
		} finally {
			ob_end_clean();
		}
	}

	/** @return list<array{string, bool, string}> */
	private static function row(array $tabs, string $selected): array
	{
		return array_map(static fn(string $name): array => [$name, $name === $selected, "/pfblockerng/pfblockerng_{$tabs[$name]}"], array_keys($tabs));
	}
}
