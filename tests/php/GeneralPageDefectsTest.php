<?php

declare(strict_types=1);

require_once __DIR__ . '/PageStatementLoader.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Small defects of the pages:
 *   - issue #6388: Threat Lookup gives pfSense its title and breadcrumb before pfSense prints them;
 *   - issue #6391: the certificate link on DNS > General opens the Certificates page of pfSense;
 *   - issue #6393: Back in the setup wizard and Apply Filter on Alerts work in every language of pfSense, which posts the
 *     translated label of a button as its value (View on Update: ForcedDownloadHelpTest);
 *   - issue #6398: the GeoIP page selects its own continent tab in every language of the MaxMind data;
 *   - issue #5765: Threat Lookup opens for a name with an underscore, which a DNS Reply row can have;
 *   - issue #6500: a button on Update after the wizard starts no second Update;
 *   - issue #6749: the help of Keep Settings on General gives the steps that download all feeds again.
 */
final class GeneralPageDefectsTest extends TestCase
{
	private const WWW = 'src/usr/local/www/pfblockerng/';
	private const LINKS = ['', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_alerts.php', '@self'];

	/** @var array<string, mixed> */
	private array $saved;

	protected function setUp(): void
	{
		$this->saved = ['post' => $_POST, 'request' => $_REQUEST, 'config' => $GLOBALS['config'] ?? [], 'pfb_wizard' => $GLOBALS['pfb_wizard'] ?? NULL, 'stepid' => $GLOBALS['stepid'] ?? NULL,
			'input_errors' => $GLOBALS['input_errors'] ?? NULL, 'pfb' => $GLOBALS['pfb'] ?? NULL, 'g' => $GLOBALS['g'] ?? NULL];
	}

	protected function tearDown(): void
	{
		$_POST = $this->saved['post'];
		$_REQUEST = $this->saved['request'];
		$GLOBALS['config'] = $this->saved['config'];
		$GLOBALS['stepid'] = $this->saved['stepid'];
		$GLOBALS['pfb_wizard'] = $this->saved['pfb_wizard'];
		$GLOBALS['input_errors'] = $this->saved['input_errors'];
		$GLOBALS['pfb'] = $this->saved['pfb'];
		$GLOBALS['g'] = $this->saved['g'];
		unset($GLOBALS['pfb_test_info_boxes'], $GLOBALS['pfb_test_top_tabs']);
	}

	// ----- issue #6388: Threat Lookup -----

	/** @return array<string, array{array<string, string>, string}> the request, and the name of the lookup in the title */
	public static function lookups(): array
	{
		return [
			'an address' => [['host' => '203.0.113.5'], 'Threat Source IP Lookup'],
			'a domain' => [['domain' => 'lookup.example.com'], 'Threat Domain Lookup'],
			'a port' => [['port' => '8443'], 'Threat Port Lookup'],
		];
	}

	#[DataProvider('names')]
	public function testTheDomainLookupOpensForANameOfTheLog(string $domain, bool $opens): void
	{
		$this->assertSame($opens ? [] : ['Invalid Domain name, cannot proceed!'], array_column($this->threats(['domain' => $domain])['boxes'], 0));
	}

	/** @return list<array{string, bool}> */
	public static function names(): array
	{
		return [['_dmarc.example.com', TRUE], ['_sip._tcp.example.com', TRUE], ['my_host.example.com', TRUE], ['_.example.com', TRUE],
			['host .example.com', FALSE], ['host..example.com', FALSE], ['-host.example.com', FALSE], [str_repeat('a', 64) . '.example.com', FALSE], ['a"<b>.example.com', FALSE]];
	}

	/** Issue #6500: pfSense posts the form of the page to its address, `?wizard=reload` included. */
	public function testAButtonAfterTheWizardStartsNoUpdate(): void
	{
		$region = pfb_test_page_region(self::WWW . 'pfblockerng_update.php', "\$pconfig = array();\nif (\$_POST) {", '// Validate user-supplied scope');
		$get = $_GET;
		try {
			$_GET = ['wizard' => 'reload'];
			$_POST = [];
			$this->assertSame(['run' => '', 'pfb_scope' => 'both', 'pfb_force_parse' => 'on'], pfb_test_page_eval($region, [])['pconfig'], 'the wizard opens the page');
			$_POST = ['log_view' => 'View'];
			$scope = pfb_test_page_eval($region, []);
			$this->assertSame(['log_view' => 'View'], $scope['pconfig']);
			$this->assertFalse($scope['pfb_wizard']);
		} finally {
			$_GET = $get;
		}
	}

	/** @param array<string, string> $request */
	#[DataProvider('lookups')]
	public function testALookupHasItsTitleAndBreadcrumbWhenPfSensePrintsThem(array $request, string $title): void
	{
		$page = $this->threats($request);

		$this->assertSame(['Firewall', 'pfBlockerNG', 'Reports', $title], $page['head']['pgtitle']);
		$this->assertSame(self::LINKS, $page['head']['pglinks']);
		$this->assertSame('pfblockerng', $page['head']['shortcut_section']);
		$this->assertSame([], $page['boxes'], 'a lookup that is valid has no message');
		$this->assertFalse($page['ended'], 'and the page goes on to its links');
	}

	/** @return array<string, array{array<string, string>, string}> the request, and the message that ends the page */
	public static function refusedLookups(): array
	{
		return [
			'no address' => [['host' => 'not-an-ip'], 'Invalid IP Address, cannot proceed!'],
			'no domain' => [['domain' => 'not a domain'], 'Invalid Domain name, cannot proceed!'],
			'no port' => [['port' => '99999'], 'Invalid Port cannot proceed!'],
			'nothing to look up' => [[], 'No Requests found, cannot proceed!'],
		];
	}

	/** @param array<string, string> $request */
	#[DataProvider('refusedLookups')]
	public function testARefusedLookupEndsThePageWithItsMessageBelowTheHeadOfThePage(array $request, string $message): void
	{
		$page = $this->threats($request);

		$this->assertSame(['Firewall', 'pfBlockerNG', 'Reports'], $page['head']['pgtitle'], 'no lookup to name');
		$this->assertSame(array_slice(self::LINKS, 0, 3), $page['head']['pglinks']);
		$this->assertSame(0, $page['head']['boxes'], 'the message is not printed above the head of the page');
		$this->assertSame([$message], array_column($page['boxes'], 0));
		$this->assertTrue($page['ended']);
	}

	/** The breadcrumb opens Reports as the Reports tab does: on the view that the administrator chose to see first. */
	public function testTheReportsBreadcrumbOpensTheViewThatReportsOpensFirst(): void
	{
		$GLOBALS['config']['installedpackages']['pfblockerngglobal']['pfbpageload'] = 'reply';

		$this->assertSame('/pfblockerng/pfblockerng_alerts.php?view=reply', $this->threats(['host' => '203.0.113.5'])['head']['pglinks'][2]);
	}

	/**
	 * The code of the Threat Lookup page above its markup, run for $request. `head` is what pfSense's head.inc finds when the page
	 * includes it, `boxes` the messages printed, and `ended` whether the page ended there.
	 *
	 * @param array<string, string> $request
	 * @return array{head: array<string, mixed>, boxes: list<array{0: string, 1: string}>, ended: bool}
	 */
	private function threats(array $request): array
	{
		$source = pfb_test_page_source(self::WWW . 'pfblockerng_threats.php');
		$from = strpos($source, "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n");
		$to = strpos($source, "?>\n\n<div");
		$this->assertTrue($from !== FALSE && $to !== FALSE && $to > $from);
		$code = substr($source, $from, $to - $from);
		$code = substr($code, strpos($code, "\n") + 1);
		$this->assertSame(1, substr_count($code, "include('head.inc');"));
		$code = str_replace(["include('head.inc');", 'exit;'], ['$pfb_head = ["pgtitle" => $pgtitle ?? NULL, "pglinks" => $pglinks ?? NULL, '
			. '"shortcut_section" => $shortcut_section ?? NULL, "boxes" => count($GLOBALS["pfb_test_info_boxes"])];', '$pfb_ended = TRUE; return;'], $code);

		// The settings that pfb_global() reads without a default
		$GLOBALS['config']['installedpackages']['pfblockerngglobal']['pfbextdns'] ??= '8.8.8.8';
		$GLOBALS['config']['installedpackages']['pfblockerng']['config'][0]['skipfeed'] ??= '0';
		$GLOBALS['g']['unbound_chroot_path'] ??= '/var/unbound';
		$_REQUEST = $request;
		$GLOBALS['pfb_test_info_boxes'] = [];
		$scope = pfb_test_page_eval($code, []);
		return ['head' => $scope['pfb_head'], 'boxes' => $GLOBALS['pfb_test_info_boxes'], 'ended' => $scope['pfb_ended'] ?? FALSE];
	}

	// ----- issue #6749: the help of Keep Settings -----

	/** Each step is an item of a numbered list, and names the controls as the Update page labels them. */
	public function testTheKeepSettingsHelpListsTheStepsThatDownloadAllFeedsAgain(): void
	{
		$name = static fn(string $key): string => '<strong>' . pfb_text_html($key) . '</strong>';
		$this->assertStringEndsWith('<div class="infoblock"><p>To download all feeds again, with pfBlockerNG on:</p><ol>'
			. "<li>Open {$name('tab.update')}.</li>"
			. "<li>Set {$name('update.scope.label')} to {$name('update.scope.both')}.</li>"
			. "<li>Turn on {$name('update.parse.label')}.</li>"
			. "<li>Set {$name('update.download.label')} to {$name('update.download.feeds')}.</li>"
			. "<li>Click {$name('update.run.label')}.</li>"
			. '</ol></div>', self::keepSettingsHelp());
	}

	/** Both sentences stand before the info block, so they show without opening it. */
	public function testTheKeepSettingsHelpSaysWhatDeletesTheLists(): void
	{
		$this->assertStringStartsWith('<p><strong>Keep Settings</strong> keeps the settings and downloaded lists when the package is removed.'
			. ' Turning pfBlockerNG off or updating the package does not delete them.</p>'
			. '<p><span class="text-danger"><strong>Warning:</strong></span> With <strong>Keep Settings</strong> off, removing the package, including removal'
			. ' during a major pfSense upgrade, deletes its settings, logs and lists.</p><div class="infoblock">', self::keepSettingsHelp());
	}

	private static function keepSettingsHelp(): string
	{
		$statement = pfb_test_page_statement(self::WWW . 'pfblockerng_general.php', '~\$section->addInput\(new Form_Checkbox\(\s*\'pfb_keep\'~');
		return pfb_test_page_eval("\$field = {$statement}", ['section' => new Form_Section(NULL), 'pconfig' => ['pfb_keep' => 'on']])['field']->help;
	}

	// ----- issue #6391: the certificate link -----

	public function testTheCertificateLinkOpensTheCertificatesPageOfPfSense(): void
	{
		$source = pfb_test_page_source(self::WWW . 'pfblockerng_dns_general.php');

		$this->assertSame(1, preg_match('/<a href="([^"]*system_certmanager\.php)">/', $source, $link));
		$this->assertSame('/system_certmanager.php', $link[1], 'from the root: the page itself is in /pfblockerng/');
	}

	// ----- issue #6393: buttons whose label pfSense translates -----

	/** @return array<string, array{array<string, string>, bool}> what the form posts, and whether the list is filtered */
	public static function filterPosts(): array
	{
		return [
			'Apply Filter in English' => [['filterlogentries_submit' => 'Apply Filter'], TRUE],
			'Apply Filter in German' => [['filterlogentries_submit' => 'Filter anwenden'], TRUE],
			'another button' => [['filterlogentries_clear' => 'Clear Filter'], FALSE],
		];
	}

	/** @param array<string, string> $post */
	#[DataProvider('filterPosts')]
	public function testApplyFilterFiltersTheAlertsWhateverItsLabel(array $post, bool $filtered): void
	{
		$source = pfb_test_page_source(self::WWW . 'pfblockerng_alerts.php');
		$this->assertSame(1, preg_match('/^\tif \((isset\(\$_POST\[\'filterlogentries_submit\'\]\) && .*!empty\(\$filter_type\))\) \{$/m', $source, $condition));

		$_POST = $post;
		$scope = pfb_test_page_eval('$applies = ' . $condition[1] . ';', ['filter_type' => ['srcip' => '192.0.2.1']]);

		$this->assertSame($filtered, $scope['applies']);
	}

	/** @return array<string, array{string, array<string, string>, int}> the step, what the form posts, and the step that wizard.php adds one to */
	public static function wizardPosts(): array
	{
		$cases = [];
		foreach (['step2_submitphpaction' => ['Networks', -1], 'step3_submitphpaction' => ['Feeds', 0], 'step4_submitphpaction' => ['Finalize', 1]] as $step => [$name, $to]) {
			$cases["{$name}: Back in English"] = [$step, ['back' => 'Back'], $to];
			$cases["{$name}: Back in German"] = [$step, ['back' => 'Zurück'], $to];
		}
		$cases['Feeds: Next'] = ['step3_submitphpaction', ['next' => 'Next'], 7];
		return $cases;
	}

	/** @param array<string, string> $post */
	#[DataProvider('wizardPosts')]
	public function testBackInTheWizardGoesBackWhateverItsLabel(string $step, array $post, int $to): void
	{
		$GLOBALS['config'] = [];
		$GLOBALS['stepid'] = 7;
		$GLOBALS['pfb_wizard'] = ['interface_list' => ['lan' => 'LAN'], 'interface_list_cnt' => 1];
		$GLOBALS['input_errors'] = [];
		$_POST = $post;

		$step();

		$this->assertSame($to, $GLOBALS['stepid'], 'wizard.php adds one to the step that the action leaves');
		$this->assertSame([], $GLOBALS['input_errors']);
		$this->assertNull(config_get_path('pfblockerng_wizard/step2'), 'a step that goes back saves no network');
	}

	// ----- issue #6398: the GeoIP continent tabs -----

	/** @return array<string, array{string, string, string}> the name in the page's address, the name in the MaxMind data, the address of the tab */
	public static function continents(): array
	{
		$cases = [];
		foreach (['Top_Spammers', 'Africa', 'Antarctica', 'Asia', 'Europe', 'North_America', 'Oceania', 'South_America', 'Proxy_and_Satellite'] as $english) {
			$cases["{$english}, English data"] = [$english, $english, "/pfblockerng/pfblockerng_{$english}.php"];
			$cases["{$english}, data of another language"] = [$english, "Autre_{$english}", "/pfblockerng/pfblockerng_{$english}.php"];
		}
		return $cases;
	}

	#[DataProvider('continents')]
	public function testTheGeoipPageSelectsItsOwnTab(string $english, string $localized, string $address): void
	{
		$code = pfb_test_page_region('src/usr/local/pkg/pfblockerng/pfblockerng_geoip_page.inc', '$tab_array = [', 'display_top_tabs($tab_array, TRUE);');

		$tabs = pfb_test_page_eval($code, ['continent' => $localized, 'continent_en' => $english, 'continent_display' => str_replace('_', ' ', $localized)])['tab_array'];

		$this->assertCount(10, $tabs);
		$this->assertSame([$address], array_column(array_filter($tabs, static fn (array $tab): bool => $tab[1]), 2));
	}
}
