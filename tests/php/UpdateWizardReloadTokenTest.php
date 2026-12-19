<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The setup wizard ends by sending the browser to the Update page with ?wizard=reload, which
 * starts a reparse of every list. The wizard's last step is a checked POST, but the GET it
 * redirects to is not, so the reload starts only with a one-shot token the wizard issued, in the
 * same session, once: ?wizard=reload starts the run only in the browser that finished the wizard. The token
 * lives in that browser's PHP session, so two administrators finishing the wizard at the same time
 * each keep their own (the pfSense session helpers are doubled in pfsense_doubles.php, one stored
 * session per browser).
 *
 * Neither page can be require()d off-appliance, so the wizard's redirect and the Update page's
 * wizard handler are extracted from the shipped source and evaluated (PageStatementLoader.php).
 * The redirect's header() call is the only text rewritten, so the test can follow the Location
 * the wizard sends. The live leg is tests/smoke/ui/test_update_wizard_reload.py.
 */
final class UpdateWizardReloadTokenTest extends TestCase
{
	private const UPDATE_PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_update.php';
	private const WIZARD = 'src/usr/local/www/wizards/pfblockerng_wizard.inc';
	private const EXPIRED = "The wizard's setup token expired. Use Run Now to load the lists.";

	private string $dbdir = '';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function setUp(): void
	{
		$this->dbdir = sys_get_temp_dir() . '/pfb_wizard_reload_' . bin2hex(random_bytes(4));
		mkdir($this->dbdir);
		$GLOBALS['pfb_test_sessions'] = [];
		$GLOBALS['pfb_test_session_browser'] = 'admin-a';
		$GLOBALS['pfb_test_info_boxes'] = [];
		$_SESSION = [];
	}

	protected function tearDown(): void
	{
		$_GET = [];
		$_SESSION = [];
		unset($GLOBALS['pfb_test_sessions'], $GLOBALS['pfb_test_session_browser'], $GLOBALS['pfb_test_info_boxes']);
		foreach (glob($this->dbdir . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
			if (is_file($file)) {
				unlink($file);
			}
		}
		@rmdir($this->dbdir);
	}

	/**
	 * Run the Update page's wizard handler for a GET with $get as its query.
	 *
	 * @param array<string, mixed> $get
	 * @return array<string, mixed> the page's variables afterwards
	 */
	private function openUpdatePage(array $get, string $browser = 'admin-a', array $post = []): array
	{
		$region = pfb_test_page_region(self::UPDATE_PAGE, '// Wizard handler', '// Validate user-supplied scope');
		$this->useBrowser($browser);
		$_GET = $get;
		$_POST = $post;
		try {
			return pfb_test_page_eval($region, ['pfb' => ['dbdir' => $this->dbdir], 'pconfig' => $post]);
		} finally {
			$_POST = [];
		}
	}

	/** The next request comes from $browser: a new request starts with its session closed. */
	private function useBrowser(string $browser): void
	{
		$GLOBALS['pfb_test_session_browser'] = $browser;
		$_SESSION = [];
	}

	/**
	 * Run the Update page's Run Now handler after its wizard handler left $scope, with the run
	 * dispatchers recorded instead of launched.
	 *
	 * @param array<string, mixed> $scope
	 * @return list<array{string, list<mixed>}> each dispatcher call, in order
	 */
	private function runNowHandler(array $scope): array
	{
		$region = pfb_test_page_region(self::UPDATE_PAGE, '// Run Now handler', "\n?>");
		$this->assertSame(1, substr_count($region, 'pfb_runnow('), 'the handler has one reparse dispatch');
		$this->assertSame(1, substr_count($region, 'pfb_runnow_forcecheck('), 'the handler has one download dispatch');
		$region = str_replace(
			['pfb_runnow_forcecheck(', 'pfb_runnow(', 'pfb_active_task_running(', "'/var/log/pfblockerng/wizard.log'"],
			['$pfb_test_forcecheck(', '$pfb_test_runnow(', '$pfb_test_task_running(', '$pfb_test_wizard_log'],
			$region
		);
		$calls = [];
		ob_start();
		try {
			pfb_test_page_eval($region, [
				'pfb'                    => ['enable' => PfbToggle::On, 'dbdir' => $this->dbdir],
				'pconfig'                => $scope['pconfig'],
				'pfb_wizard'             => $scope['pfb_wizard'],
				'pfb_poll'               => FALSE,
				'pfb_allowed_scopes'     => ['ip', 'dnsbl', 'both'],
				'pfb_test_wizard_log'    => $this->dbdir . '/wizard.log',
				'pfb_test_task_running'  => static fn (): bool => FALSE,
				'pfb_test_runnow'        => static function (...$args) use (&$calls): void {
					$calls[] = ['pfb_runnow', $args];
				},
				'pfb_test_forcecheck'    => static function (...$args) use (&$calls): void {
					$calls[] = ['pfb_runnow_forcecheck', $args];
				},
			]);
		} finally {
			ob_end_clean();
		}
		return $calls;
	}

	/** @param array<string, mixed> $scope */
	private function assertNoRunStarted(array $scope, string $why): void
	{
		$this->assertFalse($scope['pfb_wizard'], "{$why}: the wizard message must not show");
		$this->assertArrayNotHasKey('run', $scope['pconfig'], "{$why}: no run may be dispatched: " . var_export($scope['pconfig'], TRUE));
	}

	/** @param array<string, mixed> $scope */
	private function assertWizardRunStarted(array $scope): void
	{
		$this->assertTrue($scope['pfb_wizard'], 'the wizard message shows');
		$this->assertSame(['run' => '', 'pfb_scope' => 'both', 'pfb_force_mode' => 'parse'], $scope['pconfig'], 'the wizard reparses both IP and DNSBL lists');
	}

	/**
	 * Run the wizard's final redirect and return the query of the Location it sends.
	 *
	 * @return array<string, mixed>
	 */
	private function finishWizard(string $browser = 'admin-a'): array
	{
		$region = pfb_test_page_region(self::WIZARD, '// Load Update page to download IP/DNSBL Feeds', 'exit;');
		$this->useBrowser($browser);
		$this->assertSame(1, substr_count($region, 'header('), 'the wizard ends with one redirect');
		$sent = [];
		pfb_test_page_eval(str_replace('header(', '$pfb_test_header(', $region), [
			'pfb' => ['dbdir' => $this->dbdir],
			'pfb_test_header' => static function (string $line) use (&$sent): void {
				$sent[] = $line;
			},
		]);
		$this->assertCount(1, $sent);
		$this->assertStringStartsWith('Location: /pfblockerng/pfblockerng_update.php?', $sent[0]);
		parse_str((string) parse_url(substr($sent[0], strlen('Location: ')), PHP_URL_QUERY), $query);
		return $query;
	}

	/**
	 * Given  an administrator's browser that never ran the wizard
	 * When   it opens the Update page's ?wizard=reload link without the wizard's token
	 * Then   no run starts and the wizard message does not show
	 */
	public function testAWizardReloadLinkWithoutATokenStartsNothing(): void
	{
		$this->assertNoRunStarted($this->openUpdatePage(['wizard' => 'reload']), 'a link without a token');
		$this->assertNoRunStarted($this->openUpdatePage(['wizard' => 'reload', 'token' => '']), 'a link with an empty token');
	}

	/**
	 * Given  a session holding a token that reads as a number in scientific notation ('0e' and digits)
	 * When   the Update page is opened with ?wizard=reload and the token '0', which equals it loosely
	 * Then   no run starts: only the exact token is accepted
	 */
	public function testATokenThatOnlyEqualsLooselyStartsNothing(): void
	{
		$GLOBALS['pfb_test_sessions']['admin-a'] = ['pfb_wizard_reload_token' => '0e' . str_repeat('1', 30)];

		$this->assertNoRunStarted($this->openUpdatePage(['wizard' => 'reload', 'token' => '0']), 'a loosely equal token');
	}

	/**
	 * Given  a wizard that issued a token
	 * When   the Update page is opened with ?wizard=reload and a different token
	 * Then   no run starts
	 */
	public function testAWizardReloadLinkWithAnotherTokenStartsNothing(): void
	{
		$issued = $this->finishWizard();
		$this->assertNotSame('wrong', $issued['token'] ?? NULL);

		$this->assertNoRunStarted($this->openUpdatePage(['wizard' => 'reload', 'token' => 'wrong']), 'a wrong token');
		$this->assertNoRunStarted($this->openUpdatePage(['wizard' => 'reload', 'token' => ['wrong']]), 'a token list');
	}

	/**
	 * Given  the wizard has saved its settings
	 * When   the browser follows the wizard's redirect to the Update page
	 * Then   the reparse of both IP and DNSBL lists starts and the wizard message shows
	 */
	public function testTheWizardRedirectStartsTheReparse(): void
	{
		$this->assertWizardRunStarted($this->openUpdatePage($this->finishWizard()));
	}

	/**
	 * Given  the browser has followed the wizard's redirect once
	 * When   the same URL is opened again (a reload, or a copy of the link)
	 * Then   no second run starts
	 */
	public function testTheWizardRedirectStartsTheReparseOnlyOnce(): void
	{
		$query = $this->finishWizard();
		$this->assertWizardRunStarted($this->openUpdatePage($query));

		$this->assertNoRunStarted($this->openUpdatePage($query), 'a replayed wizard link');
	}

	/**
	 * Given  the Update page opened without the wizard query
	 * When   the wizard handler runs
	 * Then   nothing is dispatched, as before
	 */
	public function testAPlainUpdatePageVisitStartsNothing(): void
	{
		$this->assertNoRunStarted($this->openUpdatePage([]), 'a plain visit');
	}

	/**
	 * Given  two administrators who each finish the wizard before either redirect arrives
	 * When   each browser follows its own redirect
	 * Then   each starts the reparse: the second finish does not cancel the first
	 */
	public function testTwoAdministratorsFinishingTheWizardEachStartTheReparse(): void
	{
		$first = $this->finishWizard('admin-a');
		$second = $this->finishWizard('admin-b');

		$this->assertWizardRunStarted($this->openUpdatePage($first, 'admin-a'));
		$this->assertWizardRunStarted($this->openUpdatePage($second, 'admin-b'));
	}

	/**
	 * Given  a wizard finished in one administrator's browser
	 * When   its redirect URL is opened in another browser
	 * Then   no run starts there, and the browser that finished the wizard still starts it
	 */
	public function testTheWizardRedirectStartsNothingInAnotherBrowser(): void
	{
		$query = $this->finishWizard('admin-a');

		$this->assertNoRunStarted($this->openUpdatePage($query, 'admin-b'), 'the redirect in another browser');
		$this->assertWizardRunStarted($this->openUpdatePage($query, 'admin-a'));
	}

	/**
	 * Given  the wizard has saved its settings and pfBlockerNG is enabled
	 * When   the browser follows the wizard's redirect, then opens the same URL again
	 * Then   the first open dispatches one reparse of both lists (pfb_runnow('both', TRUE)) and
	 *        the second dispatches nothing
	 */
	public function testTheWizardRedirectDispatchesOneReparseOfBothLists(): void
	{
		$query = $this->finishWizard();

		$this->assertSame(
			[['pfb_runnow', ['both', TRUE]]],
			$this->runNowHandler($this->openUpdatePage($query)),
			'the wizard redirect dispatches one reparse of both lists'
		);
		$this->assertSame([], $this->runNowHandler($this->openUpdatePage($query)), 'a replayed wizard link dispatches nothing');
	}

	/** The boxes the Update page printed since the last call, as [message, class] pairs. */
	private function takeInfoBoxes(): array
	{
		$boxes = $GLOBALS['pfb_test_info_boxes'];
		$GLOBALS['pfb_test_info_boxes'] = [];
		return $boxes;
	}

	/**
	 * Scenario: a rejected wizard link says why nothing ran.
	 * Given  a ?wizard=reload link whose token is missing, wrong, or already used (an expired session, a reopened link)
	 * When   the Update page is opened with it
	 * Then   no run starts and the page shows the warning "The wizard's setup token expired. Use Run Now to load
	 *        the lists." once
	 */
	public function testARejectedWizardTokenShowsTheExpiredNotice(): void
	{
		$query = $this->finishWizard();
		$this->takeInfoBoxes();

		$this->assertWizardRunStarted($this->openUpdatePage($query));
		$this->assertSame([], $this->takeInfoBoxes(), 'an accepted token shows no notice');

		foreach ([
			'a reopened link'      => $query,
			'a link without token' => ['wizard' => 'reload'],
			'a wrong token'        => ['wizard' => 'reload', 'token' => 'wrong'],
		] as $why => $get) {
			$this->assertNoRunStarted($this->openUpdatePage($get), $why);
			$this->assertSame([[self::EXPIRED, 'warning']], $this->takeInfoBoxes(), "{$why}: the page says the token expired");
		}
	}

	/**
	 * Given  a browser that followed the wizard's redirect, so it stays on ?wizard=reload&token=... with the token used
	 * When   the page's own form posts back to that URL (Run Now, View, End View)
	 * Then   the post shows no expired-token notice and starts no wizard run; the token is checked only on the GET
	 */
	public function testAPostBackFromThePostWizardUrlShowsNoNotice(): void
	{
		$query = $this->finishWizard();
		$this->assertWizardRunStarted($this->openUpdatePage($query));
		$this->takeInfoBoxes();

		$scope = $this->openUpdatePage($query, 'admin-a', ['run' => 'Run', 'pfb_scope' => 'ip']);

		$this->assertSame([], $this->takeInfoBoxes(), 'a post back to the wizard URL is not a rejected token');
		$this->assertFalse($scope['pfb_wizard'], 'the post does not show the wizard message');
		$this->assertSame(['run' => 'Run', 'pfb_scope' => 'ip'], $scope['pconfig'], 'the posted run is left as posted');
	}

	/**
	 * Given  the Update page opened without the wizard query
	 * When   the wizard handler runs
	 * Then   no notice shows
	 */
	public function testAPlainUpdatePageVisitShowsNoWizardNotice(): void
	{
		$this->openUpdatePage([]);
		$this->openUpdatePage(['wizard' => 'other']);

		$this->assertSame([], $this->takeInfoBoxes());
	}
}
