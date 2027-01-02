<?php

declare(strict_types=1);

require_once __DIR__ . '/PageStatementLoader.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Issues #5857 and #5906 -- the Update page's two force controls, and the help of what only one of them downloads again. */
final class ForcedDownloadHelpTest extends TestCase
{
	private static function page(string $file): string
	{
		return (string) file_get_contents(dirname(__DIR__, 2) . "/src/usr/local/www/pfblockerng/{$file}");
	}

	public function testTheScheduledFeedsHelpSaysWhichFeedsAreLeftOut(): void
	{
		$this->assertStringContainsString('One with a saved download is left out when it is on <strong>Download once</strong>, or when its <strong>Update Frequency</strong> is <strong>Never</strong>.',
			pfb_text_html('update.download.scheduled.help'));
		$this->assertStringContainsString("pfb_text_html('update.download.scheduled') . '</dt><dd>' . pfb_text_html('update.download.scheduled.help')", self::page('pfblockerng_update.php'));
	}

	public function testTheForceDownloadHelpSaysWhenAnUnchangedFeedIsProcessedAgain(): void
	{
		$this->assertStringContainsString('Without <strong>Process Again</strong>, a feed that turns out unchanged is processed again only if it has a <strong>Pre-Process Script</strong>'
			. ' or a <strong>Post-Process Script</strong>, or if a setting for its processing changed.', pfb_text_html('update.download.help.fails'));
		$this->assertStringContainsString("'</dl><p>' . pfb_text_html('update.download.help.fails')", self::page('pfblockerng_update.php'));
	}

	/** @return array<string, array{array<string, mixed>, bool, string}> */
	public static function posts(): array
	{
		return [
			'nothing chosen'       => [[], FALSE, 'none'],
			'both chosen'          => [['pfb_force_parse' => 'on', 'pfb_force_download' => 'feeds'], TRUE, 'feeds'],
			'the scheduled feeds'  => [['pfb_force_download' => 'scheduled'], FALSE, 'scheduled'],
			'all data'             => [['pfb_force_download' => 'all'], FALSE, 'all'],
			'an unknown download'  => [['pfb_force_download' => '../../etc/passwd'], FALSE, 'none'],
			'a list of downloads'  => [['pfb_force_download' => ['feeds']], FALSE, 'none'],
			'an unknown parse'     => [['pfb_force_parse' => ['on']], FALSE, 'none'],
		];
	}

	#[DataProvider('posts')]
	public function testThePageReadsTheTwoControlsApart(array $post, bool $parse, string $download): void
	{
		$source = self::page('pfblockerng_update.php');
		$start = strpos($source, '// Validate user-supplied scope');
		$end = strpos($source, '$pgtitle =');
		$this->assertNotFalse($start);
		$this->assertNotFalse($end);
		$scope = pfb_test_page_eval(substr($source, $start, $end - $start), ['pconfig' => $post]);
		$this->assertSame([$parse, $download], [$scope['pfb_force_parse'], $scope['pfb_force_download']]);
	}

	/**
	 * Issue #6393: pfSense posts the translated label of a button as its value, and prints that value as the text of the button. So the
	 * button keeps its label and has a name per state: a press of View starts the log view and offers End View, in every language.
	 */
	#[DataProvider('logViewPosts')]
	public function testOnlyAPressOfViewStartsTheLogView(array $post, bool $started): void
	{
		$source = pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_update.php', '$pfb_view_start = ', '$group->add(');
		$button = pfb_test_page_eval($source, ['pconfig' => $post])['btn_logview'];

		$this->assertSame($started ? 'log_view_end' : 'log_view', $button->name);
		$this->assertSame($started ? 'End View' : 'View', $button->title);
		$this->assertArrayNotHasKey('value', $button->attributes, 'pfSense prints the value of a button as its text');
	}

	/** @return array<string, array{array<string, string>, bool}> */
	public static function logViewPosts(): array
	{
		return ['no button' => [[], FALSE], 'View' => [['log_view' => 'View'], TRUE], 'View in German' => [['log_view' => 'Ansicht'], TRUE],
			'End View' => [['log_view_end' => 'End View'], FALSE], 'End View in German' => [['log_view_end' => 'Ansicht beenden'], FALSE]];
	}

	/** Neither press of the button makes the page follow a running update by itself: the press decides. */
	#[DataProvider('logViewPosts')]
	public function testAPressOfTheViewButtonIsNotAPlainVisitOfARunningUpdate(array $post, bool $started): void
	{
		$source = pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_update.php', '$pfb_auto_tail = ', '$status .=');
		$_POST = $post;
		try {
			$scope = pfb_test_page_eval($source, ['pfb_task_running' => TRUE, 'pconfig' => $post]);
		} finally {
			$_POST = [];
		}
		$this->assertSame($post === [], $scope['pfb_auto_tail']);
	}

	public function testOnlyTheWizardGetCanConsumeItsReloadOnce(): void
	{
		$page = 'src/usr/local/www/pfblockerng/pfblockerng_update.php';
		$code = pfb_test_page_region($page, '$pconfig = array();', '$pfb_allowed_scopes =');
		$saved = [$_GET, $_POST, $_SERVER, $_SESSION ?? []];
		$token = str_repeat('a', 32);
		try {
			$_SESSION = ['pfb_wizard_reload_token' => $token];
			$_GET = ['wizard' => 'reload'];
			$_POST = [];
			$_SERVER['REQUEST_METHOD'] = 'GET';
			$this->assertFalse(pfb_test_page_eval($code, [])['pfb_wizard'], 'a plain wizard link does not start an Update');
			$_GET['token'] = $token;
			$_SERVER['REQUEST_METHOD'] = 'POST';
			$this->assertFalse(pfb_test_page_eval($code, [])['pfb_wizard'], 'even an empty POST does not consume the token');
			$_POST = ['log_view' => 'View'];
			$this->assertFalse(pfb_test_page_eval($code, [])['pfb_wizard'], 'View does not start an Update');
			$_POST = [];
			$_SERVER['REQUEST_METHOD'] = 'GET';
			$first = pfb_test_page_eval($code, []);
			$this->assertTrue($first['pfb_wizard']);
			$this->assertSame(['run' => '', 'pfb_scope' => 'both', 'pfb_force_parse' => 'on'], $first['pconfig']);
			$this->assertFalse(pfb_test_page_eval($code, [])['pfb_wizard'], 'the wizard link starts only one Update');
		} finally {
			[$_GET, $_POST, $_SERVER, $_SESSION] = $saved;
		}
	}

	/** A second click on Finish follows the same Update link as a normal Finish, and that link's token starts one Update. */
	public function testASecondClickOnFinishLeadsToALinkItsTokenTakeAcceptsOnce(): void
	{
		$page = 'src/usr/local/www/wizards/pfblockerng_wizard.inc';
		$branch = pfb_test_page_region($page, '// a second click on Finish', 'exit;');
		$code = str_replace('header(', '$redirect = (', $branch, $redirects);
		$this->assertSame(1, $redirects, 'the second click redirects once');
		$saved = $_SESSION ?? [];
		try {
			$_SESSION = [];
			$redirect = pfb_test_page_eval($code, [])['redirect'];
			$this->assertSame(1, preg_match('#^Location: /pfblockerng/pfblockerng_update.php\?wizard=reload&token=([0-9a-f]{32})$#', $redirect, $found), $redirect);
			$this->assertTrue(pfb_wizard_reload_token_take($found[1]));
			$this->assertFalse(pfb_wizard_reload_token_take($found[1]), 'the link starts only one Update');
		} finally {
			$_SESSION = $saved;
		}
	}

	/** Two issues before a take are the same token. A take spends it, and the next issue is a new one. */
	public function testTwoIssuesWithoutATakeGiveTheSameToken(): void
	{
		$saved = $_SESSION ?? [];
		try {
			$_SESSION = [];
			$first = pfb_wizard_reload_token_issue();
			$this->assertSame($first, pfb_wizard_reload_token_issue(), 'two issues without a take');
			$this->assertTrue(pfb_wizard_reload_token_take($first));
			$this->assertNotSame($first, pfb_wizard_reload_token_issue(), 'after a take, a new token');
		} finally {
			$_SESSION = $saved;
		}
	}

	/** @return array<string, array{array<string, string>, array<string, string>, list<mixed>}> */
	public static function runs(): array
	{
		return [
			'both controls'     => [[], ['run' => '', 'pfb_scope' => 'ip', 'pfb_force_parse' => 'on', 'pfb_force_download' => 'feeds'], ['ip', TRUE, 'feeds']],
			'neither'           => [[], ['run' => '', 'pfb_scope' => 'dnsbl', 'pfb_force_download' => 'none'], ['dnsbl', FALSE, 'none']],
			'the Wizard reload' => [['wizard' => 'reload', 'token' => str_repeat('a', 32)], [], ['both', TRUE, 'none']],
		];
	}

	/** Run Now hands both controls to Core, and the Wizard reload is a forced parse of both scopes. */
	#[DataProvider('runs')]
	public function testRunNowAndTheWizardAskCoreForTheForcedParts(array $get, array $post, array $want): void
	{
		$page = 'src/usr/local/www/pfblockerng/pfblockerng_update.php';
		$code = pfb_test_page_region($page, '$pfb_wizard_reload =', '$pgtitle =')
			. str_replace(['pfbupdate_status(', "'pfb_core_call'"], ['print(', '$core'],
				pfb_test_page_region($page, '// Run Now handler', 'if ($pfb_wizard) {')) . '}';
		$asked = NULL;
		$core = static function (string $method, array $params) use (&$asked): array {
			$asked = [$params['scope'], $params['forceParse'], $params['forceDownload']];
			return ['status' => 200, 'body' => [], 'error' => NULL];
		};
		$saved = [$_GET, $_SERVER, $_SESSION ?? []];
		$_GET = $get;
		$_SERVER['REQUEST_METHOD'] = $post ? 'POST' : 'GET';
		$_SESSION = ['pfb_wizard_reload_token' => str_repeat('a', 32)];
		ob_start();
		try {
			pfb_test_page_eval($code, ['pconfig' => $post, 'pfb' => ['enable' => PfbToggle::On], 'core' => $core]);
		} finally {
			ob_end_clean();
			[$_GET, $_SERVER, $_SESSION] = $saved;
		}
		$this->assertSame($want, $asked);
	}
}
