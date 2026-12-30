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
		$this->assertStringContainsString('One that has its list and its saved download is left out when it is on <strong>Hold</strong>, or when its <strong>Update Frequency</strong> is <strong>Never</strong>.',
			pfb_text_html('update.download.scheduled.help'));
		$this->assertStringContainsString("pfb_text_html('update.download.scheduled') . '</dt><dd>' . pfb_text_html('update.download.scheduled.help')", self::page('pfblockerng_update.php'));
	}

	public function testTheForceDownloadHelpSaysWhenAnUnchangedFeedIsProcessedAgain(): void
	{
		$this->assertStringContainsString('Without <strong>Force parse</strong>, a feed that turns out unchanged is processed again only if it has a <strong>Pre-process Script</strong>'
			. ' or a <strong>Post-process Script</strong>, or if a setting for its processing changed.', pfb_text_html('update.download.help.fails'));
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
		$end = strpos($source, "pfb_display_top_tabs('update');");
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

	/** @return array<string, array{array<string, string>, array<string, string>, list<mixed>}> */
	public static function runs(): array
	{
		return [
			'both controls'     => [[], ['run' => '', 'pfb_scope' => 'ip', 'pfb_force_parse' => 'on', 'pfb_force_download' => 'feeds'], ['ip', TRUE, 'feeds']],
			'neither'           => [[], ['run' => '', 'pfb_scope' => 'dnsbl', 'pfb_force_download' => 'none'], ['dnsbl', FALSE, 'none']],
			'the Wizard reload' => [['wizard' => 'reload'], [], ['both', TRUE, 'none']],
		];
	}

	/** Run Now hands both controls to Core, and the Wizard reload is a forced parse of both scopes. */
	#[DataProvider('runs')]
	public function testRunNowAndTheWizardAskCoreForTheForcedParts(array $get, array $post, array $want): void
	{
		$page = 'src/usr/local/www/pfblockerng/pfblockerng_update.php';
		$code = pfb_test_page_region($page, '// Wizard handler', "pfb_display_top_tabs('update');")
			. str_replace(['pfbupdate_status(', "'pfb_core_call'"], ['print(', '$core'],
				pfb_test_page_region($page, '// Run Now handler', 'if ($pfb_wizard) {')) . '}';
		$asked = NULL;
		$core = static function (string $method, array $params) use (&$asked): array {
			$asked = [$params['scope'], $params['forceParse'], $params['forceDownload']];
			return ['status' => 200, 'body' => [], 'error' => NULL];
		};
		$saved = $_GET;
		$_GET = $get;
		ob_start();
		try {
			pfb_test_page_eval($code, ['pconfig' => $post, 'pfb' => ['enable' => PfbToggle::On], 'core' => $core]);
		} finally {
			ob_end_clean();
			$_GET = $saved;
		}
		$this->assertSame($want, $asked);
	}
}
