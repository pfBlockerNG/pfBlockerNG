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

	public function testTheHoldHelpNamesTheForcedDownloadOfAllFeeds(): void
	{
		$this->assertSame(1, preg_match('~<dt><strong>HOLD</strong></dt><dd>(.*?)</dd>~', self::page('pfblockerng_category_edit.php'), $help), 'the HOLD help was not found');
		$this->assertSame('Download List only once. It is downloaded again if its saved download is lost, or if you set Force download to All feeds or All downloadable data on Update.', strip_tags($help[1]));
	}

	public function testTheNeverHelpNamesTheForcedDownloadOfAllFeeds(): void
	{
		$this->assertStringContainsString('With <strong>Never</strong>, a feed that has its list and its saved download is not downloaded again, unless you set <strong>Force download</strong> to <strong>All feeds</strong> or <strong>All downloadable data</strong> on <strong>Update</strong>.',
			self::page('pfblockerng_category_edit.php'));
	}

	public function testTheScheduledFeedsHelpSaysWhichFeedsAreLeftOut(): void
	{
		$this->assertStringContainsString('One that has its list and its saved download is left out when it is on <strong>HOLD</strong>, or when the <strong>Update Frequency</strong> of its group is <strong>Never</strong>.',
			preg_replace("~'\s*\. '~", '', self::page('pfblockerng_update.php')));
	}

	public function testTheForceDownloadHelpSaysWhenAnUnchangedFeedIsProcessedAgain(): void
	{
		$this->assertStringContainsString('Without <strong>Force parse</strong>, a feed that turns out unchanged is processed again only if it has a <strong>Pre-process Script</strong>'
			. ' or a <strong>Post-process Script</strong>, or if a setting for its processing changed.', preg_replace("~'\s*\. '~", '', self::page('pfblockerng_update.php')));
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
		$end = strpos($source, '// Define default Alerts Tab href link');
		$this->assertNotFalse($start);
		$this->assertNotFalse($end);
		$scope = pfb_test_page_eval(substr($source, $start, $end - $start), ['pconfig' => $post]);
		$this->assertSame([$parse, $download], [$scope['pfb_force_parse'], $scope['pfb_force_download']]);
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
		$code = pfb_test_page_region($page, '// Wizard handler', '// Define default Alerts Tab href link')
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
