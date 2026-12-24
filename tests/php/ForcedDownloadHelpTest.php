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
		$this->assertSame('Download List only once. To download it again, set Force download to All feeds on Update.', strip_tags($help[1]));
	}

	public function testTheNeverHelpNamesTheForcedDownloadOfAllFeeds(): void
	{
		$this->assertStringContainsString('With <strong>Never</strong>, a feed that has its list is not downloaded again, unless you set <strong>Force download</strong> to <strong>All feeds</strong> on <strong>Update</strong>.',
			self::page('pfblockerng_category_edit.php'));
	}

	/** @return array<string, array{array<string, mixed>, bool, string}> */
	public static function posts(): array
	{
		return [
			'nothing chosen'       => [[], FALSE, 'none'],
			'both chosen'          => [['pfb_force_parse' => 'on', 'pfb_force_download' => 'feeds'], TRUE, 'feeds'],
			'the scheduled feeds'  => [['pfb_force_download' => 'scheduled'], FALSE, 'scheduled'],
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
}
