<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Logs lists a feed's files under the feed's name (issue #6518): the files are named after the feed's ID, which says nothing to the reader.
 * Only what the list shows changes: the options' values stay the paths of the files.
 */
final class LogFeedNamesTest extends TestCase
{
	private const DNSBL = '11111111-1111-4111-8111-111111111111';
	private const IPV4 = '22222222-2222-4222-8222-222222222222';
	private const IPV6 = '33333333-3333-4333-8333-333333333333';

	private mixed $savedConfig;

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/LogPageLoader.php';
		pfb_test_load_log_page_functions();
	}

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->feeds('dnsbl', [['id' => self::DNSBL, 'name' => 'Ads']]);
		$this->feeds('v4', [['id' => self::IPV4, 'name' => 'Abuse']]);
		$this->feeds('v6', [['id' => self::IPV6, 'name' => 'Abuse6']]);
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->savedConfig;
	}

	private function feeds(string $section, array $feeds): void
	{
		$GLOBALS['config']['installedpackages']["pfblockerngfeeds{$section}"]['config'] = $feeds;
	}

	/** @return array<string, string> the list of the page for $files of the type $pfb_sel: option value => what is shown */
	private function options(array $pfb_sel, array $logs): array
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_log.php');
		$start = strpos($src, '$logdir		= $pfb_sel');
		$end = strpos($src, '$section->addInput(new Form_Select(' . "\n\t'logFile'");
		$this->assertTrue($start !== FALSE && $end !== FALSE && $end > $start, 'the option list of the page was not found');
		return (static function (string $code, array $pfb_sel, array $logs, array $pfb): array {
			eval($code);
			return $options;
		})(substr($src, $start, $end - $start), $pfb_sel, $logs, ['dnsdir' => '/var/db/pfblockerng/dnsbl']);
	}

	public function testAFileOfAFeedIsShownUnderTheNameOfTheFeed(): void
	{
		$this->assertSame(['a' => 'Ads (txt)', 'b' => 'Ads (ip)'], pfb_log_file_labels(['a' => self::DNSBL . '.txt', 'b' => self::DNSBL . '.ip'], TRUE));
		$this->assertSame(
			['c' => 'Abuse (orig)', 'd' => 'Abuse6 (parsed.ip)'],
			pfb_log_file_labels(['c' => self::IPV4 . '.orig', 'd' => self::IPV6 . '-v6.parsed.ip'], FALSE)
		);
	}

	public function testAFileOfNoConfiguredFeedKeepsItsName(): void
	{
		$unknown = '44444444-4444-4444-8444-444444444444.txt';
		$files = [$unknown, 'pfblockerng.log', self::IPV4, self::IPV4 . '_x.txt', self::IPV6 . '.txt', self::IPV4 . '-v6.txt', self::DNSBL . '.txt'];
		$this->assertSame($files, pfb_log_file_labels($files, FALSE), 'the IPv6 files of a feed have -v6 after its ID, and a DNSBL feed names no file of the IP folders');
	}

	public function testARenamedFeedShowsItsNewName(): void
	{
		$this->feeds('dnsbl', [['id' => self::DNSBL, 'name' => 'Ads and trackers']]);
		$this->assertSame(['Ads and trackers (txt)'], pfb_log_file_labels([self::DNSBL . '.txt'], TRUE));
	}

	public function testFilesThatWouldLookAlikeAlsoShowTheirFileNames(): void
	{
		$this->feeds('v6', [['id' => self::IPV6, 'name' => 'Abuse']]);
		$v4 = self::IPV4 . '.orig';
		$v6 = self::IPV6 . '-v6.orig';
		$this->assertSame(
			["Abuse (orig): {$v4}", "Abuse (orig): {$v6}", 'Abuse (raw)'],
			pfb_log_file_labels([$v4, $v6, self::IPV4 . '.raw'], FALSE),
			'the entries that share a label show the file name, and the others do not'
		);
	}

	public function testAStoredFeedThatIsNotOneIsLeftOut(): void
	{
		$this->feeds('dnsbl', ['', ['id' => self::DNSBL], ['id' => self::DNSBL, 'name' => ''], ['name' => 'x']]);
		unset($GLOBALS['config']['installedpackages']['pfblockerngfeedsv4']);
		$this->assertSame([self::DNSBL . '.txt'], pfb_log_file_labels([self::DNSBL . '.txt'], TRUE));
		$this->assertSame([self::IPV4 . '.orig'], pfb_log_file_labels([self::IPV4 . '.orig'], FALSE), 'a type without a stored section has no feeds');
	}

	public function testAFeedOfAnotherTypeWithTheSameIdNamesNoFile(): void
	{
		$this->assertSame([self::IPV4 . '.orig'], pfb_log_file_labels([self::IPV4 . '.orig'], TRUE), 'an IP feed names no file of the DNSBL folder');
		$this->feeds('dnsbl', [['id' => self::IPV4, 'name' => 'Ads']]);
		$this->assertSame(['Abuse (orig)'], pfb_log_file_labels([self::IPV4 . '.orig'], FALSE), 'each type has its own IDs and its own folder');
		$this->assertSame(['Ads (orig)'], pfb_log_file_labels([self::IPV4 . '.orig'], TRUE));
	}

	public function testAStoredIdThatIsNotAFeedIdNamesNoFile(): void
	{
		$this->feeds('dnsbl', [['id' => 'error', 'name' => 'Wrong']]);
		$this->assertSame(['error.log'], pfb_log_file_labels(['error.log'], TRUE));
	}

	public function testTheListOfAFolderKeepsThePathsAndIsSortedByWhatItShows(): void
	{
		$this->feeds('dnsbl', [['id' => self::DNSBL, 'name' => 'zeta <b>&'], ['id' => self::IPV4, 'name' => 'Beta']]);
		$dir = '/var/db/pfblockerng/dnsbl/';
		$options = $this->options(
			['logdir' => $dir, 'core' => 'dnsbl', 'ext' => ['txt', 'ip'], 'txt' => 'dnsbl', 'clear' => TRUE, 'download' => TRUE],
			[self::DNSBL . '.txt', self::IPV4 . '.txt', 'alpha.txt', 'Custom.ip']
		);
		$this->assertSame(
			[
				'' => pfb_text('logs.file.select'),
				$dir . 'alpha.txt' => 'alpha.txt',
				$dir . self::IPV4 . '.txt' => 'Beta (txt)',
				$dir . 'Custom.ip' => 'Custom.ip',
				$dir . self::DNSBL . '.txt' => 'zeta <b>& (txt)',
			],
			$options,
			'the name is given to Form_Select as it is, which escapes it'
		);
	}

	public function testAnotherFolderThanTheDnsblOneIsNamedByTheIpFeeds(): void
	{
		$this->feeds('dnsbl', [['id' => self::IPV4, 'name' => 'Ads']]);
		$dir = '/var/db/pfblockerng/original/';
		$this->assertSame(
			['' => pfb_text('logs.file.select'), $dir . self::IPV4 . '.orig' => 'Abuse (orig)'],
			$this->options(['logdir' => $dir, 'core' => 'originallogs', 'ext' => ['orig', 'raw'], 'clear' => TRUE, 'download' => TRUE], [self::IPV4 . '.orig'])
		);
	}

	public function testAFixedListKeepsItsOrder(): void
	{
		$dir = '/var/log/pfblockerng/';
		$this->assertSame(
			['' => pfb_text('logs.file.select'), $dir . 'pfblockerng.log' => 'pfblockerng.log', $dir . 'error.log' => 'error.log'],
			$this->options(['logdir' => $dir, 'logs' => ['pfblockerng.log', 'error.log'], 'clear' => TRUE, 'download' => TRUE], ['pfblockerng.log', 'error.log'])
		);
	}
}
