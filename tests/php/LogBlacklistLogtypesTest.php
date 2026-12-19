<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The Log Browser's DNSBL Category log types are built from each row's validated identity.
 *
 * The folder used to come from the row's display title, which is free text. The folder now
 * comes from the row's `xml` identity, which only carries letters, digits, "_" and "-"; a row without
 * a valid identity gets no log type. The shipped folders (ut1, shallalist) are unchanged.
 */
final class LogBlacklistLogtypesTest extends TestCase
{
	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/LogPageLoader.php';
		pfb_test_load_log_page_functions();
	}

	public function testShippedCategoriesKeepTheirFolders(): void
	{
		$types = pfb_log_blacklist_logtypes([
			['title' => 'UT1', 'xml' => 'ut1'],
			['title' => 'Shallalist', 'xml' => 'shallalist'],
		], '/var/db/pfblockerng');

		$this->assertSame('/var/db/pfblockerng/ut1/', $types['blacklist_ut1']['logdir']);
		$this->assertSame('/var/db/pfblockerng/shallalist/', $types['blacklist_shallalist']['logdir']);
		$this->assertSame('Original UT1 Files', $types['blacklist_ut1']['name']);
		$this->assertSame('*', $types['blacklist_ut1']['ext']);
		$this->assertFalse($types['blacklist_ut1']['clear']);
		$this->assertTrue($types['blacklist_ut1']['download']);
	}

	public function testAPathShapedTitleNeverReachesTheFolder(): void
	{
		$types = pfb_log_blacklist_logtypes([
			['title' => '../../../etc', 'xml' => 'etc'],
		], '/var/db/pfblockerng');

		foreach ($types as $type) {
			$this->assertSame('/var/db/pfblockerng/etc/', $type['logdir'], 'the folder follows the identity, not the title');
		}
		$this->assertCount(1, $types);
	}

	public function testARowWithoutAValidIdentityGetsNoLogType(): void
	{
		$types = pfb_log_blacklist_logtypes([
			['title' => 'Bad', 'xml' => '../../etc'],
			['title' => 'Comma', 'xml' => 'a,b'],
			['title' => 'Empty', 'xml' => ''],
			['title' => 'Zero', 'xml' => '0'],
			['title' => 'NoXml'],
			['title' => 'Good', 'xml' => 'good'],
		], '/var/db/pfblockerng');

		$this->assertSame(['blacklist_good'], array_keys($types), 'only the valid identity gets a log type');
		$this->assertSame('/var/db/pfblockerng/good/', $types['blacklist_good']['logdir']);
	}

	public function testATitleThatNamesABuiltInTypeCannotReplaceIt(): void
	{
		$types = pfb_log_blacklist_logtypes([
			['title' => 'default', 'xml' => 'default'],
		], '/var/db/pfblockerng');

		$this->assertArrayNotHasKey('defaultlogs', $types, 'a category must never take a built-in log type key');
		$this->assertSame('/var/db/pfblockerng/default/', $types['blacklist_default']['logdir']);
	}

	public function testAMalformedRowIsSkippedNotFatal(): void
	{
		$types = pfb_log_blacklist_logtypes(['scalar', NULL, ['title' => 'Good', 'xml' => 'good']], '/var/db/pfblockerng');

		$this->assertSame(['blacklist_good'], array_keys($types));
	}
}
