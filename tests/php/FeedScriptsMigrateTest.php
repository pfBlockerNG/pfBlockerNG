<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issue #5976 -- a list script is chosen for each feed, not for its group. A group stored by an earlier release has one of each on the
 * group: the upgrade gives it to every feed of the group, so each runs what it ran before. A Custom List runs no script any more, and
 * the upgrade says which ones lose theirs.
 */
#[CoversFunction('pfb_feed_group_scripts')]
#[CoversFunction('pfb_feed_scripts_migrate')]
final class FeedScriptsMigrateTest extends TestCase
{
	private const V4 = 'installedpackages/pfblockernglistsv4/config';
	private const V6 = 'installedpackages/pfblockernglistsv6/config';
	private const DNSBL = 'installedpackages/pfblockerngdnsbl/config';
	private const SYNC = 'installedpackages/pfblockerngsync/config/0';

	private array $priorConfig;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	/** Runs the upgrade's step on the stored configuration, as pfb_run_migrations() does. @return bool whether it wrote */
	private static function upgrade(): bool
	{
		$entry = array_column(pfb_migration_registry(), NULL, 'id')['issue5976-scripts-per-feed'];
		$result = ($entry['apply'])(array_map(static fn(string $path): mixed => config_get_path($path, []), array_combine($entry['sections'], $entry['sections'])));
		foreach ($result ?? [] as $path => $section) {
			config_set_path($path, $section);
		}
		return $result !== NULL;
	}

	/** @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>}> a stored group, and the group with its scripts on its feeds */
	public static function storedGroups(): array
	{
		return [
			'each feed gets it' => [
				['aliasname' => 'G', 'script_pre' => 'a.sh', 'script_post' => 'b.sh', 'row' => [['header' => 'A'], ['header' => 'B']]],
				['aliasname' => 'G', 'row' => [['header' => 'A', 'script_pre' => 'a.sh', 'script_post' => 'b.sh'], ['header' => 'B', 'script_pre' => 'a.sh', 'script_post' => 'b.sh']]]],
			"a feed's own choice stays, none included" => [
				['script_pre' => 'a.sh', 'row' => [['script_pre' => 'own.sh'], ['script_pre' => ''], []]],
				['row' => [['script_pre' => 'own.sh'], ['script_pre' => ''], ['script_pre' => 'a.sh']]]],
			'a group without one is as it was' => [
				['script_pre' => '', 'script_post' => '', 'row' => [['header' => 'A']]],
				['script_pre' => '', 'script_post' => '', 'row' => [['header' => 'A']]]],
			'a group without feeds' => [['script_pre' => 'a.sh', 'row' => ''], ['row' => '']],
			'a value that is no name, and an empty row' => [
				['script_pre' => ['x'], 'script_post' => 'b.sh', 'row' => ['', ['header' => 'A']]],
				['script_pre' => ['x'], 'row' => ['', ['header' => 'A', 'script_post' => 'b.sh']]]],
		];
	}

	#[DataProvider('storedGroups')]
	public function testTheScriptsOfAGroupAreItsFeeds(array $stored, array $want): void
	{
		$this->assertSame($want, pfb_feed_group_scripts($stored));
		$this->assertSame($want, pfb_feed_group_scripts($want), 'a second run changes nothing');
	}

	/** A group that arrives with its scripts on it (an older sender, a restored backup) opens with them on each feed: a save would lose them. */
	public function testTheGroupPageOpensAnOldGroupWithItsScriptsOnTheFeeds(): void
	{
		$region = pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_category_edit.php', '// Add empty row placeholder if no rows defined',
			"// Issue #4983: the columns of a feed's credential set");
		$page = pfb_test_page_eval($region, ['rowid' => 0, 'input_errors' => [], 'pfb_catalog_feeds' => [], 'rowdata' => [
			['script_pre' => 'ip_pre_a.sh', 'sort' => 'no', 'row' => [['header' => 'A', 'state' => 'Enabled'], ['header' => 'B', 'state' => 'Enabled', 'script_pre' => '']]]]]);

		$this->assertSame(['ip_pre_a.sh', ''], array_column($page['rowdata'][0]['row'], 'script_pre'));
	}

	/** A receiver of whole groups that has an older version reads a script on the group alone: the upgrade log of the sender says so. */
	#[TestWith(['manual', 1])]
	#[TestWith(['auto', 1])]
	#[TestWith(['disabled', 0])]
	public function testAFirewallThatSendsItsGroupsIsToldToUpgradeTheReceivers(string $sync, int $lines): void
	{
		config_set_path(self::SYNC, ['varsynconchanges' => $sync, 'syncscope' => 'lists']);
		config_set_path(self::V4, [['aliasname' => 'Pot', 'script_pre' => 'ip_pre_a.sh', 'row' => [['header' => 'P']]]]);
		$GLOBALS['pfb_test_update_status'] = [];
		$this->assertTrue(self::upgrade());
		$this->assertCount($lines, preg_grep('/does not run the scripts of these feeds: install this version on it too/', $GLOBALS['pfb_test_update_status']));
	}

	/** The notice opens the page of the first group that it names. */
	public function testTheNoticeOpensThePageOfTheGroupsItNames(): void
	{
		config_set_path(self::V6, [['aliasname' => 'Six', 'script_pre' => 'ip_pre_a.sh', 'custom' => base64_encode("2001:db8::1\n"), 'row' => [['header' => 'S']]]]);

		$this->assertTrue(self::upgrade());
		$this->assertSame('ip_pre_a.sh', config_get_path(self::V6 . '/0/row/0/script_pre'));
		$notice = $GLOBALS['pfb_test_file_notices'][0];
		$this->assertStringContainsString('IPv6 | Six.', $notice['notice']);
		$this->assertStringEndsWith('?type=ipv6', $notice['url']);
	}

	public function testTheUpgradeMovesTheScriptsAndNamesEachCustomListThatLosesOne(): void
	{
		$custom = base64_encode("192.0.2.1\n");
		config_set_path(self::V4, [
			['aliasname' => 'Pot', 'script_pre' => 'ip_pre_a.sh', 'custom' => $custom, 'row' => [['header' => 'P']]],
			['aliasname' => 'NoCustom', 'script_pre' => 'ip_pre_a.sh', 'custom' => '', 'row' => [['header' => 'Q']]],
			['aliasname' => 'NoScript', 'script_pre' => '', 'custom' => $custom, 'row' => [['header' => 'R']]],
			'']);
		config_set_path(self::SYNC, ['varsynconchanges' => 'auto', 'syncscope' => 'all']);	// a sender of whole groups is no exception
		config_set_path(self::DNSBL, [['aliasname' => 'Ads', 'script_post' => 'dnsbl_post_b.sh', 'custom' => $custom, 'row' => [['header' => 'H']]]]);

		$this->assertTrue(self::upgrade());
		$this->assertSame(['ip_pre_a.sh', 'ip_pre_a.sh', NULL], array_map(static fn(int $g): ?string => config_get_path(self::V4 . "/{$g}/row/0/script_pre"), [0, 1, 2]));
		$this->assertSame(['header' => 'H', 'script_post' => 'dnsbl_post_b.sh'], config_get_path(self::DNSBL . '/0/row/0'));
		$this->assertNull(config_get_path(self::V4 . '/0/script_pre'));
		$notices = $GLOBALS['pfb_test_file_notices'];
		$this->assertCount(1, $notices);
		$this->assertStringContainsString('IPv4 | Pot, DNSBL | Ads.', $notices[0]['notice']);

		$GLOBALS['pfb_test_file_notices'] = [];
		$this->assertFalse(self::upgrade(), 'a second run finds nothing');
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}
}
