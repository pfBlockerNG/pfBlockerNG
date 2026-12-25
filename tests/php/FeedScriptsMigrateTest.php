<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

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

	/** Runs the upgrade's step on the stored configuration, as pfb_run_migrations() does. @return array{0: bool, 1: list<string>} whether it wrote, its log */
	private static function upgrade(): array
	{
		$lines = [];
		$entry = array_column(pfb_migration_registry(), NULL, 'id')['issue5976-scripts-per-feed'];
		$sections = array_map(static fn(string $path): mixed => config_get_path($path, []), array_combine($entry['sections'], $entry['sections']));
		$result = ($entry['apply'])($sections, static function (string $line) use (&$lines): void {
			$lines[] = $line;
		});
		foreach ($result ?? [] as $path => $section) {
			config_set_path($path, $section);
		}
		return [$result !== NULL, $lines];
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

	public function testTheUpgradeMovesTheScriptsAndNamesEachCustomListThatLosesOne(): void
	{
		$custom = base64_encode("192.0.2.1\n");
		config_set_path(self::V4, [
			['aliasname' => 'Pot', 'script_pre' => 'ip_pre_a.sh', 'custom' => $custom, 'row' => [['header' => 'P']]],
			['aliasname' => 'NoCustom', 'script_pre' => 'ip_pre_a.sh', 'custom' => '', 'row' => [['header' => 'Q']]],
			['aliasname' => 'NoScript', 'script_pre' => '', 'custom' => $custom, 'row' => [['header' => 'R']]],
			'']);
		config_set_path(self::DNSBL, [['aliasname' => 'Ads', 'script_post' => 'dnsbl_post_b.sh', 'custom' => $custom, 'row' => [['header' => 'H']]]]);

		[$wrote] = self::upgrade();

		$this->assertTrue($wrote);
		$this->assertSame(['ip_pre_a.sh', 'ip_pre_a.sh', NULL], array_map(static fn(int $g): ?string => config_get_path(self::V4 . "/{$g}/row/0/script_pre"), [0, 1, 2]));
		$this->assertSame(['header' => 'H', 'script_post' => 'dnsbl_post_b.sh'], config_get_path(self::DNSBL . '/0/row/0'));
		$this->assertNull(config_get_path(self::V4 . '/0/script_pre'));
		$notices = $GLOBALS['pfb_test_file_notices'];
		$this->assertCount(1, $notices);
		$this->assertStringContainsString('IPv4 | Pot, DNSBL | Ads.', $notices[0]['notice']);

		$GLOBALS['pfb_test_file_notices'] = [];
		$this->assertFalse(self::upgrade()[0], 'a second run finds nothing');
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}

	/** @return array<string, array{0: array<string, string>, 1: bool}> the Sync page's stored settings, and whether the upgrade moves the scripts */
	public static function senders(): array
	{
		return [
			'all settings, to an older firewall maybe' => [['varsynconchanges' => 'auto', 'syncscope' => 'all'], FALSE],
			'the lists alone' => [['varsynconchanges' => 'manual', 'syncscope' => 'lists'], FALSE],
			'the policy scope, which gives each feed its own' => [['varsynconchanges' => 'auto', 'syncscope' => 'policy'], TRUE],
			'no sender' => [['varsynconchanges' => 'disabled', 'syncscope' => 'all'], TRUE],
		];
	}

	/** An older firewall reads a script on the group alone, and gets the whole group from a sender of this version. */
	#[DataProvider('senders')]
	public function testAFirewallThatSendsWholeGroupsKeepsThemUntilTheyAreSaved(array $sync, bool $moves): void
	{
		config_set_path(self::SYNC, $sync);
		config_set_path(self::V4, [['aliasname' => 'Pot', 'script_pre' => 'ip_pre_a.sh', 'row' => [['header' => 'P']]]]);

		[$wrote, $lines] = self::upgrade();

		$this->assertSame($moves, $wrote);
		$this->assertSame($moves ? NULL : 'ip_pre_a.sh', config_get_path(self::V4 . '/0/script_pre'));
		$this->assertStringContainsString($moves ? '' : 'HA sync', implode('', $lines));
		$this->assertSame($moves ? 0 : 1, count($lines));
	}
}
