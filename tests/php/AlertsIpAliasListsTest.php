<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Alerts IP rows name the lists of the alias on the row, whichever action the rule has.
 *
 * Feature: a pass rule that uses a deny group's alias still attributes the logged
 *          entry to that deny feed when the feed lists it
 *
 *   Scenario: the logged entry is still an exact line in the deny feed
 *     The pass row names feed DenyFeed_v4 and its title is empty, on the direct
 *     attribution pass and after the page's prefetch pass.
 *
 *   Scenario: the logged host is no longer an exact line, and a CIDR in that feed holds it
 *     The pass row names feed DenyFeed_v4 and the covering CIDR, with an empty title,
 *     on both passes.
 *
 *   Scenario: rows the action folders already resolve stay resolved
 *     A block row on a deny feed, a pass row on a permit feed, and a pass row
 *     whose entry is in no list keep today's results.
 *
 *   Scenario: an alias with no list file does not change the action folder
 *     A block row whose alias has no list file keeps the deny and native globs.
 *
 *   Scenario: alias list files already in the action's folders add nothing
 *     Only the alias's files in other folders are added to the row's folder.
 *
 *   Scenario: a block row on a permit group's alias names the permit feed
 *
 *   Scenario: a match row on a deny group's alias names the deny feed
 *
 *   Scenario: a feed whose name ends with the logged feed's name does not stand in for it
 *
 *   Scenario: only the lists of the row's own alias are added
 *     A deny feed outside the row's alias does not make a pass row listed.
 */
#[CoversFunction('pfb_ip_render_query')]
#[CoversFunction('pfb_ip_render_attribution')]
#[CoversFunction('pfb_ip_prefetch')]
#[CoversFunction('pfb_alias_list_files')]
#[CoversFunction('pfb_ip_render_memos_reset')]
final class AlertsIpAliasListsTest extends TestCase
{
	private const PLACEHOLDER = '198.51.100.254';

	private string $root = '';

	/** @var array<string, mixed> */
	private array $savedPfb = [];

	private bool $hadContinents = false;

	/** @var mixed */
	private $savedContinents = null;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->hadContinents = array_key_exists('continents', $GLOBALS);
		$this->savedContinents = $GLOBALS['continents'] ?? null;

		$this->root = sys_get_temp_dir() . '/pfb_alerts_alias_lists_' . bin2hex(random_bytes(6));
		foreach (['deny', 'permit', 'match', 'match/generated', 'native', 'alias', 'db'] as $dir) {
			$this->assertTrue(
				mkdir("{$this->root}/{$dir}", 0777, true),
				"expected to create {$this->root}/{$dir}"
			);
		}

		$GLOBALS['pfb']['grep'] = '/usr/bin/grep';
		$GLOBALS['pfb']['denydir'] = "{$this->root}/deny";
		$GLOBALS['pfb']['permitdir'] = "{$this->root}/permit";
		$GLOBALS['pfb']['matchdir'] = "{$this->root}/match";
		$GLOBALS['pfb']['matchgendir'] = "{$this->root}/match/generated";
		$GLOBALS['pfb']['nativedir'] = "{$this->root}/native";
		$GLOBALS['pfb']['aliasdir'] = "{$this->root}/alias";
		$GLOBALS['pfb']['dbdir'] = "{$this->root}/db";
		$GLOBALS['continents'] = array_flip([
			'pfB_Africa', 'pfB_Antarctica', 'pfB_Asia', 'pfB_Europe',
			'pfB_NAmerica', 'pfB_Oceania', 'pfB_SAmerica', 'pfB_Top',
		]);

		foreach (['denydir', 'permitdir', 'matchdir', 'matchgendir', 'nativedir', 'aliasdir'] as $key) {
			$this->writeList($key, 'Placeholder', self::PLACEHOLDER);
		}

		pfb_ip_render_memos_reset();
	}

	protected function tearDown(): void
	{
		pfb_ip_render_memos_reset();
		$GLOBALS['pfb'] = $this->savedPfb;
		if ($this->hadContinents) {
			$GLOBALS['continents'] = $this->savedContinents;
		} else {
			unset($GLOBALS['continents']);
		}
		if ($this->root !== '' && is_dir($this->root)) {
			rmdir_recursive($this->root);
		}
	}

	/**
	 * Scenario: the logged entry is still an exact line in the deny feed.
	 *
	 * Given: a pass row names alias pfB_DenyGroup_v4, which records member DenyFeed_v4.
	 *        denydir/DenyFeed_v4.txt and aliasdir/pfB_DenyGroup_v4.txt both hold 192.0.2.10.
	 *        The permit and native lists do not.
	 * When: the Alerts page attributes the row, then again after prefetching that row's query.
	 * Then: both passes name feed DenyFeed_v4 and leave the title empty. An exact listing
	 *       leaves feed_new and eval_new empty, so the logged feed still stands. The row
	 *       does not say the IP is not currently listed.
	 */
	public function test_pass_row_on_a_deny_alias_names_the_deny_feed_on_both_page_passes(): void
	{
		$ip = '192.0.2.10';
		$this->writeList('denydir', 'DenyFeed_v4', $ip);
		$this->writeList('aliasdir', 'pfB_DenyGroup_v4', $ip);
		$this->recordAlias('pfB_DenyGroup_v4', 'DenyFeed_v4');
		$fields = $this->row('pass', 'pfB_DenyGroup_v4', 'DenyFeed_v4', $ip);

		$expected = [
			'feed' => 'DenyFeed_v4',
			'feed_new' => '',
			'eval_new' => '',
			'pfb_matchtitle' => '',
		];
		$actual = $this->bothPasses($fields, 'DenyFeed_v4');

		$this->assertSame(
			['cold' => $expected, 'prefetched' => $expected],
			$actual,
			"expected the pass row to name feed DenyFeed_v4 (not 'Not listed!') with an empty title\n"
				. 'expected: ' . var_export(['cold' => $expected, 'prefetched' => $expected], true) . "\n"
				. 'actual: ' . var_export($actual, true)
		);
	}

	/**
	 * Scenario: the logged host is no longer an exact line, and a CIDR in that feed holds it.
	 *
	 * Given: the same pass row and alias record, but DenyFeed_v4.txt and the alias file
	 *        hold 203.0.113.0/24, which contains the logged host 203.0.113.20.
	 * When: the Alerts page attributes the row, then again after prefetching that row's query.
	 * Then: both passes name feed DenyFeed_v4 and evaluated entry 203.0.113.0/24, and the
	 *       title is empty.
	 */
	public function test_pass_row_on_a_deny_alias_names_the_covering_cidr_on_both_page_passes(): void
	{
		$host = '203.0.113.20';
		$cidr = '203.0.113.0/24';
		$this->writeList('denydir', 'DenyFeed_v4', $cidr);
		$this->writeList('aliasdir', 'pfB_DenyGroup_v4', $cidr);
		$this->recordAlias('pfB_DenyGroup_v4', 'DenyFeed_v4');
		$fields = $this->row('pass', 'pfB_DenyGroup_v4', 'DenyFeed_v4', $host);

		$expected = [
			'feed_new' => 'DenyFeed_v4',
			'eval_new' => $cidr,
			'pfb_matchtitle' => '',
		];
		$actual = $this->bothPasses($fields, null);

		$this->assertSame(
			['cold' => $expected, 'prefetched' => $expected],
			$actual,
			"expected feed DenyFeed_v4 and evaluated entry {$cidr} with an empty title\n"
				. 'expected: ' . var_export(['cold' => $expected, 'prefetched' => $expected], true) . "\n"
				. 'actual: ' . var_export($actual, true)
		);
	}

	/**
	 * Scenario: a block row on a deny feed still names that feed.
	 *
	 * Given: a block row whose deny feed file holds 198.51.100.10.
	 * When: the page attributes the row.
	 * Then: the row still names DenyFeed_v4 and the title is empty.
	 */
	public function test_block_row_on_a_deny_alias_still_names_its_feed(): void
	{
		$ip = '198.51.100.10';
		$this->writeList('denydir', 'DenyFeed_v4', $ip);
		$this->writeList('aliasdir', 'pfB_DenyGroup_v4', $ip);
		$this->recordAlias('pfB_DenyGroup_v4', 'DenyFeed_v4');
		$fields = $this->row('block', 'pfB_DenyGroup_v4', 'DenyFeed_v4', $ip);

		$this->assertStillListed($fields, 'DenyFeed_v4');
	}

	/**
	 * Scenario: a pass row on a permit feed still names that feed.
	 *
	 * Given: a pass row whose permit feed file holds 198.51.100.20.
	 * When: the page attributes the row.
	 * Then: the row still names PermitFeed_v4 and the title is empty.
	 */
	public function test_pass_row_on_a_permit_alias_still_names_its_feed(): void
	{
		$ip = '198.51.100.20';
		$this->writeList('permitdir', 'PermitFeed_v4', $ip);
		$this->writeList('aliasdir', 'pfB_PermitGroup_v4', $ip);
		$this->recordAlias('pfB_PermitGroup_v4', 'PermitFeed_v4');
		$fields = $this->row('pass', 'pfB_PermitGroup_v4', 'PermitFeed_v4', $ip);

		$this->assertStillListed($fields, 'PermitFeed_v4');
	}

	/**
	 * Scenario: a pass row whose entry is in no list stays unlisted.
	 *
	 * Given: a pass row for 192.0.2.50, and every list file holds some other entry.
	 * When: the page attributes the row.
	 * Then: the feed is 'Not listed!' and the title is "This IP is not currently listed!".
	 */
	public function test_pass_row_missing_from_every_list_stays_not_listed(): void
	{
		$this->writeList('denydir', 'DenyFeed_v4', '192.0.2.10');
		$this->writeList('permitdir', 'PermitFeed_v4', '198.51.100.20');
		$this->recordAlias('pfB_DenyGroup_v4', 'DenyFeed_v4');
		$fields = $this->row('pass', 'pfB_DenyGroup_v4', 'DenyFeed_v4', '192.0.2.50');

		$expected = [
			'feed_new' => 'Not listed!',
			'eval_new' => 'Not listed!',
			'pfb_matchtitle' => 'This IP is not currently listed!',
		];
		$actual = $this->project(pfb_ip_render_attribution($fields), null);

		$this->assertSame(
			$expected,
			$actual,
			"expected feed 'Not listed!' and title \"This IP is not currently listed!\"\n"
				. 'expected: ' . var_export($expected, true) . "\n"
				. 'actual: ' . var_export($actual, true)
		);
	}

	/**
	 * Scenario: an alias with no list file does not change the action folder.
	 *
	 * Given: a block row whose alias has no record and no list file in any directory.
	 * When: the page builds the row's query.
	 * Then: the folder is the deny and native globs a block row uses today.
	 */
	public function test_block_row_with_no_alias_list_file_keeps_the_action_folder(): void
	{
		$fields = $this->row('block', 'pfB_NoList_v4', 'UnusedFeed_v4', '198.51.100.30');
		$listed = pfb_alias_list_files('pfB_NoList_v4');
		$this->assertSame(
			'',
			$listed,
			"expected alias pfB_NoList_v4 to have no list file, got {$listed}"
		);

		$expected = "{$GLOBALS['pfb']['denydir']}/*.txt {$GLOBALS['pfb']['nativedir']}/*.txt";
		$actual = pfb_ip_render_query($fields)['folder'];

		$this->assertSame(
			$expected,
			$actual,
			"expected the block action folder\nexpected: {$expected}\nactual: {$actual}"
		);
	}

	/**
	 * Scenario: alias list files already in the action's folders add nothing.
	 *
	 * Given: a block row whose alias records DenyFeed_v4, and denydir/DenyFeed_v4.txt exists;
	 *        a pass row whose alias records DenyFeed_v4 and PermitFeed_v4, both files present.
	 * When: the page builds each row's query.
	 * Then: the block row keeps the deny and native globs a block row uses today; the pass row
	 *       adds only the deny file, after the permit and native globs.
	 */
	public function test_alias_list_files_inside_the_action_folders_add_nothing(): void
	{
		$pfb = $GLOBALS['pfb'];
		$this->writeList('denydir', 'DenyFeed_v4', '198.51.100.40');
		$this->writeList('permitdir', 'PermitFeed_v4', '198.51.100.41');
		$this->assertTrue(
			pfb_alias_members_settle(['pfB_DenyGroup_v4' => 'DenyFeed_v4,', 'pfB_Mixed_v4' => 'DenyFeed_v4,PermitFeed_v4,'], true),
			'expected the member record to be written'
		);

		$expected = [
			'block' => "{$pfb['denydir']}/*.txt {$pfb['nativedir']}/*.txt",
			'pass' => "{$pfb['permitdir']}/*.txt {$pfb['nativedir']}/*.txt " . escapeshellarg("{$pfb['denydir']}/DenyFeed_v4.txt"),
		];
		$actual = [
			'block' => pfb_ip_render_query($this->row('block', 'pfB_DenyGroup_v4', 'DenyFeed_v4', '198.51.100.40'))['folder'],
			'pass' => pfb_ip_render_query($this->row('pass', 'pfB_Mixed_v4', 'DenyFeed_v4', '198.51.100.40'))['folder'],
		];

		$this->assertSame(
			$expected,
			$actual,
			"expected only alias list files outside the action's folders to be added\n"
				. 'expected: ' . var_export($expected, true) . "\n"
				. 'actual: ' . var_export($actual, true)
		);
	}

	/**
	 * Scenario: a block row on a permit group's alias names the permit feed.
	 *
	 * Given: a block row names alias pfB_PermitGroup_v4, which records member PermitFeed_v4.
	 *        permitdir/PermitFeed_v4.txt and the alias file hold 198.51.100.50; the deny and
	 *        native lists do not.
	 * When: the Alerts page attributes the row, then again after prefetching that row's query.
	 * Then: both passes keep feed PermitFeed_v4 and leave the title empty.
	 */
	public function test_block_row_on_a_permit_alias_names_the_permit_feed_on_both_page_passes(): void
	{
		$ip = '198.51.100.50';
		$this->writeList('permitdir', 'PermitFeed_v4', $ip);
		$this->writeList('aliasdir', 'pfB_PermitGroup_v4', $ip);
		$this->recordAlias('pfB_PermitGroup_v4', 'PermitFeed_v4');
		$fields = $this->row('block', 'pfB_PermitGroup_v4', 'PermitFeed_v4', $ip);

		$expected = [
			'feed' => 'PermitFeed_v4',
			'feed_new' => '',
			'eval_new' => '',
			'pfb_matchtitle' => '',
		];
		$actual = $this->bothPasses($fields, 'PermitFeed_v4');

		$this->assertSame(
			['cold' => $expected, 'prefetched' => $expected],
			$actual,
			"expected the block row to name feed PermitFeed_v4 with an empty title\n"
				. 'expected: ' . var_export(['cold' => $expected, 'prefetched' => $expected], true) . "\n"
				. 'actual: ' . var_export($actual, true)
		);
	}

	/**
	 * Scenario: a match row on a deny group's alias names the deny feed.
	 *
	 * Given: a match row names alias pfB_DenyGroup_v4, which records member DenyFeed_v4.
	 *        denydir/DenyFeed_v4.txt and the alias file hold 203.0.113.70; the match and
	 *        native lists do not.
	 * When: the Alerts page attributes the row, then again after prefetching that row's query.
	 * Then: both passes keep feed DenyFeed_v4 and leave the title empty.
	 */
	public function test_match_row_on_a_deny_alias_names_the_deny_feed_on_both_page_passes(): void
	{
		$ip = '203.0.113.70';
		$this->writeList('denydir', 'DenyFeed_v4', $ip);
		$this->writeList('aliasdir', 'pfB_DenyGroup_v4', $ip);
		$this->recordAlias('pfB_DenyGroup_v4', 'DenyFeed_v4');
		$fields = $this->row('match', 'pfB_DenyGroup_v4', 'DenyFeed_v4', $ip);

		$expected = [
			'feed' => 'DenyFeed_v4',
			'feed_new' => '',
			'eval_new' => '',
			'pfb_matchtitle' => '',
		];
		$actual = $this->bothPasses($fields, 'DenyFeed_v4');

		$this->assertSame(
			['cold' => $expected, 'prefetched' => $expected],
			$actual,
			"expected the match row to name feed DenyFeed_v4 with an empty title\n"
				. 'expected: ' . var_export(['cold' => $expected, 'prefetched' => $expected], true) . "\n"
				. 'actual: ' . var_export($actual, true)
		);
	}

	/**
	 * Scenario: a feed whose name ends with the logged feed's name does not stand in for it.
	 *
	 * Given: a pass row names alias pfB_DenyGroup_v4, which records DROP_v4 and Spamhaus_DROP_v4.
	 *        The logged feed DROP_v4 no longer holds 192.0.2.80; Spamhaus_DROP_v4 does.
	 * When: the Alerts page attributes the row, then again after prefetching that row's query.
	 * Then: both passes name Spamhaus_DROP_v4 as the feed that holds the entry now, not the
	 *       logged DROP_v4.
	 */
	public function test_a_feed_whose_name_ends_with_the_logged_feed_does_not_confirm_it_on_both_page_passes(): void
	{
		$ip = '192.0.2.80';
		$this->writeList('denydir', 'DROP_v4', '198.51.100.81');
		$this->writeList('denydir', 'Spamhaus_DROP_v4', $ip);
		$this->writeList('aliasdir', 'pfB_DenyGroup_v4', $ip);
		$this->assertTrue(
			pfb_alias_members_settle(['pfB_DenyGroup_v4' => 'DROP_v4,Spamhaus_DROP_v4,'], true),
			'expected the member record to be written'
		);
		$fields = $this->row('pass', 'pfB_DenyGroup_v4', 'DROP_v4', $ip);

		$expected = [
			'feed_new' => 'Spamhaus_DROP_v4',
			'eval_new' => $ip,
			'pfb_matchtitle' => '',
		];
		$actual = $this->bothPasses($fields, null);

		$this->assertSame(
			['cold' => $expected, 'prefetched' => $expected],
			$actual,
			"expected the row to name Spamhaus_DROP_v4, the feed that holds {$ip} now\n"
				. 'expected: ' . var_export(['cold' => $expected, 'prefetched' => $expected], true) . "\n"
				. 'actual: ' . var_export($actual, true)
		);
	}

	/**
	 * Scenario: only the lists of the row's own alias are added, not every other folder.
	 *
	 * Given: a pass row names alias pfB_PermitGroup_v4, which records member PermitFeed_v4.
	 *        PermitFeed_v4.txt no longer holds 192.0.2.60; the deny feed OtherDeny_v4, which
	 *        belongs to no alias on the row, does.
	 * When: the Alerts page attributes the row, then again after prefetching that row's query.
	 * Then: both passes show 'Not listed!' and "This IP is not currently listed!": the entry
	 *       is not in any list of the row's alias.
	 */
	public function test_pass_row_ignores_a_deny_feed_outside_its_alias_on_both_page_passes(): void
	{
		$ip = '192.0.2.60';
		$this->writeList('permitdir', 'PermitFeed_v4', '198.51.100.61');
		$this->writeList('denydir', 'OtherDeny_v4', $ip);
		$this->recordAlias('pfB_PermitGroup_v4', 'PermitFeed_v4');
		$fields = $this->row('pass', 'pfB_PermitGroup_v4', 'PermitFeed_v4', $ip);

		$expected = [
			'feed_new' => 'Not listed!',
			'eval_new' => 'Not listed!',
			'pfb_matchtitle' => 'This IP is not currently listed!',
		];
		$actual = $this->bothPasses($fields, null);

		$this->assertSame(
			['cold' => $expected, 'prefetched' => $expected],
			$actual,
			"expected the pass row to stay 'Not listed!' when only a deny feed outside its alias holds the entry\n"
				. 'expected: ' . var_export(['cold' => $expected, 'prefetched' => $expected], true) . "\n"
				. 'actual: ' . var_export($actual, true)
		);
	}

	/**
	 * @return array<int, mixed>
	 */
	private function row(string $action, string $alias, string $feed, string $entry): array
	{
		return [
			0 => 'rule1',
			1 => 'em0',
			2 => 'LAN',
			3 => $action,
			4 => 4,
			5 => 'tcp',
			6 => 'TCP',
			7 => $entry,
			8 => '198.51.100.1',
			9 => '12345',
			10 => '443',
			11 => 'in',
			12 => 'US',
			13 => $alias,
			14 => $entry,
			15 => $feed,
			16 => '',
			17 => '',
			18 => 'Unknown',
		];
	}

	private function writeList(string $dirKey, string $name, string $line): void
	{
		$path = $GLOBALS['pfb'][$dirKey] . '/' . $name . '.txt';
		$this->assertNotFalse(
			file_put_contents($path, $line . "\n"),
			"expected to write {$path}"
		);
	}

	private function recordAlias(string $alias, string $member): void
	{
		$this->assertTrue(
			pfb_alias_members_settle([$alias => $member . ','], true),
			"expected the member record for {$alias} to be written"
		);
	}

	/**
	 * @param array<int, mixed> $fields
	 */
	private function assertStillListed(array $fields, string $feed): void
	{
		$expected = [
			'feed' => $feed,
			'feed_new' => '',
			'eval_new' => '',
			'pfb_matchtitle' => '',
		];
		$actual = $this->project(pfb_ip_render_attribution($fields), $feed);

		$this->assertSame(
			$expected,
			$actual,
			"expected the row to name feed {$feed} with an empty title\n"
				. 'expected: ' . var_export($expected, true) . "\n"
				. 'actual: ' . var_export($actual, true)
		);
	}

	/**
	 * @param array<int, mixed> $fields
	 * @return array{cold: array<string, string>, prefetched: array<string, string>}
	 */
	private function bothPasses(array $fields, ?string $loggedFeed): array
	{
		pfb_ip_render_memos_reset();
		$cold = $this->project(pfb_ip_render_attribution($fields), $loggedFeed);

		pfb_ip_render_memos_reset();
		$rq = pfb_ip_render_query($fields);
		pfb_ip_prefetch([[
			'host' => $rq['host'],
			'folder' => $rq['folder'],
			'pfb_geoip' => $rq['pfb_geoip'],
			'validate_file_cmd' => $rq['validate_file_cmd'],
			'validate_cmd' => $rq['validate_cmd'],
			'eval_ip_raw' => $fields[14],
		]]);
		// The second render must find this row's lookups already made by the prefetch pass:
		// the validate result, and the fallback lookup when the validate found nothing.
		$memos = &pfb_ip_render_memos();
		$missKey = "{$rq['host']}|{$rq['folder']}";
		$seeded = [
			'validate' => array_key_exists((string) $rq['validate_cmd'], $memos['validate']),
			'fallback' => ($memos['validate'][(string) $rq['validate_cmd']] ?? '') !== '' || array_key_exists($missKey, $memos['miss']),
		];
		$this->assertSame(
			['validate' => true, 'fallback' => true],
			$seeded,
			'expected the prefetch pass to have looked up this row, got ' . var_export($seeded, true)
		);
		$prefetched = $this->project(pfb_ip_render_attribution($fields), $loggedFeed);

		return ['cold' => $cold, 'prefetched' => $prefetched];
	}

	/**
	 * @param array<string, mixed> $attr
	 * @return array<string, string>
	 */
	private function project(array $attr, ?string $loggedFeed): array
	{
		if ($loggedFeed === null) {
			return [
				'feed_new' => (string) $attr['feed_new'],
				'eval_new' => (string) $attr['eval_new'],
				'pfb_matchtitle' => (string) $attr['pfb_matchtitle'],
			];
		}

		$feedNew = (string) $attr['feed_new'];

		return [
			'feed' => $feedNew !== '' ? $feedNew : $loggedFeed,
			'feed_new' => $feedNew,
			'eval_new' => (string) $attr['eval_new'],
			'pfb_matchtitle' => (string) $attr['pfb_matchtitle'],
		];
	}
}
