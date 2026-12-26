<?php

declare(strict_types=1);

require_once __DIR__ . '/ConfigXmlDiskTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3937 (CodeRabbit on PR #3942): what a feed-projection write from Core leaves in config.xml beyond the changed keys.
 *   - Order matters (IP de-duplication priority): the groups and feeds Core lists take the projected slots in Core's order, and
 *     a group or row that does not project keeps its own slot.
 *   - Deleting a name or header deletes every stored occurrence of it, so a duplicate the read left out never takes its place.
 *   - Headers are unique across the groups of a type: each names one file in the type's directory.
 *   - A feed Core adds to a group whose first row has no source is stored (issue #4656): the other rows of such a group count.
 */
#[CoversFunction('pfb_core_settings_backend')]
final class CoreSettingsFeedsMergeOrderTest extends TestCase
{
	use ConfigXmlDiskTrait;

	private const V4 = 'installedpackages/pfblockernglistsv4/config';

	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_core_feeds_merge_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pending";
		$GLOBALS['pfb']['metrics_lock'] = "{$this->dir}/metrics.lock";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog'] = '';
		$GLOBALS['pfb_test_write_config_calls'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		foreach (['write_config_calls', 'write_config_args', 'write_config_result', 'write_config_hook', 'config_read_hook', 'config_read_calls'] as $global) {
			unset($GLOBALS["pfb_test_{$global}"]);
		}
		rmdir_recursive($this->dir);
	}

	private static function row(string $header, string $url = ''): array
	{
		return ['format' => 'auto', 'state' => 'Enabled', 'url' => $url ?: "https://example.org/{$header}.txt", 'header' => $header];
	}

	private static function group(string $name, array $rows = []): array
	{
		return ['aliasname' => $name, 'action' => 'Deny_Inbound', 'cron' => 'Never', 'description' => "kept {$name}", 'row' => $rows];
	}

	private function backend(array $request): array
	{
		return pfb_core_settings_backend($request, "{$this->dir}/node_exporter", static fn(): array => []);
	}

	/** Core's write of the read's settings with the IPv4 groups replaced by what $change makes of them. */
	private function writeV4(array $groups, callable $change): array
	{
		config_set_path(self::V4, $groups);
		$this->configXmlOnDisk();
		$read = $this->backend(['version' => 1, 'op' => 'read']);
		$settings = $read['settings'];
		$settings['feeds/ipv4']['groups'] = $change($settings['feeds/ipv4']['groups']);
		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings]);
		$this->assertArrayNotHasKey('error', $reply, json_encode($reply));
		return config_get_path(self::V4, []);
	}

	public function testGroupsTakeCoresOrderAndAGroupThatDoesNotProjectKeepsItsSlot(): void
	{
		$stored = $this->writeV4([self::group('A'), self::group('ABCDEFGHIJKLMNOPQRSTUVWXY'), self::group('B')], static fn(array $g): array => [$g[1], $g[0]]);

		$this->assertSame(['B', 'ABCDEFGHIJKLMNOPQRSTUVWXY', 'A'], array_column($stored, 'aliasname'));
		$this->assertSame('kept A', $stored[2]['description'], 'a moved group keeps what Core does not see');
	}

	public function testFeedsTakeCoresOrderAndARowThatDoesNotProjectKeepsItsSlot(): void
	{
		$rows = [self::row('X'), self::row('DNSBLIP'), self::row('Y')];
		$stored = $this->writeV4([self::group('A', $rows)], static function (array $g): array {
			$g[0]['entries'] = array_reverse($g[0]['entries']);
			return $g;
		});

		$this->assertSame(['Y', 'DNSBLIP', 'X'], array_column($stored[0]['row'], 'header'));
	}

	public function testDeletingAGroupDeletesTheDuplicateTheReadLeftOut(): void
	{
		$stored = $this->writeV4([self::group('A'), self::group('Keep'), self::group('A')], static fn(array $g): array => [$g[1]]);

		$this->assertSame(['Keep'], array_column($stored, 'aliasname'), 'no group A is left to become the projected A');
	}

	public function testDeletingAFeedDeletesTheDuplicateTheReadLeftOut(): void
	{
		$rows = [self::row('F', 'https://example.org/one.txt'), self::row('G'), self::row('F', 'https://example.org/two.txt')];
		$stored = $this->writeV4([self::group('A', $rows)], static function (array $g): array {
			$g[0]['entries'] = [$g[0]['entries'][1]];
			return $g;
		});

		$this->assertSame(['G'], array_column($stored[0]['row'], 'header'), 'no feed F is left to become the projected F');
	}

	/** Issue #5907: a GeoIP feed stored on Hold reads as enabled; made a feed of another format, it must not be on hold again. */
	public function testAFeedSetToEnabledDoesNotStayOnHold(): void
	{
		$geoip = ['format' => 'geoip', 'state' => 'Hold', 'url' => 'NL Netherlands', 'header' => 'NL'];
		$stored = $this->writeV4([self::group('A', [$geoip])], static function (array $g): array {
			$g[0]['entries'][0] = ['format' => 'auto', 'url' => 'https://example.org/nl.txt'] + $g[0]['entries'][0];
			return $g;
		});

		$this->assertSame([['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://example.org/nl.txt', 'header' => 'NL']], $stored[0]['row']);
	}

	public function testAFeedCoreAddsToAGroupWhoseFirstRowHasNoSourceIsStored(): void
	{
		$placeholder = ['format' => 'auto', 'state' => 'Disabled', 'url' => '', 'header' => ''];
		$new = ['header' => 'New', 'state' => 'enabled', 'format' => 'auto', 'url' => 'https://example.org/new.txt', 'credentials' => '', 'credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => [], 'preScript' => '', 'postScript' => '', 'catalogFeed' => '', 'catalogSource' => FALSE, 'catalogScript' => FALSE];
		$stored = $this->writeV4([self::group('A', [$placeholder, self::row('Old')])], static function (array $g) use ($new): array {
			$g[0]['entries'][] = $new;
			return $g;
		});

		$this->assertSame(['', 'Old', 'New'], array_column($stored[0]['row'], 'header'));
		$this->assertSame('https://example.org/new.txt', $stored[0]['row'][2]['url']);
	}

	public function testAHeaderRepeatedInAnotherGroupOfTheTypeIsRefused(): void
	{
		config_set_path(self::V4, []);
		$this->configXmlOnDisk();
		$read = $this->backend(['version' => 1, 'op' => 'read']);
		$settings = $read['settings'];
		$feed = ['header' => 'F', 'state' => 'enabled', 'format' => 'auto', 'url' => 'https://example.org/f.txt', 'credentials' => '', 'credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => [], 'preScript' => '', 'postScript' => '', 'catalogFeed' => '', 'catalogSource' => FALSE, 'catalogScript' => FALSE];
		$group = ['name' => 'A', 'action' => 'Deny_Inbound', 'updateFrequency' => 'Never', 'bindAddress' => '', 'bindAddressV6' => '',
			'customList' => '', 'suppressionCidr' => 0, 'whoisConvert' => FALSE, 'listClass' => 'deny', 'entries' => [$feed]];
		$settings['feeds/ipv4']['groups'] = [$group, ['name' => 'B'] + $group];

		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings]);

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, 'one file per header in the type\'s directory: ' . json_encode($reply));
		$this->assertSame('feeds/ipv4.groups[1].entries[0].header', $reply['error']['fieldErrors'][0]['field'] ?? NULL, json_encode($reply));
	}

	public function testTheReadLeavesOutAHeaderAnEarlierGroupOfTheTypeHas(): void
	{
		config_set_path(self::V4, [self::group('A', [self::row('F')]), self::group('B', [self::row('F'), self::row('G')])]);
		$this->configXmlOnDisk();

		$groups = $this->backend(['version' => 1, 'op' => 'read'])['settings']['feeds/ipv4']['groups'];

		$this->assertSame([['F'], ['G']], [array_column($groups[0]['entries'], 'header'), array_column($groups[1]['entries'], 'header')]);
	}

	public function testDeletingAHeaderDeletesItsDuplicateInAnotherGroup(): void
	{
		$stored = $this->writeV4([self::group('A', [self::row('F')]), self::group('B', [self::row('F'), self::row('G')])], static function (array $g): array {
			$g[0]['entries'] = [];
			return $g;
		});

		$this->assertSame([[], ['G']], [array_column($stored[0]['row'] ?? [], 'header'), array_column($stored[1]['row'], 'header')],
			'no feed F is left to become the projected F');
	}

	public function testDeletingAHeaderAlsoDeletesItsDuplicateInAGroupWhoseInterfaceDoesNotResolve(): void
	{
		$hidden = self::group('Hidden', [self::row('F'), self::row('G')]) + ['srcint' => 'missing'];
		$stored = $this->writeV4([self::group('A', [self::row('F')]), $hidden], static function (array $g): array {
			$thisNames = array_column($g, 'name');
			self::assertSame(['A'], $thisNames, 'the unresolved group does not project');
			$g[0]['entries'] = [];
			return $g;
		});

		$hidden['row'] = [$hidden['row'][1]];
		$this->assertSame($hidden, $stored[1], 'only the type-wide dropped header goes; its other rows and fields stay');
	}
}
