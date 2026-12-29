<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * An enabled IP group with no list and no Custom List goes through the member-list record (issue #5082).
 *
 * Its table is removed only when no loaded block rule uses it and pf could be read. Otherwise the table stays and the
 * alias keeps its last recorded member list. The check runs extracted from the real source.
 */
final class AliasEmptyGroupMemberTest extends TestCase
{
	private const ALIAS = 'pfB_Empty_v4';

	private static string $region = '';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		self::assertIsString($src);
		$start = strpos($src, "\t\t\t\t// Skip any Alias that are 'enabled' but Lists/customlists are not defined.\n");
		$end = strpos($src, "\t\t\t\tif (pfb_ip_dedup_family_member(", $start === FALSE ? 0 : $start);
		self::assertNotFalse($start, 'empty-group check not found');
		self::assertNotFalse($end, 'empty-group check end not found');
		// continue stays inside the loop it belongs to; the extract is that if, nothing else.
		self::$region = "foreach ([0] as \$pfb_skip) {\n" . substr($src, $start, $end - $start) . "\n}\n";
	}

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_empty_group_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir("{$this->tmp}/db", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/aliases", 0777, TRUE));
		foreach (['pfctl', 'dbdir', 'aliasdir', 'log', 'errlog'] as $k) {
			$this->savedPfb[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/error.log";
		$GLOBALS['pfb']['dbdir'] = "{$this->tmp}/db";
		$GLOBALS['pfb']['aliasdir'] = "{$this->tmp}/aliases";
		file_put_contents("{$this->tmp}/aliases/" . self::ALIAS . '.txt', "192.0.2.9\n");

		$log = "{$this->tmp}/pfctl.log";
		$rules = "{$this->tmp}/rules";
		$fail = "{$this->tmp}/pf-unreadable";
		$pfctl = "{$this->tmp}/pfctl.sh";
		file_put_contents($pfctl, "#!/bin/sh\n"
			. 'echo "$*" >> ' . escapeshellarg($log) . "\n"
			. 'if [ "$1" = -sr ]; then' . "\n"
			. '  if [ -f ' . escapeshellarg($fail) . " ]; then exit 1; fi\n"
			. '  if [ -f ' . escapeshellarg($rules) . ' ]; then cat ' . escapeshellarg($rules) . "; fi\n"
			. "  exit 0\nfi\nexit 0\n");
		$this->assertTrue(chmod($pfctl, 0755));
		$GLOBALS['pfb']['pfctl'] = $pfctl;
	}

	protected function tearDown(): void
	{
		foreach ($this->savedPfb as $k => $prev) {
			if ($prev === FALSE) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		foreach (glob("{$this->tmp}/{aliases,db}/{,.}*", GLOB_BRACE) ?: [] as $f) {
			if (is_file($f)) {
				unlink($f);
			}
		}
		foreach (['aliases', 'db'] as $d) {
			rmdir("{$this->tmp}/{$d}");
		}
		foreach (['pfctl.sh', 'pfctl.log', 'rules', 'pf-unreadable', 'pfblockerng.log', 'error.log'] as $f) {
			if (is_file("{$this->tmp}/{$f}")) {
				unlink("{$this->tmp}/{$f}");
			}
		}
		rmdir($this->tmp);
	}

	/**
	 * @param array<string, mixed> $list
	 * @return array{now: array<string, string>, held: list<string>, files: array<string, list<string>>, pfctl: string, mirror: string|false}
	 */
	private function runGroup(array $list): array
	{
		$run = static function (array $list): array {
			global $pfb;
			$alias = self::ALIAS;
			$pfb_alias_members_now = [];
			$pfb_alias_members_held = [];
			$pfb_alias_member_files_now = [];
			eval(self::$region);
			return [$pfb_alias_members_now, $pfb_alias_members_held, $pfb_alias_member_files_now];
		};
		[$now, $held, $files] = $run($list);

		return [
			'now'    => $now,
			'held'   => $held,
			'files'  => $files,
			'pfctl'  => (string) @file_get_contents("{$this->tmp}/pfctl.log"),
			'mirror' => @file_get_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt'),
		];
	}

	/** @return array<string, mixed> */
	private function emptyGroup(): array
	{
		return ['row' => [['url' => '']], 'custom' => ''];
	}

	public function testAGroupWithNoListsKeepsATableALoadedBlockRuleUses(): void
	{
		file_put_contents("{$this->tmp}/rules", 'block drop in on em0 inet from <' . self::ALIAS . ":1> to any\n");

		$out = $this->runGroup($this->emptyGroup());

		$this->assertSame([self::ALIAS], $out['held'], 'the empty list is not recorded while the table stays');
		$this->assertArrayNotHasKey(self::ALIAS, $out['now']);
		$this->assertStringNotContainsString('-T kill', $out['pfctl'], 'the table is not emptied');
		$this->assertSame("192.0.2.9\n", $out['mirror'], 'the alias file stays');
	}

	public function testAGroupWithNoListsKeepsTheTableWhenPfCannotBeRead(): void
	{
		file_put_contents("{$this->tmp}/pf-unreadable", '');

		$out = $this->runGroup($this->emptyGroup());

		$this->assertSame([self::ALIAS], $out['held'], 'pf could not be read, so the last member list stays');
		$this->assertArrayNotHasKey(self::ALIAS, $out['now']);
		$this->assertStringNotContainsString('-T kill', $out['pfctl']);
		$this->assertSame("192.0.2.9\n", $out['mirror']);
	}

	public function testAGroupWithNoListsRecordsAnEmptyMemberListWhenNothingBlocksWithIt(): void
	{
		$out = $this->runGroup($this->emptyGroup());

		$this->assertSame([self::ALIAS => ''], $out['now'], 'the member list is recorded empty');
		$this->assertSame([self::ALIAS => []], $out['files']);
		$this->assertSame([], $out['held']);
		$this->assertStringContainsString('-T kill', $out['pfctl'], 'the table is removed when no block rule uses it');
		$this->assertSame("192.0.2.9\n", $out['mirror']);
	}

	public function testAGroupThatHasAListIsNotClearedHere(): void
	{
		$out = $this->runGroup(['row' => [['url' => 'http://example.test/list']], 'custom' => '']);

		$this->assertSame([], $out['now']);
		$this->assertSame([], $out['held']);
		$this->assertStringNotContainsString('-T kill', $out['pfctl']);
		$this->assertSame("192.0.2.9\n", $out['mirror']);
	}
}
