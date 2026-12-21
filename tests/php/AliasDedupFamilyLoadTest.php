<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * With De-Duplication on, a Deny table that pf refuses must not let the other Deny tables of its family drop the
 * entries De-Duplication moved to it.
 *
 * De-Duplication keeps an address that several Deny lists of one family share only in the first of them, so the
 * family's tables are right only together. When the first list grows past the firewall's table entries limit, pf
 * refuses its load and its table keeps its old entries; the later lists must then keep theirs too, or the moved
 * addresses sit in no table. Once the refused list loads, the later tables drop them.
 *
 * Both table-load paths of sync_package_pfblockerng() run extracted from the real source: the per-alias load when no
 * firewall rule changed, and the pre-sync replace before a filter reload (which then loads every table from its
 * alias file, so the alias file must hold what the table holds). pf is a stateful double that counts every table's
 * entries against one limit, as pf's table-entries limit does.
 *
 * Scenario (IPv4 family, Deny lists in this order: FeedA, FeedB, Custom; limit 8 entries):
 *   Given FeedA held 203.0.113.94, FeedB 198.51.100.9 and Custom 198.51.100.11,
 *   When FeedA grows to 198.51.100.0/24 plus six hosts, so De-Duplication empties FeedB and Custom to the placeholder,
 *   Then pf refuses FeedA, and FeedB and Custom still block 198.51.100.9 and 198.51.100.11.
 */
final class AliasDedupFamilyLoadTest extends TestCase
{
	private const FEEDA  = 'pfB_FeedA_v4';
	private const FEEDB  = 'pfB_FeedB_v4';
	private const CUSTOM = 'pfB_Custom_v4';
	private const SIX    = 'pfB_Six_v6';
	private const NEWEST = 'pfB_Newest_v4';
	private const LIMIT  = 8;

	private const FEEDA_GROWN = ['198.51.100.0/24', '203.0.113.0', '203.0.113.10', '203.0.113.2', '203.0.113.4', '203.0.113.6', '203.0.113.8'];

	private static string $loadRegion = '';
	private static string $ruleChangeRegion = '';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedPfb = [];
	private mixed $savedConfig = NULL;
	private bool $hadConfig = FALSE;

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		self::assertIsString($src);

		$start = strpos($src, '$final_alias = array_unique($pfb_alias_lists);');
		$end = strpos($src, 'unset($pfb_delta_mode, $pfb_delta_batch', $start === FALSE ? 0 : $start);
		self::assertNotFalse($start, 'no-rule-change load region start not found');
		self::assertNotFalse($end, 'no-rule-change load region end not found');
		// The region ends inside the open "changes detected" branch; close it.
		self::$loadRegion = substr($src, $start, $end - $start) . "\n}\n";

		$start = strpos($src, "exec(\"{\$pfb['pfctl']} -s Tables | {\$pfb['grep']} '^pfB_'\", \$pfb_tables);");
		$end = strpos($src, "\$pfb['filter_configure'] = TRUE;", $start === FALSE ? 0 : $start);
		self::assertNotFalse($start, 'rule-change pre-sync region start not found');
		self::assertNotFalse($end, 'rule-change pre-sync region end not found');
		self::$ruleChangeRegion = substr($src, $start, $end - $start);
	}

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_dedup_family_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir("{$this->tmp}/tables", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/aliases", 0777, TRUE));
		foreach (['pfctl', 'grep', 'aliasdir', 'dbdir', 'runlog', 'runlog_active'] as $k) {
			$this->savedPfb[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		@mkdir($GLOBALS['pfb']['logdir'], 0777, TRUE);

		// pf: one file per table; an add or replace that would take every table's entries together past the limit
		// is refused whole, and a replace holds the entries it replaces until it ends.
		$pfctl = "{$this->tmp}/pfctl.sh";
		file_put_contents($pfctl, <<<SH
#!/bin/sh
T='{$this->tmp}/tables'
table=''; op=''; file=''
while [ "\$#" -gt 0 ]; do
    case "\$1" in
        -t) table="\$2"; shift 2 ;;
        -T) op="\$2"; shift 2 ;;
        -f) file="\$2"; shift 2 ;;
        -s) op="s\$2"; shift 2 ;;
        *)  shift ;;
    esac
done
case "\$op" in
    sTables) ls "\$T"; exit 0 ;;
    show) [ -f "\$T/\$table" ] || { echo 'pfctl: Table does not exist.' >&2; exit 1; }; sed 's/^/   /' "\$T/\$table"; exit 0 ;;
    kill) rm -f "\$T/\$table"; exit 0 ;;
esac
touch "\$T/\$table"
case "\$op" in
    add)     sort -u "\$T/\$table" "\$file" > "\$T/.new" ;;
    delete)  grep -vxF -f "\$file" "\$T/\$table" > "\$T/.new" ;;
    replace) sort -u "\$file" > "\$T/.new" ;;
    *)       echo "pfctl: unknown op \$op" >&2; exit 1 ;;
esac
if [ "\$op" != delete ]; then
    others=0
    for f in "\$T"/*; do
        [ "\$f" = "\$T/\$table" ] || others=\$((others + \$(wc -l < "\$f")))
    done
    peak=\$(sort -u "\$T/\$table" "\$T/.new" | wc -l)
    if [ \$((others + peak)) -gt {$this->limit()} ]; then
        rm -f "\$T/.new"
        echo 'pfctl: Cannot allocate memory.' >&2
        exit 1
    fi
fi
mv "\$T/.new" "\$T/\$table"
exit 0
SH
		);
		$this->assertTrue(chmod($pfctl, 0755));
		$GLOBALS['pfb']['pfctl'] = $pfctl;
		$GLOBALS['pfb']['grep'] = 'grep';
		$GLOBALS['pfb']['aliasdir'] = "{$this->tmp}/aliases";
		$GLOBALS['pfb']['dbdir'] = $this->tmp;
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
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
		foreach (['tables', 'aliases'] as $d) {
			foreach (glob("{$this->tmp}/{$d}/{,.}*", GLOB_BRACE) ?: [] as $f) {
				if (is_file($f)) {
					unlink($f);
				}
			}
			rmdir("{$this->tmp}/{$d}");
		}
		foreach (glob("{$this->tmp}/{,.}*", GLOB_BRACE) ?: [] as $f) {
			if (is_file($f)) {
				unlink($f);
			}
		}
		rmdir($this->tmp);
	}

	private function limit(): int
	{
		return self::LIMIT;
	}

	/** @param list<string> $entries */
	private function setTable(string $alias, array $entries): void
	{
		file_put_contents("{$this->tmp}/tables/{$alias}", $entries === [] ? '' : implode("\n", $entries) . "\n");
	}

	/** @return list<string> */
	private function table(string $alias): array
	{
		$path = "{$this->tmp}/tables/{$alias}";
		return is_file($path) ? file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [];
	}

	/** @param list<string> $entries the alias file the write loop left: the set this pass wants in the table */
	private function setMirror(string $alias, array $entries): void
	{
		file_put_contents("{$this->tmp}/aliases/{$alias}.txt", $entries === [] ? '' : implode("\n", $entries) . "\n");
	}

	/** @return list<string> */
	private function mirror(string $alias): array
	{
		return pfb_canonical_alias_set((string) @file_get_contents("{$this->tmp}/aliases/{$alias}.txt"));
	}

	private function blockedBy(string $address): string
	{
		foreach ([self::FEEDA, self::FEEDB, self::CUSTOM, self::NEWEST] as $alias) {
			foreach ($this->table($alias) as $entry) {
				if ($entry === $address || pfb_ip_in_cidr($address, $entry)) {
					return $alias;
				}
			}
		}
		return 'NO TABLE';
	}

	/**
	 * Run one pass's table load.
	 *
	 * @param list<string>                $changed   aliases whose content changed this pass, in configuration order
	 * @param array<string, list<string>> $prevSets  alias => the set its table held before this pass
	 * @param array<string, string>       $families  alias => family, for every Deny alias De-Duplication covers
	 */
	private function load(string $path, string $mode, array $changed, array $prevSets, array $families, ?array $active = NULL): void
	{
		$GLOBALS['config']['installedpackages']['pfblockerng']['config'][0]['pfb_alias_delta_mode'] = $mode;
		$all = [self::FEEDA, self::FEEDB, self::CUSTOM, self::SIX, self::NEWEST];

		if ($path === 'no rule change') {
			$run = static function (array $pfb_alias_lists, array $pfb_alias_prev_sets, array $pfb_dedup_families): void {
				global $pfb;
				$pfb_ip_unlock_forced = FALSE;
				eval(self::$loadRegion);
			};
		} else {
			$run = static function (array $pfb_alias_lists, array $pfb_alias_prev_sets, array $pfb_dedup_families) use ($all, $active): void {
				global $pfb;
				$pfb_active_aliases = $active ?? $all;
				$new_aliases_list = $all;
				eval(self::$ruleChangeRegion);
			};
		}
		$run($changed, $prevSets, $families);
	}

	/** FeedA grows past the limit; De-Duplication hands FeedB's and Custom's addresses to it. */
	private function growFeedA(): void
	{
		$this->setTable(self::FEEDA, ['203.0.113.94']);
		$this->setTable(self::FEEDB, ['198.51.100.9']);
		$this->setTable(self::CUSTOM, ['198.51.100.11']);
		$this->setMirror(self::FEEDA, self::FEEDA_GROWN);
		$this->setMirror(self::FEEDB, ['127.1.7.7']);
		$this->setMirror(self::CUSTOM, ['127.1.7.7']);
	}

	/** @return array<string, string> */
	private static function family(): array
	{
		return [self::FEEDA => '_v4', self::FEEDB => '_v4', self::CUSTOM => '_v4'];
	}

	/** @return array<string, array<string, list<string>>> */
	private static function prevSets(): array
	{
		return [self::FEEDA => ['203.0.113.94'], self::FEEDB => ['198.51.100.9'], self::CUSTOM => ['198.51.100.11']];
	}

	/** @return array<string, array{string, string}> */
	public static function pathProvider(): array
	{
		return [
			'no rule change, auto'    => ['no rule change', 'auto'],
			'no rule change, delta'   => ['no rule change', 'delta'],
			'no rule change, replace' => ['no rule change', 'replace'],
			'rule change'             => ['rule change', 'auto'],
		];
	}

	#[DataProvider('pathProvider')]
	public function testARefusedDenyTableLeavesTheMovedAddressesInTheLaterTables(string $path, string $mode): void
	{
		$this->growFeedA();
		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'), 'before the pass FeedB blocks its own address');
		$this->assertSame(self::CUSTOM, $this->blockedBy('198.51.100.11'), 'before the pass Custom blocks its own address');

		$this->load($path, $mode, [self::FEEDA, self::FEEDB, self::CUSTOM], self::prevSets(), self::family());

		$this->assertSame(['203.0.113.94'], $this->table(self::FEEDA), 'pf refuses the grown FeedA table, which keeps its old entry');
		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'), 'FeedB must keep the address it handed to the refused table');
		$this->assertSame(self::CUSTOM, $this->blockedBy('198.51.100.11'), 'Custom must keep the address it handed to the refused table');
		$this->assertContains('127.1.7.7', $this->table(self::FEEDB), 'FeedB still gains its new entries');
		$this->assertSame(['127.1.7.7', '198.51.100.9'], $this->mirror(self::FEEDB), 'the alias file holds what the table holds, for the filter reload and the next pass');
		$this->assertSame(['127.1.7.7', '198.51.100.11'], $this->mirror(self::CUSTOM), 'the alias file holds what the table holds, for the filter reload and the next pass');
	}

	public function testATableAnEarlierPassLeftShortHoldsBackTheOthersDeletions(): void
	{
		// The earlier pass's FeedA load was refused: its table is short of its alias file and its apply entry is open.
		$this->setTable(self::FEEDA, ['203.0.113.94']);
		$this->setMirror(self::FEEDA, self::FEEDA_GROWN);
		pfb_sync_status_open('ip', self::FEEDA, 'apply', 'earlier pass refused', $this->tmp);
		$this->setTable(self::FEEDB, ['198.51.100.9']);
		$this->setMirror(self::FEEDB, ['127.1.7.7']);
		$this->setTable(self::CUSTOM, ['198.51.100.11']);
		$this->setMirror(self::CUSTOM, ['198.51.100.11']);

		// Only FeedB changed this pass.
		$this->load('no rule change', 'auto', [self::FEEDB], [self::FEEDB => ['198.51.100.9']], self::family());

		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'), 'FeedB must not drop an address the short FeedA table does not hold');
		$this->assertSame(['127.1.7.7', '198.51.100.9'], $this->mirror(self::FEEDB));
	}

	public function testATableAnEarlierPassLeftShortGainsItsWholeSetBeforeTheOthersDropEntries(): void
	{
		// The earlier pass's FeedA load was refused: its table still holds its old entry, its alias file the grown set.
		$this->setTable(self::FEEDA, ['203.0.113.94']);
		pfb_sync_status_open('ip', self::FEEDA, 'apply', 'earlier pass refused', $this->tmp);
		$this->setTable(self::FEEDB, ['127.1.7.7', '198.51.100.9']);
		$this->setTable(self::CUSTOM, ['127.1.7.7', '198.51.100.11']);

		// This pass FeedA shrinks to part of the grown set, so a delta from its alias file adds nothing.
		$this->setMirror(self::FEEDA, ['198.51.100.0/24', '203.0.113.0']);
		$this->setMirror(self::FEEDB, ['127.1.7.7']);
		$this->setMirror(self::CUSTOM, ['127.1.7.7']);
		$prev = [
			self::FEEDA => self::FEEDA_GROWN,
			self::FEEDB    => ['127.1.7.7', '198.51.100.9'],
			self::CUSTOM       => ['127.1.7.7', '198.51.100.11'],
		];
		$this->load('no rule change', 'delta', [self::FEEDA, self::FEEDB, self::CUSTOM], $prev, self::family());

		$this->assertContains('198.51.100.0/24', $this->table(self::FEEDA), 'the short FeedA table gains its whole set');
		$this->assertSame(self::FEEDA, $this->blockedBy('198.51.100.9'));
		$this->assertSame(self::FEEDA, $this->blockedBy('198.51.100.11'));
	}

	public function testOnceTheRefusedTableLoadsTheLaterTablesDropTheMovedAddresses(): void
	{
		$this->growFeedA();
		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB, self::CUSTOM], self::prevSets(), self::family());
		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'), 'while FeedA is refused, FeedB keeps the address');
		$this->assertSame(self::CUSTOM, $this->blockedBy('198.51.100.11'), 'while FeedA is refused, Custom keeps the address');

		// Next pass: FeedA shrinks under the limit; the write loop compares each alias file with its new set.
		$prev = [
			self::FEEDA => $this->mirror(self::FEEDA),
			self::FEEDB    => $this->mirror(self::FEEDB),
			self::CUSTOM       => $this->mirror(self::CUSTOM),
		];
		$this->setMirror(self::FEEDA, ['198.51.100.0/24']);
		$this->setMirror(self::FEEDB, ['127.1.7.7']);
		$this->setMirror(self::CUSTOM, ['127.1.7.7']);
		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB, self::CUSTOM], $prev, self::family());

		$this->assertSame(['198.51.100.0/24'], $this->table(self::FEEDA), 'the shrunk FeedA table loads');
		$this->assertSame(['127.1.7.7'], $this->table(self::FEEDB), 'FeedB drops the address FeedA now holds');
		$this->assertSame(['127.1.7.7'], $this->table(self::CUSTOM), 'Custom drops the address FeedA now holds');
		$this->assertSame(self::FEEDA, $this->blockedBy('198.51.100.9'));
		$this->assertSame(self::FEEDA, $this->blockedBy('198.51.100.11'));
	}

	public function testANewDenyTableIsLoadedBeforeTheOthersDropTheAddressesItTakesOver(): void
	{
		// A Deny list added ahead of FeedB now owns FeedB's address; its table does not exist until it is loaded.
		$this->setTable(self::FEEDA, ['203.0.113.94']);
		$this->setMirror(self::FEEDA, ['203.0.113.94']);
		$this->setTable(self::FEEDB, ['198.51.100.9']);
		$this->setMirror(self::FEEDB, ['127.1.7.7']);
		$this->setTable(self::CUSTOM, ['198.51.100.11']);
		$this->setMirror(self::CUSTOM, ['198.51.100.11']);
		$this->setMirror(self::NEWEST, ['198.51.100.9']);
		$families = self::family() + [self::NEWEST => '_v4'];

		$this->load('rule change', 'auto', [self::NEWEST, self::FEEDB], [self::FEEDB => ['198.51.100.9']], $families);

		$this->assertSame(['198.51.100.9'], $this->table(self::NEWEST), 'the new table is created with its set');
		$this->assertSame(['127.1.7.7'], $this->table(self::FEEDB), 'the family is complete, so FeedB drops the address');
		$this->assertSame(self::NEWEST, $this->blockedBy('198.51.100.9'));
	}

	public function testARetryOfAHeldTableDoesNotDropTheMovedAddresses(): void
	{
		// The pool is so full that FeedB's and Custom's adds are refused as well as FeedA's.
		$this->growFeedA();
		$this->setTable(self::SIX, ['2001:db8::1', '2001:db8::2', '2001:db8::3', '2001:db8::4', '2001:db8::5']);
		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB, self::CUSTOM], self::prevSets(), self::family());
		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'));
		foreach ([self::FEEDA, self::FEEDB, self::CUSTOM] as $alias) {
			$this->assertSame(pfb_canonical_alias_set(implode("\n", $this->table($alias))), $this->mirror($alias), "{$alias}: a held table's alias file holds what the table holds");
		}

		// Room frees up, and the tick retries each table with an open apply entry from its alias file; FeedA's grown set
		// still does not fit.
		$this->setTable(self::SIX, ['2001:db8::1']);
		foreach ([self::FEEDB, self::CUSTOM, self::FEEDA] as $alias) {
			pfb_ip_apply_retry($alias);
		}

		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'), 'a retry must not drop an address FeedA does not hold');
		$this->assertSame(self::CUSTOM, $this->blockedBy('198.51.100.11'), 'a retry must not drop an address FeedA does not hold');
	}

	public function testANewDenyTableWhoseRuleIsCreatedThisPassIsLoadedBeforeTheOthersDropEntries(): void
	{
		// The new list's firewall rule is built in this same pass, so no rule in the configuration names it yet.
		$this->setTable(self::FEEDA, ['203.0.113.94']);
		$this->setMirror(self::FEEDA, ['203.0.113.94']);
		$this->setTable(self::FEEDB, ['198.51.100.9']);
		$this->setMirror(self::FEEDB, ['127.1.7.7']);
		$this->setTable(self::CUSTOM, ['198.51.100.11']);
		$this->setMirror(self::CUSTOM, ['198.51.100.11']);
		$this->setMirror(self::NEWEST, ['198.51.100.9']);
		$families = self::family() + [self::NEWEST => '_v4'];

		$this->load('rule change', 'auto', [self::NEWEST, self::FEEDB], [self::FEEDB => ['198.51.100.9']], $families,
		    [self::FEEDA, self::FEEDB, self::CUSTOM, self::SIX]);

		$this->assertNotSame('NO TABLE', $this->blockedBy('198.51.100.9'), 'the address FeedB hands over must stay in a table');
	}

	public function testWithDeDuplicationOffEachTableLoadsAlone(): void
	{
		// No De-Duplication: FeedB's own list dropped its address, and no other list took it over.
		$this->growFeedA();

		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB, self::CUSTOM], self::prevSets(), []);

		$this->assertSame(['203.0.113.94'], $this->table(self::FEEDA));
		$this->assertSame(['127.1.7.7'], $this->table(self::FEEDB), 'a list outside any family loads as it stands');
		$this->assertSame(['127.1.7.7'], $this->mirror(self::FEEDB));
	}

	public function testAnotherFamilyLoadsWhileOneIsHeld(): void
	{
		$this->growFeedA();
		$this->setTable(self::SIX, ['2001:db8::1']);
		$this->setMirror(self::SIX, ['2001:db8::2']);
		$families = self::family() + [self::SIX => '_v6'];

		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB, self::CUSTOM, self::SIX], self::prevSets() + [self::SIX => ['2001:db8::1']], $families);

		$this->assertSame(['2001:db8::2'], $this->table(self::SIX), 'the IPv6 family is complete and loads in full');
		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'));
	}
}
