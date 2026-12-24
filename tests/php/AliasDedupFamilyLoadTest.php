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
    show) echo "\$table" >> '{$this->tmp}/shows'
          if [ -f '{$this->tmp}/failshow.'"\$table" ]; then rm -f '{$this->tmp}/failshow.'"\$table"; echo 'pfctl: Device busy.' >&2; exit 1; fi
          [ -f "\$T/\$table" ] || { echo 'pfctl: Table does not exist.' >&2; exit 1; }; sed 's/^/   /' "\$T/\$table"; exit 0 ;;
    kill) rm -f "\$T/\$table"; exit 0 ;;
esac
touch "\$T/\$table"
case "\$op" in
    add)     sort -u "\$T/\$table" "\$file" > "\$T/.new" ;;
    delete)  grep -vxF -f "\$file" "\$T/\$table" > "\$T/.new" ;;
    replace) sort -u "\$file" > "\$T/.new" ;;
    *)       echo "pfctl: unknown op \$op" >&2; exit 1 ;;
esac
if [ "\$op" != delete ] && [ -f '{$this->tmp}/refuse.'"\$table" ]; then
    rm -f "\$T/.new"; echo 'pfctl: Cannot allocate memory.' >&2; exit 1
fi
if [ "\$op" != delete ]; then
    others=0
    for f in "\$T"/*; do
        [ "\$f" = "\$T/\$table" ] || others=\$((others + \$(wc -l < "\$f")))
    done
    peak=\$(sort -u "\$T/\$table" "\$T/.new" | wc -l)
    limit=\$(cat '{$this->tmp}/limit' 2>/dev/null || echo {$this->limit()})
    if [ \$((others + peak)) -gt \$limit ]; then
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
		chmod("{$this->tmp}/aliases", 0777);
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

	/** pf's table entries limit for the rest of the test (every table's entries together). */
	private function setLimit(int $limit): void
	{
		file_put_contents("{$this->tmp}/limit", "{$limit}\n");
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
	 * @param list<string>                $changed   aliases to load this pass, in the order the pass lists them
	 * @param array<string, list<string>> $prevSets  alias => the set its alias file held before this pass
	 * @param array<string, string>       $families  alias => family of every Deny alias De-Duplication covers, in
	 *                                               configuration (De-Duplication ownership) order
	 */
	private function load(string $path, string $mode, array $changed, array $prevSets, array $families, ?array $active = NULL,
	    bool $unlock = FALSE): void
	{
		$GLOBALS['config']['installedpackages']['pfblockerng']['config'][0]['pfb_alias_delta_mode'] = $mode;
		$all = [self::FEEDA, self::FEEDB, self::CUSTOM, self::SIX, self::NEWEST];

		if ($path === 'no rule change') {
			$run = static function (array $pfb_alias_lists, array $pfb_alias_prev_sets, array $pfb_dedup_families) use ($unlock): void {
				global $pfb;
				$pfb_ip_unlock_forced = $unlock;
				$pfb_alias_last_sets = array();		// set before the region, as sync_package_pfblockerng() does
				eval(self::$loadRegion);
			};
		} else {
			$run = static function (array $pfb_alias_lists, array $pfb_alias_prev_sets, array $pfb_dedup_families) use ($all, $active): void {
				global $pfb;
				$pfb_active_aliases = $active ?? $all;
				$new_aliases_list = $all;
				$pfb_alias_last_sets = array();		// set before the region, as sync_package_pfblockerng() does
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

	/** @return list<string> the tables the pass read from pf, in the order it read them */
	private function tablesRead(): array
	{
		$path = "{$this->tmp}/shows";
		return is_file($path) ? file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [];
	}

	/** @return list<string> */
	private function openApply(): array
	{
		$open = [];
		foreach (pfb_sync_status_list_open($this->tmp, 'ip') as $entry) {
			if ($entry['stage'] === 'apply') {
				$open[] = $entry['item'];
			}
		}
		sort($open);
		return $open;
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
		$this->assertSame(['127.1.7.7', '198.51.100.9'], $this->table(self::FEEDB), 'FeedB gains its new entry and keeps only the moved one');
		$this->assertSame(['127.1.7.7', '198.51.100.9'], $this->mirror(self::FEEDB), 'the alias file holds what FeedB loaded, for the filter reload and the retry');
		$this->assertSame(['127.1.7.7', '198.51.100.11'], $this->mirror(self::CUSTOM), 'the alias file holds what Custom loaded, for the filter reload and the retry');
		$this->assertSame(self::FEEDA_GROWN, $this->mirror(self::FEEDA), 'the refused table keeps the set it wants in its alias file');
	}

	#[DataProvider('pathProvider')]
	public function testARebalanceAtTheLimitLoadsInOnePass(string $path, string $mode): void
	{
		// FeedA drops three entries and FeedB gains three: the family stays at the limit.
		$this->setTable(self::FEEDA, ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4']);
		$this->setTable(self::FEEDB, ['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4']);
		$this->setMirror(self::FEEDA, ['10.0.0.1']);
		$newB = ['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4', '10.1.0.5', '10.1.0.6', '10.1.0.7'];
		$this->setMirror(self::FEEDB, $newB);
		$prev = [self::FEEDA => ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4'], self::FEEDB => ['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4']];

		$this->load($path, $mode, [self::FEEDA, self::FEEDB], $prev, [self::FEEDA => '_v4', self::FEEDB => '_v4']);

		$this->assertSame(['10.0.0.1'], $this->table(self::FEEDA));
		$this->assertSame($newB, $this->table(self::FEEDB), 'FeedA frees its entries before FeedB takes its new ones');
		$this->assertSame([], $this->openApply());
	}

	public function testARebalanceWhoseGrowingTableComesFirstLoadsInOnePass(): void
	{
		// Configuration order FeedB, FeedA: FeedB gains three entries before FeedA drops three.
		$this->setTable(self::FEEDA, ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4']);
		$this->setTable(self::FEEDB, ['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4']);
		$this->setMirror(self::FEEDA, ['10.0.0.1']);
		$newB = ['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4', '10.1.0.5', '10.1.0.6', '10.1.0.7'];
		$this->setMirror(self::FEEDB, $newB);
		$prev = [self::FEEDA => ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4'], self::FEEDB => ['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4']];

		$this->load('no rule change', 'auto', [self::FEEDB, self::FEEDA], $prev, [self::FEEDB => '_v4', self::FEEDA => '_v4']);

		$this->assertSame(['10.0.0.1'], $this->table(self::FEEDA));
		$this->assertSame($newB, $this->table(self::FEEDB), 'FeedB is loaded again once FeedA has freed the room, in the same pass');
		$this->assertSame([], $this->openApply());
	}

	#[DataProvider('pathProvider')]
	public function testARefusedTableThatFitsOnceTheOthersDropTheirMovedEntriesLoadsInOnePass(string $path, string $mode): void
	{
		// FeedA gains 10.1.0.9, which FeedB held, and 10.2.0.1. With FeedB at its new set the family fits the limit, but
		// not while FeedB still holds 10.1.0.9.
		$this->setLimit(4);
		$this->setTable(self::FEEDA, ['10.0.0.1']);
		$this->setTable(self::FEEDB, ['10.1.0.8', '10.1.0.9']);
		$this->setMirror(self::FEEDA, ['10.0.0.1', '10.1.0.9', '10.2.0.1']);
		$this->setMirror(self::FEEDB, ['10.1.0.8']);
		$prev = [self::FEEDA => ['10.0.0.1'], self::FEEDB => ['10.1.0.8', '10.1.0.9']];

		$this->load($path, $mode, [self::FEEDA, self::FEEDB], $prev, [self::FEEDA => '_v4', self::FEEDB => '_v4']);

		$this->assertSame(['10.0.0.1', '10.1.0.9', '10.2.0.1'], $this->table(self::FEEDA), 'FeedA loads once FeedB drops 10.1.0.9');
		$this->assertSame(['10.1.0.8'], $this->table(self::FEEDB));
		$this->assertSame(['10.1.0.8'], $this->mirror(self::FEEDB));
		$this->assertSame([], $this->openApply());
	}

	/** FeedA drops three entries that FeedB now holds, and FeedB grows past the limit. */
	private function shrinkFeedAIntoARefusedFeedB(): void
	{
		$this->setTable(self::FEEDA, ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4']);
		$this->setTable(self::FEEDB, ['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4']);
		$this->setMirror(self::FEEDA, ['10.0.0.4']);
		$this->setMirror(self::FEEDB, ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4', '10.1.0.5']);
	}

	/** @return array<string, array{string, string}> */
	public static function earlierTablePathProvider(): array
	{
		return [
			'no rule change, auto'  => ['no rule change', 'auto'],
			'no rule change, delta' => ['no rule change', 'delta'],
			'rule change'           => ['rule change', 'auto'],
		];
	}

	#[DataProvider('earlierTablePathProvider')]
	public function testAnEarlierTableKeepsTheEntriesItHandsToARefusedLaterTable(string $path, string $mode): void
	{
		$this->shrinkFeedAIntoARefusedFeedB();
		$prev = [self::FEEDA => ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4'], self::FEEDB => ['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4']];

		$this->load($path, $mode, [self::FEEDA, self::FEEDB], $prev, [self::FEEDA => '_v4', self::FEEDB => '_v4']);

		$this->assertSame(['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4'], $this->table(self::FEEDB), 'pf refuses the grown FeedB table');
		foreach (['10.0.0.1', '10.0.0.2', '10.0.0.3'] as $address) {
			$this->assertSame(self::FEEDA, $this->blockedBy($address), "FeedA must keep {$address}, which the refused FeedB does not hold");
		}
		$this->assertSame(['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4'], $this->mirror(self::FEEDA), 'the alias file holds what FeedA holds');
		$this->assertSame([self::FEEDB], $this->openApply());
	}

	public function testAnEarlierTableKeepsTheEntriesItHandsToALaterTableAnEarlierPassLeftShort(): void
	{
		// An earlier pass's FeedB load was refused: its alias file holds the grown set, its apply entry is open.
		$this->shrinkFeedAIntoARefusedFeedB();
		pfb_sync_status_open('ip', self::FEEDB, 'apply', 'earlier pass refused', $this->tmp);

		// Only FeedA changed this pass.
		$this->load('no rule change', 'auto', [self::FEEDA], [self::FEEDA => ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4']],
		    [self::FEEDA => '_v4', self::FEEDB => '_v4']);

		$this->assertSame(self::FEEDA, $this->blockedBy('10.0.0.1'), 'FeedA must keep the address the short FeedB does not hold');
		$this->assertSame([self::FEEDB], $this->openApply());
	}

	public function testATableWhoseKeptEntriesCannotBeWrittenStillHoldsThem(): void
	{
		$this->growFeedA();
		$failedWrites = 0;
		// The alias files can be read, but no alias file can be written again.
		$write = static function (string $staged, string $data) use (&$failedWrites): int|false {
			$failedWrites++;
			return FALSE;
		};

		// The pass loads each table from its alias file in the order the walk hands them out.
		$pfb = $GLOBALS['pfb'];
		foreach (pfb_ip_dedup_family_walk($pfb['pfctl'], $pfb['aliasdir'], $pfb['dbdir'], [self::FEEDA, self::FEEDB, self::CUSTOM],
		    self::family(), self::prevSets(), $write) as $alias) {
			pfb_pfctl_table_op($alias, 'replace', '-f ' . escapeshellarg("{$pfb['aliasdir']}/{$alias}.txt"), $pfb['pfctl']);
		}

		$this->assertSame(2, $failedWrites, 'FeedB and Custom each try to write the entries they keep');
		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'), 'FeedB gets the address back though its alias file cannot hold it');
		$this->assertSame(self::CUSTOM, $this->blockedBy('198.51.100.11'));
		$this->assertSame(['127.1.7.7'], $this->mirror(self::FEEDB));
		$this->assertSame([self::FEEDA], $this->openApply(), 'no apply entry that a retry from the alias file would close by dropping the address');

		// The tick retries the refused table: still refused, and the others keep the addresses.
		pfb_ip_apply_retry(self::FEEDA);
		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'));
		$this->assertSame(self::CUSTOM, $this->blockedBy('198.51.100.11'));
	}

	public function testTheRuleChangePathLoadsTheFamilyInConfigurationOrderNotTableOrder(): void
	{
		// pf lists FeedA before FeedB; configuration order is FeedB, FeedA, and FeedB frees the room FeedA needs.
		$this->setTable(self::FEEDB, ['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4']);
		$this->setTable(self::FEEDA, ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4']);
		$this->setMirror(self::FEEDB, ['10.1.0.1']);
		$newA = ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4', '10.0.0.5', '10.0.0.6', '10.0.0.7'];
		$this->setMirror(self::FEEDA, $newA);
		$prev = [self::FEEDB => ['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4'], self::FEEDA => ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4']];

		$this->load('rule change', 'auto', [self::FEEDA, self::FEEDB], $prev, [self::FEEDB => '_v4', self::FEEDA => '_v4']);

		$this->assertSame(['10.1.0.1'], $this->table(self::FEEDB));
		$this->assertSame($newA, $this->table(self::FEEDA));
		$this->assertSame([], $this->openApply());
	}

	public function testWhileTheRefusedTableStaysRefusedALaterTableDoesNotGrow(): void
	{
		$this->growFeedA();
		$prev = self::prevSets();
		for ($pass = 1; $pass <= 4; $pass++) {
			// FeedB's feed rotates each pass; the write loop publishes each alias's new set.
			$this->setMirror(self::FEEDA, self::FEEDA_GROWN);
			$this->setMirror(self::FEEDB, ["127.1.7.{$pass}"]);
			$this->setMirror(self::CUSTOM, ['127.1.7.7']);
			$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB, self::CUSTOM], $prev, self::family());

			$this->assertSame(['203.0.113.94'], $this->table(self::FEEDA), "pass {$pass}: FeedA stays refused");
			$this->assertSame(["127.1.7.{$pass}", '198.51.100.9'], $this->table(self::FEEDB), "pass {$pass}: FeedB holds its current entry and the moved one only");
			$prev = [self::FEEDA => $this->mirror(self::FEEDA), self::FEEDB => $this->mirror(self::FEEDB), self::CUSTOM => $this->mirror(self::CUSTOM)];
		}
	}

	/** @return array<string, array{string, bool}> */
	public static function refusedPathProvider(): array
	{
		return [
			'no rule change'           => ['no rule change', FALSE],
			'no rule change, unlocked' => ['no rule change', TRUE],
			'rule change'              => ['rule change', FALSE],
		];
	}

	#[DataProvider('refusedPathProvider')]
	public function testTheRefusedTableStaysReportedUntilItLoads(string $path, bool $unlock): void
	{
		$this->growFeedA();
		$this->load($path, 'auto', [self::FEEDA, self::FEEDB, self::CUSTOM], $unlock ? [] : self::prevSets(), self::family(), NULL, $unlock);
		$this->assertSame(self::FEEDA_GROWN, $this->mirror(self::FEEDA), 'the refused table keeps the set it wants in its alias file');
		$this->assertContains(self::FEEDA, $this->openApply());

		// The tick retries the refused table from its alias file: the grown set still does not fit.
		pfb_ip_apply_retry(self::FEEDA);
		$this->assertSame(['203.0.113.94'], $this->table(self::FEEDA));
		$this->assertContains(self::FEEDA, $this->openApply(), 'the entry stays open while the table is short of its alias file');

		// Room frees up: the retry loads the whole set and closes the entry.
		$this->setTable(self::FEEDB, []);
		$this->setTable(self::CUSTOM, []);
		pfb_ip_apply_retry(self::FEEDA);
		$this->assertSame(self::FEEDA_GROWN, $this->table(self::FEEDA));
		$this->assertNotContains(self::FEEDA, $this->openApply());
	}

	public function testAnUnlockPassLoadsTheFamilyInConfigurationOrderAndKeepsTheMovedAddresses(): void
	{
		// An unlock pass lists the changed later list ahead of the rest and knows no previous set.
		$this->growFeedA();
		$this->load('no rule change', 'auto', [self::FEEDB, self::CUSTOM, self::FEEDA], [], self::family(), NULL, TRUE);

		$this->assertSame(['203.0.113.94'], $this->table(self::FEEDA));
		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'), 'FeedB reads what its table holds when no previous set is known');
		$this->assertSame(self::CUSTOM, $this->blockedBy('198.51.100.11'));
	}

	public function testAPassWhoseTablesAllLoadHoldsNoTableInMemory(): void
	{
		// An unlock pass reloads every list, and those whose lists did not change know no previous set. Every table
		// fits, so no table of the family is short: what the tables held is never needed in memory.
		$this->setLimit(1000000);
		$per = 50000;
		foreach ([self::FEEDA => 10, self::FEEDB => 11, self::CUSTOM => 12] as $alias => $octet) {
			$entries = [];
			for ($i = 0; $i < $per; $i++) {
				$entries[] = "{$octet}." . intdiv($i, 65536) . '.' . (intdiv($i, 256) % 256) . '.' . ($i % 256);
			}
			$this->setTable($alias, $entries);
			$this->setMirror($alias, $entries);
		}
		unset($entries);
		gc_collect_cycles();
		$pfb = $GLOBALS['pfb'];
		$before = memory_get_usage();
		memory_reset_peak_usage();

		foreach (pfb_ip_dedup_family_walk($pfb['pfctl'], $pfb['aliasdir'], $pfb['dbdir'], [self::FEEDA, self::FEEDB, self::CUSTOM],
		    self::family(), []) as $alias) {
			pfb_pfctl_table_op($alias, 'replace', '-f ' . escapeshellarg("{$pfb['aliasdir']}/{$alias}.txt"), $pfb['pfctl']);
		}
		$peak = memory_get_peak_usage() - $before;

		// One table of 50000 entries read into PHP takes several MB; the three together far more.
		$this->assertLessThan(2 * 1024 * 1024, $peak, "the walk held {$peak} bytes for 150000 table entries it never needed");
		$this->assertSame([], $this->openApply());
		$this->assertCount($per, $this->table(self::CUSTOM));
	}

	public function testAListWhoseMembersChangedAfterASaveKeepsWhatItsTableStillHolds(): void
	{
		// A Save wrote FeedA's new alias file for a member-list change and loaded no table, so FeedA's table still
		// holds 10.0.0.1-10.0.0.3, which FeedB now lists. The next pass rebuilds FeedA with no previous set, and pf
		// refuses the grown FeedB.
		$this->shrinkFeedAIntoARefusedFeedB();
		$prev = [self::FEEDA => [], self::FEEDB => ['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4']];

		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB], $prev, [self::FEEDA => '_v4', self::FEEDB => '_v4']);

		$this->assertSame(['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4'], $this->table(self::FEEDB), 'pf refuses the grown FeedB table');
		foreach (['10.0.0.1', '10.0.0.2', '10.0.0.3'] as $address) {
			$this->assertSame(self::FEEDA, $this->blockedBy($address), "FeedA must keep {$address}, which its table held and the refused FeedB does not");
		}
		$this->assertSame([self::FEEDB], $this->openApply());
	}

	public function testAnEntryAddedToItsTableAloneStaysThroughAnUnlockPass(): void
	{
		// An earlier pass could not write FeedB's alias file, so FeedB holds 198.51.100.9, which the short FeedA lacks,
		// in its table alone. An unlock pass then reloads every list with no previous set.
		$this->setTable(self::FEEDA, ['203.0.113.94']);
		$this->setMirror(self::FEEDA, self::FEEDA_GROWN);
		pfb_sync_status_open('ip', self::FEEDA, 'apply', 'earlier pass refused', $this->tmp);
		$this->setTable(self::FEEDB, ['127.1.7.7', '198.51.100.9']);
		$this->setMirror(self::FEEDB, ['127.1.7.7']);
		$this->setTable(self::CUSTOM, ['127.1.7.7', '198.51.100.11']);
		$this->setMirror(self::CUSTOM, ['127.1.7.7']);

		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB, self::CUSTOM], [], self::family(), NULL, TRUE);

		$this->assertSame(['203.0.113.94'], $this->table(self::FEEDA), 'FeedA is still refused');
		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'), 'FeedB keeps the entry its table held, though its alias file lacks it');
		$this->assertSame(self::CUSTOM, $this->blockedBy('198.51.100.11'));
	}

	public function testATableIsSavedWholeOrNotAtAll(): void
	{
		$entries = [];
		for ($i = 0; $i < 2000; $i++) {
			$entries[] = '10.1.' . intdiv($i, 256) . '.' . ($i % 256);
		}
		$this->setTable(self::FEEDB, $entries);
		$file = "{$this->tmp}/saved";

		$this->assertTrue(pfb_ip_table_save($GLOBALS['pfb']['pfctl'], self::FEEDB, $file), 'a table saved to a file that takes every line');
		$this->assertSame($entries, pfb_ip_saved_entries($file), 'the file holds every entry the table holds');

		// A file that takes no line (a full disk): the save is not whole.
		$this->assertFalse(pfb_ip_table_save($GLOBALS['pfb']['pfctl'], self::FEEDB, '/dev/full'), 'a save that is not written whole fails');
		$this->assertFalse(pfb_ip_table_save($GLOBALS['pfb']['pfctl'], 'pfB_Absent_v4', $file), 'a table pf cannot show is not saved');
	}

	public function testATableThatCannotBeSavedIsReadIntoMemoryInstead(): void
	{
		// FeedA's member list changed (no previous set) and dropped three entries that FeedB now holds; pf refuses the
		// grown FeedB. The first show of FeedA fails, so the walk cannot save it to a file.
		$this->shrinkFeedAIntoARefusedFeedB();
		file_put_contents("{$this->tmp}/failshow." . self::FEEDA, '');
		$prev = [self::FEEDA => [], self::FEEDB => ['10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4']];

		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB], $prev, [self::FEEDA => '_v4', self::FEEDB => '_v4']);

		$this->assertFileDoesNotExist("{$this->tmp}/failshow." . self::FEEDA, 'given: the first show of FeedA failed');
		foreach (['10.0.0.1', '10.0.0.2', '10.0.0.3'] as $address) {
			$this->assertSame(self::FEEDA, $this->blockedBy($address), "FeedA must keep {$address}, which its table held and the refused FeedB does not");
		}
	}

	public function testATableAnEarlierPassLeftShortIsStillReadBeforeItsFamilyLoads(): void
	{
		// The earlier pass's FeedA load was refused; only FeedB changed this pass.
		$this->setTable(self::FEEDA, ['203.0.113.94']);
		$this->setMirror(self::FEEDA, self::FEEDA_GROWN);
		pfb_sync_status_open('ip', self::FEEDA, 'apply', 'earlier pass refused', $this->tmp);
		$this->setTable(self::FEEDB, ['198.51.100.9']);
		$this->setMirror(self::FEEDB, ['127.1.7.7']);

		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB], [self::FEEDB => ['198.51.100.9']], self::family());

		$this->assertContains(self::FEEDA, $this->tablesRead(), 'the short table is read: it holds less than its alias file');
		$this->assertSame(['127.1.7.7', '198.51.100.9'], $this->table(self::FEEDB), 'FeedB keeps the address the short FeedA does not hold');
	}

	public function testATableAnEarlierPassLeftShortKeepsTheOthersFromDroppingItsAddresses(): void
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

		$this->assertSame(['127.1.7.7', '198.51.100.9'], $this->table(self::FEEDB), 'FeedB must not drop an address the short FeedA table does not hold');
		$this->assertSame(['127.1.7.7', '198.51.100.9'], $this->mirror(self::FEEDB));
	}

	public function testATableAnEarlierPassLeftShortIsReplacedWholeWhenItShrinks(): void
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
			self::FEEDA  => self::FEEDA_GROWN,
			self::FEEDB  => ['127.1.7.7', '198.51.100.9'],
			self::CUSTOM => ['127.1.7.7', '198.51.100.11'],
		];
		$this->load('no rule change', 'delta', [self::FEEDA, self::FEEDB, self::CUSTOM], $prev, self::family());

		$this->assertSame(['198.51.100.0/24', '203.0.113.0'], $this->table(self::FEEDA), 'the short FeedA table is replaced with its whole set');
		$this->assertSame(['127.1.7.7'], $this->table(self::FEEDB), 'FeedA now holds the moved address, so FeedB drops it');
		$this->assertSame(self::FEEDA, $this->blockedBy('198.51.100.11'));
		$this->assertSame([], $this->openApply());
	}

	public function testOnceTheRefusedTableLoadsTheLaterTablesDropTheMovedAddresses(): void
	{
		$this->growFeedA();
		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB, self::CUSTOM], self::prevSets(), self::family());
		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'), 'while FeedA is refused, FeedB keeps the address');
		$this->assertSame(self::CUSTOM, $this->blockedBy('198.51.100.11'), 'while FeedA is refused, Custom keeps the address');

		// Next pass: FeedA shrinks under the limit; the write loop compares each alias file with its new set.
		$prev = [
			self::FEEDA  => $this->mirror(self::FEEDA),
			self::FEEDB  => $this->mirror(self::FEEDB),
			self::CUSTOM => $this->mirror(self::CUSTOM),
		];
		$this->setMirror(self::FEEDA, ['198.51.100.0/24']);
		$this->setMirror(self::FEEDB, ['127.1.7.7']);
		$this->setMirror(self::CUSTOM, ['127.1.7.7']);
		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB, self::CUSTOM], $prev, self::family());

		$this->assertSame(['198.51.100.0/24'], $this->table(self::FEEDA), 'the shrunk FeedA table loads');
		$this->assertSame(['127.1.7.7'], $this->table(self::FEEDB), 'FeedB drops the address FeedA now holds');
		$this->assertSame(['127.1.7.7'], $this->table(self::CUSTOM), 'Custom drops the address FeedA now holds');
		$this->assertSame([], $this->openApply());
	}

	public function testARetryOfALaterTableThatAlsoFailedKeepsTheMovedAddresses(): void
	{
		// The pool is so full that FeedB's and Custom's loads are refused as well as FeedA's.
		$this->growFeedA();
		$this->setTable(self::SIX, ['2001:db8::1', '2001:db8::2', '2001:db8::3', '2001:db8::4', '2001:db8::5']);
		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB, self::CUSTOM], self::prevSets(), self::family());
		$this->assertSame([self::CUSTOM, self::FEEDA, self::FEEDB], $this->openApply());
		$this->assertSame(['127.1.7.7', '198.51.100.9'], $this->mirror(self::FEEDB), 'the failed FeedB keeps the moved address in its alias file');

		// Room frees up, and the tick retries each table with an open apply entry from its alias file; FeedA's grown set
		// still does not fit.
		$this->setTable(self::SIX, ['2001:db8::1']);
		foreach ([self::FEEDB, self::CUSTOM, self::FEEDA] as $alias) {
			pfb_ip_apply_retry($alias);
		}

		$this->assertSame(['127.1.7.7', '198.51.100.9'], $this->table(self::FEEDB), 'a retry must not drop an address FeedA does not hold');
		$this->assertSame(['127.1.7.7', '198.51.100.11'], $this->table(self::CUSTOM), 'a retry must not drop an address FeedA does not hold');
		$this->assertSame([self::FEEDA], $this->openApply());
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
		$families = [self::FEEDA => '_v4', self::NEWEST => '_v4', self::FEEDB => '_v4', self::CUSTOM => '_v4'];

		$this->load('rule change', 'auto', [self::NEWEST, self::FEEDB], [self::FEEDB => ['198.51.100.9']], $families);

		$this->assertSame(['198.51.100.9'], $this->table(self::NEWEST), 'the new table is created with its set');
		$this->assertSame(['127.1.7.7'], $this->table(self::FEEDB), 'the new table took the address, so FeedB drops it');
		$this->assertSame(self::NEWEST, $this->blockedBy('198.51.100.9'));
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
		$families = [self::FEEDA => '_v4', self::NEWEST => '_v4', self::FEEDB => '_v4', self::CUSTOM => '_v4'];

		$this->load('rule change', 'auto', [self::NEWEST, self::FEEDB], [self::FEEDB => ['198.51.100.9']], $families,
		    [self::FEEDA, self::FEEDB, self::CUSTOM, self::SIX]);

		$this->assertSame(['198.51.100.9'], $this->table(self::NEWEST), 'the new table is loaded before the reload, not killed');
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

	public function testAnotherFamilyLoadsWhileOneHasARefusedTable(): void
	{
		$this->growFeedA();
		$this->setTable(self::SIX, ['2001:db8::1']);
		$this->setMirror(self::SIX, ['2001:db8::2']);
		$families = self::family() + [self::SIX => '_v6'];

		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB, self::CUSTOM, self::SIX], self::prevSets() + [self::SIX => ['2001:db8::1']], $families);

		$this->assertSame(['2001:db8::2'], $this->table(self::SIX), 'the IPv6 family loads its own set');
		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'));
	}

	public function testADeltaWhoseAddIsRefusedDeletesNothing(): void
	{
		// pf refuses FeedA's add; without it, the delete would leave FeedA holding neither its old nor its new set.
		$this->setTable(self::SIX, ['2001:db8::1', '2001:db8::2', '2001:db8::3', '2001:db8::4', '2001:db8::5', '2001:db8::6']);
		$this->setTable(self::FEEDA, ['203.0.113.94']);
		$this->setMirror(self::FEEDA, ['203.0.113.1', '203.0.113.2']);

		pfb_apply_alias_delta($GLOBALS['pfb']['pfctl'], self::FEEDA, "{$this->tmp}/aliases/" . self::FEEDA . '.txt',
		    ['203.0.113.1', '203.0.113.2'], ['203.0.113.94'], 'delta', 64);

		$this->assertSame(['203.0.113.94'], $this->table(self::FEEDA));
		$this->assertSame([self::FEEDA], $this->openApply());
	}

	public function testATableAnEarlierPassLeftShortThatLoadsNowKeepsWhatItsTableHeldForTheTableThatTakesItOver(): void
	{
		// An earlier pass wanted FeedA to hold 10.3.0.1 and 10.3.0.2 and was refused: FeedA's table still holds
		// 10.0.0.1-10.0.0.3. This pass FeedA shrinks to 10.2.0.1 and loads, while FeedB, which now lists FeedA's old
		// entries, grows past the limit and is refused.
		$this->setLimit(7);
		$this->setTable(self::FEEDA, ['10.0.0.1', '10.0.0.2', '10.0.0.3']);
		$this->setMirror(self::FEEDA, ['10.2.0.1']);
		pfb_sync_status_open('ip', self::FEEDA, 'apply', 'earlier pass refused', $this->tmp);
		$this->setTable(self::FEEDB, ['10.1.0.1', '10.1.0.2', '10.1.0.3']);
		$this->setMirror(self::FEEDB, ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4', '10.1.0.5']);
		$prev = [self::FEEDA => ['10.3.0.1', '10.3.0.2'], self::FEEDB => ['10.1.0.1', '10.1.0.2', '10.1.0.3']];

		$this->load('no rule change', 'auto', [self::FEEDA, self::FEEDB], $prev, [self::FEEDA => '_v4', self::FEEDB => '_v4']);

		$this->assertSame(['10.1.0.1', '10.1.0.2', '10.1.0.3'], $this->table(self::FEEDB), 'given: pf refuses the grown FeedB table');
		foreach (['10.0.0.1', '10.0.0.2', '10.0.0.3'] as $address) {
			$this->assertSame(self::FEEDA, $this->blockedBy($address), "FeedA must keep {$address}, which its table held (not the set the earlier pass wanted)");
		}
		$this->assertContains('10.2.0.1', $this->table(self::FEEDA), 'FeedA holds its new set');
		$this->assertSame([self::FEEDB], $this->openApply());
	}

	/** @return list<string> */
	private function savedCopies(): array
	{
		return glob("{$this->tmp}/pfb_held_*") ?: [];
	}

	public function testTheSavedTableCopiesAreKeptInTheDatabaseFolderAndNoneIsLeftBehind(): void
	{
		// A copy a pass that died left behind.
		file_put_contents("{$this->tmp}/pfb_held_left", "198.51.100.9\n");
		$this->growFeedA();
		$this->setLimit(self::LIMIT);
		$pfb = $GLOBALS['pfb'];
		$elsewhere = glob(sys_get_temp_dir() . '/pfb_held_*') ?: [];

		$copiesDuringWalk = [];
		foreach (pfb_ip_dedup_family_walk($pfb['pfctl'], $pfb['aliasdir'], $pfb['dbdir'], [self::FEEDA, self::FEEDB, self::CUSTOM],
		    self::family(), []) as $alias) {
			$copiesDuringWalk[$alias] = $this->savedCopies();
			pfb_pfctl_table_op($alias, 'replace', '-f ' . escapeshellarg("{$pfb['aliasdir']}/{$alias}.txt"), $pfb['pfctl']);
		}

		$this->assertNotContains("{$this->tmp}/pfb_held_left", $copiesDuringWalk[self::FEEDA], 'a copy an earlier pass left is removed when the walk starts');
		$this->assertCount(3, $copiesDuringWalk[self::CUSTOM], 'FeedA, FeedB and Custom, with no previous set, are saved to the database folder before their loads');
		$this->assertSame([], $this->savedCopies(), 'no saved copy is left once the walk ends');
		$this->assertSame($elsewhere, glob(sys_get_temp_dir() . '/pfb_held_*') ?: [], 'no copy goes to the temporary folder');
		$this->assertSame(self::FEEDB, $this->blockedBy('198.51.100.9'), 'given: the saved copies were read for the refused FeedA');
	}

	/**
	 * pf refuses FeedA, which takes 198.51.100.0/24 over. FeedB and Custom, with no previous set, are saved from pf before
	 * their loads and read for the refused FeedA once every table has loaded; the $big of them hold 50000 more entries.
	 * @return int the memory the walk took at its peak, in bytes
	 */
	private function walkPeakWithLargeSavedTables(string ...$big): int
	{
		$this->setLimit(1000000);
		file_put_contents("{$this->tmp}/refuse." . self::FEEDA, '');
		$this->setTable(self::FEEDA, ['203.0.113.94']);
		$this->setMirror(self::FEEDA, self::FEEDA_GROWN);
		foreach ([self::FEEDB => 10, self::CUSTOM => 11] as $alias => $octet) {
			$entries = ['198.51.100.' . $octet];
			for ($i = 0; in_array($alias, $big, TRUE) && $i < 50000; $i++) {
				$entries[] = "{$octet}." . intdiv($i, 65536) . '.' . (intdiv($i, 256) % 256) . '.' . ($i % 256);
			}
			$this->setTable($alias, $entries);
			$this->setMirror($alias, ['127.1.7.7']);
		}
		unset($entries);
		gc_collect_cycles();
		$pfb = $GLOBALS['pfb'];
		$before = memory_get_usage();
		memory_reset_peak_usage();

		foreach (pfb_ip_dedup_family_walk($pfb['pfctl'], $pfb['aliasdir'], $pfb['dbdir'], [self::FEEDA, self::FEEDB, self::CUSTOM],
		    self::family(), []) as $alias) {
			pfb_pfctl_table_op($alias, 'replace', '-f ' . escapeshellarg("{$pfb['aliasdir']}/{$alias}.txt"), $pfb['pfctl']);
		}
		$peak = memory_get_peak_usage() - $before;

		$this->assertSame(['127.1.7.7', '198.51.100.10'], $this->table(self::FEEDB), 'given: FeedB keeps what the refused FeedA lacks');
		$this->assertSame(['127.1.7.7', '198.51.100.11'], $this->table(self::CUSTOM));
		return $peak;
	}

	public function testEachSavedTableIsFreedOnceItsStepIsDone(): void
	{
		$one = $this->walkPeakWithLargeSavedTables(self::FEEDB);
		$two = $this->walkPeakWithLargeSavedTables(self::FEEDB, self::CUSTOM);

		$this->assertLessThan(1.2 * $one, $two, "with two large saved tables the walk took {$two} bytes, with one {$one}: it held both at once");
	}
}
