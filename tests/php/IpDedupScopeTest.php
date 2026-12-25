<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * De-Duplication, dMax and pMax take a row out of a Deny list only for an earlier list that blocks at least the same
 * directions. The recompute reads what each list blocks from its member list, and the De-Duplication family load takes it
 * from the pass's inventory.
 *
 * Feature: the member list carries the action of each list
 *   Scenario: the Update after the member list was written starts nothing
 *   Scenario: a changed action, and a member list an earlier version wrote, start one recompute
 * Feature: a family table that pf refuses
 *   Scenario: a table that stands in for it, or it for them, keeps the entries it lacks
 *   Scenario: a table that blocks another direction loads its own set
 */
final class IpDedupScopeTest extends TestCase
{
	private static string $orderRegion = '';
	private static string $runRegion = '';
	private static string $loadRegion = '';
	private static string $ruleChangeRegion = '';

	private string $tmp;
	private mixed $savedPfb;

	public static function setUpBeforeClass(): void
	{
		$src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$region = static function (string $start, string $end) use ($src): string {
			$from = strpos($src, $start);
			$to = strpos($src, $end, $from === FALSE ? 0 : $from);
			self::assertNotFalse($from, "region start not found: {$start}");
			self::assertNotFalse($to, "region end not found: {$end}");
			return substr($src, $from, $to - $from);
		};
		self::$orderRegion = $region("\tif (pfb_ip_recompute_order_scope(", "\t// issue #1084: batch recompute replaces");
		// The region ends inside the open "changes detected" branch; close it.
		self::$loadRegion = $region('$final_alias = array_unique($pfb_alias_lists);', 'unset($pfb_delta_mode, $pfb_delta_batch') . "\n}\n";
		self::$ruleChangeRegion = $region("exec(\"{\$pfb['pfctl']} -s Tables | {\$pfb['grep']} '^pfB_'\", \$pfb_tables);", "\$pfb['filter_configure'] = TRUE;");
		self::$runRegion = $region("\tforeach (array('v4', 'v6') as \$pfb_rec_family) {", "\t// Both dRep and pRep enabled:");
	}

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->tmp = sys_get_temp_dir() . '/pfb_scope_' . getmypid() . '_' . uniqid();
		foreach (['snap', 'deny', 'tables', 'aliases'] as $dir) {
			$this->assertTrue(mkdir("{$this->tmp}/{$dir}", 0777, TRUE));
		}
		// pf: one file per table; a load of a table named in a 'refuse.<table>' file is refused.
		file_put_contents("{$this->tmp}/pfctl.sh", <<<SH
#!/bin/sh
T='{$this->tmp}/tables'; table=''; op=''; file=''
while [ "\$#" -gt 0 ]; do
	case "\$1" in -t) table="\$2"; shift 2 ;; -T) op="\$2"; shift 2 ;; -f) file="\$2"; shift 2 ;; -s) op=tables; shift 2 ;; *) shift ;; esac
done
case "\$op" in
	tables) ls "\$T"; exit 0 ;;
	show) [ -f "\$T/\$table" ] || exit 1; cat "\$T/\$table"; exit 0 ;;
esac
[ -f '{$this->tmp}/refuse.'"\$table" ] && { echo 'pfctl: Cannot allocate memory.' >&2; exit 1; }
case "\$op" in
	add) sort -u "\$T/\$table" "\$file" > "\$T/.new"; mv "\$T/.new" "\$T/\$table" ;;
	delete) grep -vxF -f "\$file" "\$T/\$table" > "\$T/.new"; mv "\$T/.new" "\$T/\$table" ;;
	replace) sort -u "\$file" > "\$T/\$table" ;;
esac
exit 0
SH
		);
		chmod("{$this->tmp}/pfctl.sh", 0755);
		file_put_contents("{$this->tmp}/script.sh", "#!/bin/sh\nexit 0\n");
		chmod("{$this->tmp}/script.sh", 0755);
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], [
			'dbdir' => $this->tmp, 'snapdir' => "{$this->tmp}/snap", 'denydir' => "{$this->tmp}/deny",
			'script' => "{$this->tmp}/script.sh", 'pfctl' => "{$this->tmp}/pfctl.sh", 'aliasdir' => "{$this->tmp}/aliases", 'grep' => 'grep',
			'save' => FALSE, 'enable' => PfbToggle::On, 'dup' => PfbToggle::On,
			'drep' => PfbToggle::Off, 'prep' => PfbToggle::Off, 'supp' => PfbToggle::Off, 'repcheck' => FALSE,
			'pmax' => '50', 'dmax' => '50', 'ccexclude' => 'US', 'ccwhite' => 'off', 'ccblack' => 'off',
			'existing' => ['deny' => ['pfB_Europe_v4', 'One_v4', 'Two_v4', 'Two_v6']],
			'deny_scope' => ['pfB_Europe_v4' => 'in', 'One_v4' => 'out', 'Two_v4' => 'both', 'Two_v6' => 'both'],
		]);
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($this->tmp, FilesystemIterator::SKIP_DOTS),
		    RecursiveIteratorIterator::CHILD_FIRST) as $file) {
			$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
		}
		rmdir($this->tmp);
	}

	/** The next Update's order check, with no changed feed: TRUE when it starts the recompute. */
	private function nextUpdateRecomputes(): bool
	{
		(static function (): void {
			global $pfb;
			$pfb['repcheck'] = FALSE;
			eval(self::$orderRegion);
		})();
		return $GLOBALS['pfb']['repcheck'];
	}

	/** The recompute step of an Update, which writes the member list of each family it runs. */
	private function recompute(string $repmode = 'off'): void
	{
		(static function () use ($repmode): void {
			global $pfb;
			$dup = $pfb['dup'] === PfbToggle::On;
			$pfb_rec_matrix = ['invoke_v4' => TRUE, 'invoke_v6' => $dup, 'dedup' => $dup ? 'on' : 'off', 'repmode' => $repmode,
				'legacy_pmax_followup' => FALSE, 'restore_collapsed' => FALSE];
			$pfb_recompute_ran_v4 = $pfb_recompute_ran_v6 = FALSE;
			$elog = '> /dev/null 2>&1';
			eval(self::$runRegion);
		})();
	}

	public function testTheMemberListNamesWhatEachListBlocks(): void
	{
		$this->recompute();

		$snap = "{$this->tmp}/snap";
		$this->assertSame("{$snap}/pfB_Europe_v4.snap in\n{$snap}/One_v4.snap out\n{$snap}/Two_v4.snap both\n",
			file_get_contents("{$this->tmp}/pfb_recompute_v4.members"));
		$this->assertSame("{$snap}/Two_v6.snap both\n", file_get_contents("{$this->tmp}/pfb_recompute_v6.members"));
	}

	/** @return array<string, array{PfbToggle, PfbToggle, string}> */
	public static function settingProvider(): array
	{
		return [
			'De-Duplication' => [PfbToggle::On, PfbToggle::Off, 'off'],
			'pMax alone'     => [PfbToggle::Off, PfbToggle::On, 'pmax'],
		];
	}

	#[DataProvider('settingProvider')]
	public function testAChangedActionStartsOneRecompute(PfbToggle $dup, PfbToggle $prep, string $repmode): void
	{
		$GLOBALS['pfb']['dup'] = $dup;
		$GLOBALS['pfb']['prep'] = $prep;
		$this->recompute($repmode);
		$this->assertFalse($this->nextUpdateRecomputes(), 'before: nothing changed since the last recompute');

		$GLOBALS['pfb']['deny_scope']['One_v4'] = 'in';
		$this->assertTrue($this->nextUpdateRecomputes(), 'the feeds are unchanged, but One_v4 blocks another direction now');

		$this->recompute($repmode);
		$this->assertFalse($this->nextUpdateRecomputes(), 'one recompute settles it');
	}

	public function testAMemberListOfAnEarlierVersionStartsOneRecompute(): void
	{
		$snap = "{$this->tmp}/snap";
		file_put_contents("{$this->tmp}/pfb_recompute_v4.members", "{$snap}/pfB_Europe_v4.snap\n{$snap}/One_v4.snap\n{$snap}/Two_v4.snap\n");
		file_put_contents("{$this->tmp}/pfb_recompute_v6.members", "{$snap}/Two_v6.snap\n");
		$this->assertTrue($this->nextUpdateRecomputes());

		$this->recompute();
		$this->assertFalse($this->nextUpdateRecomputes());
	}

	/** @return array<string, array{string, ?string, ?string, bool}> */
	public static function refusedProvider(): array
	{
		$rows = [
			'a table that stood in for the refused one'            => ['both', 'out', TRUE],
			'the refused table stands in for this one now'         => ['in', 'both', TRUE],
			'both tables block the same'                           => ['in', 'in', TRUE],
			'this table blocks the other direction'                => ['in', 'out', FALSE],
			'the refused table belongs to an Alias Deny group'     => ['both', 'alias:pfB_Short_v4', FALSE],
			'this table belongs to an Alias Deny group'            => ['alias:pfB_Long_v4', 'both', FALSE],
			'the tables belong to two Alias Deny groups'           => ['alias:pfB_Long_v4', 'alias:pfB_Short_v4', FALSE],
			'every row of this table\'s group was disabled'        => [NULL, 'both', TRUE],
			'every row of the refused table\'s group was disabled' => ['both', NULL, TRUE],
		];
		$cases = [];
		foreach ($rows as $name => $row) {
			foreach (['no rule changed', 'rules changed'] as $path) {
				$cases["{$name}, {$path}"] = [$path, ...$row];
			}
		}
		return $cases;
	}

	/**
	 * Given pfB_Long_v4 held 198.51.100.9, whose own list no longer has it, and pfB_Short_v4 has it now
	 * When  pf refuses pfB_Short_v4
	 * Then  pfB_Long_v4 keeps the address only when one of the two stands in for the other.
	 */
	#[DataProvider('refusedProvider')]
	public function testATableKeepsAnAddressOnlyForARefusedTableItSharesRowsWith(string $path, ?string $long, ?string $short, bool $keeps): void
	{
		file_put_contents("{$this->tmp}/tables/pfB_Long_v4", "198.51.100.9\n203.0.113.1\n");
		file_put_contents("{$this->tmp}/tables/pfB_Short_v4", "203.0.113.2\n");
		file_put_contents("{$this->tmp}/aliases/pfB_Long_v4.txt", "203.0.113.1\n");
		file_put_contents("{$this->tmp}/aliases/pfB_Short_v4.txt", "198.51.100.9\n203.0.113.2\n");
		touch("{$this->tmp}/refuse.pfB_Short_v4");

		$GLOBALS['pfb']['alias_scope'] = array_filter(['pfB_Long_v4' => $long, 'pfB_Short_v4' => $short]);
		(static function () use ($path): void {
			global $pfb;
			$pfb_ip_unlock_forced = FALSE;
			$pfb_dedup_families = ['pfB_Long_v4' => '_v4', 'pfB_Short_v4' => '_v4'];
			$pfb_alias_lists = array_keys($pfb_dedup_families);
			$pfb_alias_prev_sets = ['pfB_Long_v4' => ['198.51.100.9', '203.0.113.1'], 'pfB_Short_v4' => ['203.0.113.2']];
			$pfb_alias_last_sets = [];
			$pfb_active_aliases = $new_aliases_list = $pfb_alias_lists;
			eval($path === 'rules changed' ? self::$ruleChangeRegion : self::$loadRegion);
		})();

		$want = $keeps ? "198.51.100.9\n203.0.113.1\n" : "203.0.113.1\n";
		$this->assertSame("203.0.113.2\n", file_get_contents("{$this->tmp}/tables/pfB_Short_v4"), 'pf refused the table, which holds its old entry');
		$this->assertSame($want, file_get_contents("{$this->tmp}/tables/pfB_Long_v4"));
		$this->assertSame($want, file_get_contents("{$this->tmp}/aliases/pfB_Long_v4.txt"));
	}
}
