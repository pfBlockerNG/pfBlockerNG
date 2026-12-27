<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * An Update that ends partway (a reboot, no memory left) must not leave a changed list out of service: the next Update
 * applies what the ended one had already built, although no feed changed again.
 *
 * Whole passes run for real on a temp tree. A pass that ends partway runs in a child process, which a double kills at the
 * named step. The pf tables are the files of "{dir}/kernel": the pfctl double shows, replaces, adds to and deletes from
 * them, and the filter reload double loads every alias file.
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_ip_unapplied_mark')]
#[CoversFunction('pfb_ip_unapplied')]
#[CoversFunction('pfb_list_stage')]
#[CoversFunction('pfb_dnsbl_publish_notice')]
#[CoversFunction('pfb_dnsbl_published_counts')]
#[CoversFunction('pfb_ip_row_unfinished')]
#[CoversFunction('pfb_unapplied_write')]
final class InterruptedUpdateTest extends TestCase
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
		tearDown as private updatePassTearDown;
	}

	private const TABLE = 'pfB_Probe_v4';
	private const RELOADED = 'DNSBL update [ feed lines';

	private mixed $savedSysctl = NULL;

	protected function setUp(): void
	{
		$this->savedSysctl = $GLOBALS['pfb_test_sysctl'] ?? NULL;
		$this->updatePassSetUp();
		$GLOBALS['pfb']['snapdir'] = "{$this->dir}/snap";
		mkdir($GLOBALS['pfb']['snapdir']);
		mkdir("{$this->dir}/kernel");
		$d = escapeshellarg($this->dir);
		file_put_contents("{$this->dir}/bin/pfctl.sh", <<<SH
			#!/bin/sh
			d={$d}
			echo "\$*" >> "\$d/pfctl.log"
			[ "\$1" = -s ] && { ls "\$d/kernel"; exit 0; }
			[ "\$1" = -vvsTables ] && { for t in "\$d"/kernel/*; do printf -- '-pa-r--\t%s\n\tAddresses:   %s\n' "\$(basename "\$t")" "\$(grep -c . "\$t")"; done; exit 0; }
			case "\$*" in *"\$(cat "\$d/kill_at" 2>/dev/null || echo ' never ')"*) kill -9 "\$(cat "\$d/pid")"; exit 1 ;; esac
			t="\$d/kernel/\$2"
			case "\$4" in
			show) cat "\$t" 2>/dev/null ;;
			replace) cp "\$6" "\$t" ;;
			add) cat "\$6" >> "\$t" ;;
			delete) grep -vxFf "\$6" "\$t" > "\$t.new"; mv "\$t.new" "\$t" ;;
			kill) rm -f "\$t" ;;
			esac
			exit 0
			SH);
		file_put_contents("{$this->dir}/bin/reload.sh", "#!/bin/sh\nd={$d}\nfor f in \"\$d\"/aliastables/*.txt; do cp \"\$f\" \"\$d/kernel/\$(basename \"\$f\" .txt)\"; done\necho launched >> \"\$d/reload.log\"\n");
	}

	protected function tearDown(): void
	{
		if ($this->savedSysctl === NULL) {
			unset($GLOBALS['pfb_test_sysctl']);
		} else {
			$GLOBALS['pfb_test_sysctl'] = $this->savedSysctl;
		}
		$this->updatePassTearDown();
	}

	/** One Update of the configured groups; with $end, in a child that ends before it finishes: $end sets up where. */
	private function update(?callable $end = NULL): void
	{
		@unlink($GLOBALS['pfb']['log']);
		@unlink("{$this->dir}/pfctl.log");
		if ($end === NULL) {
			$this->updatePass(TRUE, ...config_get_path('installedpackages/pfblockernglistsv4/config', []));
			$this->assertStringContainsString('UPDATE PROCESS ENDED', $this->log(), 'given: the Update ran to its end');
			return;
		}
		$pid = pcntl_fork();
		if ($pid === 0) {
			ob_start();
			file_put_contents("{$this->dir}/pid", (string) getmypid());
			$end();
			pfb_mark_pending_changes();
			sync_package_pfblockerng();
			posix_kill(getmypid(), SIGTERM);	// reached the end: told from the kill by its signal
		}
		pcntl_waitpid($pid, $status);
		@unlink("{$this->dir}/kill_at");
		$this->assertSame(SIGKILL, pcntl_wifsignaled($status) ? pcntl_wtermsig($status) : 0, 'given: the Update ended partway; log: ' . $this->log());
	}

	private function log(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	/** End the Update at the first pfctl or list-script call that holds $call. */
	private function atCall(string $call): callable
	{
		return fn () => file_put_contents("{$this->dir}/kill_at", $call);
	}

	/** End the Update at the first $pfb['grep'] call that holds $call. */
	private function atGrep(string $call): callable
	{
		return function () use ($call): void {
			$grep = "{$this->dir}/bin/grep.sh";
			file_put_contents($grep, "#!/bin/sh\ncase \"\$*\" in *" . escapeshellarg($call) . '*) kill -9 "$(cat ' . escapeshellarg("{$this->dir}/pid")
				. ")\"; exit 1 ;; esac\nexec {$GLOBALS['pfb']['grep']} \"\$@\"\n");
			chmod($grep, 0755);
			$GLOBALS['pfb']['grep'] = $grep;
		};
	}

	/** @return list<string> the pf table */
	private function table(string $table = self::TABLE): array
	{
		$rows = file("{$this->dir}/kernel/{$table}", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
		sort($rows);
		return $rows;
	}

	/** Save a Custom List that holds $rows, as the group page does. */
	private function saveCustomList(string $rows, string $name = 'Probe'): void
	{
		$group = self::group($name, 'Deny_Inbound');
		$group['custom'] = base64_encode($rows);
		$groups = config_get_path('installedpackages/pfblockernglistsv4/config', []);
		$at = array_search($name, array_column($groups, 'aliasname'), TRUE);
		$groups[$at === FALSE ? count($groups) : $at] = $group;
		config_set_path('installedpackages/pfblockernglistsv4/config', $groups);
		touch("{$GLOBALS['pfb']['denydir']}/{$name}_custom_v4.update");
	}

	/** A feed of the group, read from a file in the database folder; a changed file is due, as the scheduled check marks it. */
	private function feed(string $rows): void
	{
		file_put_contents("{$this->dir}/source.txt", $rows);
		$group = self::group('Probe', 'Deny_Inbound');
		$group['custom'] = '';
		$group['row'] = [['format' => 'auto', 'state' => 'Enabled', 'url' => "{$this->dir}/source.txt", 'header' => 'Feed']];
		config_set_path('installedpackages/pfblockernglistsv4/config', [$group]);
		touch("{$GLOBALS['pfb']['denydir']}/Feed_v4.update");
	}

	/** Two passes over the starting lists: the second loads the tables without a rule change. */
	private function settle(): void
	{
		$this->update();
		$this->update();
	}

	/** @return array<string,array{string}> */
	public static function ipSteps(): array
	{
		return [
			'before the alias file is written' => ['-T show'],
			'before the changed table is loaded' => ['pfB_Probe_v4 -T add'],
		];
	}

	#[DataProvider('ipSteps')]
	public function testTheNextUpdateLoadsAnIpListAnEndedUpdateHadBuilt(string $step): void
	{
		$rows = implode("\n", array_map(static fn (int $i): string => "192.0.2.{$i}", range(1, 20))) . "\n";
		$this->saveCustomList($rows);
		$this->settle();
		$this->assertCount(20, $this->table(), 'given: the list is loaded');

		$this->saveCustomList("{$rows}198.51.100.7\n");
		$this->update($this->atCall($step));
		$this->assertNotContains('198.51.100.7', $this->table(), 'given: the ended Update did not load the change');

		$this->update();

		$this->assertContains('198.51.100.7', $this->table(), 'the change stays out of the table; log: ' . $this->log());
		$this->update();
		$this->assertStringContainsString('No changes to Aliases', $this->log(), 'a later Update has nothing left to load');
	}

	/** With De-Duplication on, an Update reads every alias from its member files again, so it can change an alias whose own lists it did not build. */
	public function testTheNextUpdateLoadsATableAnEndedUpdateChangedOnlyInTheAliasFile(): void
	{
		$this->saveCustomList("192.0.2.1\n192.0.2.2\n192.0.2.3\n");
		$this->saveCustomList("203.0.113.1\n", 'Other');
		$this->settle();
		$other = "{$GLOBALS['pfb']['denydir']}/Other_custom_v4.txt";
		file_put_contents($other, "203.0.113.1\n203.0.113.9\n");
		$this->saveCustomList("192.0.2.1\n192.0.2.2\n");
		PfbConfig::writeSystem('ip/enable_dup', PfbToggle::On);
		$this->update($this->atCall('-T replace'));
		$this->assertStringContainsString('203.0.113.9', (string) file_get_contents("{$GLOBALS['pfb']['aliasdir']}/pfB_Other_v4.txt"), 'given: its alias file is written');
		$this->assertSame(['203.0.113.1'], $this->table('pfB_Other_v4'), 'given: its table is not loaded');
		PfbConfig::writeSystem('ip/enable_dup', PfbToggle::Off);

		$this->update();

		$this->assertSame(['203.0.113.1', '203.0.113.9'], $this->table('pfB_Other_v4'), $this->log());
	}

	public function testASavePassLeavesTheListForTheNextUpdate(): void
	{
		$this->saveCustomList("192.0.2.1\n192.0.2.2\n");
		$this->settle();
		$this->saveCustomList("192.0.2.1\n192.0.2.2\n198.51.100.7\n");
		$this->update($this->atCall('-T show'));

		$GLOBALS['pfb']['save'] = TRUE;
		sync_package_pfblockerng();
		$GLOBALS['pfb']['save'] = FALSE;
		$this->assertNotContains('198.51.100.7', $this->table(), 'given: a save pass loads no table');

		$this->update();

		$this->assertContains('198.51.100.7', $this->table(), $this->log());
	}

	/** The list script records its calls in "{dir}/script.log" and, for a recompute, its settings; and does $work, a shell command. */
	private function recordScriptCalls(string $work = ''): void
	{
		$d = escapeshellarg($this->dir);
		file_put_contents("{$this->dir}/bin/script.sh", "#!/bin/sh\nd={$d}\n[ -f \"\$d/kill_at\" ] && { case \"\$* \" in *\"\$(cat \"\$d/kill_at\")\"*) kill -9 \"\$(cat \"\$d/pid\")\"; exit 1 ;; esac; }\necho \"\$* \" >> \"\$d/script.log\"\n[ \"\$1\" = recompute ] && { w=end; [ \"\$6\" = dmax ] && w='dmax end'; [ \"\$5\" = on ] && w=\"dedup \$w\"; echo \"\$w\" > \"\$d/snap/recompute_\$2.state\"; }\n{$work}\nexit 0\n");
		chmod("{$this->dir}/bin/script.sh", 0755);
		$GLOBALS['pfb']['script'] = "{$this->dir}/bin/script.sh";
	}

	/**
	 * issue #6007: De-Duplication is turned off, and the Update that gives the lists their rows back ends after the lists are
	 * built. No list and no setting differs any more, so only the waiting aliases can tell the next Update.
	 */
	#[TestWith(['-T show'], 'before the alias file is written')]
	#[TestWith(['-T replace'], 'before the table is loaded')]
	public function testTheNextUpdateLoadsTheRowsAnEndedUpdateGaveBack(string $step): void
	{
		$this->recordScriptCalls('[ "$1" = recompute ] || exit 0; while read -r s _; do grep -vx "$([ "$5" = on ] && echo 192.0.2.7)" "$s" '
			. '> "$d/deny/$(basename "$s" .snap).txt"; done < "$3"');
		$rows = array_map(static fn (int $i): string => "192.0.2.{$i}", range(1, 20));
		$this->saveCustomList(implode("\n", $rows) . "\n");
		$this->settle();
		PfbConfig::writeSystem('ip/enable_dup', PfbToggle::On);
		touch("{$GLOBALS['pfb']['denydir']}/Probe_custom_v4.update");
		$this->settle();
		$this->assertCount(19, $this->table(), 'given: De-Duplication took a row out');

		PfbConfig::writeSystem('ip/enable_dup', PfbToggle::Off);
		unlink("{$this->dir}/script.log");
		$this->update($this->atCall($step));
		$this->assertStringContainsString('recompute v4 ', (string) file_get_contents("{$this->dir}/script.log"), 'given: the lists were built');
		$this->assertNotContains('192.0.2.7', $this->table(), 'given: the table was not loaded');

		$this->update();

		$this->assertContains('192.0.2.7', $this->table(), $this->log());
		$this->update();
		$this->assertStringContainsString('No changes to Aliases', $this->log(), 'a later Update has nothing left to load');
		$this->assertSame([], pfb_ip_unapplied());
	}

	/** @return array<string,array{string,string}> */
	public static function listSteps(): array
	{
		return ['De-Duplication' => ['enable_dup', 'recompute v4 '], 'Suppression' => ['suppression', 'suppress Feed_v4 ']];
	}

	/** The steps that work on a built list run in the next Update too: the ended one stopped before them. */
	#[DataProvider('listSteps')]
	public function testTheNextUpdateRunsTheListStepsAnEndedUpdateDidNotReach(string $setting, string $step): void
	{
		$this->recordScriptCalls();
		config_set_path("installedpackages/pfblockerngipsettings/config/0/{$setting}", 'on');
		$GLOBALS['pfb']['supptxt'] = "{$this->dir}/suppression.txt";
		PfbConfig::writeSystem('ip/v4suppression', base64_encode("9.9.9.9/32\n"));
		$this->feed("1.2.3.4\n1.2.3.5\n");	// Suppression drops the documentation networks
		$this->settle();
		$this->update();
		$steps = (string) file_get_contents("{$this->dir}/script.log");
		$this->assertStringContainsString($step, $steps, 'given: the step runs for a built list');
		unlink("{$this->dir}/script.log");
		$this->update();
		$this->assertStringNotContainsString($step, (string) @file_get_contents("{$this->dir}/script.log"), 'given: it does not run when nothing changed');

		$this->feed("1.2.3.4\n5.6.7.8\n");
		$this->update($this->atCall($step));
		$this->assertStringNotContainsString($step, (string) @file_get_contents("{$this->dir}/script.log"), 'given: the ended Update did not get to it');

		$this->update();

		$this->assertStringContainsString($step, (string) @file_get_contents("{$this->dir}/script.log"), $this->log());
	}

	/** De-Duplication starts from the copy it took of each list, so the copy of the list before must not outlive that list. */
	public function testDeDuplicationReadsTheNewListWhenTheUpdateEndedBeforeItWasCopied(): void
	{
		$this->recordScriptCalls();
		PfbConfig::writeSystem('ip/enable_dup', PfbToggle::On);
		PfbConfig::writeSystem('ip/enable_agg', PfbToggle::On);
		$this->feed("192.0.2.1\n192.0.2.2\n");
		$this->settle();
		$copy = "{$GLOBALS['pfb']['snapdir']}/Feed_v4.snap";
		$this->assertStringContainsString('192.0.2.2', (string) file_get_contents($copy), 'before-state');
		$this->feed("192.0.2.1\n198.51.100.7\n");
		$this->update($this->atCall('Feed_v4'));	// the first step on the built list
		$this->assertStringContainsString('198.51.100.7', (string) file_get_contents("{$GLOBALS['pfb']['denydir']}/Feed_v4.txt"), 'given: the new list is built');

		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;	// a pass this feed is not due in
		$GLOBALS['pfb']['scheduled_selected_ids'] = [];
		$this->update();

		$this->assertStringContainsString('198.51.100.7', (string) file_get_contents($copy), $this->log());
		$this->assertContains('198.51.100.7', $this->table(), $this->log());
	}

	/** A folder in the place of an alias file: no write replaces it, root's neither. The alias file comes back with $undo(). */
	private function blockAliasFile(string $table): callable
	{
		$file = "{$GLOBALS['pfb']['aliasdir']}/{$table}.txt";
		rename($file, "{$this->dir}/kept.txt");
		mkdir($file);
		return function () use ($file): void {
			rmdir($file);
			rename("{$this->dir}/kept.txt", $file);
		};
	}

	public function testAnAliasFileThatCouldNotBeWrittenIsWrittenAndLoadedByTheNextUpdate(): void
	{
		$this->feed("192.0.2.1\n192.0.2.2\n");
		$this->settle();
		$this->feed("192.0.2.1\n198.51.100.7\n");
		$undo = $this->blockAliasFile(self::TABLE);
		$this->update();
		$this->update();
		$this->assertStringNotContainsString('Updating [ pfB_Probe_v4 ]', $this->log(), 'the table is left alone while its alias file is the old one');
		$undo();
		$this->assertSame(['192.0.2.1', '192.0.2.2'], $this->table(), 'given: the table keeps the last list');

		$this->update();

		$this->assertSame(['192.0.2.1', '198.51.100.7'], $this->table(), $this->log());
		$this->update();
		$this->assertStringContainsString('No changes to Aliases', $this->log(), 'a later Update has nothing left to load');
	}

	public function testAnAliasFileThatStaysUnwrittenKeepsNoOtherAliasWaiting(): void
	{
		$this->saveCustomList("192.0.2.1\n192.0.2.2\n");
		$this->saveCustomList("203.0.113.1\n203.0.113.2\n", 'Other');
		$this->settle();
		$this->saveCustomList("192.0.2.1\n198.51.100.7\n");
		$this->saveCustomList("203.0.113.1\n203.0.113.9\n", 'Other');
		$this->blockAliasFile(self::TABLE);
		$this->update();
		$this->assertSame(['203.0.113.1', '203.0.113.9'], $this->table('pfB_Other_v4'), 'given: the other alias is loaded');

		$this->update();

		$this->assertStringNotContainsString('pfB_Other_v4 -T replace', (string) file_get_contents("{$this->dir}/pfctl.log"), 'it is not loaded again');
		$this->assertStringContainsString("Failed to write {$GLOBALS['pfb']['aliasdir']}/pfB_Probe_v4.txt", $this->log(), 'the one that waits is tried again');
	}

	public function testAReBlockLoadsNoTableFromAnAliasFileThisUpdateCouldNotWrite(): void
	{
		$this->feed("192.0.2.1\n192.0.2.2\n");
		$this->settle();
		// An Alerts action took 192.0.2.2 out of the live table and left the re-block marker.
		file_put_contents("{$this->dir}/kernel/" . self::TABLE, "192.0.2.1\n");
		touch("{$GLOBALS['pfb']['ip_unlock']}.reblock");
		$this->feed("192.0.2.1\n198.51.100.7\n");
		$undo = $this->blockAliasFile(self::TABLE);

		$this->update();

		$this->assertStringContainsString("Failed to write {$GLOBALS['pfb']['aliasdir']}/" . self::TABLE . '.txt', $this->log(), 'given: the alias file was not written');
		$this->assertStringNotContainsString('Updating [ ' . self::TABLE . ' ]', $this->log(), 'the re-block loaded the table from an alias file this Update could not write');
		$this->assertSame(['192.0.2.1'], $this->table(), 'the table is left as it is until its alias file is written');
		$undo();
		$this->update();
		$this->assertSame(['192.0.2.1', '198.51.100.7'], $this->table(), 'the next Update writes the alias file and loads the table: ' . $this->log());
	}

	/** A full disk holds neither the alias file nor a new record: the record before stays whole, and the alias is loaded once there is room. */
	public function testARecordThatCannotBeReplacedKeepsWhatItHeld(): void
	{
		$this->saveCustomList("192.0.2.1\n192.0.2.2\n");
		$this->settle();
		file_put_contents("{$this->dir}/pfb_ip_unapplied", "pfB_Other_v4\n" . self::TABLE . "\n");
		mkdir("{$this->dir}/pfb_ip_unapplied.new");
		$this->saveCustomList("192.0.2.1\n198.51.100.7\n");
		$undo = $this->blockAliasFile(self::TABLE);
		$this->update();
		$undo();
		rmdir("{$this->dir}/pfb_ip_unapplied.new");
		$this->assertSame(['pfB_Other_v4', self::TABLE], pfb_ip_unapplied(), $this->log());

		$this->update();

		$this->assertSame(['192.0.2.1', '198.51.100.7'], $this->table(), $this->log());
	}

	/** A Save loads no table, so an empty one alone gives the next Update nothing to pick up that it would not find itself. */
	public function testASavePassLeavesNoAliasWaitingForAnEmptyTable(): void
	{
		$this->saveCustomList("192.0.2.1\n");
		$this->settle();
		unlink("{$this->dir}/kernel/" . self::TABLE);
		$GLOBALS['pfb']['save'] = TRUE;
		sync_package_pfblockerng();
		$GLOBALS['pfb']['save'] = FALSE;

		$this->assertFileDoesNotExist("{$this->dir}/pfb_ip_unapplied");
	}

	/** @return array<string,array{bool,bool}> */
	public static function savedLists(): array
	{
		return ['De-Duplication off in the next Update' => [FALSE, FALSE], 'De-Duplication on in the next Update' => [TRUE, FALSE],
			'the Save also changes a rule' => [FALSE, TRUE]];
	}

	/**
	 * Given a Save that wrote a changed set to an alias file, which holds the set the table is taken to have
	 * When the next Update runs
	 * Then the table is loaded from it once, and no list is built again for it.
	 */
	#[DataProvider('savedLists')]
	public function testAnAliasFileThatASaveChangedIsLoadedByTheNextUpdate(bool $dedup, bool $rule): void
	{
		$this->recordScriptCalls();
		$this->saveCustomList("192.0.2.1\n");
		$this->saveCustomList("203.0.113.1\n203.0.113.2\n", 'Other');
		PfbConfig::writeSystem('ip/enable_dup', PfbToggle::On);	// a Save reads every alias from its member files again
		$this->settle();
		file_put_contents("{$GLOBALS['pfb']['denydir']}/Other_custom_v4.txt", "203.0.113.1\n203.0.113.9\n");
		if ($rule) {
			config_set_path('installedpackages/pfblockernglistsv4/config/1/action', 'Deny_Both');
		}
		$save = static function (): void {
			$GLOBALS['pfb']['save'] = TRUE;
			sync_package_pfblockerng();
			$GLOBALS['pfb']['save'] = FALSE;
		};
		$save();
		$this->assertStringContainsString('203.0.113.9', (string) file_get_contents("{$GLOBALS['pfb']['aliasdir']}/pfB_Other_v4.txt"), 'given: the Save wrote the alias file');
		$this->assertSame(['pfB_Other_v4'], pfb_ip_unapplied(), 'only the alias whose set changed waits');
		$save();
		$this->assertSame(['pfB_Other_v4'], pfb_ip_unapplied(), 'a second Save finds nothing changed');
		PfbConfig::writeSystem('ip/enable_dup', $dedup ? PfbToggle::On : PfbToggle::Off);

		$this->update();

		$this->assertSame(['203.0.113.1', '203.0.113.9'], $this->table('pfB_Other_v4'), $this->log());
		$this->assertSame(2, preg_match_all('/\[ \w+_custom_v4 \]\s+exists\./', $this->log()), 'no list is built again');
		$this->update();
		$this->assertStringNotContainsString('-T replace', (string) file_get_contents("{$this->dir}/pfctl.log"), 'it is loaded once');
	}

	public function testAnAliasThatIsNoLongerConfiguredDoesNotWait(): void
	{
		$this->saveCustomList("192.0.2.1\n");
		$this->settle();
		file_put_contents("{$this->dir}/pfb_ip_unapplied", "pfB_Gone_v4\n");
		file_put_contents("{$GLOBALS['pfb']['aliasdir']}/pfB_Gone_v4.txt", "198.51.100.7\n");

		$this->update();

		$this->assertStringNotContainsString('pfB_Gone_v4 -T replace', (string) file_get_contents("{$this->dir}/pfctl.log"));
		$this->assertStringContainsString('No changes to Aliases', $this->log(), 'nor does it make any other list count as changed');
	}

	/** What waits cannot be recorded: the lists are applied as ever, and the log says it once in the Update. */
	public function testARecordThatCannotBeWrittenIsLoggedOnce(): void
	{
		$this->seedDnsbl();
		$this->saveCustomList("192.0.2.1\n");
		$this->saveCustomList("203.0.113.1\n", 'Other');
		$this->saveDnsblList("one.example.com\ntwo.example.com\n");
		mkdir("{$this->dir}/pfb_ip_unapplied");
		mkdir("{$this->dir}/pfb_dnsbl_unapplied");

		$this->update();

		$this->assertSame(1, substr_count($this->log(), 'Could not record what this Update has not applied yet'), $this->log());
		$this->assertSame(['one.example.com', 'two.example.com'], $this->published());
	}

	/** @return iterable<string,array{string,string,string}> setting, step, kind of the next pass */
	public static function unfinishedSteps(): iterable
	{
		foreach (['_255' => 'installedpackages/pfblockerngipsettings/config/0/enable_dup', '_255_agg' => 'installedpackages/pfblockerngipsettings/config/0/enable_agg',
			'_rep' => 'installedpackages/pfblockerngreputation/config/0/enable_rep'] as $step => $path) {
			foreach (['a full Update', 'a scheduled Update that is not due', 'a Force Reload', 'an Update that downloads the same rows'] as $next) {
				yield "{$step}, then {$next}" => [$path, $step, $next];
			}
		}
	}

	/**
	 * Given a Force Reload that ended inside the step that works on the built list of one feed
	 * When the next Update runs, whatever its kind
	 * Then the list is built again from its download, and the table holds what the step makes of it.
	 */
	#[DataProvider('unfinishedSteps')]
	public function testAListWhoseOwnStepDidNotEndIsBuiltAgain(string $path, string $step, string $next): void
	{
		$this->feed("192.0.2.1\n198.51.100.7\n");
		$this->settle();
		$this->recordScriptCalls('case "$1" in _*) sed -i \'s,^198.51.100.7$,198.51.100.0/24,\' "$d/deny/$2.txt" ;; '
			. 'recompute) while read -r s _; do cp "$s" "$d/deny/$(basename "$s" .snap).txt"; done < "$3" ;; esac');
		config_set_path($path, 'on');
		$reload = static fn () => PfbConfig::writeSystem('gen/pfb_reuse', 'on');
		$end = $this->atCall("{$step} Feed_v4");
		$this->update(static function () use ($reload, $end): void {
			$reload();
			$end();
		});
		$this->assertStringContainsString('198.51.100.7', (string) file_get_contents("{$GLOBALS['pfb']['denydir']}/Feed_v4.txt"), 'given: the list is built, its step has not run');

		if ($next === 'a Force Reload') {
			$reload();
		} elseif ($next === 'an Update that downloads the same rows') {
			touch("{$GLOBALS['pfb']['denydir']}/Feed_v4.update");
		} elseif ($next !== 'a full Update') {
			$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
			$GLOBALS['pfb']['scheduled_selected_ids'] = [];
		}
		$this->update();

		$this->assertSame(['192.0.2.1', '198.51.100.0/24'], $this->table(), $this->log());
		if ($next !== 'an Update that downloads the same rows') {
			$this->assertStringNotContainsString('Downloading', $this->log(), 'no new download');
		}
	}

	public function testAListWithoutADeDuplicationCopyIsNotBuiltAgainWhenNothingWaits(): void
	{
		$this->feed("192.0.2.1\n192.0.2.2\n");
		$this->settle();
		unlink("{$GLOBALS['pfb']['snapdir']}/Feed_v4.snap");

		$this->update();

		$this->assertMatchesRegularExpression('/\[ Feed_v4 \]\s+exists\./', $this->log());
	}

	/** The pass that builds a waiting list again reads its last download, so a newer one that is due still comes. */
	public function testAListBuiltAgainKeepsTheMarkOfAFeedThatIsDue(): void
	{
		$this->feed("192.0.2.1\n192.0.2.2\n");
		$this->settle();
		unlink("{$GLOBALS['pfb']['snapdir']}/Feed_v4.snap");
		file_put_contents("{$this->dir}/pfb_ip_unapplied", self::TABLE . "\n");
		$this->feed("192.0.2.1\n198.51.100.7\n");
		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		$GLOBALS['pfb']['scheduled_selected_ids'] = [];
		$this->update();
		$this->assertSame(['192.0.2.1', '192.0.2.2'], $this->table(), 'given: the feed is not due');
		$this->assertFileExists("{$GLOBALS['pfb']['denydir']}/Feed_v4.update");

		unset($GLOBALS['pfb']['scheduled_runtime_cron'], $GLOBALS['pfb']['scheduled_selected_ids']);
		$this->update();

		$this->assertSame(['192.0.2.1', '198.51.100.7'], $this->table(), $this->log());
	}

	/** @return array<string,array{callable(string): mixed}> */
	public static function stageFailures(): array
	{
		return [
			'the new file cannot be written whole' => [static fn (string $list) => symlink('/dev/full', "{$list}.bk")],
			'the new file cannot take its place'   => [static fn (string $list) => unlink("{$list}.txt") && mkdir("{$list}.txt")],
		];
	}

	#[DataProvider('stageFailures')]
	public function testAListThatIsNotReplacedLeavesNoStagedFile(callable $block): void
	{
		$list = "{$this->dir}/deny/Feed_v4";
		file_put_contents("{$list}.txt", "192.0.2.1\n");
		file_put_contents("{$list}.copy", "192.0.2.1\n");
		$block($list);

		$this->assertFalse(pfb_list_stage("{$list}.txt", "192.0.2.2\n", "{$list}.copy"));

		$this->assertFalse(is_link("{$list}.bk") || file_exists("{$list}.bk"));
		$this->assertSame(is_dir("{$list}.txt"), !file_exists("{$list}.copy"), 'the copy of the list before goes only when the list is about to be replaced');
	}

	/** The row's staging region of the IP loop, run on its own: a post-script changed the download, then the list cannot be written. */
	public function testAFailedListStillPutsThePostScriptsDownloadBack(): void
	{
		$source = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$start = strpos($source, "// Restore Original Downloaded file after Post Script function");
		$end = strpos($source, "if (!empty(\$ip_data)) {\n\t\t\t\t\t\t\t\t// Save List to '.txt'", (int) $start);
		$this->assertNotFalse($start);
		$this->assertNotFalse($end);
		$region = substr($source, $start, $end - $start);
		$file_dwn = "{$this->dir}/orig/Feed_v4";
		file_put_contents("{$file_dwn}.orig", "changed by the script\n");
		file_put_contents("{$file_dwn}.orig.post", "192.0.2.1\n");
		mkdir("{$this->dir}/deny/Feed_v4.bk");
		(static function () use ($region, $file_dwn): void {
			global $pfb;
			[$pfb_post_staged, $ip_data, $alias, $header] = [TRUE, "192.0.2.1\n", 'pfB_Probe_v4', 'Feed_v4'];
			[$pfbfolder, $row] = [$pfb['denydir'], ['state' => 'Enabled']];
			eval("foreach ([0] as \$once) {\n{$region}\n}");
		})();

		$this->assertStringContainsString('could not be written whole', $this->log(), 'given: the list failed');
		$this->assertSame("192.0.2.1\n", file_get_contents("{$file_dwn}.orig"));
	}

	public function testAFeedIsReadAgainWhenTheUpdateEndedBeforeItsListWasBuilt(): void
	{
		$this->feed("192.0.2.1\n192.0.2.2\n");
		$this->settle();
		$this->assertSame(['192.0.2.1', '192.0.2.2'], $this->table(), 'given: the feed is loaded');

		$this->feed("192.0.2.1\n198.51.100.7\n");
		$this->update($this->atGrep('Feed_v4.orig'));	// the row count of the download, read once its lines are parsed
		$this->assertStringNotContainsString('198.51.100.7', (string) file_get_contents("{$GLOBALS['pfb']['denydir']}/Feed_v4.txt"), 'given: the new list is not built');

		$this->update();

		$this->assertStringNotContainsString('unchanged after normalization', $this->log());
		$this->assertSame(['192.0.2.1', '198.51.100.7'], $this->table(), $this->log());
	}

	public function testAFeedWithTheSameRowsIsStillNotReadAgain(): void
	{
		$this->feed("192.0.2.1\n192.0.2.2\n");
		$this->settle();
		foreach (["192.0.2.1\r\n192.0.2.2\r\n", "192.0.2.1\n192.0.2.2\n"] as $rows) {
			$this->feed($rows);
			$this->update();
			$this->assertStringContainsString('unchanged after normalization', $this->log());
			$this->assertFileDoesNotExist("{$GLOBALS['pfb']['denydir']}/Feed_v4.update");
		}
	}

	public function testAnIpListThatCannotBeWrittenIsBuiltByTheNextUpdate(): void
	{
		$this->feed("192.0.2.1\n192.0.2.2\n");
		$this->settle();
		$staged = "{$GLOBALS['pfb']['denydir']}/Feed_v4.bk";
		$this->feed("192.0.2.1\n198.51.100.7\n");
		mkdir($staged);
		$this->update();
		$this->assertSame(['192.0.2.1', '192.0.2.2'], $this->table(), 'the last good list stays');
		$this->assertStringContainsString('could not be written whole', $this->log());
		rmdir($staged);

		$this->update();

		$this->assertSame(['192.0.2.1', '198.51.100.7'], $this->table(), $this->log());
	}

	// ---- GeoIP continents and Aggregated aliases ------------------------------------------

	private const CONTINENT = 'pfB_Africa_v4';
	private const AGGREGATE = 'pfB_Deny_Aggregated_v4';

	/** The continent Africa as an Alias Deny group of one country file that holds $rows. */
	private function africa(string $rows): void
	{
		$GLOBALS['pfb']['ccdir']     = "{$this->dir}/cc";
		$GLOBALS['pfb']['geoip_tmp'] = "{$this->dir}/pfb_continent";
		@mkdir("{$this->dir}/cc");
		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", $rows);
		config_set_path('installedpackages/pfblockerngafrica/config/0', ['action' => 'Alias_Deny', 'countries4' => 'ZZ', 'countries6' => '',
			'aliaslog' => 'enabled', 'stateremoval' => 'enabled', 'autoproto_in' => '', 'agateway_in' => 'default', 'aaddr_in' => '',
			'aports_in' => '', 'autoproto_out' => '', 'agateway_out' => 'default', 'aaddr_out' => '', 'aports_out' => '']);
	}

	/** @return array<string,array{string}> */
	public static function continentSteps(): array
	{
		return ['inside the step on its list' => ['cidr_aggregate pfB_Africa_v4'], 'before its table is loaded' => ['pfB_Africa_v4 -T replace']];
	}

	#[DataProvider('continentSteps')]
	public function testTheNextUpdateLoadsAContinentAnEndedUpdateHadBuilt(string $step): void
	{
		$this->recordScriptCalls('[ "$1" = cidr_aggregate ] && sed -i \'s,^198.51.100.7$,198.51.100.0/24,\' "$d/deny/$2.txt"');
		PfbConfig::writeSystem('ip/enable_agg', PfbToggle::On);
		$this->saveCustomList("203.0.113.1\n");
		$this->africa("192.0.2.8\n");
		$this->settle();
		$this->assertSame(['192.0.2.8'], $this->table(self::CONTINENT), 'given: the continent is loaded');

		$this->africa("192.0.2.8\n198.51.100.7\n");
		$this->update($this->atCall($step));
		$this->assertSame(['192.0.2.8'], $this->table(self::CONTINENT), 'given: the ended Update did not load the change');

		$this->update();

		$this->assertSame(['192.0.2.8', '198.51.100.0/24'], $this->table(self::CONTINENT), $this->log());
		$this->update();
		$this->assertStringContainsString('No changes to Aliases', $this->log(), 'a later Update has nothing left to load');
	}

	/** De-Duplication takes rows out of a continent after it is built, and publishes it a second time in the same Update. */
	#[DataProvider('continentSteps')]
	public function testAContinentThatWaitsHoldsWhatDeDuplicationLeft(string $step): void
	{
		$this->recordScriptCalls('case "$1" in cidr_aggregate) sed -i \'s,^198.51.100.7$,198.51.100.0/24,\' "$d/deny/$2.txt" ;; '
			. 'recompute) while read -r s _; do grep -vx 203.0.113.1 "$s" > "$d/deny/$(basename "$s" .snap).txt"; done < "$3"; cp "$d/snap/Probe_custom_v4.snap" "$d/deny/Probe_custom_v4.txt" ;; esac');
		PfbConfig::writeSystem('ip/enable_agg', PfbToggle::On);
		PfbConfig::writeSystem('ip/enable_dup', PfbToggle::On);
		$this->saveCustomList("203.0.113.1\n");
		$this->africa("192.0.2.8\n203.0.113.1\n");
		$this->settle();
		$this->assertSame(['192.0.2.8'], $this->table(self::CONTINENT), 'given: the row the Custom List has left the continent');
		$this->africa("192.0.2.8\n198.51.100.7\n203.0.113.1\n");
		$this->update($this->atCall($step));
		$GLOBALS['pfb']['save'] = TRUE;
		sync_package_pfblockerng();
		$GLOBALS['pfb']['save'] = FALSE;
		$this->assertSame(['192.0.2.8'], $this->table(self::CONTINENT), 'given: the Save does not load it');
		$this->assertNotContains(self::CONTINENT, $GLOBALS['pfb']['changed_ip_aliases'], 'the Save tells no hook of a change its table does not have');
		$this->assertSame([self::CONTINENT], pfb_ip_unapplied(), 'the continent still waits');

		$this->update();

		$this->assertSame(['192.0.2.8', '198.51.100.0/24'], $this->table(self::CONTINENT), $this->log());
		$this->assertSame(['203.0.113.1'], $this->table());
		$this->update();
		$this->assertStringContainsString('No changes to Aliases', $this->log(), 'a later Update has nothing left to load');
	}

	public function testAContinentWhoseAliasFileStaysUnwrittenIsLoadedOnceItIsWritten(): void
	{
		$this->saveCustomList("203.0.113.1\n");
		$this->africa("192.0.2.8\n");
		$this->settle();
		$this->africa("192.0.2.9\n");
		$undo = $this->blockAliasFile(self::CONTINENT);
		$this->update();
		$this->update();
		$this->assertStringNotContainsString('pfB_Africa_v4 -T replace', (string) file_get_contents("{$this->dir}/pfctl.log"), 'the table is left alone while its alias file is the old one');
		$undo();

		$this->update();

		$this->assertSame(['192.0.2.9'], $this->table(self::CONTINENT), $this->log());
	}

	/** One Custom List and the Aggregated alias of the Deny lists; its shell step joins the member files. */
	private function seedAggregate(): void
	{
		$this->recordScriptCalls('[ "$1" = aggregate ] && { xargs cat < "$3" | sort -u > "$4"; cp "$4" "$5"; }');
		PfbConfig::writeSystem('gen/pfb_agg_types', 'Deny');
		$this->saveCustomList("192.0.2.1\n");
		$this->settle();
		$this->assertSame(['192.0.2.1'], $this->table(self::AGGREGATE), 'given: the Aggregated alias is loaded');
	}

	public function testTheNextUpdateLoadsAnAggregatedAliasAnEndedUpdateHadBuilt(): void
	{
		$this->seedAggregate();
		$this->saveCustomList("192.0.2.1\n198.51.100.7\n");
		$this->update($this->atCall(self::AGGREGATE . ' -T replace'));
		$this->assertStringContainsString('198.51.100.7', (string) file_get_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::AGGREGATE . '.txt'), 'given: its alias file is written');
		$this->assertSame(['192.0.2.1'], $this->table(self::AGGREGATE), 'given: its table is not loaded');

		$this->update();

		$this->assertSame(['192.0.2.1', '198.51.100.7'], $this->table(self::AGGREGATE), $this->log());
	}

	public function testBuildingAnAggregatedAliasKeepsTheOtherAliasesWaiting(): void
	{
		$this->seedAggregate();
		PfbConfig::writeSystem('ip/enable_dup', PfbToggle::On);	// a Save reads every alias from its member files again
		file_put_contents("{$GLOBALS['pfb']['denydir']}/Probe_custom_v4.txt", "192.0.2.1\n198.51.100.7\n");

		$GLOBALS['pfb']['save'] = TRUE;
		sync_package_pfblockerng();
		$GLOBALS['pfb']['save'] = FALSE;

		$this->assertSame([self::TABLE], pfb_ip_unapplied());
	}

	/** A pass that finds nothing changed, a Save too, loads no Aggregated table and leaves nothing waiting. */
	public function testAnUnchangedAggregatedAliasIsNotLoadedAgain(): void
	{
		$this->seedAggregate();
		$GLOBALS['pfb']['save'] = TRUE;
		sync_package_pfblockerng();
		$GLOBALS['pfb']['save'] = FALSE;
		$this->assertSame([], pfb_ip_unapplied(), 'after a Save');

		$this->update();

		$this->assertStringNotContainsString(self::AGGREGATE . ' -T replace', (string) file_get_contents("{$this->dir}/pfctl.log"));
		$this->assertNotContains(self::AGGREGATE, $GLOBALS['pfb']['changed_ip_aliases']);
	}

	// ---- DNSBL -------------------------------------------------------------------------

	/** DNSBL on, the Resolver running with the module, one published Custom List. */
	private function seedDnsbl(): void
	{
		foreach ($GLOBALS['pfb'] as $key => $value) {
			if (is_string($value) && str_starts_with($value, '/var/unbound/')) {
				$GLOBALS['pfb'][$key] = "{$this->dir}/" . basename($value);
			}
		}
		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
		$GLOBALS['pfb']['chroot_cmd'] = '/bin/echo';
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$grep = "{$this->dir}/bin/mounted-grep.sh";	// the library folders read as mounted
		file_put_contents($grep, "#!/bin/sh\ncase \"\$1\" in {$this->dir}/usr/local/*|{$this->dir}/lib) echo \"\$1\"; exit 0 ;; esac\nexec {$GLOBALS['pfb']['grep']} \"\$@\"\n");
		chmod($grep, 0755);
		$GLOBALS['pfb']['grep'] = $grep;
		PfbConfig::write('dnsbl/pfb_dnsbl', 'on');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', 'on');
		config_set_path('unbound/enable', '');
		foreach (['whitelist' => '', 'tld_wildcard' => '', 'tld_wildcard_blacklist' => '', 'tld_wildcard_exclusion' => ''] as $key => $value) {
			config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", $value);
		}
		$this->saveDnsblList("one.example.com\n");
		$this->settle();
		$this->assertSame(['one.example.com'], $this->published(), 'given: the list is published');
	}

	private function saveDnsblList(string $rows): void
	{
		config_set_path('installedpackages/pfblockerngdnsbl/config', [['aliasname' => 'Probe', 'action' => 'unbound', 'cron' => 'EveryDay',
			'logging' => 'disabled_log', 'order' => 'default', 'filter_top1m' => '', 'row' => [], 'custom' => base64_encode($rows)]]);
		touch("{$GLOBALS['pfb']['dnsdir']}/Probe_custom.update");
	}

	/** @return list<string> the names of the manifest the resolver reads */
	private function published(): array
	{
		$manifest = json_decode((string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE);
		$names = [];
		foreach ($manifest['feeds'] as $feed) {
			array_push($names, ...(file("{$this->dir}/{$feed['raw']}", FILE_IGNORE_NEW_LINES) ?: []));
		}
		return $names;
	}

	/** End the Update when it reads the RAM size, which the publication does before it replaces the manifest. */
	private static function atPublication(): callable
	{
		return static function (): void {
			$GLOBALS['pfb_test_sysctl'] = new class implements ArrayAccess {
				public function offsetExists(mixed $o): bool { $o === 'hw.usermem' && posix_kill(getmypid(), SIGKILL); return FALSE; }
				public function offsetGet(mixed $o): mixed { return NULL; }
				public function offsetSet(mixed $o, mixed $v): void {}
				public function offsetUnset(mixed $o): void {}
			};
		};
	}

	/** @return array<string,array{bool}> */
	public static function passKinds(): array
	{
		return ['an Update' => [FALSE], 'a scheduled Update' => [TRUE]];
	}

	#[DataProvider('passKinds')]
	public function testTheNextUpdatePublishesADnsblListAnEndedUpdateHadBuilt(bool $scheduled): void
	{
		$this->seedDnsbl();
		$this->saveDnsblList("one.example.com\ntwo.example.com\n");
		$this->update(self::atPublication());
		$this->assertSame(['one.example.com'], $this->published(), 'given: the ended Update did not publish the change');

		if ($scheduled) {
			$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
			$GLOBALS['pfb']['scheduled_selected_ids'] = [];
		}
		$this->update();

		$this->assertSame(['one.example.com', 'two.example.com'], $this->published(), $this->log());
		$this->assertStringContainsString(self::RELOADED, $this->log(), 'the resolver loads it');
		$this->update();
		$this->assertStringNotContainsString('Assembling DNSBL database', $this->log(), 'a later Update has nothing left to publish');
	}

	public function testTheNextUpdateReloadsTheResolverForAPublishedListItNeverLoaded(): void
	{
		$this->seedDnsbl();
		$this->saveDnsblList("one.example.com\ntwo.example.com\n");
		$this->update($this->atGrep('/usr/local/bin'));	// the mount check, between the publication and the reload
		$this->assertSame(['one.example.com', 'two.example.com'], $this->published(), 'given: the ended Update had published');

		$this->update();

		$this->assertStringContainsString(self::RELOADED, $this->log(), 'the resolver still holds the previous list');
		$this->update();
		$this->assertStringNotContainsString(self::RELOADED, $this->log(), 'it is loaded once');
	}

	public function testAListWhosePublicationFailedIsPublishedByALaterUpdate(): void
	{
		$this->seedDnsbl();
		$this->saveDnsblList("one.example.com\ntwo.example.com\n");
		$raw = $GLOBALS['pfb']['unbound_py_rawdir'];
		$GLOBALS['pfb']['unbound_py_rawdir'] = "{$this->dir}/missing/raw";
		$this->update();
		$this->assertSame(['one.example.com'], $this->published(), 'given: the publication failed');

		// It fails again: that holds no other change back.
		PfbConfig::writeSystem('dnsbl/whitelist', base64_encode("allowed.example.com\n"));
		$this->update();
		$this->assertSame(['one.example.com'], $this->published(), 'given: it failed again');
		$this->assertStringContainsString('allowed.example.com', (string) file_get_contents($GLOBALS['pfb']['unbound_py_wh']));
		$this->assertStringContainsString(self::RELOADED, $this->log(), 'the whitelist is applied');

		$GLOBALS['pfb']['unbound_py_rawdir'] = $raw;
		$this->update();
		$this->assertSame(['one.example.com', 'two.example.com'], $this->published(), $this->log());
	}

	/** Every Update tries a waiting list again. A cause that stays is logged each time, and told in a notice once per changed list and cause. */
	public function testAWaitingListRepeatsNoNoticeAndLeavesNoFilesBehind(): void
	{
		$this->seedDnsbl();
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		$this->saveDnsblList("one.example.com\ntwo.example.com\n");
		$this->update();
		$this->assertSame(1, $this->publishNotices(), 'the refusal is told');
		$files = scandir($this->dir);

		for ($i = 0; $i < 3; $i++) {
			$this->update();
			$this->assertStringContainsString('DNSBL update not published', $this->log(), 'it is tried again and logged');
			$this->assertStringNotContainsString(self::RELOADED, $this->log(), 'nothing new for the resolver to load');
		}
		$this->assertSame(1, $this->publishNotices(), 'the same refusal is not told again');
		$this->assertSame($files, scandir($this->dir), 'a refused publication leaves nothing behind');

		$sources = $GLOBALS['pfb']['unbound_py_sources'];
		$GLOBALS['pfb']['unbound_py_sources'] = "{$this->dir}/missing/sources.json";
		unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		$this->update();
		$this->assertSame(2, $this->publishNotices(), 'another cause is told');
		$GLOBALS['pfb']['unbound_py_sources'] = $sources;
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';

		$this->saveDnsblList("one.example.com\nthree.example.com\n");
		$this->update();
		$this->assertSame(3, $this->publishNotices(), 'a list changed since: told');
		$this->assertSame(['one.example.com'], $this->published());
	}

	private function publishNotices(): int
	{
		return count(array_filter($GLOBALS['pfb_test_file_notices'],
			static fn (array $n): bool => str_contains($n['notice'], 'DNSBL update not applied') || $n['notice'] === PFB_DNSBL_UPDATE_FAILED_NOTICE));
	}

	/** A full disk keeps no record of what was told; the first Update tells it, and the ones that only try again log it. */
	public function testAWaitingListRepeatsNoNoticeWhenItsRecordCannotBeWritten(): void
	{
		$this->seedDnsbl();
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		mkdir("{$this->dir}/pfb_dnsbl_told");
		$this->saveDnsblList("one.example.com\ntwo.example.com\n");

		for ($i = 0; $i < 4; $i++) {
			$this->update();
			$this->assertStringContainsString('DNSBL update not published', $this->log());
		}
		$this->assertSame(1, $this->publishNotices());

		rmdir("{$this->dir}/pfb_dnsbl_told");	// room again
		$this->update();
		$this->assertSame(2, $this->publishNotices(), 'told once more, now that it is recorded');
		$this->update();
		$this->assertSame(2, $this->publishNotices());
	}

	public function testAListBuiltByAnEndedUpdateIsToldThoughTheListBeforeWasRefusedToo(): void
	{
		$this->seedDnsbl();
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		$this->saveDnsblList("one.example.com\ntwo.example.com\n");
		$this->update();
		$this->assertSame(1, $this->publishNotices(), 'given: the first list is refused');
		$this->saveDnsblList("one.example.com\nthree.example.com\n");
		$this->update(self::atPublication());

		$this->update();

		$this->assertSame(2, $this->publishNotices());
	}

	/** A setting that the manifest carries is refused: told once, until it changes again, is taken back or goes out. */
	public function testARefusedSettingIsToldOncePerChange(): void
	{
		$this->seedDnsbl();
		$log = function (string $mode): void {
			config_set_path('installedpackages/pfblockerngdnsbl/config/0/logging', $mode);
			$this->update();
		};
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		foreach ([['nxdomain_log', 1], ['nxdomain_log', 1], ['nodata_log', 2], ['nodata_log', 2], ['disabled_log', 2], ['nodata_log', 3]] as $i => [$mode, $told]) {
			$log($mode);
			$this->assertSame($told, $this->publishNotices(), "Update {$i}: {$mode}; " . $this->log());
		}
		unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		$this->update();
		$log('disabled_log');
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';

		$log('nodata_log');

		$this->assertSame(4, $this->publishNotices(), 'it went out since: told');
	}

	public function testNothingWaitsOnceDnsblIsTurnedOff(): void
	{
		$this->seedDnsbl();
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		$this->saveDnsblList("one.example.com\ntwo.example.com\n");
		$this->update();
		$this->assertFileExists("{$this->dir}/pfb_dnsbl_unapplied", 'before-state: the refused list waits');
		PfbConfig::write('dnsbl/pfb_dnsbl', '');

		$this->update();

		$this->assertFileDoesNotExist("{$this->dir}/pfb_dnsbl_unapplied");
	}

	/** Two groups: a feed of $feed names, read from a file, and a Custom List of $custom names. Only what changed is built again. */
	private function saveFeedAndList(int $feed, int $custom): void
	{
		$names = static fn (string $prefix, int $count): string => implode('', array_map(static fn (int $i): string => "{$prefix}{$i}.example.com\n", range(1, $count)));
		$group = static fn (string $name, array $row, string $list): array => ['aliasname' => $name, 'action' => 'unbound', 'cron' => 'EveryDay',
			'logging' => 'disabled_log', 'order' => 'default', 'filter_top1m' => '', 'row' => $row, 'custom' => base64_encode($list)];
		$source = "{$this->dir}/domains.txt";
		if ((string) @file_get_contents($source) !== $names('f', $feed)) {
			file_put_contents($source, $names('f', $feed));
			touch("{$GLOBALS['pfb']['dnsdir']}/Big.update");
		}
		if (base64_decode((string) config_get_path('installedpackages/pfblockerngdnsbl/config/1/custom', '')) !== $names('c', $custom)) {
			touch("{$GLOBALS['pfb']['dnsdir']}/Own_custom.update");
		}
		config_set_path('installedpackages/pfblockerngdnsbl/config', [
			$group('Feeds', [['format' => 'auto', 'state' => 'Enabled', 'url' => $source, 'header' => 'Big']], ''),
			$group('Own', [], $names('c', $custom)),
		]);
	}

	/** @return array{f:int,c:int} how many names of the feed and of the Custom List the resolver reads */
	private function publishedOfEach(): array
	{
		$of = fn (string $prefix): int => count(array_filter($this->published(), static fn (string $name): bool => $name[0] === $prefix));
		return ['f' => $of('f'), 'c' => $of('c')];
	}

	/** @return array<string,int> group => the count the dashboard shows */
	private function groupCounts(): array
	{
		$counts = array_map(intval(...), array_column($GLOBALS['pfb']['dnsbl_info_stats'], 'entries', 'groupname'));
		return array_intersect_key($counts, ['DNSBL_Feeds' => 0, 'DNSBL_Own' => 0]);
	}

	private function ramForNames(int $names): void
	{
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (64 * 1024 * 1024 + 320 * $names);
	}

	/** @return list<string> the open publish entries of the sync status ledger */
	private function publishEntries(): array
	{
		return array_column(array_filter(pfb_sync_status_list_open($GLOBALS['pfb']['dbdir'], 'dnsbl'),
			static fn (array $e): bool => $e['stage'] === 'publish'), 'message');
	}

	/** @return iterable<string,array{bool,bool}> */
	public static function heldPasses(): iterable
	{
		yield 'an Update' => [FALSE, FALSE];
		yield 'a scheduled Update' => [TRUE, FALSE];
		yield 'an Update, with Wildcard Blocking' => [FALSE, TRUE];
	}

	/**
	 * issue #6019. Given a feed that has grown too large for RAM and a changed Custom List
	 * When an Update runs
	 * Then the Custom List goes out and the feed keeps its last list; it is tried again at each Update, without a reload or a
	 * second notice, and goes out once it fits although nothing changed since.
	 */
	#[DataProvider('heldPasses')]
	public function testAFeedThatDoesNotFitWaitsAloneAndGoesOutOnceItFits(bool $scheduled, bool $wildcard): void
	{
		$this->seedDnsbl();
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/tld_wildcard', $wildcard ? 'on' : '');
		$this->saveFeedAndList(3, 1);
		$this->settle();
		$this->assertSame(['f' => 3, 'c' => 1], $this->publishedOfEach(), 'before-state: ' . $this->log());
		$this->assertSame(['DNSBL_Feeds' => 3, 'DNSBL_Own' => 1], $this->groupCounts(), 'before-state');

		$this->ramForNames(50);
		$this->saveFeedAndList(100, 2);
		PfbConfig::writeSystem('dnsbl/whitelist', base64_encode("allowed.example.com\n"));
		$this->update();

		$this->assertSame(['f' => 3, 'c' => 2], $this->publishedOfEach(), $this->log());
		$this->assertStringContainsString('allowed.example.com', (string) file_get_contents($GLOBALS['pfb']['unbound_py_wh']));
		$this->assertStringContainsString(self::RELOADED, $this->log(), 'the resolver loads the rest');
		$this->assertSame(['DNSBL_Feeds' => 3, 'DNSBL_Own' => 2], $this->groupCounts(), 'the counts are those of the lists in use');
		$this->assertCount(1, $this->publishEntries());
		$this->assertStringContainsString('Big', $this->publishEntries()[0]);
		$notices = count($GLOBALS['pfb_test_file_notices']);

		if ($scheduled) {
			$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
			$GLOBALS['pfb']['scheduled_selected_ids'] = [];
		}
		for ($i = 0; $i < 2; $i++) {
			$this->update();
			$this->assertStringContainsString('Assembling DNSBL database', $this->log(), 'it is tried again');
			$this->assertStringContainsString('Big', $this->log());
			$this->assertStringNotContainsString(self::RELOADED, $this->log(), 'nothing new for the resolver to load');
			$this->assertSame(['f' => 3, 'c' => 2], $this->publishedOfEach());
			$this->assertSame(['DNSBL_Feeds' => 3, 'DNSBL_Own' => 2], $this->groupCounts());
			$this->assertCount(1, $this->publishEntries());
		}
		$this->assertCount($notices, $GLOBALS['pfb_test_file_notices'], 'told once');

		$this->ramForNames(1000);
		$this->update();

		$this->assertSame(['f' => 100, 'c' => 2], $this->publishedOfEach(), $this->log());
		$this->assertStringContainsString(self::RELOADED, $this->log());
		$this->assertSame(['DNSBL_Feeds' => 100, 'DNSBL_Own' => 2], $this->groupCounts());
		$this->assertSame([], $this->publishEntries());
		$this->update();
		$this->assertStringNotContainsString('Assembling DNSBL database', $this->log(), 'nothing waits any more');
	}

	/** issue #6019: no list is built when a waiting feed goes out, and the resolver must load it all the same. */
	public function testTheNextUpdateLoadsAFeedThatWentOutInAnUpdateThatEnded(): void
	{
		$this->seedDnsbl();
		$this->saveFeedAndList(3, 1);
		$this->settle();
		$this->ramForNames(50);
		$this->saveFeedAndList(100, 1);
		$this->update();
		$this->assertSame(['f' => 3, 'c' => 1], $this->publishedOfEach(), 'given: the feed waits');
		$this->ramForNames(1000);
		$grep = $GLOBALS['pfb']['grep'];
		$this->update($this->atGrep('/usr/local/bin'));	// the mount check, between the publication and the reload
		$GLOBALS['pfb']['grep'] = $grep;
		$this->assertSame(['f' => 100, 'c' => 1], $this->publishedOfEach(), 'given: the ended Update had published');

		$this->update();

		$this->assertStringContainsString(self::RELOADED, $this->log(), 'the resolver still holds the last list');
		$this->update();
		$this->assertStringNotContainsString(self::RELOADED, $this->log(), 'it is loaded once');
	}

	/** issue #6019: a feed that waits is no update of the other groups, so their time on the dashboard stays. */
	public function testAFeedThatWaitsLeavesTheTimeOfTheGroupsAlone(): void
	{
		$this->seedDnsbl();
		$this->ramForNames(50);
		$this->saveFeedAndList(100, 2);
		$this->update();
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info']);
		$db->exec("UPDATE dnsbl SET timestamp = '2020-01-01 00:00:00'");
		$db->close();

		$this->update();

		$this->assertStringContainsString('Assembling DNSBL database', $this->log(), 'given: it is tried again');
		$times = array_column($GLOBALS['pfb']['dnsbl_info_stats'], 'timestamp', 'groupname');
		$this->assertSame(['2020-01-01 00:00:00', '2020-01-01 00:00:00'], [$times['DNSBL_Feeds'], $times['DNSBL_Own']]);
	}

	/** issue #6019: a full disk keeps no record of what was told; the Updates that only try again log it. */
	public function testAFeedThatWaitsRepeatsNoNoticeWhenItsRecordCannotBeWritten(): void
	{
		$this->seedDnsbl();
		$this->ramForNames(50);
		mkdir("{$this->dir}/pfb_dnsbl_held");
		$this->saveFeedAndList(100, 2);

		for ($i = 0; $i < 3; $i++) {
			$this->update();
			$this->assertStringContainsString('were held back: Big', $this->log());
		}

		$this->assertCount(1, array_filter($GLOBALS['pfb_test_file_notices'], static fn (array $n): bool => str_contains($n['notice'], 'held back')));
		rmdir("{$this->dir}/pfb_dnsbl_held");
	}

	/** issue #6019: a feed that never had a list in use counts nothing, and the dashboard says so. */
	public function testAFeedThatWaitsWithoutALastListCountsNothing(): void
	{
		$this->seedDnsbl();
		$this->ramForNames(50);
		$this->saveFeedAndList(100, 2);

		$this->update();

		$this->assertSame(['f' => 0, 'c' => 2], $this->publishedOfEach(), $this->log());
		$this->assertSame(['DNSBL_Feeds' => 0, 'DNSBL_Own' => 2], $this->groupCounts());
	}

	/** issue #6019 */
	public function testNoFeedWaitsForRamOnceDnsblIsTurnedOff(): void
	{
		$this->seedDnsbl();
		$this->ramForNames(50);
		$this->saveFeedAndList(100, 2);
		$this->update();
		$this->assertFileExists("{$this->dir}/pfb_dnsbl_held", 'before-state: the feed waits');
		PfbConfig::write('dnsbl/pfb_dnsbl', '');

		$this->update();

		$this->assertFileDoesNotExist("{$this->dir}/pfb_dnsbl_held");
		$this->assertSame([], $this->publishEntries());
	}

	public function testTheAddressesOfAnUnpublishedDnsblListReachTheirAlias(): void
	{
		$this->seedDnsbl();
		PfbConfig::writeSystem('dnsbl/action', 'Deny_Outbound');
		PfbConfig::writeSystem('dnsbl/aliaslog', 'enabled');
		$warnings = [];
		set_error_handler(static function (int $no, string $message) use (&$warnings): bool {
			$warnings[] = $message;
			return TRUE;
		}, E_WARNING);
		$this->update();
		$this->saveDnsblList("one.example.com\n198.51.100.7\n");
		$collected = "{$this->dir}/DNSBLIP_v4.txt";
		$this->assertStringNotContainsString('198.51.100.7', (string) @file_get_contents($collected), 'before-state');
		$had = (string) file_get_contents($collected);
		$this->update(self::atPublication());
		// No double can end the pass between the list and the collection, which run back to back: put the collected file back.
		file_put_contents($collected, $had);
		@unlink("{$collected}.fp");

		$this->update();

		$this->assertStringContainsString('198.51.100.7', (string) file_get_contents($collected), $this->log());
		restore_error_handler();
		$this->assertSame([], array_values(array_filter($warnings, static fn (string $w): bool => str_contains($w, 'Undefined array key'))));
	}

	/**
	 * Given a list whose snapshot is gone and whose live file holds the /24 pMax wrote
	 * When the next Update runs
	 * Then the list is parsed again from its last download, and the /24 is not the source.
	 */
	public function testAMissingSnapshotIsRebuiltFromTheLastDownloadWhenTheLiveFileWasRewritten(): void
	{
		$rows = "192.0.2.21\n198.51.100.9\n";
		$this->feed($rows);
		$this->settle();
		$deny = "{$GLOBALS['pfb']['denydir']}/Feed_v4.txt";
		$snap = "{$GLOBALS['pfb']['snapdir']}/Feed_v4.snap";
		$orig = "{$GLOBALS['pfb']['origdir']}/Feed_v4.orig";
		$this->assertSame($rows, file_get_contents($snap), 'given: the snapshot holds the feed');
		$this->assertFileExists($orig, 'given: the last download is on disk');

		file_put_contents($deny, "192.0.2.0/24\n198.51.100.9\n");
		file_put_contents("{$GLOBALS['pfb']['snapdir']}/Feed_v4.res", "203.0.113.5\n");
		file_put_contents("{$GLOBALS['pfb']['snapdir']}/pmax.applied", "192.0.2 Feed_v4\nend\n");
		unlink($snap);
		PfbConfig::writeSystem('ip/enable_dup', PfbToggle::On);

		$this->update();

		$this->assertSame($rows, file_get_contents($snap), $this->log());
		$this->assertSame($rows, file_get_contents($deny), $this->log());
		$this->assertStringNotContainsString('Downloading', $this->log());
	}

	/** No last download: the rewritten list is left in place, and this pass does not log that again. */
	public function testAMissingSnapshotWithNoLastDownloadStaysUntilTheFeedIsLoaded(): void
	{
		$this->feed("192.0.2.21\n198.51.100.9\n");
		$this->settle();
		$deny = "{$GLOBALS['pfb']['denydir']}/Feed_v4.txt";
		$rewritten = "192.0.2.0/24\n198.51.100.9\n";
		file_put_contents($deny, $rewritten);
		file_put_contents("{$GLOBALS['pfb']['snapdir']}/Feed_v4.rec", "2 0 abc\n");
		unlink("{$GLOBALS['pfb']['snapdir']}/Feed_v4.snap");
		unlink("{$GLOBALS['pfb']['origdir']}/Feed_v4.orig");

		$this->update();

		$this->assertSame($rewritten, file_get_contents($deny), $this->log());
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['snapdir']}/Feed_v4.snap");
		$this->assertStringNotContainsString('stays as it is until its feed is loaded again', $this->log());
	}

	/** Every snapshot is present: a rewritten live file does not make this pass rebuild the list. */
	public function testAPassWhereEverySnapshotIsPresentDoesNotRebuildFromTheDownload(): void
	{
		$rows = "192.0.2.21\n198.51.100.9\n";
		$this->feed($rows);
		$this->settle();
		$deny = "{$GLOBALS['pfb']['denydir']}/Feed_v4.txt";
		$snap = "{$GLOBALS['pfb']['snapdir']}/Feed_v4.snap";
		file_put_contents($deny, "192.0.2.0/24\n");
		file_put_contents("{$GLOBALS['pfb']['snapdir']}/pmax.applied", "192.0.2 Feed_v4\nend\n");

		$this->update();

		$this->assertMatchesRegularExpression('/\[ Feed_v4 \]\s+exists\./', $this->log());
		$this->assertSame($rows, file_get_contents($snap));
	}
}
