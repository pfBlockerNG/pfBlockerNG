<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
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

	/** The list script records its calls in "{dir}/script.log" and works on no list. */
	private function recordScriptCalls(): void
	{
		$d = escapeshellarg($this->dir);
		file_put_contents("{$this->dir}/bin/script.sh", "#!/bin/sh\nd={$d}\n[ -f \"\$d/kill_at\" ] && { case \"\$* \" in *\"\$(cat \"\$d/kill_at\")\"*) kill -9 \"\$(cat \"\$d/pid\")\"; exit 1 ;; esac; }\necho \"\$* \" >> \"\$d/script.log\"\n");
		chmod("{$this->dir}/bin/script.sh", 0755);
		$GLOBALS['pfb']['script'] = "{$this->dir}/bin/script.sh";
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

	public function testAnAliasFileThatCouldNotBeWrittenIsWrittenAndLoadedByTheNextUpdate(): void
	{
		if (posix_getuid() === 0) {
			$this->markTestSkipped('root writes read-only folders');
		}
		$this->feed("192.0.2.1\n192.0.2.2\n");
		$this->settle();
		$this->feed("192.0.2.1\n198.51.100.7\n");
		chmod($GLOBALS['pfb']['aliasdir'], 0555);
		$this->update();
		$this->update();
		$this->assertStringNotContainsString('Updating [ pfB_Probe_v4 ]', $this->log(), 'the table is left alone while its alias file is the old one');
		chmod($GLOBALS['pfb']['aliasdir'], 0755);
		$this->assertSame(['192.0.2.1', '192.0.2.2'], $this->table(), 'given: the table keeps the last list');

		$this->update();

		$this->assertSame(['192.0.2.1', '198.51.100.7'], $this->table(), $this->log());
		$this->update();
		$this->assertStringContainsString('No changes to Aliases', $this->log(), 'a later Update has nothing left to load');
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

	/** @return array<string,array{bool}> */
	public static function unwritableLists(): array
	{
		return ['the list in service is read-only' => [FALSE], 'the new list has no place' => [TRUE]];
	}

	#[DataProvider('unwritableLists')]
	public function testAnIpListThatCannotBeWrittenIsBuiltByTheNextUpdate(bool $blockStage): void
	{
		if (posix_getuid() === 0) {
			$this->markTestSkipped('root writes read-only files');
		}
		$this->feed("192.0.2.1\n192.0.2.2\n");
		$this->settle();
		$list = "{$GLOBALS['pfb']['denydir']}/Feed_v4";
		$this->feed("192.0.2.1\n198.51.100.7\n");
		chmod("{$list}.txt", 0444);
		if ($blockStage) {
			mkdir("{$list}.bk");
		}

		$this->update();
		if ($blockStage) {
			$this->assertSame(['192.0.2.1', '192.0.2.2'], $this->table(), 'the last good list stays');
			$this->assertStringContainsString('could not be written whole', $this->log());
			rmdir("{$list}.bk");
		}
		chmod("{$list}.txt", 0644);
		$this->update();

		$this->assertSame(['192.0.2.1', '198.51.100.7'], $this->table(), $this->log());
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
		file_put_contents($grep, "#!/bin/sh\ncase \"\$1\" in {$this->dir}/usr/local/*) echo \"\$1\"; exit 0 ;; esac\nexec {$GLOBALS['pfb']['grep']} \"\$@\"\n");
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
		if (posix_getuid() === 0) {
			$this->markTestSkipped('root writes read-only files');
		}
		$this->seedDnsbl();
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		touch("{$this->dir}/pfb_dnsbl_unapplied");
		chmod("{$this->dir}/pfb_dnsbl_unapplied", 0444);
		$this->saveDnsblList("one.example.com\ntwo.example.com\n");

		for ($i = 0; $i < 4; $i++) {
			$this->update();
			$this->assertStringContainsString('DNSBL update not published', $this->log());
		}
		$this->assertSame(1, $this->publishNotices());

		chmod("{$this->dir}/pfb_dnsbl_unapplied", 0644);	// room again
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

	public function testTheAddressesOfAnUnpublishedDnsblListReachTheirAlias(): void
	{
		$this->seedDnsbl();
		PfbConfig::writeSystem('dnsbl/action', 'Deny_Outbound');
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
	}
}
