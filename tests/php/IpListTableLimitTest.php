<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * An IP list that holds more networks than pfSense's Firewall Maximum Table Entries is refused while it is read (issue #6016).
 * The last good list, its alias file and its pf table stay; the sync status names the alias until the list fits again.
 *
 * Networks count as the list would load: repeated rows once, a range as its networks, and with CIDR Aggregation on after it.
 * Whole passes run on a temp tree. The pf tables are the files of "{dir}/kernel".
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_ip_list_over_limit')]
#[CoversFunction('pfb_ip_limit_ledger')]
final class IpListTableLimitTest extends TestCase
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
	}

	private const GOOD = "198.51.100.1\n198.51.100.2\n";
	private const LIMIT = 8;

	protected function setUp(): void
	{
		$this->updatePassSetUp();
		$pfb = &$GLOBALS['pfb'];
		$pfb['snapdir']    = "{$this->dir}/snap";
		$pfb['supptxt']    = "{$this->dir}/pfbsuppression.txt";
		$pfb['supptxt_v6'] = "{$this->dir}/pfbsuppression_v6.txt";
		$pfb['script']     = '/usr/bin/true';
		$pfb['iprange']    = "{$this->dir}/bin/iprange.sh";
		unset($pfb);
		mkdir("{$this->dir}/snap");
		mkdir("{$this->dir}/kernel");
		$d = escapeshellarg($this->dir);
		file_put_contents("{$this->dir}/bin/pfctl.sh", <<<SH
			#!/bin/sh
			d={$d}
			[ "\$1" = -s ] && { ls "\$d/kernel"; exit 0; }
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
		$this->limit(self::LIMIT);
	}

	public function testAListOverTheLimitLeavesTheLastGoodListInPlace(): void
	{
		$this->download('Feed', self::GOOD);
		$this->assertSame(self::GOOD, $this->text($this->member('Feed')), 'given: a list within the limit loads');
		$this->assertSame(self::GOOD, $this->text("{$this->dir}/kernel/pfB_Probe_v4"), 'given: its table is loaded');
		$this->assertSame([], $this->open(), 'given: no open entry');

		$log = $this->download('Feed', self::hosts(self::LIMIT + 1));

		$this->assertSame(self::GOOD, $this->text($this->member('Feed')), "the last good list stays, nothing is cut off\n{$log}");
		$this->assertSame(self::GOOD, $this->text("{$GLOBALS['pfb']['aliasdir']}/pfB_Probe_v4.txt"), 'so does the alias file');
		$this->assertSame(self::GOOD, $this->text("{$this->dir}/kernel/pfB_Probe_v4"), 'and the pf table');
		$this->assertStringContainsString('[ Feed_v4 ] More than ' . self::LIMIT . ' networks', $log);
		$this->assertStringContainsString('Firewall Maximum Table Entries', $log);
		$open = $this->open();
		$this->assertSame(['pfB_Probe_v4'], array_keys($open), 'the widget shows the alias');
		$this->assertStringContainsString('Feed_v4', $open['pfB_Probe_v4']);
		$this->assertStringContainsString((string) self::LIMIT, $open['pfB_Probe_v4']);
	}

	public function testAListOfExactlyTheLimitLoads(): void
	{
		$this->download('Feed', self::hosts(self::LIMIT));

		$this->assertSame(self::LIMIT, substr_count($this->text($this->member('Feed')), "\n"));
		$this->assertSame([], $this->open());
	}

	public function testRepeatedRowsCountOnce(): void
	{
		$log = $this->download('Feed', str_repeat(self::hosts(self::LIMIT), 5));

		$this->assertSame(self::LIMIT, count(array_unique(file($this->member('Feed'), FILE_IGNORE_NEW_LINES) ?: [])), $log);
		$this->assertSame([], $this->open());
	}

	public function testARangeCountsAsItsNetworks(): void
	{
		$this->download('Feed', self::GOOD);

		$this->download('Feed', "198.51.100.1-198.51.100.254\n");	// 14 networks

		$this->assertSame(self::GOOD, $this->text($this->member('Feed')));
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open());
	}

	public function testTheRestOfARefusedListIsNotRead(): void
	{
		$log = $this->download('Feed', self::hosts(200) . "300.300.300.300\n");

		$this->assertStringContainsString('More than ' . self::LIMIT . ' networks', $log);
		$this->assertStringNotContainsString('Parse Errors', $log, 'the row that cannot be read stands after the limit');
	}

	public function testTheSameDownloadIsReadAgainAndLoadsOnceItFits(): void
	{
		$this->download('Feed', self::GOOD);
		$over = self::hosts(self::LIMIT + 1);
		$this->download('Feed', $over);
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open(), 'given: the list was refused');
		$this->assertFileExists("{$GLOBALS['pfb']['denydir']}/Feed_v4.update", 'the next check of the feed finds an update');

		$log = $this->pass();
		$this->assertStringContainsString('More than ' . self::LIMIT . ' networks', $log, 'the same download is no unchanged one');
		$this->assertSame(self::GOOD, $this->text($this->member('Feed')));

		$this->limit(self::LIMIT + 1);
		$log = $this->pass();
		$this->assertSame($over, $this->text($this->member('Feed')), "the list loads once it fits\n{$log}");
		$this->assertSame([], $this->open(), 'and its entry closes');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['denydir']}/Feed_v4.update");
	}

	public function testTheEntryStaysOpenInAPassThatDoesNotReadTheList(): void
	{
		$this->download('Feed', self::GOOD);
		$this->download('Feed', self::hosts(self::LIMIT + 1));
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open(), 'given: the list was refused');

		$log = $this->pass('cron');

		$this->assertStringNotContainsString('More than ', $log, 'given: the feed is not due, so it is not read');
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open());
	}

	public function testTheEntryStaysOpenUntilEveryListOfTheAliasFits(): void
	{
		$this->configure([['A', self::hosts(20)], ['B', self::hosts(30)], ['C', self::GOOD]]);
		$this->pass();
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open(), 'given: two of three lists are refused');
		$this->assertSame(self::GOOD, $this->text("{$GLOBALS['pfb']['aliasdir']}/pfB_Probe_v4.txt"), 'the list that fits loads');

		file_put_contents("{$this->dir}/B.src", "198.51.100.200\n");
		$this->pass();
		$this->assertStringContainsString('198.51.100.200', $this->text("{$GLOBALS['pfb']['aliasdir']}/pfB_Probe_v4.txt"), 'given: B fits now');
		$this->assertStringContainsString('A_v4', $this->open()['pfB_Probe_v4'] ?? '', 'A is still refused');

		file_put_contents("{$this->dir}/A.src", "198.51.100.201\n");
		$this->pass();
		$this->assertSame([], $this->open());
	}

	public function testAFirstDownloadOverTheLimitLoadsNothing(): void
	{
		$log = $this->download('Feed', self::hosts(self::LIMIT + 1));

		$this->assertSame('', $this->text($this->member('Feed')), "there is no earlier list, and no part of this one loads\n{$log}");
		$this->assertStringNotContainsString('198.51.100.', $this->text("{$this->dir}/kernel/pfB_Probe_v4"));
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open());

		$log = $this->pass('cron');
		$this->assertStringNotContainsString('More than ', $log, 'the list waits for its schedule, it is not read in each pass');
	}

	public function testAnIpv6ListIsRefusedToo(): void
	{
		$rows = '';
		for ($i = 1; $i <= self::LIMIT + 1; $i++) {
			$rows .= '2606:4700:' . dechex($i) . "::/48\n";
		}
		$log = $this->download('Feed', $rows, 'v6');

		$this->assertStringContainsString('[ Feed_v6 ] More than ' . self::LIMIT . ' networks', $log);
		$this->assertStringNotContainsString('2606:', $this->text($this->member('Feed', 'v6')));
		$this->assertArrayHasKey('pfB_Probe_v6', $this->open());
	}

	public function testACustomListIsRefusedToo(): void
	{
		$group = self::group('Probe', 'Deny_Inbound');
		$group['custom'] = base64_encode(self::GOOD);
		config_set_path('installedpackages/pfblockernglistsv4/config', [$group]);
		$this->pass();
		$this->assertSame(self::GOOD, $this->text($this->member('Probe_custom')), 'given: the Custom List loads');

		$group['custom'] = base64_encode(self::hosts(self::LIMIT + 1));
		config_set_path('installedpackages/pfblockernglistsv4/config', [$group]);
		touch("{$GLOBALS['pfb']['denydir']}/Probe_custom_v4.update");
		$this->pass();

		$this->assertSame(self::GOOD, $this->text($this->member('Probe_custom')));
		$this->assertStringContainsString('Probe_custom_v4', $this->open()['pfB_Probe_v4'] ?? '');
	}

	public function testWithCidrAggregationTheAggregatedNetworksCount(): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_agg', 'on');
		$this->iprange("echo 198.51.100.0/28\n");
		$log = $this->download('Feed', self::hosts(15));
		$fits = $this->text($this->member('Feed'));
		$this->assertSame("198.51.100.0/28\n", $fits, "the list fits once it is aggregated\n{$log}");
		$this->assertSame([], $this->open());

		$this->iprange("cat \"\$1\"\n");
		$this->download('Feed', self::hosts(16));
		$this->assertSame($fits, $this->text($this->member('Feed')), 'one that does not fit is refused');
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open());
	}

	/** The even hosts of a network first, then the odd ones: the first half aggregates to nothing, the whole to one network. */
	public function testAListThatAggregatesOnlyAsAWholeLoads(): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_agg', 'on');
		$this->iprange("[ \"\$(sort -u \"\$1\" | grep -c .)\" = 16 ] && echo 198.51.100.0/28 || cat \"\$1\"\n");
		$this->limit(5);
		$this->download('Feed', "192.0.2.9\n");
		$this->assertSame("192.0.2.9\n", $this->text("{$this->dir}/kernel/pfB_Probe_v4"), 'given: the earlier list is loaded');

		$rows = '';
		foreach ([0, 1] as $odd) {
			for ($i = 0; $i < 16; $i += 2) {
				$rows .= '198.51.100.' . ($i + $odd) . "\n";
			}
		}
		$log = $this->download('Feed', $rows);

		$this->assertSame("198.51.100.0/28\n", $this->text("{$this->dir}/kernel/pfB_Probe_v4"), $log);
		$this->assertSame([], $this->open());
	}

	/** With CIDR Aggregation on a list is read up to four times the limit before it is refused. */
	public function testAggregationHasACeilingToo(): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_agg', 'on');
		$this->iprange("echo run >> {$this->dir}/iprange.log\ncat \"\$1\"\n");
		$this->download('Feed', self::hosts(self::LIMIT));
		$this->assertFileDoesNotExist("{$this->dir}/iprange.log", 'a list within the limit is not aggregated while it is read');

		$log = $this->download('Feed', self::hosts(200) . "300.300.300.300\n");

		$this->assertStringContainsString('More than ' . self::LIMIT . ' networks', $log);
		$this->assertStringNotContainsString('Parse Errors', $log, 'the row that cannot be read stands after the ceiling');
		$this->assertSame(1, substr_count($this->text("{$this->dir}/iprange.log"), 'run'));
	}

	/** While a list is read the bound is four times the limit, and no more than 8 million rows unless the limit is higher. */
	public function testTheCeilingForAggregation(): void
	{
		$this->iprange("cat \"\$1\"\n");
		foreach ([[5, 20], [3000000, 8000000], [9000000, 9000000]] as [$limit, $ceiling]) {
			$checked = 0;
			$rows = str_repeat("198.51.100.1\n", $ceiling);
			$this->assertFalse(pfb_ip_list_over_limit($rows, $checked, $limit, FALSE, TRUE), "{$ceiling} rows, limit {$limit}");
			$checked = 0;
			$rows .= "198.51.100.1\n";
			$this->assertTrue(pfb_ip_list_over_limit($rows, $checked, $limit, FALSE, TRUE), "one row more, limit {$limit}");
		}
	}

	/** The rows are on disk while iprange reads them, so PHP holds them once. */
	public function testAggregationHoldsTheRowsOnce(): void
	{
		$this->iprange("cat \"\$1\"\n");
		$rows = '';
		for ($i = 0; $i < 2000000; $i++) {
			$rows .= long2ip(0x2d000000 + $i * 4) . "/30\n";
		}
		$size = strlen($rows);
		$checked = 0;
		memory_reset_peak_usage();
		$before = memory_get_peak_usage();
		$this->assertFalse(pfb_ip_list_over_limit($rows, $checked, 2000000, TRUE, TRUE));
		$this->assertSame($size, strlen($rows));
		$rows .= "198.51.100.1\n";
		$this->assertTrue(pfb_ip_list_over_limit($rows, $checked, 2000000, TRUE, TRUE));
		$this->assertLessThan(0.5 * $size, memory_get_peak_usage() - $before);
	}

	/** The rows are on disk only while iprange runs. When they cannot be read back whole, no part of them passes as a list. */
	public function testRowsThatCannotBeReadBackAreNoList(): void
	{
		$this->iprange("printf '198.51.100.1\\n' > \"\$1\"\nexit 1\n");
		$checked = 0;
		$rows = self::hosts(6);
		$this->assertTrue(pfb_ip_list_over_limit($rows, $checked, 5, TRUE, TRUE));
		$this->assertSame('', $rows);
		$this->assertSame([], glob("{$this->dir}/pfb_lim_*"));
	}

	/** Without iprange nothing joins the rows later either: more than the limit is too many as soon as it is seen. */
	public function testAListIsNotReadToTheCeilingWhenAggregationFails(): void
	{
		$this->iprange("exit 1\n");
		$checked = 0;
		$rows = str_repeat(self::hosts(6), 4);
		$this->assertTrue(pfb_ip_list_over_limit($rows, $checked, 5, FALSE, TRUE));
		$checked = 0;
		$rows = str_repeat(self::hosts(5), 5);
		$this->assertFalse(pfb_ip_list_over_limit($rows, $checked, 5, FALSE, TRUE));
		$this->assertSame(self::hosts(5), implode("\n", self::sorted($rows)) . "\n", 'the rows are kept');
	}

	public function testTheRowsHeldForAggregationStayWithinTheCeiling(): void
	{
		$this->iprange("printf '198.51.100.0/24\\n'\n");
		$rows = '';
		$checked = $longest = 0;
		for ($i = 0; $i < 5000; $i++) {
			$rows .= '198.51.100.' . ($i % 250) . "\n";
			$this->assertFalse(pfb_ip_list_over_limit($rows, $checked, 10, FALSE, TRUE));
			$longest = max($longest, substr_count($rows, "\n"));
		}
		$this->assertLessThanOrEqual(80, $longest, 'at most twice the ceiling of 40 rows');
	}

	public function testAnAggregationThatFailsCountsTheRows(): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_agg', 'on');
		foreach (["echo 198.51.100.0/28\nexit 1\n", "exit 0\n", "printf '198.51.100.0/28\n198.51.1'\n"] as $body) {
			$this->iprange($body);
			$this->download('Feed', self::hosts(self::LIMIT + 1));
			$this->assertArrayHasKey('pfB_Probe_v4', $this->open(), $body);
			$this->download('Feed', str_repeat(self::hosts(self::LIMIT), 3));
			$this->assertSame([], $this->open(), "{$body}: repeated rows count once");
		}
	}

	public function testARefusedFirstDownloadBesideOtherListsWaitsForItsSchedule(): void
	{
		$this->download('Good', self::GOOD);
		$this->configure([['Good', self::GOOD], ['Feed', self::hosts(self::LIMIT + 1)]]);
		$log = $this->pass();
		$this->assertStringContainsString('[ Feed_v4 ] More than ' . self::LIMIT . ' networks', $log, 'given: the new list is refused');
		$this->assertSame(self::GOOD, $this->text("{$GLOBALS['pfb']['aliasdir']}/pfB_Probe_v4.txt"), 'given: the other list stays');

		$log = $this->pass('cron');
		$this->assertStringNotContainsString('More than ', $log, 'a pass in which it is not due does not read it again');
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open());

		$this->limit(self::LIMIT + 1);
		$log = $this->pass('cron');
		$this->assertStringContainsString('198.51.100.9', $this->text($this->member('Feed')), "a raised limit lets the kept download load\n{$log}");
		$this->assertSame([], $this->open());
	}

	public function testARefusedListDoesNotHoldBackASuppressionChange(): void
	{
		$ip = 'installedpackages/pfblockerngipsettings/config/0';
		config_set_path("{$ip}/suppression", 'on');
		config_set_path("{$ip}/v4suppression", base64_encode("45.33.32.77/32\n"));
		$this->download('Feed', "45.33.32.1\n");
		$rows = '';
		for ($i = 1; $i <= self::LIMIT + 1; $i++) {
			$rows .= "45.33.32.{$i}\n";
		}
		$this->download('Feed', $rows);
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open(), 'given: the list was refused');
		$this->assertStringContainsString('45.33.32.77', $this->text(pfb_supp_applied_path()), 'given: the entry is applied');

		config_set_path("{$ip}/v4suppression", '');
		$this->pass('cron');

		$this->assertSame("45.33.32.1\n", $this->text($this->member('Feed')), 'the last good list stays');
		$this->assertStringNotContainsString('45.33.32.77', $this->text(pfb_supp_applied_path()), 'and the change counts as applied, so later passes do not build the lists again');
	}

	/** @return array<string, array{string, list<string>, string}> family, the hosts of the good list, the suppressed one */
	public static function families(): array
	{
		return [
			'IPv4' => ['v4', ['45.33.32.1', '45.33.32.2', '45.33.32.3'], '/32'],
			'IPv6' => ['v6', ['2606:4700::1', '2606:4700::2', '2606:4700::3'], '/128'],
		];
	}

	/** @param list<string> $hosts */
	#[DataProvider('families')]
	public function testARemovedSuppressionEntryComesBackIntoTheKeptList(string $family, array $hosts, string $mask): void
	{
		$this->suppressDouble();
		$this->suppress($family, "{$hosts[1]}{$mask}\n{$hosts[2]}{$mask}\n");
		$this->download('Feed', implode("\n", $hosts) . "\n", $family);
		$this->assertSame("{$hosts[0]}\n", $this->table($family), 'given: two hosts are suppressed');
		$this->download('Feed', $this->tooMany($family), $family);
		$this->assertArrayHasKey("pfB_Probe_{$family}", $this->open(), 'given: the next download is refused');

		$this->suppress($family, "{$hosts[2]}{$mask}\n");
		$log = $this->pass('cron');

		$this->assertSame("{$hosts[0]}\n{$hosts[1]}\n", $this->table($family), "the host that is no longer suppressed is back, the other one is not\n{$log}");
		$this->assertStringNotContainsString($hosts[1], $this->text(pfb_supp_applied_path()));
		$this->assertArrayHasKey("pfB_Probe_{$family}", $this->open(), 'the download is still refused');

		$log = $this->pass('cron');
		$this->assertStringNotContainsString('More than ', $log, 'the change is applied once');
	}

	/** @param list<string> $hosts */
	#[DataProvider('families')]
	public function testSuppressionTurnedOffWhileTheDownloadIsRefused(string $family, array $hosts, string $mask): void
	{
		$this->suppressDouble();
		$this->suppress($family, "{$hosts[1]}{$mask}\n");
		$this->download('Feed', implode("\n", $hosts) . "\n", $family);
		$this->assertSame("{$hosts[0]}\n{$hosts[2]}\n", $this->table($family), 'given: one host is suppressed');

		config_set_path('installedpackages/pfblockerngipsettings/config/0/suppression', '');
		$log = $this->download('Feed', $this->tooMany($family), $family);

		$this->assertStringContainsString('More than ' . self::LIMIT . ' networks', $log, 'given: the download of the same Update is refused');
		$this->assertSame(implode("\n", $hosts) . "\n", $this->table($family), $log);
	}

	/** @return array<string, array{string}> */
	public static function brokenCopies(): array
	{
		return ['empty' => [''], 'a row less' => ["45.33.32.1\n45.33.32.2\n"], 'cut inside the last row' => ["45.33.32.1\n45.33.32.2\n45.33"]];
	}

	/** The copy from before Suppression may be cut by a full disk: then the kept list stays. */
	#[DataProvider('brokenCopies')]
	public function testABrokenCopyDoesNotReplaceTheKeptList(string $copy): void
	{
		$this->refusedWithTwoSuppressed();
		file_put_contents("{$this->dir}/snap/Feed_v4.snap", $copy);

		$this->suppress('v4', "45.33.32.3/32\n");
		$log = $this->pass('cron');

		$this->assertSame("45.33.32.1\n", $this->text($this->member('Feed')), $log);
		$this->assertSame("45.33.32.1\n", $this->table('v4'));
		$this->assertStringContainsString('[ Feed_v4 ] The removed Suppression entries wait for a download that fits', $log);
	}

	public function testTheCopyFromBeforeSuppressionStays(): void
	{
		$this->refusedWithTwoSuppressed();
		$observed = NULL;
		$GLOBALS['pfb_test_list_stage'] = function (string $path) use (&$observed): void {
			$observed = [basename($path), pfb_ip_unapplied()];
		};
		try {
			$this->suppress('v4', "45.33.32.3/32\n");
			$this->pass('cron');
		} finally {
			unset($GLOBALS['pfb_test_list_stage']);
		}
		$this->assertSame(['Feed_v4.txt', ['pfB_Probe_v4']], $observed, 'an Update that ends here leaves the alias to the next one');
		$this->assertSame("45.33.32.1\n45.33.32.2\n45.33.32.3\n", $this->text("{$this->dir}/snap/Feed_v4.snap"));

		$this->suppress('v4', '');
		$this->pass('cron');
		$this->assertSame("45.33.32.1\n45.33.32.2\n45.33.32.3\n", $this->table('v4'), 'the next change finds the copy again');
	}

	public function testAKeptListThatCannotBeWrittenIsPutBackByTheNextUpdate(): void
	{
		$this->refusedWithTwoSuppressed();
		mkdir("{$GLOBALS['pfb']['denydir']}/Feed_v4.bk");	// the list is written there first
		$this->suppress('v4', "45.33.32.3/32\n");
		$this->pass('cron');
		$this->assertSame("45.33.32.1\n", $this->table('v4'), 'given: the list could not be written');

		rmdir("{$GLOBALS['pfb']['denydir']}/Feed_v4.bk");
		$this->pass('cron');
		$this->assertSame("45.33.32.1\n45.33.32.2\n", $this->table('v4'));
	}

	/** De-Duplication builds every list again from its copy, so a list put back must start it. */
	public function testAKeptListIsPutBackWithDeDuplicationOn(): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_dup', 'on');
		$this->refusedWithTwoSuppressed();
		$this->suppress('v4', "45.33.32.3/32\n");
		@unlink("{$this->dir}/script.log");
		$this->pass('cron');

		$this->assertSame("45.33.32.1\n45.33.32.2\n", $this->table('v4'));
		$this->assertStringContainsString('recompute v4', $this->text("{$this->dir}/script.log"));
	}

	/** A Custom List of host names is resolved, and refused like a feed. */
	public function testARemovedSuppressionEntryComesBackIntoARefusedResolvedCustomList(): void
	{
		$this->suppressDouble();
		$this->suppress('v4', "45.33.32.2/32\n45.33.32.3/32\n");
		$group = self::group('Probe', 'Deny_Inbound');
		$group['whois_convert'] = 'on';
		$group['custom'] = base64_encode("example.com\n");
		config_set_path('installedpackages/pfblockernglistsv4/config', [$group]);
		file_put_contents("{$this->dir}/resolved", "45.33.32.1\n45.33.32.2\n45.33.32.3\n");
		$this->pass();
		$this->assertSame("45.33.32.1\n", $this->table('v4'), 'given: two hosts are suppressed');
		file_put_contents("{$this->dir}/resolved", $this->tooMany('v4'));
		touch("{$GLOBALS['pfb']['denydir']}/Probe_custom_v4.update");
		$this->pass();
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open(), 'given: the next resolution is refused');

		$this->suppress('v4', "45.33.32.3/32\n");
		$log = $this->pass('cron');

		$this->assertSame("45.33.32.1\n45.33.32.2\n", $this->table('v4'), $log);
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open());

		file_put_contents("{$this->dir}/resolved", "45.33.32.7\n");
		$this->suppress('v4', '');
		$log = $this->pass('cron');
		$this->assertSame("45.33.32.7\n", $this->table('v4'), "a refused list is resolved again, not read from its last resolution\n{$log}");
	}

	/** Advanced Invert keeps no copy from before Suppression: such a list stays as it is until a download fits. */
	public function testAnInvertedListWaitsForADownloadThatFits(): void
	{
		$this->suppress('v4', "45.33.32.2/32\n");
		$invert = function (string $body): string {
			$this->configure([['Feed', $body]]);
			config_set_path('installedpackages/pfblockernglistsv4/config/0/autoaddrnot_in', 'on');
			touch("{$GLOBALS['pfb']['nativedir']}/Feed_v4.update");
			return $this->pass();
		};
		$native = "{$GLOBALS['pfb']['nativedir']}/Feed_v4.txt";
		$invert("45.33.32.1\n45.33.32.2\n");
		file_put_contents($native, "45.33.32.1\n");	// as Suppress on the Alerts page leaves it
		$invert($this->tooMany('v4'));
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open(), 'given: the next download is refused');

		$this->suppress('v4', '');
		$log = $this->pass('cron');
		$this->assertSame("45.33.32.1\n", $this->text($native));
		$this->assertStringContainsString('[ Feed_v4 ] The removed Suppression entries wait for a download that fits', $log);

		$invert("45.33.32.1\n45.33.32.2\n");
		$this->assertSame("45.33.32.1\n45.33.32.2\n", $this->text($native), 'a download that fits brings the host back');
	}

	public function testTheEntryNamesTheLimitTheListWasReadWith(): void
	{
		$this->download('Feed', self::hosts(self::LIMIT + 1));
		$this->limit(100);

		$this->pass('cron');

		$this->assertSame(['pfB_Probe_v4' => '[ pfB_Probe_v4 - Feed_v4 ] more than ' . self::LIMIT . ' networks, the Firewall Maximum Table Entries'], $this->open());
	}

	public function testAHoldFeedKeepsItsListAndIsNotDownloadedAgain(): void
	{
		$this->configure([['Feed', self::hosts(self::LIMIT + 1)]]);
		config_set_path('installedpackages/pfblockernglistsv4/config/0/row/0/state', 'Hold');
		$log = $this->pass();

		$this->assertStringContainsString('(Hold: no retry)', $log);
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open());
	}

	public function testADisabledRowDoesNotKeepTheEntryOpen(): void
	{
		$this->configure([['A', self::hosts(20)], ['B', self::GOOD]]);
		$this->pass();
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open(), 'given: A is refused');

		config_set_path('installedpackages/pfblockernglistsv4/config/0/row/0/state', 'Disabled');
		$this->pass();

		$this->assertSame([], $this->open());
	}

	public function testAnIpv6ListIsNeverAggregated(): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_agg', 'on');
		$this->iprange("echo 0.0.38.6\n");
		$rows = '';
		for ($i = 1; $i <= self::LIMIT + 1; $i++) {
			$rows .= '2606:4700:' . dechex($i) . "::/48\n";
		}
		$this->download('Feed', $rows, 'v6');

		$this->assertArrayHasKey('pfB_Probe_v6', $this->open());
		$this->assertSame("::{$GLOBALS['pfb']['ip_ph']}\n", $this->text($this->member('Feed', 'v6')), 'a first IPv6 download leaves the IPv6 placeholder');
	}

	public function testAListNearALargeLimitTakesLittleMemory(): void
	{
		$rows = '';
		for ($i = 0; $i < 1150000; $i++) {
			$rows .= long2ip(0x2d000000 + $i * 4) . "/30\n";
		}
		$checked = 0;
		memory_reset_peak_usage();
		$before = memory_get_peak_usage();
		$this->assertFalse(pfb_ip_list_over_limit($rows, $checked, 1150000, TRUE, FALSE));
		$rows .= "45.255.255.1\n45.255.255.1\n";
		$this->assertTrue(pfb_ip_list_over_limit($rows, $checked, 1150000, TRUE, FALSE), 'the count is exact');
		$this->assertLessThan(100 * 1048576, memory_get_peak_usage() - $before);
	}

	public function testNoChoiceOfRowsTakesMuchMemory(): void
	{
		$rows = '';
		for ($i = $n = 0; $n < 1150000; $i++) {
			$row = long2ip(0x2d000000 + $i * 4) . '/30';
			if (crc32($row) % 3 === 0) {	// rows a plain checksum puts in one part
				$rows .= "{$row}\n";
				$n++;
			}
		}
		$checked = 0;
		memory_reset_peak_usage();
		$before = memory_get_peak_usage();
		$this->assertTrue(pfb_ip_list_over_limit($rows, $checked, 1149999, TRUE, FALSE));
		$this->assertLessThan(100 * 1048576, memory_get_peak_usage() - $before);
	}

	public function testARefusedFirstDownloadIsReadAgainWhenItIsDue(): void
	{
		$this->download('Good', self::GOOD);
		$this->configure([['Good', self::GOOD], ['Feed', self::hosts(self::LIMIT + 1)]]);
		$this->pass();
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open(), 'given: the new list is refused');

		file_put_contents("{$this->dir}/Feed.src", "198.51.100.50\n");
		$log = $this->pass('cron', ['ipv4:Feed_v4' => TRUE]);

		$this->assertSame("198.51.100.50\n", $this->text($this->member('Feed')), $log);
		$this->assertSame([], $this->open());
	}

	public function testARefusedCustomListLoadsInTheNextPassOnceItIsEdited(): void
	{
		$this->download('Good', self::GOOD);
		config_set_path('installedpackages/pfblockernglistsv4/config/0/custom', base64_encode(self::hosts(self::LIMIT + 1)));
		$this->pass();
		$this->assertStringContainsString('Probe_custom_v4', $this->open()['pfB_Probe_v4'] ?? '', 'given: the Custom List is refused');

		config_set_path('installedpackages/pfblockernglistsv4/config/0/custom', base64_encode("198.51.100.77\n"));
		$log = $this->pass('cron');

		$this->assertSame("198.51.100.77\n", $this->text($this->member('Probe_custom')), "a Custom List has no schedule to wait for\n{$log}");
		$this->assertSame([], $this->open());
	}

	public function testAListOfRepeatedRowsStaysSmallInMemory(): void
	{
		$rows = '';
		$checked = $longest = 0;
		for ($i = 0; $i < 5000; $i++) {
			$rows .= '198.51.100.' . ($i % 100) . "\n";
			$this->assertFalse(pfb_ip_list_over_limit($rows, $checked, 100, FALSE, FALSE));
			$longest = max($longest, substr_count($rows, "\n"));
		}
		$this->assertLessThanOrEqual(200, $longest, 'the buffer never holds more than twice the limit');
		$this->assertFalse(pfb_ip_list_over_limit($rows, $checked, 100, TRUE, FALSE));
		$this->assertLessThanOrEqual(100, substr_count($rows, "\n"));
	}

	public function testAggregationLeavesNoWorkFiles(): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_agg', 'on');
		foreach (["cat \"\$1\"\n", "exit 1\n"] as $body) {
			$this->iprange($body);
			$this->download('Feed', self::hosts(self::LIMIT + 1));
			$this->assertSame([], glob("{$this->dir}/pfb_lim_*"), $body);
		}
	}

	public function testDeletingTheAliasClosesItsEntry(): void
	{
		$this->download('Feed', self::hosts(self::LIMIT + 1));
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open(), 'given: the list was refused');

		pfb_sync_status_close_removed_alias('ipv4', 'Probe', $this->dir);

		$this->assertSame([], $this->open());
	}

	private static function hosts(int $count): string
	{
		$rows = '';
		for ($i = 1; $i <= $count; $i++) {
			$rows .= "198.51.100.{$i}\n";
		}
		return $rows;
	}

	private function limit(int $limit): void
	{
		config_set_path('system/maximumtableentries', (string) $limit);
	}

	/** The pf table, with a carved IPv6 host written as a host. */
	private function table(string $family): string
	{
		return str_replace('/128', '', $this->text("{$this->dir}/kernel/pfB_Probe_{$family}"));
	}

	private function suppress(string $family, string $entries): void
	{
		$ip = 'installedpackages/pfblockerngipsettings/config/0';
		config_set_path("{$ip}/suppression", 'on');
		config_set_path("{$ip}/{$family}suppression", $entries === '' ? '' : base64_encode($entries));
	}

	/** The kept list is 45.33.32.1 to .3 with .2 and .3 suppressed, and the next download was refused. */
	private function refusedWithTwoSuppressed(): void
	{
		$this->suppressDouble();
		$this->suppress('v4', "45.33.32.2/32\n45.33.32.3/32\n");
		$this->download('Feed', "45.33.32.1\n45.33.32.2\n45.33.32.3\n");
		$this->assertSame("45.33.32.1\n", $this->table('v4'), 'given: two hosts are suppressed');
		$this->download('Feed', $this->tooMany('v4'));
		$this->assertArrayHasKey('pfB_Probe_v4', $this->open(), 'given: the next download is refused');
	}

	/** @return list<string> */
	private static function sorted(string $rows): array
	{
		$list = explode("\n", rtrim($rows, "\n"));
		sort($list, SORT_NATURAL);
		return $list;
	}

	private function tooMany(string $family): string
	{
		$rows = '';
		for ($i = 1; $i <= self::LIMIT + 1; $i++) {
			$rows .= $family === 'v4' ? "45.33.32.{$i}\n" : '2606:4700::' . dechex($i) . "\n";
		}
		return $rows;
	}

	/**
	 * A list script: 'suppress' drops each suppressed host from the list, 'recompute' copies each list from its copy of before
	 * Suppression, 'whoisconvert' resolves a Custom List to the rows of "{dir}/resolved".
	 */
	private function suppressDouble(): void
	{
		$GLOBALS['pfb']['script'] = "{$this->dir}/bin/script.sh";
		$d = escapeshellarg($this->dir);
		$entries = escapeshellarg($GLOBALS['pfb']['supptxt']);
		file_put_contents($GLOBALS['pfb']['script'], <<<SH
			#!/bin/sh
			d={$d}
			echo "\$*" >> "\$d/script.log"
			case "\$1" in
			suppress)
				[ "\$2" = suppressheader ] && exit 0
				sed 's,/32\$,,' {$entries} > "\$3/work"
				grep -vxFf "\$3/work" "\$3/\$2.txt" > "\$3/work2"
				mv "\$3/work2" "\$3/\$2.txt"
				rm "\$3/work" ;;
			recompute)
				while IFS= read -r snap; do cp "\$snap" "\$d/deny/\$(basename "\$snap" .snap).txt"; done < "\$3" ;;
			whoisconvert)
				cp "\$d/resolved" "\$d/orig/\$2.orig" ;;
			esac
			exit 0
			SH);
		chmod($GLOBALS['pfb']['script'], 0755);
	}

	private function iprange(string $body): void
	{
		file_put_contents($GLOBALS['pfb']['iprange'], "#!/bin/sh\n{$body}");
		chmod($GLOBALS['pfb']['iprange'], 0755);
	}

	/**
	 * One group 'Probe' of [header, body] feeds, each marked due.
	 *
	 * @param list<array{string, string}> $feeds
	 */
	private function configure(array $feeds, string $family = 'v4'): void
	{
		$group = self::group('Probe', 'Deny_Inbound');
		$group['custom'] = '';
		$group['row'] = [];
		foreach ($feeds as [$header, $body]) {
			file_put_contents("{$this->dir}/{$header}.src", $body);
			touch("{$GLOBALS['pfb']['denydir']}/{$header}_{$family}.update");
			$group['row'][] = ['format' => 'auto', 'state' => 'Enabled', 'url' => "{$this->dir}/{$header}.src", 'header' => $header];
		}
		config_set_path("installedpackages/pfblockernglists{$family}/config", [$group]);
	}

	/** An Update in which the only feed holds $body. */
	private function download(string $header, string $body, string $family = 'v4'): string
	{
		$this->configure([[$header, $body]], $family);
		return $this->pass();
	}

	/**
	 * One Update. 'cron' is a scheduled one in which only the feeds of $due are due.
	 *
	 * @param array<string, bool> $due
	 */
	private function pass(string $cron = '', array $due = []): string
	{
		@unlink($GLOBALS['pfb']['log']);
		@unlink("{$this->dir}/reload.log");
		$GLOBALS['pfb']['scheduled_runtime_cron'] = $cron !== '';
		$GLOBALS['pfb']['scheduled_selected_ids'] = $due;
		$GLOBALS['pfb']['filter_configure_sync'] = "{$this->dir}/bin/reload.sh";
		pfb_mark_pending_changes();
		$ok  = sync_package_pfblockerng($cron);
		$log = $this->text($GLOBALS['pfb']['log']);
		for ($i = 0; $i < 300 && str_contains($log, 'applying Filter Reload') && !is_file("{$this->dir}/reload.log"); $i++) {
			usleep(100000);
		}
		$this->assertTrue($ok, $log);
		$this->assertStringContainsString('UPDATE PROCESS ENDED', $log);
		return $log;
	}

	/** @return array<string, string> the aliases the sync status shows for the limit, with their messages */
	private function open(): array
	{
		$rows = array_filter(pfb_sync_status_list_open($this->dir, 'ip'), static fn (array $e): bool => $e['stage'] === 'limit');
		return array_column($rows, 'message', 'item');
	}

	private function member(string $header, string $family = 'v4'): string
	{
		return "{$GLOBALS['pfb']['denydir']}/{$header}_{$family}.txt";
	}

	private function text(string $path): string
	{
		clearstatcache();
		return (string) @file_get_contents($path);
	}
}
