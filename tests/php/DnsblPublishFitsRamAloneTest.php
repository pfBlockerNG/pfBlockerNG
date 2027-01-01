<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Every restart (a swap the RAM gate declines, a reboot, a service restart) frees the live set and
 * builds the published lists with no RAM gate of its own. So the publication refuses new lists
 * that cannot fit in RAM even on their own, and the previous publication stays: no manifest, no
 * raw generation and no TOP1M sidecar of the refused lists is left behind, and one notice says so.
 *
 * The refusal charges each distinct line once, at its line charge, and each further copy of an
 * Adblock rule a smaller charge (the build holds every copy until all feeds are read), across the
 * raw files, the TOP1M sidecar and the HSTS/PSL files, plus the whitelist entries and the 64 MiB
 * headroom, against hw.usermem. Lists that exceed RAM only when repeated plain lines are counted
 * again are published, and the restart loads them as before. RAM that cannot be read refuses nothing.
 */
#[CoversFunction('pfb_unbound_python_sources')]
#[CoversFunction('pfb_unbound_py_new_lists_fit_alone')]
#[CoversFunction('pfb_unbound_py_distinct_lines_bytes')]
final class DnsblPublishFitsRamAloneTest extends TestCase
{
	private const BYTES_PER_ENTRY = 320;
	private const ABP_LINE_BYTES = 828;
	private const ABP_COPY_BYTES = 480;
	private const HEADROOM = 64 * 1024 * 1024;

	private string $tmp;
	/** @var array<string, mixed> */
	private array $originalPfb = [];
	private bool $hadPfb = FALSE;
	/** @var array{0: bool, 1: mixed} */
	private array $savedUsermem = [FALSE, NULL];
	private bool $hadConfig = FALSE;
	private mixed $savedConfig = NULL;

	protected function setUp(): void
	{
		$this->hadPfb = array_key_exists('pfb', $GLOBALS);
		$this->originalPfb = $GLOBALS['pfb'] ?? [];
		$this->savedUsermem = [
			array_key_exists('hw.usermem', $GLOBALS['pfb_test_sysctl'] ?? []),
			$GLOBALS['pfb_test_sysctl']['hw.usermem'] ?? NULL,
		];
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$this->tmp = sys_get_temp_dir() . '/pfb_publish_fits_alone_' . getmypid() . '_' . uniqid();
		mkdir("{$this->tmp}/dnsbl", 0777, TRUE);
		mkdir("{$this->tmp}/db", 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], [
			'log'                => "{$this->tmp}/pfblockerng.log",
			'errlog'             => "{$this->tmp}/error.log",
			'dnsbldir'           => $this->tmp,
			'unbound_py_rawdir'  => "{$this->tmp}/pfb_py_raw",
			'dnsdir'             => "{$this->tmp}/dnsbl",
			'unbound_py_sources' => "{$this->tmp}/pfb_py_sources.json",
			'unbound_py_top1m'   => "{$this->tmp}/pfb_py_top1m.txt",
			'unbound_py_conf'    => "{$this->tmp}/pfb_unbound.ini",
			'unbound_py_hsts'    => "{$this->tmp}/pfb_py_hsts.txt",
			'unbound_py_psl'     => "{$this->tmp}/dnsbl_psl",
			'unbound_py_hsts_src' => "{$this->tmp}/pkg/pfb_py_hsts.txt",
			'unbound_py_psl_src' => "{$this->tmp}/pkg/dnsbl_psl",
			'dbdir'              => "{$this->tmp}/db",
			'dnsbl_top1m'        => 'off',
			'dnsbl_unlock'       => "{$this->tmp}/dnsbl_unlock",
			'dnsbl_tld_wildcard' => '',
			'dnsblconfig'        => ['tld_wildcard_blacklist' => '', 'tld_wildcard_exclusion' => '', 'whitelist' => ''],
		]);
		unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
	}

	protected function tearDown(): void
	{
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->originalPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
		[$existed, $value] = $this->savedUsermem;
		if ($existed) {
			$GLOBALS['pfb_test_sysctl']['hw.usermem'] = $value;
		} else {
			unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		}
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
		unset($GLOBALS['pfb_test_file_notices']);
		rmdir_recursive($this->tmp);
	}

	private function ramFor(int $entries): void
	{
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (self::HEADROOM + $entries * self::BYTES_PER_ENTRY);
	}

	/** @return list<string> */
	private static function names(int $count, string $prefix = 'n', int $from = 0): array
	{
		$out = [];
		for ($i = $from; $i < $from + $count; $i++) {
			$out[] = "{$prefix}{$i}.example.com";
		}
		return $out;
	}

	/**
	 * Write one Custom List per entry of $feeds (header => its domains) and publish them all. A Custom List never waits alone
	 * (issue #6019, DnsblHeldFeedsTest), so lists that do not fit are refused whole.
	 *
	 * @param array<string, list<string>> $feeds
	 */
	private function publish(array $feeds): array|false
	{
		$rows = [];
		foreach ($feeds as $header => $domains) {
			$ndjson = '';
			foreach ($domains as $domain) {
				$ndjson .= pfb_dnsbl_ndjson_emit_row(PfbDnsblRowKind::Domain, $domain);
			}
			file_put_contents("{$this->tmp}/dnsbl/{$header}.txt", $ndjson);
			$rows[] = ['header' => $header, 'group' => 'Group', 'log' => '1', 'provenance' => 'user'];
		}
		// The sandbox has no 'unbound' user to own the TOP1M sidecar.
		$owned = static fn(): bool => TRUE;
		return pfb_unbound_python_sources($rows, ['top1m_atomic' => ['chown' => $owned, 'chgrp' => $owned, 'chmod' => $owned]]);
	}

	/** @return list<string> */
	private function generations(): array
	{
		$dirs = glob("{$this->tmp}/pfb_py_raw*") ?: [];
		sort($dirs);
		return $dirs;
	}

	/** Publish a small first set on a box with RAM to spare; the refusals below must leave it in place. */
	private function publishPrevious(): string
	{
		$this->ramFor(1000000);
		$this->assertIsArray($this->publish(['old' => self::names(3, 'old')]), 'before-state: the previous set publishes');
		unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		return (string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']);
	}

	private function assertRefusedAndPreviousKept(array|false $published, string $previous, array $generations): void
	{
		$this->assertFalse($published, 'the publication is refused');
		$this->assertSame($previous, file_get_contents($GLOBALS['pfb']['unbound_py_sources']), 'the previous manifest stays published');
		$this->assertSame($generations, $this->generations(), 'no raw generation of the refused lists is left behind');
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices'], 'one notice');
		$this->assertStringContainsString('do not fit in RAM', $GLOBALS['pfb_test_file_notices'][0]['notice'] ?? '');
		$this->assertStringContainsString('do not fit in RAM', (string) file_get_contents($GLOBALS['pfb']['errlog']), 'and one error-log line');
		$this->assertStringContainsString(
			'estimate with a safety margin',
			$GLOBALS['pfb_test_file_notices'][0]['notice'] ?? '',
			'the notice says the figure is an estimate, so lists near the limit may be refused'
		);
		$this->assertStringContainsString('estimate with a safety margin', (string) file_get_contents($GLOBALS['pfb']['errlog']));
	}

	public function testListsThatCannotFitAloneAreNotPublishedAndThePreviousOnesStay(): void
	{
		$previous = $this->publishPrevious();
		$generations = $this->generations();
		$this->ramFor(1999);
		$published = $this->publish(['a' => self::names(1000, 'a'), 'b' => self::names(1000, 'b')]);
		$this->assertRefusedAndPreviousKept($published, $previous, $generations);
	}

	public function testListsThatFitAloneArePublished(): void
	{
		$previous = $this->publishPrevious();
		$this->ramFor(2000);
		$this->assertIsArray($this->publish(['a' => self::names(1000, 'a'), 'b' => self::names(1000, 'b')]), '2000 distinct names fit RAM for 2000');
		$this->assertNotSame($previous, file_get_contents($GLOBALS['pfb']['unbound_py_sources']));
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}

	public function testANameListedByEveryFeedIsChargedOnce(): void
	{
		// Four feeds of the same 1000 names: the build keeps 1000 entries.
		$same = self::names(1000);
		$this->ramFor(1000);
		$this->assertIsArray($this->publish(['a' => $same, 'b' => $same, 'c' => $same, 'd' => $same]),
			'four feeds of the same 1000 names fit RAM for 1000');
		$this->assertIsArray($this->publish(['a' => $same, 'b' => array_reverse($same)]), 'in any order');
		$this->assertFalse($this->publish(['a' => $same, 'b' => [...$same, 'extra.example.com']]), 'one more distinct name does not');
	}

	public function testRamThatCannotBeReadRefusesNothing(): void
	{
		$this->assertIsArray($this->publish(['a' => self::names(5000)]), 'no hw.usermem: publish, as before');
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = 'junk';
		$this->assertIsArray($this->publish(['a' => self::names(5000)]));
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}

	public function testTheWhitelistEntriesAreCharged(): void
	{
		PfbConfig::writeSystem('dnsbl/whitelist', base64_encode("w0.example.org\r\nw1.example.org"));
		$this->ramFor(1001);
		$this->assertFalse($this->publish(['a' => self::names(1000)]), '1000 names and two whitelist entries do not fit RAM for 1001');
		$this->ramFor(1002);
		$this->assertIsArray($this->publish(['a' => self::names(1000)]), 'and fit RAM for 1002');
	}

	public function testTheTop1mListIsChargedAndItsPreviousSidecarStays(): void
	{
		$GLOBALS['pfb']['dnsbl_top1m'] = PfbToggle::On;
		file_put_contents("{$this->tmp}/db/pfbalexawhitelist.txt", implode("\n", self::names(10, 't')) . "\n");
		file_put_contents($GLOBALS['pfb']['unbound_py_top1m'], "previous.example\n");
		$this->ramFor(1009);
		$this->assertFalse($this->publish(['a' => self::names(1000)]), '1000 names and 10 TOP1M names do not fit RAM for 1009');
		$this->assertSame("previous.example\n", file_get_contents($GLOBALS['pfb']['unbound_py_top1m']), 'the previous TOP1M sidecar stays');
		$this->ramFor(1010);
		$this->assertIsArray($this->publish(['a' => self::names(1000)]), 'and fit RAM for 1010');
	}

	// The publication runs before the pass writes the module ini, so the HSTS and PSL files are charged
	// by the settings this pass applies, not by the ini an earlier pass left (or by no ini at all).

	public function testTheHstsListIsChargedWhenThisPassTurnsHstsOn(): void
	{
		$GLOBALS['pfb']['dnsbl_hsts'] = PfbToggle::On;
		file_put_contents($GLOBALS['pfb']['unbound_py_hsts'], "h0.example\nh1.example\n");
		$this->ramFor(1001);
		$this->assertFalse($this->publish(['a' => self::names(1000)]),
			'no ini yet (a fresh install): 1000 names and two HSTS names do not fit RAM for 1001');
		file_put_contents($GLOBALS['pfb']['unbound_py_conf'], "[MAIN]\npython_hsts\t= off\n");
		$this->assertFalse($this->publish(['a' => self::names(1000)]), 'an ini an earlier pass wrote with HSTS off');
		$this->ramFor(1002);
		$this->assertIsArray($this->publish(['a' => self::names(1000)]), 'and they fit RAM for 1002');
	}

	public function testTheHstsListIsNotChargedWhenThisPassTurnsHstsOff(): void
	{
		$GLOBALS['pfb']['dnsbl_hsts'] = PfbToggle::Off;
		file_put_contents($GLOBALS['pfb']['unbound_py_conf'], "[MAIN]\npython_hsts\t= on\n");
		file_put_contents($GLOBALS['pfb']['unbound_py_hsts'], "h0.example\nh1.example\n");
		$this->ramFor(1000);
		$this->assertIsArray($this->publish(['a' => self::names(1000)]), 'HSTS off in this pass: 1000 names fit RAM for 1000');
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}

	public function testThePslListIsChargedWhenThisPassTurnsATldGateOn(): void
	{
		$GLOBALS['pfb']['dnsbl_tld_wildcard'] = 'on';
		file_put_contents($GLOBALS['pfb']['unbound_py_conf'], "[MAIN]\npython_tld_wildcard\t= off\n");
		file_put_contents($GLOBALS['pfb']['unbound_py_psl'], "p0.example\np1.example\n");
		$this->ramFor(1001);
		$this->assertFalse($this->publish(['a' => self::names(1000)]), '1000 names and two PSL lines do not fit RAM for 1001');
		$this->ramFor(1002);
		$this->assertIsArray($this->publish(['a' => self::names(1000)]), 'and they fit RAM for 1002');
	}

	public function testTheShippedHstsAndPslListsAreChargedBeforeThisPassStagesThem(): void
	{
		// DNSBL turned back on: a pass with DNSBL off removed the staged copies, and this pass stages
		// the shipped ones again only after it publishes.
		$GLOBALS['pfb']['dnsbl_hsts'] = PfbToggle::On;
		$GLOBALS['pfb']['dnsbl_tld_wildcard'] = 'on';
		mkdir("{$this->tmp}/pkg");
		file_put_contents($GLOBALS['pfb']['unbound_py_hsts_src'], "h0.example\nh1.example\n");
		file_put_contents($GLOBALS['pfb']['unbound_py_psl_src'], "p0.example\np1.example\n");
		$this->assertFileDoesNotExist($GLOBALS['pfb']['unbound_py_hsts'], 'fixture: nothing is staged');
		$this->ramFor(1003);
		$this->assertFalse($this->publish(['a' => self::names(1000)]),
			'1000 names, two HSTS names and two PSL lines do not fit RAM for 1003');
		$this->ramFor(1004);
		$this->assertIsArray($this->publish(['a' => self::names(1000)]), 'and they fit RAM for 1004');
	}

	public function testTheShippedHstsListIsChargedOverTheStagedCopyItReplaces(): void
	{
		// The stage copies the shipped file over the staged one, so the build reads the shipped one.
		$GLOBALS['pfb']['dnsbl_hsts'] = PfbToggle::On;
		file_put_contents($GLOBALS['pfb']['unbound_py_hsts'], "h0.example\n");
		mkdir("{$this->tmp}/pkg");
		file_put_contents($GLOBALS['pfb']['unbound_py_hsts_src'], "h0.example\nh1.example\nh2.example\n");
		$this->ramFor(1002);
		$this->assertFalse($this->publish(['a' => self::names(1000)]), '1000 names and three shipped HSTS names do not fit RAM for 1002');
		$this->ramFor(1003);
		$this->assertIsArray($this->publish(['a' => self::names(1000)]), 'and they fit RAM for 1003');
	}

	public function testAMissingPslFileDoesNotSwitchTheCheckOff(): void
	{
		// A TLD gate is on but no PSL file is there yet: nothing to charge for it, the lists are still checked.
		$GLOBALS['pfb']['dnsbl_tld_wildcard'] = 'on';
		$this->ramFor(999);
		$this->assertFalse($this->publish(['a' => self::names(1000)]), '1000 names do not fit RAM for 999');
		$this->ramFor(1000);
		$this->assertIsArray($this->publish(['a' => self::names(1000)]), 'and fit RAM for 1000');
	}

	public function testAPathThatIsNotAFileCannotBeMeasured(): void
	{
		mkdir("{$this->tmp}/not-a-file");
		$this->assertNull(pfb_unbound_py_distinct_lines_bytes(["{$this->tmp}/not-a-file"]), 'a directory');
	}

	public function testZeroRamRefusesNothing(): void
	{
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '0';
		$this->assertIsArray($this->publish(['a' => self::names(10)]), 'hw.usermem 0 is not a reading: publish, as before');
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}

	public function testEachRuleShapeTheBuildKeepsIsChargedAndALineTooLongToReadIsNot(): void
	{
		$file = "{$this->tmp}/shapes.raw";
		file_put_contents($file, "@@||allow.example^\n.sub.example^\n||localhost^\n" . str_repeat('x', 70000) . "\n");
		$this->assertSame(2 * self::ABP_LINE_BYTES, pfb_unbound_py_distinct_lines_bytes([$file]),
			'an allow rule and a subdomain rule; a single-label rule and a line over 64 KiB cost nothing');
	}

	public function testAbpRulesWhoseHostEndsInANumberAreNotCharged(): void
	{
		// The build reads a host whose last label is all digits or 0x-hex as an IPv4 literal and drops it.
		$file = "{$this->tmp}/numeric.raw";
		file_put_contents($file, "||a.123^\n||a.123.^\n.a.123^\n@@||a.123^\n||host.0xff^\n||host.0x^\n||0x7f.0.0.1^\n||a.b123^\n");
		$this->assertSame(self::ABP_LINE_BYTES, pfb_unbound_py_distinct_lines_bytes([$file]), 'only ||a.b123^ is charged');
	}

	public function testAbpRulesInAnAllowFeedAreNotCharged(): void
	{
		// An allow (permit-mode) feed builds its plain names only; the build skips its ABP rules.
		$rows = pfb_dnsbl_ndjson_emit_row(PfbDnsblRowKind::Domain, 'allowed.example.com');
		foreach (self::names(1000, 'p') as $name) {
			$rows .= pfb_dnsbl_ndjson_emit_row(PfbDnsblRowKind::Abp, "||{$name}^");
		}
		file_put_contents("{$this->tmp}/dnsbl/allow.txt", $rows);
		$feed = [['header' => 'allow', 'group' => 'Group', 'log' => '1', 'provenance' => 'user', 'mode' => 'permit']];
		$owned = static fn(): bool => TRUE;
		$ops = ['top1m_atomic' => ['chown' => $owned, 'chgrp' => $owned, 'chmod' => $owned]];
		$this->ramFor(1);
		$this->assertIsArray(pfb_unbound_python_sources($feed, $ops), 'the one allowed name fits RAM for one');
		$this->ramFor(0);
		$this->assertFalse(pfb_unbound_python_sources($feed, $ops), 'but not RAM for none');
	}

	public function testEachDistinctLineCostsItsLineCharge(): void
	{
		$file = "{$this->tmp}/lines.raw";
		file_put_contents($file, "||a.example^\n||a.example^\nb.example\n\n  \nexample.com##.ad\n");
		$this->assertSame(self::ABP_LINE_BYTES + 3 * self::ABP_COPY_BYTES + self::BYTES_PER_ENTRY, pfb_unbound_py_distinct_lines_bytes([$file, $file]),
			'one ABP rule with three further copies, in its own feed or another, and one name; blank lines and the cosmetic line cost nothing');
		$this->assertNull(pfb_unbound_py_distinct_lines_bytes([$file, "{$this->tmp}/missing.raw"]), 'a file that cannot be read');
	}

	public function testOnlyTheAdblockRulesTheBuildHoldsAreChargedForTheirCopies(): void
	{
		$lines = [...self::droppedAbpLines(60), 'plain.example.com', '||rule.example.com^'];
		$paths = [];
		foreach (['a', 'b', 'c', 'allow'] as $feed) {
			$paths[$feed] = "{$this->tmp}/{$feed}.raw";
			file_put_contents($paths[$feed], implode("\n", $lines) . "\n");
		}
		$this->assertSame(self::BYTES_PER_ENTRY + self::ABP_LINE_BYTES, pfb_unbound_py_distinct_lines_bytes([$paths['a']]), 'before-state: one feed');
		$this->assertSame(self::BYTES_PER_ENTRY + self::ABP_LINE_BYTES + 2 * self::ABP_COPY_BYTES,
			pfb_unbound_py_distinct_lines_bytes(array_values($paths), [$paths['allow']]),
			'three feeds and an allow feed: two further copies of the rule, and nothing more for the name, the dropped lines or the allow feed');
	}

	/** @return list<string> ABP lines the build drops: element hiding, path rules, non-DNS options, IP anchors. */
	private static function droppedAbpLines(int $count): array
	{
		$out = [];
		for ($i = 0; $i < $count; $i++) {
			$out[] = match ($i % 6) {
				0 => "||ads{$i}.example.com/banner.js",
				1 => "||track{$i}.example.net^\$script,third-party",
				2 => "||cdn{$i}.example.org/ads/*\$image",
				3 => '||10.' . intdiv($i, 65536) . '.' . (intdiv($i, 256) % 256) . '.' . ($i % 256) . '^',
				4 => "example{$i}.com##.ad-banner",
				5 => "##.sponsored-{$i}",
			};
		}
		return $out;
	}

	public function testLinesTheBuildDropsAreNotCharged(): void
	{
		$file = "{$this->tmp}/easylist.raw";
		file_put_contents($file, implode("\n", self::droppedAbpLines(600)) . "\n||kept.example^\n");
		$this->assertSame(self::ABP_LINE_BYTES, pfb_unbound_py_distinct_lines_bytes([$file]),
			'only the one rule the build keeps is charged');
	}

	public function testAnEasyListStyleFeedThatFitsOnceItsDroppedLinesAreLeftOutIsPublished(): void
	{
		// 1000 names fit RAM for 1000; the feed's 3000 browser-only rules build nothing.
		$rows = '';
		foreach (self::names(1000) as $name) {
			$rows .= pfb_dnsbl_ndjson_emit_row(PfbDnsblRowKind::Domain, $name);
		}
		foreach (self::droppedAbpLines(3000) as $line) {
			$rows .= pfb_dnsbl_ndjson_emit_row(PfbDnsblRowKind::Abp, $line);
		}
		file_put_contents("{$this->tmp}/dnsbl/easy.txt", $rows);
		$this->ramFor(1000);
		$owned = static fn(): bool => TRUE;
		$this->assertIsArray(pfb_unbound_python_sources([['header' => 'easy', 'group' => 'Group', 'log' => '1', 'provenance' => 'feed']],
			['top1m_atomic' => ['chown' => $owned, 'chgrp' => $owned, 'chmod' => $owned]]), 'the lists the build keeps fit');
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}

	public function testNamesChosenToFallInTheSampleDoNotInflateTheFigure(): void
	{
		// About 1.3 MB of names: the figure samples one line in two. Keep only names an unseeded
		// sample key would always pick; a seeded key picks them like any others.
		$names = [];
		for ($i = 0; count($names) < 60000; $i++) {
			$name = "c{$i}.example.com";
			if (unpack('q', hash('xxh3', $name, TRUE))[1] % 2 === 0) {
				$names[] = $name;
			}
		}
		$file = "{$this->tmp}/chosen.raw";
		file_put_contents($file, implode("\n", $names) . "\n");
		$this->assertSame(2, intdiv((int) filesize($file), 4 * 262144) + 1, 'fixture: the figure samples one line in two');
		$this->assertLessThanOrEqual(60000 * self::BYTES_PER_ENTRY, pfb_unbound_py_distinct_lines_bytes([$file]),
			'the chosen names are charged no more than they cost');
	}

	public function testABigSetIsSampledAndStaysALowerBound(): void
	{
		// 200,000 distinct names in 3.6 MB: above the exact-count size, so a hash sample is kept.
		$file = "{$this->tmp}/big.raw";
		file_put_contents($file, implode("\n", self::names(200000, 'name')) . "\n");
		$exact = 200000 * self::BYTES_PER_ENTRY;
		$figure = pfb_unbound_py_distinct_lines_bytes([$file]);
		$this->assertLessThan($exact, $figure, 'the sampled figure is lowered below the exact one');
		$this->assertGreaterThan((int) ($exact * 0.9), $figure, 'and stays within 10% of it');
		$this->assertLessThanOrEqual($exact, pfb_unbound_py_distinct_lines_bytes([$file, $file, $file, $file]),
			'four copies of the set are still charged as one');
	}

	public function testTheCopiesOfABigAdblockListAreChargedFromTheSample(): void
	{
		$file = "{$this->tmp}/big.raw";
		file_put_contents($file, implode("\n", array_map(static fn(string $name): string => "||{$name}^", self::names(100000, 'name'))) . "\n");
		$this->assertGreaterThan(4 * 262144, filesize($file), 'fixture: a sample is taken');
		$exact = 100000 * (self::ABP_LINE_BYTES + 3 * self::ABP_COPY_BYTES);
		$figure = pfb_unbound_py_distinct_lines_bytes([$file, $file, $file, $file]);
		$this->assertLessThan($exact, $figure, 'the sampled figure is lowered below the exact one');
		$this->assertGreaterThan((int) ($exact * 0.9), $figure, 'and stays within 10% of it');
	}

	public function testARuleRepeatedManyTimesNeitherInflatesNorCancelsTheSampledFigure(): void
	{
		// The sample takes the rule with all its copies or not at all, and scales what it takes.
		$names = "{$this->tmp}/names.raw";
		file_put_contents($names, implode("\n", self::names(2000)) . "\n");
		$file = "{$this->tmp}/repeated.raw";
		file_put_contents($file, implode("\n", self::names(2000)) . "\n" . str_repeat("||rule.example.com^\n", 2000));
		$exact = 2000 * self::BYTES_PER_ENTRY + self::ABP_LINE_BYTES + 1999 * self::ABP_COPY_BYTES;
		$this->assertSame($exact, pfb_unbound_py_distinct_lines_bytes([$file]), 'before-state: the exact charge');
		for ($seed = 1; $seed <= 20; $seed++) {
			$figure = pfb_unbound_py_distinct_lines_bytes([$file], [], [5, $seed]);
			$this->assertLessThanOrEqual($exact, $figure, "one line in five, seed {$seed}");
			$this->assertGreaterThanOrEqual(pfb_unbound_py_distinct_lines_bytes([$names], [], [5, $seed]), $figure, "no less than the names alone, seed {$seed}");
		}
	}
}
