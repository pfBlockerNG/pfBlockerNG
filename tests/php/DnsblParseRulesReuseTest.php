<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4281: a staged DNSBL .txt is reused when it is current-generation NDJSON
 * and the rules file beside the download ({header}.rules, same place as
 * {header}.norm.src.xxhash128) holds the active stamp ["g", mode, parser generation].
 * The stamp is not a row of the list. A missing file is one reparse from the last
 * download when that list and the download are both on disk, and not a fetch.
 * An empty list stays current when it has no rules file; with one, the stamp decides.
 * Without either, the answer is the #1083 check. The shell "DNSBL Domain/IP Counts"
 * table reads the same .txt lines pfb_dnsbl_feed_count() counts.
 */
#[CoversFunction('pfb_dnsbl_parse_rules_stamp')]
#[CoversFunction('pfb_dnsbl_rules_current')]
#[CoversFunction('pfb_dnsbl_rules_write')]
#[CoversFunction('pfb_dnsbl_staging_is_current_generation')]
#[CoversFunction('pfb_dnsbl_verbatim_reuse_active')]
#[CoversFunction('pfb_dnsbl_norm_reuse_skip')]
#[CoversFunction('pfb_dnsbl_hold_stale_rebuild_skip')]
#[CoversFunction('pfb_dnsbl_alias_count_verbatim')]
#[CoversFunction('pfb_dnsbl_feed_count')]
#[CoversFunction('pfb_dnsbl_build_failed_retry')]
#[CoversFunction('pfb_force_clear_validators')]
#[CoversFunction('pfb_feed_normalize')]
#[CoversFunction('pfb_feed_normalize_commit')]
final class DnsblParseRulesReuseTest extends TestCase
{
	private const NO_CONVERTER = '/nonexistent/pfb-test-python';

	private const TWO = "[\"d\",\"a.example\"]\n[\"d\",\"b.example\"]\n";

	private const STAMP_STRICT = '["g","strict",1]';

	private const STAMP_PORTS = '["g","ports",1]';

	private const STAMP_LENIENT = '["g","lenient",1]';

	private string $dir;

	private mixed $savedMode;

	public static function setUpBeforeClass(): void
	{
		require_once dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc';
	}

	protected function setUp(): void
	{
		global $pfb;
		$this->dir = sys_get_temp_dir() . '/pfb_4281_' . getmypid() . '_' . bin2hex(random_bytes(4));
		$this->assertTrue(mkdir($this->dir, 0777, TRUE));
		$this->savedMode = $pfb['dnsbl_parse_mode'] ?? NULL;
		$pfb['dnsbl_parse_mode'] = PfbDnsblParseMode::Ports;
	}

	protected function tearDown(): void
	{
		global $pfb;
		if ($this->savedMode === NULL) {
			unset($pfb['dnsbl_parse_mode']);
		} else {
			$pfb['dnsbl_parse_mode'] = $this->savedMode;
		}
		foreach (glob("{$this->dir}/*") ?: [] as $path) {
			if (is_file($path)) {
				@unlink($path);
			}
		}
		@rmdir($this->dir);
	}

	private function stage(string $txtBody, string $origBody = "a.example\nb.example\n"): string
	{
		$txt = "{$this->dir}/feed.txt";
		file_put_contents($txt, $txtBody);
		file_put_contents("{$this->dir}/feed.orig", $origBody);
		return $txt;
	}

	private function rulesPath(): string
	{
		return "{$this->dir}/feed.rules";
	}

	private function current(string $txt): bool
	{
		return pfb_dnsbl_rules_current(pfb_dnsbl_staging_first_line($txt), $this->rulesPath());
	}

	/** The loop's stale-generation rebuild: generation is the only failed verbatim term. */
	private function staleRebuild(bool $current, bool $txtExists = TRUE): bool
	{
		return !$current && pfb_dnsbl_verbatim_reuse_active($txtExists, FALSE, FALSE, TRUE, TRUE);
	}

	public function testStampFollowsTheActiveParseMode(): void
	{
		global $pfb;
		$saved = $pfb['dnsbl_parse_mode'] ?? NULL;
		try {
			$this->assertSame(1, PFB_DNSBL_PARSER_GENERATION);
			$pfb['dnsbl_parse_mode'] = PfbDnsblParseMode::Strict;
			$this->assertSame(self::STAMP_STRICT, pfb_dnsbl_parse_rules_stamp(), 'strict mode must stamp strict');
			$pfb['dnsbl_parse_mode'] = PfbDnsblParseMode::Ports;
			$this->assertSame(self::STAMP_PORTS, pfb_dnsbl_parse_rules_stamp(), 'ports mode must stamp ports');
			$pfb['dnsbl_parse_mode'] = PfbDnsblParseMode::Lenient;
			$this->assertSame(self::STAMP_LENIENT, pfb_dnsbl_parse_rules_stamp(), 'lenient mode must stamp lenient');
			unset($pfb['dnsbl_parse_mode']);
			$this->assertSame(self::STAMP_PORTS, pfb_dnsbl_parse_rules_stamp(), 'an absent mode stamps Allow Ports');
		} finally {
			if ($saved === NULL) {
				unset($pfb['dnsbl_parse_mode']);
			} else {
				$pfb['dnsbl_parse_mode'] = $saved;
			}
		}
	}

	public function testAParseModeChangeReparsesOnceWithoutAFetchAndTheNextUpdateReuses(): void
	{
		global $pfb;
		$txt = $this->stage(self::TWO);
		$orig = "{$this->dir}/feed.orig";
		file_put_contents($this->rulesPath(), self::STAMP_PORTS . "\n");

		// Given: the list was parsed under Allow Ports, and the download is still on disk.
		$this->assertTrue($this->current($txt), 'the ports stamp must be current for ports, got ' . var_export($this->current($txt), TRUE));
		$this->assertSame('["d","a.example"]', pfb_dnsbl_staging_first_line($txt), 'the stamp is not the first row of the list');

		// When the active mode changes, both reuse paths stop. The reparse reads the download.
		$pfb['dnsbl_parse_mode'] = PfbDnsblParseMode::Strict;
		$changed = $this->current($txt);
		$this->assertFalse($changed, 'a mode change must not be current, got ' . var_export($changed, TRUE));
		$this->assertFalse(
			pfb_dnsbl_verbatim_reuse_active(TRUE, FALSE, FALSE, TRUE, $changed),
			'the fast path must see the rules check'
		);
		$this->assertFalse(
			pfb_dnsbl_norm_reuse_skip(TRUE, FALSE, FALSE, FALSE, TRUE, $changed, FALSE),
			'the norm-skip path must see the rules check'
		);
		$stale = $this->staleRebuild($changed);
		$this->assertTrue($stale, 'a mode change is one reparse, got ' . var_export($stale, TRUE));
		$this->assertFileExists($orig);
		$this->assertFalse(
			pfb_dnsbl_hold_stale_rebuild_skip($stale, FALSE, TRUE),
			'the reparse is not a Hold skip and not a fetch: the last download is on disk'
		);

		// A pre-NDJSON row stays stale even when the rules file matches, and so does another generation.
		file_put_contents($this->rulesPath(), self::STAMP_STRICT . "\n");
		$csv = pfb_dnsbl_rules_current(',x.example.com,,1,F,ALIAS', $this->rulesPath());
		$this->assertFalse($csv, 'the #1083 check still applies, got ' . var_export($csv, TRUE));
		file_put_contents($this->rulesPath(), '["g","strict",2]' . "\n");
		$gen = $this->current($txt);
		$this->assertFalse($gen, 'parser generation 2 must be stale, got ' . var_export($gen, TRUE));

		// The reparse leaves the same list and records the new stamp. The next Update reuses it.
		$before = file_get_contents($txt);
		pfb_dnsbl_rules_write($orig);
		$this->assertSame($before, file_get_contents($txt), 'recording the stamp must not add a row');
		$this->assertSame(self::STAMP_STRICT . "\n", file_get_contents($this->rulesPath()));
		$next = $this->current($txt);
		$this->assertTrue($next, 'the next Update must be current, got ' . var_export($next, TRUE));
		$this->assertTrue(pfb_dnsbl_verbatim_reuse_active(TRUE, FALSE, FALSE, TRUE, $next));
		$this->assertTrue(pfb_dnsbl_norm_reuse_skip(TRUE, FALSE, FALSE, FALSE, TRUE, $next, FALSE));
		$this->assertFalse($this->staleRebuild($next), 'the next Update must not reparse');
	}

	public function testAnUpgradeWithNoRulesFileReparsesOnceFromTheLastDownload(): void
	{
		$txt = $this->stage(self::TWO);
		$orig = "{$this->dir}/feed.orig";
		$this->assertFileDoesNotExist($this->rulesPath());

		$current = $this->current($txt);
		$this->assertFalse($current, 'a missing rules file must not be current, got ' . var_export($current, TRUE));
		$stale = $this->staleRebuild($current);
		$this->assertTrue($stale, 'an upgrade reparses once, got ' . var_export($stale, TRUE));
		$this->assertTrue($stale && is_file($orig), 'the reparse uses the last download and does not fetch');
		$this->assertFalse(pfb_dnsbl_hold_stale_rebuild_skip($stale, FALSE, TRUE));

		$before = file_get_contents($txt);
		pfb_dnsbl_rules_write($orig);
		$this->assertSame($before, file_get_contents($txt));
		$next = $this->current($txt);
		$this->assertTrue($next, 'after that reparse the list is reused, got ' . var_export($next, TRUE));
		$this->assertTrue(pfb_dnsbl_verbatim_reuse_active(TRUE, FALSE, FALSE, TRUE, $next));
		$this->assertFalse($this->staleRebuild($next));
	}

	public function testAFeedWithNoDomainsDoesNotRebuildOnEveryPass(): void
	{
		$txt = $this->stage('', "\n");
		$orig = "{$this->dir}/feed.orig";
		$this->assertSame('', pfb_dnsbl_staging_first_line($txt));
		$before = $this->current($txt);
		$this->assertTrue($before, 'an empty list has nothing to parse again, got ' . var_export($before, TRUE));
		$this->assertTrue(pfb_dnsbl_verbatim_reuse_active(TRUE, FALSE, FALSE, TRUE, $before));
		$this->assertFalse($this->staleRebuild($before), 'a missing stamp must not rebuild an empty list');

		pfb_dnsbl_rules_write($orig);
		$this->assertSame('', file_get_contents($txt), 'no domains still leaves an empty list, not a stamp row');
		file_put_contents($this->rulesPath(), '["g","strict",2]' . "\n");
		$pass = $this->current($txt);
		$this->assertFalse($pass, 'a rules file of another generation is parsed again, got ' . var_export($pass, TRUE));
		$this->assertTrue($this->staleRebuild($pass), 'that parse is one rebuild from the last download');
		$this->assertFalse(pfb_dnsbl_verbatim_reuse_active(TRUE, FALSE, FALSE, TRUE, $pass));

		pfb_dnsbl_rules_write($orig);
		$again = $this->current($txt);
		$this->assertTrue($again, 'after that parse the next pass must not rebuild, got ' . var_export($again, TRUE));
		$this->assertFalse($this->staleRebuild($again));
		$this->assertSame(0, pfb_dnsbl_feed_count($this->dir));
	}

	public function testAnEmptyListWithAnotherModesStampIsParsedOnceThenReused(): void
	{
		global $pfb;
		$txt = $this->stage('', "strict-dropped.example\n");
		$orig = "{$this->dir}/feed.orig";
		$this->assertSame('', pfb_dnsbl_staging_first_line($txt));
		$this->assertFileDoesNotExist($this->rulesPath());

		// Without a rules file the empty list stays current, even with a last download.
		$plain = $this->current($txt);
		$this->assertTrue($plain, 'an empty list with no rules file stays current, got ' . var_export($plain, TRUE));
		$this->assertTrue(pfb_dnsbl_verbatim_reuse_active(TRUE, FALSE, FALSE, TRUE, $plain));
		$this->assertFalse($this->staleRebuild($plain), 'a missing rules file must not parse an empty list again');

		// Strict left no names. Lenient is another mode, so that stamp is parsed again once.
		file_put_contents($this->rulesPath(), self::STAMP_STRICT . "\n");
		$pfb['dnsbl_parse_mode'] = PfbDnsblParseMode::Lenient;
		$changed = $this->current($txt);
		$this->assertFalse($changed, 'a stamp of another mode must be parsed again, got ' . var_export($changed, TRUE));
		$this->assertFalse(pfb_dnsbl_verbatim_reuse_active(TRUE, FALSE, FALSE, TRUE, $changed));
		$this->assertFalse(pfb_dnsbl_norm_reuse_skip(TRUE, FALSE, FALSE, FALSE, TRUE, $changed, FALSE));
		$stale = $this->staleRebuild($changed);
		$this->assertTrue($stale, 'that parse happens once from the last download, got ' . var_export($stale, TRUE));
		$this->assertFileExists($orig);
		$this->assertFalse(
			pfb_dnsbl_hold_stale_rebuild_skip($stale, FALSE, TRUE),
			'the reparse is not a fetch'
		);

		$before = file_get_contents($txt);
		pfb_dnsbl_rules_write($orig);
		$this->assertSame('', $before);
		$this->assertSame($before, file_get_contents($txt), 'recording the stamp must not add a row');
		$this->assertSame(self::STAMP_LENIENT . "\n", file_get_contents($this->rulesPath()));
		$next = $this->current($txt);
		$this->assertTrue($next, 'the next Update must reuse the empty list, got ' . var_export($next, TRUE));
		$this->assertTrue(pfb_dnsbl_verbatim_reuse_active(TRUE, FALSE, FALSE, TRUE, $next));
		$this->assertTrue(pfb_dnsbl_norm_reuse_skip(TRUE, FALSE, FALSE, FALSE, TRUE, $next, FALSE));
		$this->assertFalse($this->staleRebuild($next), 'the next Update must not parse it again');
	}

	/** @return array<string, array{string}> */
	public static function aliasSeams(): array
	{
		return [
			'verbatim reuse'     => ['pfb_dnsbl_alias_count_verbatim'],
			'normalize skip'     => ['pfb_dnsbl_alias_count_norm_skip'],
			'pre-script failure' => ['pfb_dnsbl_alias_count_script_failure'],
			'rebuilt feed'       => ['pfb_dnsbl_alias_count_rebuild'],
		];
	}

	#[DataProvider('aliasSeams')]
	public function testTheFourCountersStayTheLineCount(string $seam): void
	{
		$path = "{$this->dir}/feed.txt";
		file_put_contents($path, self::STAMP_PORTS . "\n" . self::TWO);
		$count = $seam($path, 10);
		$this->assertSame(13, $count, "{$seam} must count every staged line, got {$count}");
	}

	public function testTheFeedCountStaysTheNumberOfNames(): void
	{
		$txt = $this->stage(self::TWO);
		$this->assertSame(2, pfb_dnsbl_feed_count($this->dir), 'two names count as two before the rules file exists');
		pfb_dnsbl_rules_write("{$this->dir}/feed.orig");
		$after = pfb_dnsbl_feed_count($this->dir);
		$this->assertSame(2, $after, "the rules file must not add a name, got {$after}");
		$this->assertSame(self::TWO, file_get_contents($txt));
		$this->assertSame('["d","a.example"]', pfb_dnsbl_staging_first_line($txt));
		foreach (self::aliasSeams() as [$seam]) {
			$count = $seam($txt, 10);
			$this->assertSame(12, $count, "{$seam} must add the two names, got {$count}");
		}
	}

	public function testAParseThatFailsWritesNoStamp(): void
	{
		$orig = "{$this->dir}/feed.orig";
		file_put_contents($orig, "a.example\n");
		file_put_contents($this->rulesPath(), self::STAMP_PORTS . "\n");
		file_put_contents("{$this->dir}/feed.norm.src.xxhash128", 'abc');
		file_put_contents("{$this->dir}/feed.bk", 'half');
		global $pfb;
		$saved = array($pfb['log'] ?? NULL, $pfb['errlog'] ?? NULL);
		$pfb['log'] = "{$this->dir}/pfblockerng.log";
		$pfb['errlog'] = "{$this->dir}/error.log";
		try {
			pfb_dnsbl_build_failed_retry($this->dir, 'feed', $orig, TRUE);
		} finally {
			[$pfb['log'], $pfb['errlog']] = $saved;
		}
		$this->assertFileDoesNotExist($this->rulesPath(), 'a failed parse leaves no stamp');
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm.src.xxhash128");
		$this->assertFileDoesNotExist("{$this->dir}/feed.update", 'Hold still does not ask for a download');
	}

	public function testAKilledPassDropsTheStampBeforeTheListIsStaged(): void
	{
		$orig = "{$this->dir}/feed.orig";
		file_put_contents($orig, "a.example\n");
		$first = pfb_feed_normalize($orig, self::NO_CONVERTER, TRUE);
		pfb_feed_normalize_commit($first);
		file_put_contents($this->rulesPath(), self::STAMP_PORTS . "\n");

		$same = pfb_feed_normalize($orig, self::NO_CONVERTER, TRUE);
		$this->assertFalse($same['changed'], 'an unchanged download must keep its rules file');
		$this->assertFileExists($this->rulesPath());

		file_put_contents($orig, "b.example\n");
		$killed = pfb_feed_normalize($orig, self::NO_CONVERTER, TRUE);
		$this->assertTrue($killed['changed']);
		$this->assertFileDoesNotExist($this->rulesPath(), 'a pass that dies before the list is staged leaves no stamp');
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm.src.xxhash128");
	}

	public function testForceClearRemovesTheStampWithTheNormSrc(): void
	{
		file_put_contents("{$this->dir}/feed.orig", "a.example\n");
		file_put_contents("{$this->dir}/feed.norm", "a.example\n");
		file_put_contents("{$this->dir}/feed.norm.src.xxhash128", 'abc');
		file_put_contents($this->rulesPath(), self::STAMP_PORTS . "\n");

		$kept = pfb_force_clear_validators([$this->dir], FALSE);
		$this->assertFileExists($this->rulesPath(), 'clear_hashes=FALSE must keep the rules file');
		$this->assertSame(0, $kept);

		$removed = pfb_force_clear_validators([$this->dir], TRUE);
		$this->assertFileDoesNotExist($this->rulesPath(), 'clear_hashes=TRUE must remove the rules file');
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm.src.xxhash128");
		$this->assertFileExists("{$this->dir}/feed.orig");
		$this->assertFileExists("{$this->dir}/feed.norm");
		$this->assertSame(2, $removed, "expected the norm-src digest and the rules file, got {$removed}");
	}

	public function testAListWithoutADownloadKeepsTheHoldRuleAndDoesNotFetchWhenNotDue(): void
	{
		$txt = $this->stage(self::TWO);
		unlink("{$this->dir}/feed.orig");
		$this->assertFileDoesNotExist("{$this->dir}/feed.orig");

		$current = $this->current($txt);
		$this->assertTrue($current, 'without a download the stamp does not apply, got ' . var_export($current, TRUE));
		$stale = $this->staleRebuild($current);
		$this->assertFalse($stale, 'a current-generation list with no download is not dropped');
		$this->assertFalse(
			pfb_dnsbl_hold_stale_rebuild_skip($stale, TRUE, FALSE),
			'Hold with a staged list and no download stays in the manifest'
		);
		$this->assertTrue(pfb_dnsbl_verbatim_reuse_active(TRUE, FALSE, FALSE, TRUE, $current));

		// A pre-NDJSON list is still the #1083 stale generation. Hold does not fetch; anything else does.
		$csv = pfb_dnsbl_rules_current(',x.example.com,,1,F,ALIAS', $this->rulesPath());
		$this->assertFalse($csv, 'a pre-NDJSON list with no download stays stale, got ' . var_export($csv, TRUE));
		$csvStale = $this->staleRebuild($csv);
		$this->assertTrue($csvStale);
		$this->assertTrue(
			pfb_dnsbl_hold_stale_rebuild_skip($csvStale, TRUE, FALSE),
			'Hold with no download stays held and does not fetch'
		);
		$this->assertFalse(
			pfb_dnsbl_hold_stale_rebuild_skip($csvStale, FALSE, FALSE),
			'without Hold, no download keeps today\'s stale-generation fetch'
		);

		// The loop forces generation current when the feed is not due, so the stamp cannot fetch.
		$generation = $current;
		$scheduledSelected = FALSE;
		if (!$scheduledSelected) {
			$generation = TRUE;
		}
		$this->assertTrue(pfb_dnsbl_verbatim_reuse_active(TRUE, FALSE, FALSE, TRUE, $generation));
		$this->assertFalse($this->staleRebuild($generation), 'a feed that is not due is not rebuilt for the stamp');

		$noTxt = $this->staleRebuild(FALSE, FALSE);
		$this->assertFalse($noTxt, 'a list with nothing staged is not a stamp rebuild, got ' . var_export($noTxt, TRUE));
	}

	public function testTheLoopReadsTheRulesFileAndDoesNotStampTheList(): void
	{
		$code = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$this->assertSame(1, preg_match(
			'/\$staging_current_generation\s*=\s*pfb_dnsbl_rules_current\(\s*'
			. 'pfb_dnsbl_staging_first_line\(\s*"\{\$pfbfolder\}\/\{\$header\}\.txt"\s*\)\s*,\s*'
			. '"\{\$pfborig\}\/\{\$header\}\.rules"\s*\)\s*;\s*'
			. 'if\s*\(\s*!\$scheduled_selected\s*\)\s*\{\s*'
			. 'if\s*\(\s*\$reuse_unset\s*\)\s*\{[^\n]*\n\s*\$pfb_row_script_pre\s*=\s*\$pfb_row_script_post\s*=\s*FALSE\s*;\s*\}\s*'
			. '\$staging_current_generation\s*=\s*TRUE\s*;\s*\}/',
			$code
		), 'the loop must read {orig}/{header}.rules, and a feed that is not due must not fetch for the stamp');
		$this->assertSame(1, preg_match(
			'/pfb_dnsbl_verbatim_reuse_active\(\s*\$txt_exists\s*,.*?\$staging_current_generation\s*\)/s',
			$code
		), 'the fast path must see that check');
		$this->assertSame(1, preg_match(
			'/pfb_dnsbl_norm_reuse_skip\(.*?\$staging_current_generation\s*,/s',
			$code
		), 'the norm-skip path must see that check');
		$this->assertStringNotContainsString('pfb_rules_stamp', $code, 'the stamp must not be written into the staged list');
		$this->assertStringNotContainsString('pfb_dnsbl_alias_rule_lines', $code, 'the four counters must stay the line count');
		$this->assertSame(1, preg_match(
			'/if\s*\(\s*!file_exists\(\s*"\{\$pfbfolder\}\/\{\$header\}\.txt"\s*\)\s*\)\s*\{\s*'
			. 'touch\(\s*"\{\$pfbfolder\}\/\{\$header\}\.txt"\s*\)\s*;/',
			$code
		), 'a list with no domains keeps an empty placeholder');
		$this->assertSame(2, substr_count($code, 'pfb_dnsbl_rules_write('), 'the stamp is written only at the two DNSBL commits');
		$this->assertSame(2, preg_match_all(
			'/pfb_dnsbl_rules_write\(\s*"\{\$file_dwn\}\.orig"\s*\)\s*;\s*pfb_feed_normalize_commit\(\s*\$pfb_norm\s*\)\s*;/',
			$code
		), 'each DNSBL commit records the stamp after the list parsed with these rules is in place');
	}
}
