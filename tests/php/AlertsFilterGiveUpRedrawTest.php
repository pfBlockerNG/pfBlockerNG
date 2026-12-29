<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/AlertsPageLoader.php';

/**
 * A filter pattern the matcher gives up on hides no row. The log is read newest first and a row is filtered as it is
 * read, so the rows read before the give-up were already filtered: the table is drawn again with the filter ignored,
 * from the same counters, duplicate counts and limits, after a warning box that says why the filter did not apply.
 * Only the first, filtered draw is buffered; the redraw is final and streams.
 *
 * The page's table loop (the foreach over the log types, cut from the shipped source) runs over a DNSBL log in the
 * test's temp directory. The appliance's `tail -r` is BSD only, so the cut source reads the log through `tac`.
 *
 * The matcher remembers a pattern it gave up on for the whole PHP process, and a function's static cannot be reset from
 * outside. draw() therefore adds a never-matching alternative unique to the call to every pattern, so no test reuses
 * a pattern another test gave up on.
 */
final class AlertsFilterGiveUpRedrawTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const NOTICE = 'too costly to evaluate, so the filter is ignored for this table';
	private const DUP_BADGE = 'Total additional duplicate event count';
	private const GLOBALS = [
		'pfb', 'pfb_webgui_dark', 'local_hosts', 'dnsbl_int', 'filterfieldsarray', 'clists', 'dnsbl_unlock', 'dup',
		'counter', 'pfbentries', 'skipcount', 'dnsblfilterlimit', 'dnsblfilterlimitentries', 'dnsfilterlimit',
		'dnsfilterlimitentries', 'continents', 'ip_unlock', 'ipfilterlimit', 'ipfilterlimitentries', 'config',
		'pfb_filter_ignored', 'pfb_filter_off', 'pfb_filter_probe', 'pfb_test_info_boxes_echo',
	];

	private string $tmp;

	private int $chunks = 0;

	/** @var array<string, mixed> */
	private array $saved = [];

	public static function setUpBeforeClass(): void
	{
		pfb_test_load_alerts_page_functions();
	}

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->saved[$name] = $GLOBALS[$name] ?? NULL;
		}
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_give_up_redraw_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $name => $value) {
			if ($value === NULL) {
				unset($GLOBALS[$name]);
			} else {
				$GLOBALS[$name] = $value;
			}
		}
		rmdir_recursive($this->tmp);
	}

	/** A dnsbl.log row; $count '-' marks a duplicate of the row logged before it. */
	private static function row(string $domain, string $source = '10.0.0.5', string $count = '0'): string
	{
		$out = fopen('php://memory', 'w+');
		fputcsv($out, ['DNSBL-python', 'Jan 01 00:00:00', $domain, $source, 'Python', 'DNSBL', 'Group', $domain, 'Feed', $count, 'A'], ',', '"', '');
		rewind($out);
		return (string) stream_get_contents($out);
	}

	/**
	 * Draw the Alerts view's tables over a DNSBL log holding $rows (oldest first; a domain, or a domain, a source and a
	 * count) with the DNSBL domain filter $pattern, when given the DNSBL source filter $sourcePattern, and the DNSBL
	 * filter limit $limit (the shipped default is 100; 0 is no limit). $lateDomain is logged after the first reading.
	 *
	 * @param list<string|array{0: string, 1?: string, 2?: string}> $rows
	 */
	private function draw(array $rows, string $pattern, ?string $sourcePattern = NULL, int $limit = 100, bool $filter = TRUE, ?string $lateDomain = NULL): string
	{
		$unique = '|^' . bin2hex(random_bytes(6)) . '-never$';
		$pattern .= $unique;
		$sourcePattern = $sourcePattern === NULL ? NULL : $sourcePattern . $unique;

		$log = "{$this->tmp}/dnsbl.log";
		file_put_contents($log, implode('', array_map(static fn ($row): string => self::row(...(array) $row), $rows)));

		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "\tforeach (array (\t'Block'");
		$this->assertNotFalse($start, 'the table loop starts with the foreach over the log types');
		$end = strpos($source, 'endforeach;	// End - Create four output windows', $start);
		$this->assertNotFalse($end, 'the table loop ends with its endforeach');
		$loop = substr($source, $start, $end - $start) . 'endforeach;';
		file_put_contents("{$this->tmp}/late", $lateDomain === NULL ? '' : self::row($lateDomain));
		file_put_contents("{$this->tmp}/read.sh", "tac \"\$1\"\n[ \"\$1\" = '{$log}' ] && cat '{$this->tmp}/late' >> '{$log}' && true > '{$this->tmp}/late'\nexit 0\n");
		$loop = str_replace("'/usr/bin/tail -r '", "'sh {$this->tmp}/read.sh '", $loop);

		$GLOBALS['pfb'] = [
			'ip_blocklog' => "{$this->tmp}/none", 'ip_permitlog' => "{$this->tmp}/none", 'ip_matchlog' => "{$this->tmp}/none",
			'dnsreplylog' => "{$this->tmp}/none", 'unilog' => "{$this->tmp}/none", 'dnslog' => $log,
			'dnsbl' => PfbToggle::On, 'filterlogentries' => $filter, 'errlog' => "{$this->tmp}/error.log",
			'unidnsbl' => '#f0f0f0', 'unidnsbl2' => '#202020', 'uniupstream' => '#f0f0f0', 'uniupstream2' => '#202020',
		];
		$GLOBALS['pfb_webgui_dark'] = FALSE;
		$GLOBALS['local_hosts'] = $GLOBALS['dnsbl_int'] = $GLOBALS['dnsbl_unlock'] = $GLOBALS['ip_unlock'] = [];
		$GLOBALS['continents'] = [];
		$GLOBALS['clists'] = ['dnsbl' => ['options' => []], 'dnsblwhitelist' => ['data' => []]];
		$GLOBALS['filterfieldsarray'] = [1 => $sourcePattern === NULL ? [8 => $pattern] : [8 => $pattern, 7 => $sourcePattern]];
		$GLOBALS['counter'] = ['Block' => 0, 'Permit' => 0, 'Match' => 0, 'Unified' => 0, 'DNSBL' => 0, 'DNS' => 0];
		$GLOBALS['dup'] = ['Block' => 0, 'Permit' => 0, 'Match' => 0, 'DNSBL' => 0, 'Unified' => 0];
		$GLOBALS['skipcount'] = 0;
		$GLOBALS['pfbentries'] = 0;
		$GLOBALS['dnsblfilterlimitentries'] = $limit;
		$GLOBALS['ipfilterlimitentries'] = $GLOBALS['dnsfilterlimitentries'] = 0;
		$GLOBALS['config'] = ['system' => ['webgui' => ['webguicss' => '']]];
		$GLOBALS['pfb_filter_ignored'] = 0;
		$GLOBALS['pfb_filter_probe'] = FALSE;
		$GLOBALS['pfb_test_info_boxes_echo'] = TRUE;

		$drawLoop = static function (string $loop): void {
			global $pfb, $pfb_webgui_dark, $local_hosts, $dnsbl_int, $filterfieldsarray, $clists, $dnsbl_unlock, $dup,
				$counter, $pfbentries, $skipcount, $dnsblfilterlimit, $dnsblfilterlimitentries, $dnsfilterlimit,
				$dnsfilterlimitentries, $continents, $ip_unlock, $ipfilterlimit, $ipfilterlimitentries, $config,
				$pfb_filter_ignored, $pfb_filter_off;
			$alert_view = 'alert';
			$alertrefresh = PfbToggle::Off;
			$pfbdnscnt = 25;
			$pfbdenycnt = $pfbpermitcnt = $pfbmatchcnt = 0;
			eval($loop);
		};

		// The inner buffer's chunk size of 1 hands each write to its callback as it is made, so $this->chunks counts
		// how many pieces the page wrote out: a table that streams arrives in many, a buffered one in a few.
		$this->chunks = 0;
		ob_start();
		ob_start(function (string $chunk): string {
			if ($chunk !== '') {
				$this->chunks++;
			}
			return $chunk;
		}, 1);
		try {
			$drawLoop($loop);
		} finally {
			ob_end_flush();
			$html = (string) ob_get_clean();
		}
		return $html;
	}

	/**
	 * Given  a DNSBL log whose newest row does not match the filter and whose older row makes the matcher give up
	 * When   the Alerts tables are drawn with that filter
	 * Then   both rows are shown, each once, and a warning box says the pattern was ignored
	 */
	public function testARowCheckedBeforeTheGiveUpIsShownAfterTheRedraw(): void
	{
		$costly = str_repeat('k', 50) . 'jr';
		$plain = 'plain-row.example.com';

		$html = $this->draw([$costly, $plain], 'k*k*k*k*k*k*j$');

		$this->assertStringContainsString($plain, $html, 'the row read before the give-up is shown');
		$this->assertStringContainsString($costly, $html, 'the row the matcher gave up on is shown');
		$this->assertSame(1, substr_count($html, '<table'), 'the discarded first draw leaves nothing behind');
		$this->assertSame(1, substr_count($html, ">{$plain}<"), 'each row is shown once');
		$this->assertStringContainsString('Found 2 Alert Entries', $html, 'the redraw counts from zero');
		$this->assertStringContainsString(self::NOTICE, $html);
	}

	/**
	 * Given  the log of testARowCheckedBeforeTheGiveUpIsShownAfterTheRedraw, with no filter limit
	 * Then   both rows are shown and a warning box says the filter was ignored
	 */
	public function testWithNoFilterLimitTheRedrawShowsEveryRow(): void
	{
		$costly = str_repeat('h', 50) . 'jr';
		$plain = 'nolimit-row.example.com';

		$html = $this->draw([$costly, $plain], 'h*h*h*h*h*h*j$', NULL, 0);

		$this->assertStringContainsString($plain, $html);
		$this->assertStringContainsString($costly, $html);
		$this->assertStringContainsString('Found 2 Alert Entries', $html);
		$this->assertStringContainsString(self::NOTICE, $html);
	}

	/**
	 * Given  a filter limit of 1, and a log whose newest row does not match, whose middle row makes the matcher give
	 *        up, and whose oldest row would reach the limit in the first draw
	 * When   the Alerts tables are drawn
	 * Then   the redraw starts with the limit not yet reached: it shows the newest row, "Found 1", and the notice
	 */
	public function testTheRedrawStartsBelowTheFilterLimitTheFirstDrawReached(): void
	{
		$costly = str_repeat('t', 50) . 'jr';

		$html = $this->draw(['older-row.example.com', $costly, 'newest-row.example.com'], 't*t*t*t*t*t*j$', NULL, 1);

		$this->assertStringContainsString('newest-row.example.com', $html, 'the redraw is not an empty table');
		$this->assertStringContainsString('Found 1 Alert Entries', $html);
		$this->assertStringContainsString(self::NOTICE, $html);
	}

	/**
	 * Given  a filter limit of 1, and a log with a duplicate marker the first draw counts before it stops at the limit
	 * When   the Alerts tables are drawn
	 * Then   the redraw starts from the duplicate count the table started with: no row carries a stale duplicate badge
	 */
	public function testTheRedrawStartsFromTheDuplicateCountTheTableStartedWith(): void
	{
		$costly = str_repeat('u', 50) . 'jr';

		$html = $this->draw(
			['older-row.example.com', ['older-row.example.com', '10.0.0.5', '-'], $costly, 'newest-row.example.com'],
			'u*u*u*u*u*u*j$', NULL, 1
		);

		$this->assertStringContainsString('newest-row.example.com', $html);
		$this->assertStringNotContainsString(self::DUP_BADGE, $html, 'no duplicate count carried over from the first draw');
	}

	/**
	 * Given  a domain filter that gives up on the oldest row, and a source filter that first runs in the redraw (the
	 *        first draw rejected that row on its domain) and gives up there
	 * When   the Alerts tables are drawn
	 * Then   no row is hidden: the redraw ignores the whole filter, so every row is shown, with the notice
	 */
	public function testAPatternThatWouldGiveUpOnlyInTheRedrawHidesNoRow(): void
	{
		$costlyDomain = str_repeat('m', 50) . 'jr';
		$costlySource = str_repeat('w', 50) . 'vr';

		$html = $this->draw(
			[$costlyDomain, ['n2-row.example.com', $costlySource], ['n1-row.example.com', '10.0.0.7']],
			'm*m*m*m*m*m*j$',
			'w*w*w*w*w*w*v$|10\\.0\\.0\\.5'
		);

		$this->assertStringContainsString('n1-row.example.com', $html, 'the newest row, which the source filter rejects, is shown');
		$this->assertStringContainsString('n2-row.example.com', $html);
		$this->assertStringContainsString($costlyDomain, $html);
		$this->assertStringContainsString('Found 3 Alert Entries', $html);
		$this->assertStringContainsString(self::NOTICE, $html);
	}

	/**
	 * Given  a newest row hidden by the domain filter before its source is checked, and an older row on which the
	 *        domain filter gives up and whose source matches
	 * When   the Alerts tables are drawn
	 * Then   the table is shown once, with both rows and the notice
	 */
	public function testAGiveUpDuringTheRedrawDoesNotDrawAThirdTime(): void
	{
		$costlyDomain = str_repeat('g', 50) . 'fr';
		$costlySource = str_repeat('w', 50) . 'vr';

		$html = $this->draw(
			[$costlyDomain, ['late-row.example.com', $costlySource]],
			'g*g*g*g*g*g*f$',
			'w*w*w*w*w*w*v$|10\\.0\\.0\\.5'
		);

		$this->assertSame(1, substr_count($html, '<table'), 'the redraw is shown, once');
		$this->assertStringContainsString($costlyDomain, $html);
		$this->assertStringContainsString('late-row.example.com', $html);
		$this->assertStringContainsString('Found 2 Alert Entries', $html);
		$this->assertStringContainsString(self::NOTICE, $html);
	}

	/**
	 * Given  no filter set
	 * When   the Alerts tables are drawn over a log of many rows
	 * Then   the table streams as it is drawn: it is not held in a buffer, so its memory use stays as before
	 */
	public function testWithoutAFilterTheTableStreams(): void
	{
		$rows = [];
		for ($i = 0; $i < 20; $i++) {
			$rows[] = "stream-{$i}.example.com";
		}

		$html = $this->draw($rows, 'unused', NULL, 100, FALSE);

		$this->assertStringContainsString('stream-0.example.com', $html);
		$this->assertGreaterThan(20, $this->chunks, 'the rows reach the output one write at a time');
	}

	/**
	 * Given  a DNSBL log whose oldest row makes the matcher give up
	 * When   the Alerts tables are drawn with that filter
	 * Then   the reason is a warning box shown before the table, so it comes before the rows, and the table footer
	 *        no longer repeats it
	 */
	public function testTheNoticeIsAWarningBoxBeforeTheRedrawnTable(): void
	{
		$costly = str_repeat('b', 50) . 'jr';

		$html = $this->draw([$costly, 'box-row.example.com'], 'b*b*b*b*b*b*j$');

		$box = strpos($html, '<div class="alert alert-warning" role="alert">');
		$this->assertNotFalse($box, "the notice is the page's yellow warning box; the page begins:\n" . substr($html, 0, 120));
		$this->assertStringContainsString(self::NOTICE, substr($html, $box, 300), 'the warning box carries the notice');
		$this->assertLessThan(strpos($html, '<table'), $box, 'the box comes before the table and its rows');
		$this->assertSame(1, substr_count($html, self::NOTICE), 'the footer does not repeat the notice');
		$this->assertStringContainsString('Found 2 Alert Entries</td>', $html, 'the footer is back to the row count alone');
	}

	/**
	 * Given  no filter limit (0) and a log of many rows whose oldest makes the matcher give up
	 * When   the Alerts tables are drawn with that filter
	 * Then   the redraw is not held in a buffer: its rows reach the output one write at a time, so a large log is not
	 *        rendered into memory first
	 */
	public function testAfterAGiveUpTheRedrawStreams(): void
	{
		$rows = [str_repeat('e', 50) . 'jr'];
		for ($i = 0; $i < 20; $i++) {
			$rows[] = "redraw-stream-{$i}.example.com";
		}

		$html = $this->draw($rows, 'e*e*e*e*e*e*j$', NULL, 0);

		$this->assertStringContainsString('redraw-stream-0.example.com', $html);
		$this->assertStringContainsString('redraw-stream-19.example.com', $html);
		$this->assertStringContainsString('Found 21 Alert Entries', $html);
		$this->assertGreaterThan(20, $this->chunks, 'the redrawn rows reach the output one write at a time');
	}

	/**
	 * Given  a DNSBL log and a filter that matches one row normally
	 * When   the Alerts tables are drawn
	 * Then   only the matching row is shown, once, with no notice
	 */
	public function testAPatternThatMatchesNormallyFiltersWithoutARedrawOrNotice(): void
	{
		$html = $this->draw(['kept-row.example.com', 'other-row.example.com'], 'kept-row');

		$this->assertStringContainsString('kept-row.example.com', $html);
		$this->assertStringNotContainsString('other-row.example.com', $html);
		$this->assertSame(1, substr_count($html, '<table'));
		$this->assertStringContainsString('Found 1 Alert Entries', $html);
		$this->assertStringNotContainsString(self::NOTICE, $html);
	}

	/**
	 * Given  no filter limit, and a filter that matches every row and does not give up
	 * When   the Alerts tables are drawn over a long DNSBL log
	 * Then   the table streams instead of being held until the scan ends, each row is shown once, and there is no notice
	 */
	public function testWithNoFilterLimitAMatchingFilterStreamsTheTable(): void
	{
		$rows = [];
		for ($i = 0; $i < 30; $i++) {
			$rows[] = "limit-off-{$i}.example.com";
		}

		$html = $this->draw($rows, 'example', NULL, 0);

		$this->assertSame(1, substr_count($html, '<table'), 'one table is shown');
		$this->assertStringNotContainsString(self::NOTICE, $html);
		$this->assertStringContainsString('Found 30 Alert Entries', $html);
		$this->assertSame(1, substr_count($html, '>limit-off-0.example.com<'));
		$this->assertSame(1, substr_count($html, '>limit-off-29.example.com<'));
		$this->assertGreaterThan(20, $this->chunks, 'the filtered table is not held until the scan ends');
	}

	/**
	 * Given  no filter limit, and a row on which the matcher gives up that is logged after the first reading
	 * When   the Alerts tables are drawn
	 * Then   the rows are shown and the notice says that the filter did not apply
	 */
	public function testAGiveUpOnlyInTheSecondReadingIsSaid(): void
	{
		$late = str_repeat('q', 50) . 'xr';

		$html = $this->draw(['early-other.example.com', 'early-match.example.com'], 'q*q*q*q*q*q*x$|early-match', NULL, 0, TRUE, $late);

		$this->assertStringContainsString($late, $html, 'the second reading has the new row');
		$this->assertStringContainsString('early-match.example.com', $html);
		$this->assertSame(1, substr_count($html, self::NOTICE));
		$this->assertSame(1, substr_count($html, '<table'));
	}

	/** The Unified table checks a whole log when one type has no limit; the limits of the other types still end their checks. */
	public function testTheCheckingPassCountsTheRowsOfEachType(): void
	{
		$this->draw(['counted.example.com'], 'counted', NULL, 0);
		$GLOBALS['pfb_filter_probe'] = TRUE;
		$GLOBALS['dnsblfilterlimitentries'] = 2;
		$GLOBALS['counter']['DNSBL'] = 0;
		$fields = str_getcsv(trim(self::row('counted.example.com')), ',', '"', '');

		$ended = [];
		for ($i = 0; $i < 3; $i++) {
			ob_start();
			$ended[] = convert_dnsbl_log('DNSBL', $fields);
			$this->assertSame('', ob_get_clean(), 'the checking pass draws nothing');
		}

		$this->assertSame([FALSE, FALSE, TRUE], $ended);
	}

	/** Without a filter limit, the second reading filters as the first one checked: other rows stay hidden. */
	public function testWithNoFilterLimitRowsThatDoNotMatchStayHidden(): void
	{
		$html = $this->draw(['kept-one.example.com', 'other-row.example.com', 'kept-two.example.com'], 'kept', NULL, 0);

		$this->assertSame(1, substr_count($html, '>kept-one.example.com<'));
		$this->assertSame(1, substr_count($html, '>kept-two.example.com<'));
		$this->assertStringNotContainsString('other-row.example.com', $html);
		$this->assertStringContainsString('Found 2 Alert Entries', $html);
		$this->assertStringNotContainsString(self::NOTICE, $html);
	}
}
