<?php

declare(strict_types=1);

require_once __DIR__ . '/support/RegexCheckStandIn.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3194 — on package install/upgrade, stored Regex List lines that the
 * save-time check (`pfb-core --check-regex`, #4322) would reject are commented out
 * in place. Most rows hand the helper a canned check answer; go/pfb_core tests which
 * patterns the real check refuses. The editor
 * stays advisory; there is no GET banner and no second validator.
 *
 * pfblockerng_install.inc cannot be included off-appliance, so the rewrite
 * lives in extra.inc (same DI/source-scan shape as pfb_install_psl_feed_policy_seed)
 * and the installer call site is pinned by php_strip_whitespace.
 */
#[CoversFunction('pfb_dnsbl_regex_upgrade_comment_out')]
#[CoversFunction('pfb_dnsbl_regex_validation_errors')]
#[CoversFunction('pfb_lint_parse_regex_errors')]
final class DnsblRegexUpgradeCommentOutTest extends TestCase
{
	private const INSTALL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_install.inc';
	private const EXTRA   = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc';
	private const PAGE    = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php';
	private const DECIDER = __DIR__ . '/../../go/pfb_core/dns/decider/pfb_unbound_build.go';
	private const SRC     = __DIR__ . '/../../src';

	private const WHY = '# blocked at package upgrade: ';
	private const REFUSED = "line 2: '(unclosed': RE2 refuses it: error parsing regexp: missing closing ): `(unclosed`";

	use RegexCheckStandIn;

	private static function source(string $path): string
	{
		$src = file_get_contents($path);
		self::assertNotFalse($src, "test fixture unreadable: {$path}");
		return $src;
	}

	/**
	 * @param array{
	 *     list?: string,
	 *     stored?: string,
	 *     probe?: callable,
	 *     cap?: bool
	 * } $opts
	 * @return array{
	 *     written: list<array{0: string, 1: mixed}>,
	 *     notices: list<array<int, mixed>>,
	 *     statuses: list<string>,
	 *     flushes: list<string>,
	 *     probe_calls: int,
	 *     decoded: ?string
	 * }
	 */
	private function runUpgrade(array $opts = []): array
	{
		if (!function_exists('pfb_dnsbl_regex_upgrade_comment_out')) {
			$this->fail('pfb_dnsbl_regex_upgrade_comment_out() must exist so upgrade can comment out rejected Regex List lines');
		}

		$written = [];
		$notices = [];
		$statuses = [];
		$flushes = [];
		$probe_calls = 0;
		$list = $opts['list'] ?? '';
		$stored = $opts['stored'] ?? base64_encode($list);
		$cap = $opts['cap'] ?? FALSE;
		$probe = $opts['probe'] ?? static fn(): array => [];
		$wrapped_probe = static function (string $contents, bool $regex_cap) use ($probe, &$probe_calls): array {
			$probe_calls++;
			return $probe($contents, $regex_cap);
		};

		pfb_dnsbl_regex_upgrade_comment_out(
			static fn(): string => $stored,
			static function (string $key, mixed $value) use (&$written): void {
				$written[] = [$key, $value];
			},
			static function (string $message) use (&$flushes): void {
				$flushes[] = $message;
			},
			static function (string $status) use (&$statuses): void {
				$statuses[] = $status;
			},
			static function (...$args) use (&$notices): void {
				$notices[] = $args;
			},
			$wrapped_probe,
			$cap
		);

		$decoded = NULL;
		if ($written !== []) {
			$decoded = pfb_b64_text((string) $written[0][1]);
		}

		return [
			'written'      => $written,
			'notices'      => $notices,
			'statuses'     => $statuses,
			'flushes'      => $flushes,
			'probe_calls'  => $probe_calls,
			'decoded'      => $decoded,
		];
	}

	private function assertSilent(array $result): void
	{
		$this->assertSame([], $result['written'], 'must not rewrite the stored list');
		$this->assertSame([], $result['notices'], 'must not raise a file_notice');
		$this->assertSame([], $result['statuses'], 'must not write an install-log status');
		$this->assertSame([], $result['flushes'], 'must not call write_config');
	}

	private function assertPersistedAndAnnounced(array $result, string $decoded): void
	{
		$this->assertCount(1, $result['written'], 'rewrite must persist exactly once');
		$this->assertSame('dnsbl/pfb_regex_list', $result['written'][0][0]);
		$this->assertSame(base64_encode($decoded), $result['written'][0][1], 'persisted value must stay base64 like a GUI save');
		$this->assertSame($decoded, $result['decoded']);
		$this->assertCount(1, $result['flushes'], 'write_config must run after the rewrite');
		$this->assertCount(1, $result['notices'], 'file_notice must fire');
		$this->assertCount(1, $result['statuses'], 'update_status must fire');
		$notice = $result['notices'][0];
		$this->assertSame('pfBlockerNG', $notice[0]);
		$this->assertSame('pfBlockerNG', $notice[2]);
		$this->assertSame('/pfblockerng/pfblockerng_dnsbl.php', $notice[3]);
		$this->assertSame(2, $notice[4]);
		$this->assertSame($notice[1], $result['statuses'][0], 'install-log stream and file_notice must carry the same text');
	}

	// ---- valid / empty / infra: no rewrite, no notice --------------------------------

	public function testAValidListIsLeftUnchangedAndRaisesNoNotice(): void
	{
		$list = "^keep\\.example\\.com$\n(X)A\n";
		$result = $this->runUpgrade(['list' => $list]);
		$this->assertSame(1, $result['probe_calls'], 'a non-empty list must still be probed');
		$this->assertSilent($result);
	}

	public function testAnEmptyListDoesNotLaunchTheProbeAndRaisesNoNotice(): void
	{
		$probe = function (): array {
			$this->fail('empty Regex List must not launch the check');
		};
		$result = $this->runUpgrade([
			'stored' => '',
			'probe'  => $probe,
		]);
		$this->assertSame(0, $result['probe_calls']);
		$this->assertSilent($result);
	}

	public function testAnInfrastructureDiagnosticDoesNotRewriteOrNotice(): void
	{
		$list = "^keep\\.example\\.com$\n";
		$result = $this->runUpgrade([
			'list'  => $list,
			'probe' => static fn(): array => ['The regular expressions could not be checked: a pfBlockerNG program is missing. Reinstall the package.'],
		]);
		$this->assertSame(1, $result['probe_calls']);
		$this->assertSilent($result);
	}

	// ---- rewrite shape ----------------------------------------------------------------

	public function testInvalidLinesBecomeAWhyLinePlusCommentedOriginalAndNeighboursStay(): void
	{
		$list = "^keep\\.example\\.com$\n(unclosed\n^also\\.keep$\n";
		$result = $this->runUpgrade(['list' => $list, 'probe' => static fn(): array => [self::REFUSED]]);
		$decoded = (string) $result['decoded'];
		$this->assertPersistedAndAnnounced($result, $decoded);

		$lines = preg_split('/\n/', $decoded, -1, PREG_SPLIT_NO_EMPTY);
		$this->assertSame('^keep\\.example\\.com$', $lines[0], 'the valid neighbour above the reject must stay');
		$this->assertSame('^also\\.keep$', $lines[count($lines) - 1], 'the valid neighbour below the reject must stay');
		$this->assertCount(4, $lines);
		$this->assertSame(self::WHY . "'(unclosed': RE2 refuses it: error parsing regexp: missing closing ): `(unclosed`", $lines[1],
			'the why-line is the prefix plus the check\'s reason, its "line N: " stripped');
		$this->assertStringNotContainsString("\n", substr($lines[1], strlen(self::WHY)));
		$this->assertSame('# (unclosed', $lines[2], 'the original line must remain recoverable by deleting the "# " prefix');
		$notice = (string) $result['notices'][0][1];
		$this->assertStringContainsString('on line 2', $notice, 'the notice names the line, not the row');
		$this->assertStringNotContainsString('(unclosed', $notice);
	}

	public function testAlreadyCommentedLinesAreLeftUntouched(): void
	{
		$list = "# already dead (a+)+\n(unclosed\n^keep\\.example\\.com$\n";
		$result = $this->runUpgrade(['list' => $list, 'probe' => static fn(): array => [self::REFUSED]]);
		$decoded = (string) $result['decoded'];
		$this->assertPersistedAndAnnounced($result, $decoded);
		$this->assertStringContainsString("# already dead (a+)+\n", $decoded);
		$this->assertStringContainsString("# (unclosed\n", $decoded);
		$this->assertStringContainsString("^keep\\.example\\.com$\n", $decoded);
		$this->assertSame(1, substr_count($decoded, self::WHY));
	}

	// ---- notice: line numbers only, capped --------------------------------------------
	//
	// The rewrite puts a "# blocked at package upgrade" comment above every rejected row, so
	// the k-th rejected row's comment sits at its original line + (k - 1). The notice names
	// those lines of the REWRITTEN list: they are where the admin looks. It never carries a
	// row's text -- the commented-out row stays in the stored list (the admin's own text).

	public function testOneInvalidPatternIsNamedByLineNumberAndHasNoMoreTail(): void
	{
		$result = $this->runUpgrade([
			'list'  => "(unclosed\n",
			'probe' => static fn(): array => ['line 1: leftover: broken'],
		]);
		$notice = (string) $result['notices'][0][1];
		$this->assertStringContainsString('on line 1', $notice);
		$this->assertStringNotContainsString('(unclosed', $notice);
		$this->assertStringNotContainsString(' more', $notice);
		$this->assertSame(1, substr_count((string) $result['decoded'], self::WHY));
	}

	public function testExactlyTenInvalidPatternsAreAllNamedByLineWithNoMoreTail(): void
	{
		$lines = [];
		$errors = [];
		for ($i = 1; $i <= 10; $i++) {
			$lines[] = '(unclosed_' . sprintf('%02d', $i);
			$errors[] = "line {$i}: leftover: broken";
		}
		$result = $this->runUpgrade([
			'list'  => implode("\n", $lines) . "\n",
			'probe' => static fn(): array => $errors,
		]);
		$notice = (string) $result['notices'][0][1];
		$this->assertStringContainsString('on lines 1, 3, 5, 7, 9, 11, 13, 15, 17, 19', $notice);
		$this->assertStringNotContainsString('(unclosed', $notice);
		$this->assertStringNotContainsString(' more', $notice);
		$this->assertSame(10, substr_count((string) $result['decoded'], self::WHY));
	}

	public function testElevenInvalidPatternsNameTheFirstTenLinesThenAndOneMoreAndStillRewriteAll(): void
	{
		$lines = [];
		$errors = [];
		for ($i = 1; $i <= 11; $i++) {
			$lines[] = '(unclosed_' . sprintf('%02d', $i);
			$errors[] = "line {$i}: leftover: broken";
		}
		$result = $this->runUpgrade([
			'list'  => implode("\n", $lines) . "\n",
			'probe' => static fn(): array => $errors,
		]);
		$notice = (string) $result['notices'][0][1];
		$this->assertStringContainsString('on lines 1, 3, 5, 7, 9, 11, 13, 15, 17, 19 and 1 more', $notice);
		$this->assertStringNotContainsString('21', $notice, 'the 11th reject is counted, not named');
		$this->assertStringNotContainsString('(unclosed', $notice);
		$this->assertSame(11, substr_count((string) $result['decoded'], self::WHY), 'the 11th reject is still commented out');
	}

	public function testTheNoticeAndStatusNameLinesOfTheRewrittenListAndNeverEchoARejectedRow(): void
	{
		// Two rejected rows carrying distinctive markers in their text; the check's reasons echo them, as RE2's do.
		$list = "^keep\\.example\\.com$\n(FIRSTMARKER-unclosed\n^also\\.keep$\n(SECONDMARKER-unclosed\n";
		$result = $this->runUpgrade(['list' => $list, 'probe' => static fn(): array => [
			"line 2: '(FIRSTMARKER-unclosed': RE2 refuses it: error parsing regexp: missing closing ): `(FIRSTMARKER-unclosed`",
			"line 4: '(SECONDMARKER-unclosed': RE2 refuses it: error parsing regexp: missing closing ): `(SECONDMARKER-unclosed`",
		]]);
		$decoded = (string) $result['decoded'];
		$this->assertPersistedAndAnnounced($result, $decoded);

		// Vacuity: both markers ARE in the rewritten list (the rows are commented, not deleted).
		$this->assertStringContainsString("# (FIRSTMARKER-unclosed\n", $decoded);
		$this->assertStringContainsString("# (SECONDMARKER-unclosed\n", $decoded);

		// ... but neither the install-log status nor the persistent notification carries them.
		$notice = (string) $result['notices'][0][1];
		foreach ([$notice, $result['statuses'][0]] as $text) {
			$this->assertStringNotContainsString('FIRSTMARKER', $text);
			$this->assertStringNotContainsString('SECONDMARKER', $text);
			$this->assertStringNotContainsString('unclosed', $text);
			$this->assertStringContainsString('on lines 2, 5', $text);
		}

		// The named numbers point at the "blocked" comments of the rewritten list.
		$rows = explode("\n", $decoded);
		$this->assertTrue(str_starts_with($rows[2 - 1], self::WHY), 'line 2 is the first blocked comment');
		$this->assertTrue(str_starts_with($rows[5 - 1], self::WHY), 'line 5 is the second blocked comment');
		$this->assertSame('# (FIRSTMARKER-unclosed', $rows[3 - 1]);
		$this->assertSame('# (SECONDMARKER-unclosed', $rows[6 - 1]);
	}

	// ---- the real check's answer, through a stand-in pfb-core ---------------------------

	public function testTheCheckSeesTheStoredListAndTheCapAndItsRefusalIsCommentedOut(): void
	{
		$this->standIn(1, "line 2: '(?=x)y': RE2 refuses it: error parsing regexp: invalid or unsupported Perl syntax: `(?=`\n");
		$list = "^keep\\.example\\.com$\n(?=x)y\n";
		$caps = [];
		$result = $this->runUpgrade([
			'list'  => $list,
			'cap'   => TRUE,
			'probe' => function (string $contents, bool $cap) use (&$caps): array {
				$caps[] = $cap;
				return $this->check($contents, $cap);
			},
		]);

		$this->assertSame([TRUE], $caps, 'the "Limit regex length" setting reaches the check');
		$this->assertSame($list, file_get_contents($this->stdinPath()), 'the check reads the stored list');
		$this->assertSame("^keep\\.example\\.com$\n"
			. self::WHY . "'(?=x)y': RE2 refuses it: error parsing regexp: invalid or unsupported Perl syntax: `(?=`\n"
			. "# (?=x)y\n", (string) $result['decoded']);
		$this->assertPersistedAndAnnounced($result, (string) $result['decoded']);
	}

	public function testACheckThatCannotRunLeavesTheListAlone(): void
	{
		// No stand-in installed: no pfb-core, an infrastructure line, not a refusal.
		$result = $this->runUpgrade([
			'list'  => "(?=x)y\n",
			'probe' => fn(string $contents, bool $cap): array => $this->check($contents, $cap),
		]);

		$this->assertSame(1, $result['probe_calls']);
		$this->assertSilent($result);
	}

	// ---- hostile stored input ---------------------------------------------------------

	public function testCrlfLineEndingsArePreservedThroughTheRewrite(): void
	{
		$list = "^keep\\.example\\.com$\r\n(unclosed\r\n^also\\.keep$\r\n";
		$result = $this->runUpgrade([
			'list'  => $list,
			'probe' => static fn(): array => ['line 2: leftover: broken'],
		]);
		$decoded = (string) $result['decoded'];
		$this->assertPersistedAndAnnounced($result, $decoded);
		$this->assertStringNotContainsString("\n", str_replace("\r\n", '', $decoded), 'must not introduce Unix newlines into a CRLF document');
		$this->assertStringContainsString("^keep\\.example\\.com$\r\n", $decoded);
		$this->assertStringContainsString("# (unclosed\r\n", $decoded);
		$this->assertStringContainsString("^also\\.keep$\r\n", $decoded);
		$this->assertStringContainsString("\r\n" . self::WHY, "\r\n" . $decoded);
	}

	public function testDiagnosticNewlinesCannotReenterAsALivePattern(): void
	{
		$result = $this->runUpgrade([
			'list'  => "^keep\\.example\\.com$\n",
			'probe' => static fn(): array => ["line 1: evil\n(a+)$\nstill: broken"],
		]);
		$decoded = (string) $result['decoded'];
		$this->assertPersistedAndAnnounced($result, $decoded);
		foreach (preg_split('/\R/', $decoded) as $line) {
			if ($line === '') {
				continue;
			}
			$this->assertTrue(
				str_starts_with(ltrim($line), '#'),
				'a newline smuggled in a diagnostic must not become a live Regex List line, got: ' . $line
			);
		}
		$this->assertStringContainsString(self::WHY, $decoded);
		$this->assertStringNotContainsString("\n(a+)$\n", $decoded);
	}

	// ---- installer wiring / no banner / feed stays log-only / no fold-back ------------

	public function testInstallerDispatchesTheSeamAfterMigrations(): void
	{
		$source = php_strip_whitespace(self::INSTALL);
		$this->assertNotSame('', $source, 'installer source must be readable');
		$migrations = strpos($source, 'pfb_run_migrations();');
		$this->assertNotFalse($migrations, 'positive control: the migration registry stays the upgrade seam');
		$call = 'pfb_dnsbl_regex_upgrade_comment_out();';
		$seam = strpos($source, $call);
		$this->assertNotFalse($seam, 'installer must dispatch #3194 comment-out through pfb_dnsbl_regex_upgrade_comment_out()');
		$this->assertSame(1, substr_count($source, $call));
		$this->assertGreaterThan($migrations, $seam, 'comment-out must run after migrations');
	}

	public function testTheHelperUsesTheSaveTimeCheck(): void
	{
		$src = self::source(self::EXTRA);
		$start = strpos($src, 'function pfb_dnsbl_regex_upgrade_comment_out(');
		$this->assertNotFalse($start, 'the upgrade helper must live in extra.inc');
		$next = strpos($src, "\nfunction ", $start + 1);
		$body = $next === FALSE ? substr($src, $start) : substr($src, $start, $next - $start);
		$this->assertStringContainsString(
			'pfb_dnsbl_regex_upgrade_probe(',
			$body,
			'upgrade comment-out must reuse the save-time check through pfb_dnsbl_regex_upgrade_probe(), not a second engine'
		);
		$this->assertStringContainsString(
			'pfb_lint_parse_regex_errors(',
			$body,
			'line N: diagnostics must be counted via pfb_lint_parse_regex_errors()'
		);
	}

	/** A rule is never commented out for the size of its program: the upgrade asks for the syntax-only check. */
	public function testTheUpgradeNeverCommentsOutARuleForItsSize(): void
	{
		$src = self::source(self::EXTRA);
		$start = strpos($src, 'function pfb_dnsbl_regex_upgrade_comment_out(');
		$this->assertNotFalse($start);
		$next = strpos($src, "\nfunction ", $start + 1);
		$body = $next === FALSE ? substr($src, $start) : substr($src, $start, $next - $start);
		$this->assertMatchesRegularExpression(
			'/pfb_dnsbl_regex_upgrade_probe\(\$contents, \$cap\)/',
			$body,
			'the upgrade probe must ask pfb-core for the syntax-only check'
		);
	}

	public function testTheDnsblPageHasNoGetBannerAndDoesNotProbeOnPageLoad(): void
	{
		$page = self::source(self::PAGE);
		$this->assertStringContainsString(
			"new Form_Textarea(\n\t'pfb_regex_list',\n\t'Regex List'",
			$page,
			'positive control: the Regex List textarea still renders'
		);
		$this->assertSame(
			1,
			substr_count($page, 'pfb_dnsbl_regex_validation_errors('),
			'the check must run on save only — never a second page-load launch'
		);
		$this->assertStringNotContainsString('blocked at package upgrade', $page);
		$this->assertStringNotContainsString('pfb_dnsbl_regex_upgrade_comment_out', $page);
	}

	public function testTheDeciderStillLogsARegexPatternItDrops(): void
	{
		$src = self::source(self::DECIDER);
		$this->assertStringContainsString(
			'[pfBlockerNG]: dropping user regex [ %s ] pattern [ %s ]',
			$src,
			'positive control: the user-regex drop path still logs'
		);
		$this->assertStringContainsString(
			'[pfBlockerNG]: dropping %s regex feed [ %s ] pattern [ %s ] (%v)',
			$src
		);
	}

	public function testTheUpgradeHandsTheValidatorOnlyTheStoredRegexListAndLeavesAValidOneAlone(): void
	{
		// Given a stored Regex List that is valid (a feed's patterns are the decider's to drop and log; the upgrade has no feed input)
		$list = "^keep\\.example\\.com$\n";

		// When the upgrade runs over the stored list (a check that serves it, spying on what it is handed)
		$handed = [];
		$result = $this->runUpgrade([
			'list'  => $list,
			'probe' => static function (string $contents) use (&$handed): array {
				$handed[] = $contents;
				return [];
			},
		]);

		// Then only the stored list reached the validator, nothing is rewritten and no upgrade notice is produced
		$this->assertSame([$list], $handed, 'the validator is handed the stored Regex List and nothing else');
		$this->assertSilent($result);
	}

	public function testTheRetiredExceptionKeyAndFoldBackStayGoneFromSrc(): void
	{
		$hits = [];
		$fold = [];
		$iterator = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator(self::SRC, FilesystemIterator::SKIP_DOTS)
		);
		foreach ($iterator as $file) {
			if (!$file->isFile()) {
				continue;
			}
			$contents = (string) file_get_contents($file->getPathname());
			$rel = substr($file->getPathname(), strlen(self::SRC) + 1);
			if (str_contains($contents, 'pfb_regex_exception_list')) {
				$hits[] = $rel;
			}
			if (preg_match('/fold-back|fold_back|regex exception.*migrat|migrat.*regex exception/i', $contents) === 1) {
				$fold[] = $rel;
			}
		}
		$this->assertSame([], $hits, 'dnsbl/pfb_regex_exception_list must not re-enter src/');
		$this->assertSame([], $fold, 'no fold-back/migration of the pre-alpha exception list');
	}
}
