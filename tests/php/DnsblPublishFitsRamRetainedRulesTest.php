<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The fit-alone figure charges the ABP rules the build keeps besides '||host^'.
 *
 * pfb_unbound_py_distinct_lines_bytes() is the lower bound a publication is refused on.
 * It charged only the plain domain-rule shapes, so lists whose kept rules are
 * '||host^$important' rules or regex rules counted as nothing, and a box too small for
 * them published lists that ran it out of memory at the next restart.
 *
 * - '||host^$important' and '@@||host^$important' build the same domain rule as '||host^'
 *   and are charged the same ABP line charge.
 * - A regex rule ('/re/', '@@/re/', either with '$important') is charged one entry, as the
 *   swap gate charges each admitted regex, when its pattern passes the resolver's
 *   admission rules (pfb_dnsbl_regex_rules.py, with this pass's length-cap setting). A
 *   pattern the rules refuse is not built and costs nothing; so does every regex when the
 *   rules cannot be run, since the figure must stay a lower bound.
 */
#[CoversFunction('pfb_unbound_py_distinct_lines_bytes')]
final class DnsblPublishFitsRamRetainedRulesTest extends TestCase
{
	private const BYTES_PER_ENTRY = 320;
	private const ABP_LINE_BYTES = 828;

	private string $tmp = '';
	/** @var array<string, mixed> */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$python = trim((string) shell_exec('command -v python3 2>/dev/null'));
		if ($python === '' || !is_executable($python)) {
			$this->markTestSkipped('python3 is needed to run the regex admission rules');
		}
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$GLOBALS['pfb']['python'] = $python;
		$GLOBALS['pfb']['dnsbl_regex_cap'] = PfbToggle::Off;
		$this->tmp = sys_get_temp_dir() . '/pfb_fits_retained_' . getmypid() . '_' . uniqid();
		mkdir($this->tmp, 0700, TRUE);
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		if ($this->tmp !== '' && is_dir($this->tmp)) {
			rmdir_recursive($this->tmp);
		}
	}

	/** @param list<string> $lines */
	private function charge(array $lines, bool $allowFeed = FALSE): ?int
	{
		$file = "{$this->tmp}/feed.raw";
		file_put_contents($file, implode("\n", $lines) . "\n");
		return pfb_unbound_py_distinct_lines_bytes([$file], $allowFeed ? [$file] : []);
	}

	public function testImportantDomainRulesAreChargedLikeTheirPlainForm(): void
	{
		$this->assertSame(3 * self::ABP_LINE_BYTES,
			$this->charge(['||a.example^$important', '@@||b.example^$important', '.c.example^$important']),
			'each $important domain rule builds the same rule as its plain form');
	}

	public function testImportantDomainRulesTheBuildDropsAreNotCharged(): void
	{
		$this->assertSame(0, $this->charge(['||a.123^$important', '||d.example^$important,script', '||e.example^$IMPORTANT']),
			'a numeric last label, a non-DNS option and an option the build does not read build nothing');
	}

	public function testAdmittedRegexRulesAreChargedOneEntryEach(): void
	{
		$this->assertSame(3 * self::BYTES_PER_ENTRY,
			$this->charge(['/ads[0-9]+\.example\.com/', '/^track\./$important', '@@/good[0-9]+\.example/', '/ads[0-9]+\.example\.com/']),
			'a block regex, an $important one and an allow regex, each admitted; a further copy costs nothing');
	}

	public function testRegexRulesTheAdmissionRulesRefuseAreNotCharged(): void
	{
		// The admitted pattern comes first, so a verdict read against the wrong line changes the total.
		$this->assertSame(self::BYTES_PER_ENTRY,
			$this->charge(['/kept[0-9]+\.example/', '/' . str_repeat('a', 300) . '/', '/(?=x)y/', '/zz[0-9]\.example/$badfilter']),
			'only the admitted pattern is charged: one too long, one with an unsupported group, and a $badfilter rule cost nothing');
	}

	public function testAlternatingRefusedAndAdmittedRegexRulesChargeOnlyTheAdmittedOnes(): void
	{
		// Refused and admitted patterns alternate, so a verdict read one line off in either direction
		// charges the three refused ones instead of the two admitted ones.
		$this->assertSame(2 * self::BYTES_PER_ENTRY,
			$this->charge(['/(?=a)b/', '/ka[0-9]+\.example/', '/(?=c)d/', '/kb[0-9]+\.example/', '/(?=e)f/']),
			'each verdict applies to its own pattern: the two admitted ones are charged, the three refused ones are not');
	}

	public function testRegexRulesWithASpaceOrNonAsciiCharacterAreNotCharged(): void
	{
		// The admission rules refuse any character outside '!'..'~', at the edges too.
		$this->assertSame(0, $this->charge(["/\x0Cads[0-9]\\.example/", "/ads[0-9]\\.example\x0C/\$important", "/\u{00A0}ads[0-9]\\.example/",
			'/ads [0-9]\.example/']), 'a form feed, a no-break space or a space in the pattern: refused, so not charged');
	}

	public function testTheLengthCapSettingDecidesALongPattern(): void
	{
		$long = '/' . str_repeat('b', 220) . '/';
		$this->assertSame(self::BYTES_PER_ENTRY, $this->charge([$long]), 'with the cap off, a 220-character pattern is admitted');
		$GLOBALS['pfb']['dnsbl_regex_cap'] = PfbToggle::On;
		$this->assertSame(0, $this->charge([$long]), 'with the cap on, it is dropped and costs nothing');
	}

	public function testRegexAndImportantRulesInAnAllowFeedAreNotCharged(): void
	{
		$this->assertSame(0, $this->charge(['/ads[0-9]+\.example\.com/', '||a.example^$important'], TRUE),
			'an allow feed builds its plain names only');
	}

	public function testRegexRulesCostNothingWhenTheAdmissionRulesCannotRun(): void
	{
		$GLOBALS['pfb']['python'] = "{$this->tmp}/no-such-python";
		$this->assertSame(self::ABP_LINE_BYTES, $this->charge(['/ads[0-9]+\.example\.com/', '||a.example^$important']),
			'the figure stays a lower bound: the regex is not charged, the domain rule still is');
	}
}
