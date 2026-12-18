<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * An IPv4-shaped ABP regex rule from a feed must cost the update pass about the same
 * whether it is accepted or refused: the feed-supplied octet patterns run under a
 * per-pattern step limit with the JIT off (the JIT may not enforce the backtrack
 * limit, depending on the PCRE version), the expansion stops as soon as a limit fails instead of after walking the
 * whole /24 product, and one feed may spend only a bounded number of expansions.
 */
#[CoversFunction('pfb_dnsbl_abp_regex_ip4_cidrs')]
final class DnsblAbpRegexIp4CostTest extends TestCase
{
	private mixed $savedPfb = NULL;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$GLOBALS['pfb'] = ['log' => (string) tempnam(sys_get_temp_dir(), 'pfb_abpc_')];
	}

	protected function tearDown(): void
	{
		@unlink($GLOBALS['pfb']['log']);
		$GLOBALS['pfb'] = $this->savedPfb;
	}

	/** @return array<string, array{string, list<string>}> */
	public static function refusedAndKeptShapes(): array
	{
		return [
			'a /16, kept'                      => ['/^1\.2\.\d+\.\d+$/', ['1.2.0.0/16']],
			'a /8, refused'                    => ['/^1\.\d+\.\d+\.\d+$/', []],
			'a single /15, refused'            => ['/^5\.[0-1]\.\d+\.\d+$/', []],
			'three disjoint /16, kept'         => ['/^5\.(0|2|4)\.\d+\.\d+$/', ['5.0.0.0/16', '5.2.0.0/16', '5.4.0.0/16']],
			'128 disjoint /15, refused'        => ['/^(\d|[1-9]\d|1[01]\d|12[0-7])\.[01]\.\d+\.\d+$/', []],
			'64 disjoint /14, refused'         => ['/^([1-5]\d|6[0-3])\.[0-3]\.\d+\.\d+$/', []],
			'eighty runs of three /16, refused' => ['/^[1-8]\d\.[1-3]\.\d+\.\d+$/', []],
		];
	}

	/** @param list<string> $expected */
	#[DataProvider('refusedAndKeptShapes')]
	public function testRefusedAndKeptShapesGiveTheSameResultWithoutTheFullWalk(string $rule, array $expected): void
	{
		$this->assertSame($expected, pfb_dnsbl_abp_regex_ip4_cidrs($rule, 'shape'));
	}

	public function testTwoHundredFiftySixDisjointSixteensAreKeptAndOneMoreIsRefused(): void
	{
		$this->assertCount(256, pfb_dnsbl_abp_regex_ip4_cidrs('/^\d+\.1\.\d+\.\d+$/', 'edge'));
		$this->assertSame([], pfb_dnsbl_abp_regex_ip4_cidrs('/^\d+\.(1|3)\.\d+\.\d+$/', 'edge'));
	}

	/** @return array<string, array{string}> */
	public static function sparseRefusedRules(): array
	{
		return [
			'every address'               => ['/^\d+\.\d+\.\d+\.\d+$/'],
			'even last octet'             => ['/^\d+\.\d+\.\d+\.\d*[02468]$/'],
			'even last two octets'        => ['/^\d+\.\d+\.\d*[02468]\.\d*[02468]$/'],
			'even last octet, one first'  => ['/^1\.\d+\.\d+\.\d*[02468]$/'],
		];
	}

	#[DataProvider('sparseRefusedRules')]
	public function testARefusedRuleStopsAtTheRangeBoundInsteadOfBuildingTheProduct(string $rule): void
	{
		// Without the bound the sparse shapes build millions of ranges and run out of memory; the
		// memory limit turns that into a failure here instead of a stalled test run.
		$limit = (string) ini_get('memory_limit');
		memory_reset_peak_usage();
		$base = memory_get_peak_usage(TRUE);
		ini_set('memory_limit', (string) ($base + 64 * 1048576));
		try {
			$out = pfb_dnsbl_abp_regex_ip4_cidrs($rule, 'bound');
			$growth = memory_get_peak_usage(TRUE) - $base;
		} finally {
			ini_set('memory_limit', $limit);
		}
		$this->assertSame([], $out);
		$this->assertLessThan(4 * 1048576, $growth, 'a refused rule must not build a long list of ranges first');
	}

	public function testAnOctetPatternPastTheStepLimitIsRefusedAndOneUnderItIsKept(): void
	{
		// Each '()' costs about one step per subject, so a pattern of 198 groups stays under a limit of 200 and one of
		// 199 goes over it: the refusal moves when the limit does, with no clock involved.
		$rule = static fn(int $groups): string => '/^5\.8\.44\.\d+' . str_repeat('()', $groups) . '$/';
		$this->assertSame(['5.8.44.0/24'], pfb_dnsbl_abp_regex_ip4_cidrs($rule(198), 'limit'));
		$this->assertSame([], pfb_dnsbl_abp_regex_ip4_cidrs($rule(199), 'limit'));
	}

	public function testTheFeedSuppliedPatternRunsWithoutTheJitUnderAMatchLimit(): void
	{
		$code = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$this->assertSame(1, preg_match(
			'/preg_grep\(\s*\x27\/\(\*NO_JIT\)\(\*LIMIT_MATCH=200\)\^\(\?:\x27\s*\.\s*\$part\s*\.\s*\x27\)\$\/\x27/',
			$code
		), 'the one preg_grep over feed text must disable the JIT and carry a match limit');
	}

	/** @return array<string, array{string}> */
	public static function costlyRules(): array
	{
		$nl = '(' . '(\d|\d?){11}-|\d+' . ')';
		return [
			'empty alternation chain' => ['/^' . str_repeat('(|)', 81) . '\d\.\d\.\d\.\d$/'],
			'four nested chains'      => ['/^' . implode('\.', array_fill(0, 4, $nl)) . '$/'],
			'nested repeats'          => ['/^' . implode('\.', array_fill(0, 4, '((((((\d?){3}){3}){3}){3}){3}){3}')) . '$/'],
		];
	}

	#[DataProvider('costlyRules')]
	public function testACostlyRuleIsRefusedWithTheJitOnAndOff(string $rule): void
	{
		$jit = ini_get('pcre.jit');
		try {
			foreach (['1', '0'] as $setting) {
				ini_set('pcre.jit', $setting);
				$this->assertSame([], pfb_dnsbl_abp_regex_ip4_cidrs($rule, 'costly'), "pcre.jit={$setting}");
			}
		} finally {
			ini_set('pcre.jit', (string) $jit);
		}
	}

	public function testOutputIsTheSameWithTheJitOnAndOff(): void
	{
		$rules = [
			'/^192\.168\.\d+\.\d+$/',
			'/^10\.0\.0\.(1|2|3)$/',
			'/^203\.0\.113\.(12[89]|1[3-9]\d|2\d\d)$/',
			'/^1\.\d+\.\d+\.\d+$/',
			'/^8\.8\.8\.8$/',
		];
		$jit = ini_get('pcre.jit');
		try {
			$out = [];
			foreach (['1', '0'] as $setting) {
				ini_set('pcre.jit', $setting);
				$out[$setting] = array_map(static fn(string $r): array => pfb_dnsbl_abp_regex_ip4_cidrs($r, 'jit'), $rules);
			}
		} finally {
			ini_set('pcre.jit', (string) $jit);
		}
		$this->assertSame($out['1'], $out['0']);
		$this->assertSame(['192.168.0.0/16'], $out['1'][0]);
		$this->assertSame(['8.8.8.8/32'], $out['1'][4]);
	}

	public function testOneFeedSpendsAtMostTheExpansionBudget(): void
	{
		$this->assertSame(1000, PFB_ABP_REGEX_IP4_MAX_EXPANSIONS);
		$budget = 2;
		$this->assertSame(['1.2.3.4/32'], pfb_dnsbl_abp_regex_ip4_cidrs('/^1\.2\.3\.4$/', 'b', $budget));
		$this->assertSame(1, $budget);
		$this->assertSame(['1.2.3.5/32'], pfb_dnsbl_abp_regex_ip4_cidrs('/^1\.2\.3\.5$/', 'b', $budget));
		$this->assertSame(0, $budget);
		$this->assertSame([], pfb_dnsbl_abp_regex_ip4_cidrs('/^1\.2\.3\.6$/', 'b', $budget), 'an exhausted feed adds no more rule addresses');
		$this->assertSame(0, $budget);
		$this->assertSame(['1.2.3.6/32'], pfb_dnsbl_abp_regex_ip4_cidrs('/^1\.2\.3\.6$/', 'b'), 'no budget means unlimited');
	}

	public function testARuleRefusedBeforeTheExpansionSpendsNoBudget(): void
	{
		$budget = 5;
		$this->assertSame([], pfb_dnsbl_abp_regex_ip4_cidrs('/^ads\.example\.com$/', 'b', $budget));
		$this->assertSame(5, $budget);
	}

	public function testTheDnsblLoopStartsEachFeedWithItsOwnBudget(): void
	{
		$code = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$this->assertSame(1, preg_match('/\$abp_feed\s*=[^;]*;\s*\$abp_regex_budget\s*=\s*PFB_ABP_REGEX_IP4_MAX_EXPANSIONS;/', $code), 'the budget is set per feed, not once per pass');
		$this->assertSame(1, preg_match_all('/\$abp_regex_budget\s*=\s*PFB_ABP_REGEX_IP4_MAX_EXPANSIONS;/', $code));
	}
}
