<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * ADR-53 Phase 5 -- the pure IPv6 CIDR set-subtraction engine.
 *
 * IPv6 suppression can't carve by host enumeration (a /64 minus a /128 hole is
 * 2^64 hosts) and `iprange` mangles v6 input outright, so this engine performs
 * an exact set subtraction over fixed-width 128-bit binary-string ranges and
 * emits the minimal covering-CIDR remainder via pfSense's own
 * ip_range_to_subnet_array() (a faithful, vector-pinned double stands in for
 * it here -- see pfsense_doubles.php).
 *
 * Functions under test:
 *   pfb_cidr_subtract_v6(array $cidrs, array $holes, ?array &$errors): array
 *   pfb_suppress_file_v6(string $file, string $suppfile): bool
 *
 * All expected covering-CIDR counts/shapes below were independently verified
 * against a from-scratch Python port of the algorithm (arbitrary-precision
 * integers make hand-checking the bit math tractable) before being pinned
 * here -- they are not merely "whatever the code happens to produce".
 */
#[CoversFunction('pfb_cidr_subtract_v6')]
#[CoversFunction('pfb_suppress_file_v6')]
#[CoversFunction('pfb_v6_bin_inc')]
#[CoversFunction('pfb_v6_bin_dec')]
final class V6CidrSubtractTest extends TestCase
{
	// =========================================================================
	// pfb_cidr_subtract_v6 -- known vectors
	// =========================================================================

	/**
	 * The headline ADR-53 §1.2 measurement: subtracting a single /128 host from
	 * a containing /64 costs exactly 64 covering CIDRs (vs 2^64 by host
	 * enumeration) -- the hole itself is absent, but its immediate siblings
	 * remain covered (proving this is a real carve, not an over-broad drop).
	 */
	public function testContainingSlash64MinusSlash128CarvesExactlySixtyFourCoveringCidrs(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(['2001:db8::/64'], ['2001:db8::5353/128'], $errors);

		$this->assertCount(64, $result, 'a /64 minus one /128 hole must decompose into exactly 64 covering CIDRs (ADR-53 §1.2)');
		$this->assertSame([], $errors);

		$this->assertNotContains('2001:db8::5353/128', $result, 'the suppressed host itself must not appear as its own entry');
		$this->assertTrue(
			$this->anyCidrContains($result, '2001:db8::5352'),
			'the sibling just below the hole must still be covered'
		);
		$this->assertTrue(
			$this->anyCidrContains($result, '2001:db8::5354'),
			'the sibling just above the hole must still be covered'
		);
		$this->assertFalse(
			$this->anyCidrContains($result, '2001:db8::5353'),
			'the suppressed host must not be covered by ANY output CIDR'
		);
	}

	/** A hole identical to the entry removes it entirely -- not a partial carve. */
	public function testHoleEqualToEntryRemovesEntryEntirely(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(['2001:db8::/64'], ['2001:db8::/64'], $errors);

		$this->assertSame([], $result);
		$this->assertSame([], $errors);
	}

	/** A hole with no intersection leaves the entry set-wise unchanged. */
	public function testHoleOutsideEveryEntryLeavesInputUnchanged(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(['2001:db8::/64'], ['2001:dba::1/128'], $errors);

		$this->assertSame(['2001:db8::/64'], $result);
		$this->assertSame([], $errors);
	}

	/**
	 * A BARE v6 host token (no /mask -- the dominant feed-member shape) is a valid
	 * /128 entry, NOT a malformed token: it must survive the pass verbatim when no
	 * hole covers it. Pinned after the live smoke caught the parser dropping every
	 * bare host from the member file (fail-open: hosts silently unblocked).
	 */
	public function testBareHostEntryTreatedAsSlash128NotMalformed(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(['2001:db8::/64', '2001:db8:99::10'], ['2001:db8::5353/128'], $errors);

		$this->assertSame([], $errors, 'a bare v6 host is a legitimate /128 entry, never a malformed-token report');
		// The engine re-emits every entry in canonical covering-CIDR form, so the
		// surviving bare host publishes as its /128 — set-equivalent for every
		// consumer (the smoke _has_entry oracle tolerates both notations).
		$this->assertContains('2001:db8:99::10/128', $result, 'the un-carved bare host must survive (canonical /128 form)');
		$this->assertCount(65, $result, '64 covering CIDRs for the carved /64 + the untouched bare host');
		$this->assertFalse($this->anyCidrContains($result, '2001:db8::5353'));
	}

	/** A bare host entry fully covered by a hole is removed like any other entry. */
	public function testBareHostEntryRemovedWhenHoleCoversIt(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(['2001:db8:99::10'], ['2001:db8:99::/64'], $errors);

		$this->assertSame([], $result);
		$this->assertSame([], $errors);
	}

	/** A bare host HOLE token carves exactly like its explicit /128 form. */
	public function testBareHostHoleTreatedAsSlash128(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(['2001:db8::/64'], ['2001:db8::5353'], $errors);

		$this->assertCount(64, $result, 'a bare-host hole must carve identically to its /128 form');
		$this->assertSame([], $errors);
		$this->assertFalse($this->anyCidrContains($result, '2001:db8::5353'));
	}

	/** Two adjacent /128 holes in the same entry both carve out (63 covering CIDRs), siblings on either side stay covered. */
	public function testTwoAdjacentHolesInOneEntry(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(['2001:db8::/64'], ['2001:db8::10/128', '2001:db8::11/128'], $errors);

		$this->assertCount(63, $result, 'two adjacent /128 holes in one /64 decompose into 63 covering CIDRs');
		$this->assertSame([], $errors);
		$this->assertFalse($this->anyCidrContains($result, '2001:db8::10'));
		$this->assertFalse($this->anyCidrContains($result, '2001:db8::11'));
		$this->assertTrue($this->anyCidrContains($result, '2001:db8::f'), 'the address just before both holes stays covered');
		$this->assertTrue($this->anyCidrContains($result, '2001:db8::12'), 'the address just after both holes stays covered');
	}

	/**
	 * Two holes, each confined to a DIFFERENT entry, act independently: neither
	 * entry's carve is affected by the other entry's hole (128 = 64 + 64).
	 */
	public function testTwoHolesInDifferentEntriesActIndependently(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(
			['2001:db8:1::/64', '2001:db8:2::/64'],
			['2001:db8:1::5353/128', '2001:db8:2::7777/128'],
			$errors
		);

		$this->assertCount(128, $result, 'two independently-suppressed /64 entries yield 64 + 64 covering CIDRs');
		$this->assertSame([], $errors);
		$this->assertFalse($this->anyCidrContains($result, '2001:db8:1::5353'));
		$this->assertFalse($this->anyCidrContains($result, '2001:db8:2::7777'));
		// Cross-check: entry 1's hole address must not "leak" a false exclusion into entry 2's space and vice versa.
		$this->assertTrue($this->anyCidrContains($result, '2001:db8:2::5353'), "entry 2's copy of entry 1's hole address must still be covered");
		$this->assertTrue($this->anyCidrContains($result, '2001:db8:1::7777'), "entry 1's copy of entry 2's hole address must still be covered");
	}

	/** A coarser hole that fully contains a finer entry removes the entry entirely. */
	public function testHoleContainingAnEntryRemovesItEntirely(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(['2001:db8:0:5::/64'], ['2001:db8::/48'], $errors);

		$this->assertSame([], $result, 'a /48 hole containing the /64 feed entry must remove it entirely');
		$this->assertSame([], $errors);
	}

	/** Full suppression across every entry legitimately returns an empty (not a fail-safe) result. */
	public function testFullSuppressionOfEveryEntryYieldsLegitimateEmptyResult(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(
			['2001:db8:1::/64', '2001:db8:2::/64'],
			['2001:db8:1::/64', '2001:db8:2::/64'],
			$errors
		);

		$this->assertSame([], $result);
		$this->assertSame([], $errors);
	}

	/** A malformed feed token is skipped (not thrown) and reported verbatim; the well-formed sibling still carves normally. */
	public function testMalformedCidrTokenSkippedAndReported(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(['2001:db8::/64', 'not-an-ip/64'], [], $errors);

		$this->assertSame(['2001:db8::/64'], $result);
		$this->assertSame(['not-an-ip/64'], $errors);
	}

	/** A malformed suppression token is skipped (not thrown) and reported; the legitimate hole in the same call still carves. */
	public function testMalformedHoleTokenSkippedAndReported(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(['2001:db8::/64'], ['garbage', '2001:db8::5353/128'], $errors);

		$this->assertCount(64, $result, 'the legitimate hole must still carve even though a sibling hole token was malformed');
		$this->assertSame(['garbage'], $errors);
	}

	/** Blank lines and '#'-led comments are silent no-ops -- never reported as malformed (mirrors pfb_validate_suppression_line's tolerance). */
	public function testBlankAndCommentLinesAreSilentNoOps(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(['2001:db8::/64', '', '# a note'], ['', '# also a note'], $errors);

		$this->assertSame(['2001:db8::/64'], $result);
		$this->assertSame([], $errors, 'blank/comment lines must never land in the malformed-token report');
	}

	// =========================================================================
	// Set-equivalence property check -- INDEPENDENT representation
	//
	// Per ADR-53 Phase 5 spec: verify result ∪ holes ⊇ input, result ∩ holes = ∅,
	// and result ⊆ input using a representation that shares NO code with the
	// engine under test -- inet_pton()-derived (start,end) HEX strings, raw
	// byte masking, and strcmp(), never pfb_v6_cidr_to_range()/
	// pfb_v6_addr_to_bin() (the engine's own '0'/'1'-binary-string technique).
	// =========================================================================

	/**
	 * @return array<int, array{entries: string[], holes: string[]}> Five fixed
	 *   (deterministic, not random) scenarios exercising different overlap
	 *   shapes: multiple holes in one entry, a half-overlapping hole, two
	 *   independent entries, a hole fully containing an entry, and a hole with
	 *   no overlap at all. Every entry here uses a small (<=4) host-bit count
	 *   so its address space is exhaustively enumerable.
	 */
	public static function propertyScenarios(): array
	{
		return [
			'multiple holes in one entry' => [
				'entries' => ['2001:db8:9000::/124'],
				'holes'   => ['2001:db8:9000::3/128', '2001:db8:9000::c/128'],
			],
			'half-overlapping coarser hole' => [
				'entries' => ['2001:db8:9001::/124'],
				'holes'   => ['2001:db8:9001::/125'],
			],
			'two independent entries, one hole each' => [
				'entries' => ['2001:db8:9002::/125', '2001:db8:9003::/125'],
				'holes'   => ['2001:db8:9002::3/128', '2001:db8:9003::5/128'],
			],
			'hole fully containing the entry' => [
				'entries' => ['2001:db8:9004::/124'],
				'holes'   => ['2001:db8:9000::/108'],
			],
			'hole with no overlap at all' => [
				'entries' => ['2001:db8:9005::/124'],
				'holes'   => ['2001:dead::/32'],
			],
		];
	}

	/**
	 * @param string[] $entries
	 * @param string[] $holes
	 */
	#[DataProvider('propertyScenarios')]
	public function testSetEquivalencePropertyHoldsAcrossFixedScenarios(array $entries, array $holes): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6($entries, $holes, $errors);

		$resultRanges = array_map([$this, 'independentHexRange'], $result);
		$holeRanges   = array_map([$this, 'independentHexRange'], $holes);

		// (1) result ∩ holes = ∅ -- no output CIDR may overlap any hole.
		foreach ($resultRanges as $r) {
			foreach ($holeRanges as $h) {
				$this->assertFalse($this->rangesOverlap($r, $h), 'a result CIDR must never overlap a suppression hole');
			}
		}

		// (2) result ⊆ input -- every output CIDR must sit fully inside SOME entry
		// (entries are disjoint by fixture design, so containment-in-any-one is exact).
		$entryRanges = array_map([$this, 'independentHexRange'], $entries);
		foreach ($resultRanges as $r) {
			$this->assertTrue(
				$this->rangeContainedInAny($r, $entryRanges),
				'every result CIDR must be fully contained within some input entry'
			);
		}

		// (3) result ∪ holes ⊇ input -- exhaustively enumerate every address in
		// each (small, host-bits<=4) entry and confirm it is covered by the
		// result OR a hole (nothing may silently vanish).
		foreach ($entries as $entry) {
			foreach ($this->enumerateEntryAddresses($entry) as $addrHex) {
				$covered = $this->addressHexCoveredByAny($addrHex, $resultRanges)
					|| $this->addressHexCoveredByAny($addrHex, $holeRanges);
				$this->assertTrue($covered, "address {$addrHex} from entry {$entry} must be covered by the result or a hole");
			}
		}
	}

	/**
	 * INDEPENDENT (from the engine) expansion of one IPv6 CIDR into its
	 * [start_hex, end_hex] range: inet_pton() + raw per-byte masking + bin2hex().
	 * Deliberately does NOT call pfb_v6_cidr_to_range()/pfb_v6_addr_to_bin() --
	 * a different data representation (hex string vs the engine's '0'/'1'
	 * binary string) so this check can't share a bug with the code under test.
	 *
	 * @return array{0:string,1:string} [start_hex, end_hex].
	 */
	private function independentHexRange(string $cidr): array
	{
		[$addr, $bitsRaw] = explode('/', $cidr, 2);
		$bits = (int) $bitsRaw;
		$packed = inet_pton($addr);
		$this->assertNotFalse($packed, "test fixture CIDR must be a syntactically valid IPv6 address: {$cidr}");

		$fullBytes = intdiv($bits, 8);
		$remBits   = $bits % 8;

		$startBytes = substr($packed, 0, $fullBytes);
		$endBytes   = $startBytes;
		if ($remBits > 0) {
			$byte = ord($packed[$fullBytes]);
			$mask = (0xFF << (8 - $remBits)) & 0xFF;
			$startBytes .= chr($byte & $mask);
			$endBytes   .= chr($byte | (~$mask & 0xFF));
		}
		$startBytes = str_pad($startBytes, 16, "\x00");
		$endBytes   = str_pad($endBytes, 16, "\xFF");

		return [bin2hex($startBytes), bin2hex($endBytes)];
	}

	/** @param array{0:string,1:string} $a @param array{0:string,1:string} $b */
	private function rangesOverlap(array $a, array $b): bool
	{
		return !(strcmp($a[1], $b[0]) < 0 || strcmp($b[1], $a[0]) < 0);
	}

	/**
	 * @param array{0:string,1:string}   $inner
	 * @param array<int,array{0:string,1:string}> $outerSet
	 */
	private function rangeContainedInAny(array $inner, array $outerSet): bool
	{
		foreach ($outerSet as $outer) {
			if (strcmp($inner[0], $outer[0]) >= 0 && strcmp($inner[1], $outer[1]) <= 0) {
				return true;
			}
		}
		return false;
	}

	/** @param array<int,array{0:string,1:string}> $ranges */
	private function addressHexCoveredByAny(string $addrHex, array $ranges): bool
	{
		foreach ($ranges as $r) {
			if (strcmp($addrHex, $r[0]) >= 0 && strcmp($addrHex, $r[1]) <= 0) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Exhaustively enumerate every address (as an independent hex string) in a
	 * small CIDR (host bits <=4, i.e. <=16 addresses) by varying only the last
	 * nibble of the packed address -- every fixture entry above is host-aligned
	 * within its final hextet, so no cross-byte carry is needed.
	 *
	 * @return string[] hex-encoded 16-byte addresses.
	 */
	private function enumerateEntryAddresses(string $cidr): array
	{
		[$addr, $bitsRaw] = explode('/', $cidr, 2);
		$bits = (int) $bitsRaw;
		$hostBits = 128 - $bits;
		$this->assertLessThanOrEqual(4, $hostBits, 'test fixture entries must stay small enough to enumerate exhaustively');

		$packed = inet_pton($addr);
		$this->assertNotFalse($packed);
		$count = 1 << $hostBits;
		$lastByte = ord($packed[15]);

		$out = [];
		for ($i = 0; $i < $count; $i++) {
			$candidate = substr($packed, 0, 15) . chr(($lastByte + $i) & 0xFF);
			$out[] = bin2hex($candidate);
		}
		return $out;
	}

	/** Membership helper for the plain vector tests (reuses the already-faithful pfSense double, NOT a new representation -- fine outside the dedicated property check above). */
	private function anyCidrContains(array $cidrs, string $addr): bool
	{
		foreach ($cidrs as $cidr) {
			if (ip_in_subnet($addr, $cidr)) {
				return true;
			}
		}
		return false;
	}

	// =========================================================================
	// Vector-pin the ip_range_to_subnet_array() double itself
	//
	// Hand-derivable examples (not dependent on trusting the double's own
	// output): an aligned + a non-aligned range for each family. A stale/wrong
	// double fails these loudly rather than silently corrupting every v6
	// engine test above.
	// =========================================================================

	public function testDoubleVectorV4Aligned(): void
	{
		$this->assertSame(['10.0.0.0/30'], ip_range_to_subnet_array('10.0.0.0', '10.0.0.3'));
	}

	public function testDoubleVectorV4NonAlignedEdgeCase(): void
	{
		// Two adjacent addresses that do NOT share a power-of-2-aligned block
		// (1 = ...01, 2 = ...10) must decompose into two separate /32 hosts.
		$this->assertSame(['10.0.0.1/32', '10.0.0.2/32'], ip_range_to_subnet_array('10.0.0.1', '10.0.0.2'));
	}

	public function testDoubleVectorV6Aligned(): void
	{
		$this->assertSame(['2001:db8::/126'], ip_range_to_subnet_array('2001:db8::', '2001:db8::3'));
	}

	public function testDoubleVectorV6NonAlignedEdgeCase(): void
	{
		$this->assertSame(['2001:db8::1/128', '2001:db8::2/128'], ip_range_to_subnet_array('2001:db8::1', '2001:db8::2'));
	}

	// =========================================================================
	// pfb_v6_bin_inc / pfb_v6_bin_dec -- overflow/underflow edges (ADR-53
	// review finding H2; the binary-string increment/decrement helpers the
	// subtraction engine walks addresses with, uncovered until now)
	// =========================================================================

	public function testBinIncOverflowAllOnesReturnsNull(): void
	{
		// ffff:ffff:...:ffff (all-ones, the highest representable v6 address)
		// has no next address -- must overflow to NULL, never wrap to all-zeros.
		$this->assertNull(pfb_v6_bin_inc(str_repeat('1', 128)));
	}

	public function testBinDecUnderflowAllZeroesReturnsNull(): void
	{
		// :: (all-zeros, the lowest representable v6 address) has no prior
		// address -- must underflow to NULL, never wrap to all-ones.
		$this->assertNull(pfb_v6_bin_dec(str_repeat('0', 128)));
	}

	// =========================================================================
	// issue #5625: a network repeated in a list is carved once
	// =========================================================================

	/**
	 * Scenario: a list writes one /32 three times (the host bits differ) and a
	 * suppressed address is inside it.
	 * Then the 96 networks left of that /32 are returned once, not once per row.
	 */
	public function testARepeatedNetworkIsCarvedOnce(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(['2001:db8::1/32', '2001:db8::2/32', '2001:db8::/32'], ['2001:db8::5353/128'], $errors);

		$this->assertSame([], $errors);
		$this->assertCount(96, array_unique($result), 'one /32 minus one address leaves 96 networks');
		$this->assertCount(96, $result, 'each network left is returned once, not once per repeated row; got ' . count($result) . ' rows');
		$this->assertFalse($this->anyCidrContains($result, '2001:db8::5353'), 'the suppressed address stays out');
	}

	/**
	 * Scenario: a list holds a /48 and the /32 around it, and a suppressed address
	 * is inside both.
	 * Then each is carved on its own: the result is the /48's remainder followed
	 * by the /32's (80 + 96 networks), not one of them dropped as a repeat.
	 */
	public function testTwoNestedNetworksAreEachCarved(): void
	{
		$errors = null;
		$inner  = pfb_cidr_subtract_v6(['2001:db8::/48'], ['2001:db8::5353/128'], $errors);
		$outer  = pfb_cidr_subtract_v6(['2001:db8::/32'], ['2001:db8::5353/128'], $errors);
		$result = pfb_cidr_subtract_v6(['2001:db8::/48', '2001:db8::/32'], ['2001:db8::5353/128'], $errors);

		$this->assertCount(80, $inner);
		$this->assertCount(96, $outer);
		$this->assertSame(array_merge($inner, $outer), $result, 'got ' . count($result) . ' rows');
	}

	/**
	 * Scenario: a list writes a /32 twice and no suppressed address is inside it.
	 * Then both rows are kept, as before: only a network that is carved is returned once.
	 */
	public function testARepeatedNetworkWithNoSuppressedAddressKeepsEachRow(): void
	{
		$errors = null;
		$result = pfb_cidr_subtract_v6(['2001:db8::/32', '2001:db8::/32'], ['2001:db9::5353/128'], $errors);

		$this->assertSame(['2001:db8::/32', '2001:db8::/32'], $result);
	}

	// =========================================================================
	// pfb_suppress_file_v6 -- file-level, fail-safe publish
	// =========================================================================

	/** @var string[] temp files to remove in tearDown */
	private array $tmpfiles = [];

	/** @var array<string,mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		foreach (['log', 'errlog'] as $k) {
			$this->savedPfb[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : false;
		}
		$log = tempnam(sys_get_temp_dir(), 'pfb_v6log_');
		$this->assertNotFalse($log);
		$this->tmpfiles[] = $log;
		$GLOBALS['pfb']['log']    = $log;
		$GLOBALS['pfb']['errlog'] = $log;
	}

	protected function tearDown(): void
	{
		foreach ($this->savedPfb as $k => $prev) {
			if ($prev === false) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		foreach ($this->tmpfiles as $f) {
			if (is_file($f)) {
				@unlink($f);
			}
		}
		$this->tmpfiles = [];
	}

	private function makeTempFile(string $contents): string
	{
		$path = tempnam(sys_get_temp_dir(), 'pfb_v6file_');
		$this->assertNotFalse($path);
		$this->tmpfiles[] = $path;
		file_put_contents($path, $contents);
		return $path;
	}

	public function testSuccessfulCarvePublishesCoveringCidrRemainder(): void
	{
		$file     = $this->makeTempFile("2001:db8::/64\n");
		$suppfile = $this->makeTempFile("2001:db8::5353/128\n");

		$ok = pfb_suppress_file_v6($file, $suppfile);

		$this->assertTrue($ok);
		$lines = file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
		$this->assertCount(64, $lines, 'published member file must hold the 64-entry covering-CIDR remainder');
		$this->assertNotContains('2001:db8::5353/128', $lines);
	}

	public function testMissingMemberFileFailsSafeAndWritesNothing(): void
	{
		$missing  = sys_get_temp_dir() . '/pfb_v6_does_not_exist_' . getmypid();
		$suppfile = $this->makeTempFile("2001:db8::5353/128\n");

		$ok = pfb_suppress_file_v6($missing, $suppfile);

		$this->assertFalse($ok);
		$this->assertFileDoesNotExist($missing, 'a missing member file must never be created by a fail-safe path');
	}

	/**
	 * A missing suppression file is also fail-safe: the member file, asserted
	 * BEFORE the call, is byte-identical AFTER (transition test -- proves the
	 * function truly left it untouched, not merely "still looks similar").
	 */
	public function testMissingSuppressionFileFailsSafeAndLeavesMemberFileIntact(): void
	{
		$original = "2001:db8::/64\n";
		$file     = $this->makeTempFile($original);
		$missingSuppfile = sys_get_temp_dir() . '/pfb_v6_supp_does_not_exist_' . getmypid();

		$this->assertSame($original, file_get_contents($file), 'sanity: member file holds the expected content before the call');

		$ok = pfb_suppress_file_v6($file, $missingSuppfile);

		$this->assertFalse($ok);
		$this->assertSame($original, file_get_contents($file), 'member file must be byte-identical after a fail-safe path');
	}

	public function testFullSuppressionPublishesLegitimateEmptyFile(): void
	{
		$file     = $this->makeTempFile("2001:db8::/64\n");
		$suppfile = $this->makeTempFile("2001:db8::/64\n");

		$ok = pfb_suppress_file_v6($file, $suppfile);

		$this->assertTrue($ok, 'a legitimate full suppression must still return TRUE (a real publish), not FALSE');
		$this->assertSame('', file_get_contents($file), 'the published file must be empty, not left stale');
	}

	/** File level: a bare v6 host line (the dominant feed shape) publishes unchanged — never dropped as malformed. */
	public function testBareHostMemberLineSurvivesFilePass(): void
	{
		$file     = $this->makeTempFile("2001:db8:53::/64\n2001:db8:99::10\n");
		$suppfile = $this->makeTempFile("2001:db8:53::42/128\n");

		$ok = pfb_suppress_file_v6($file, $suppfile);

		$this->assertTrue($ok);
		$lines = file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
		$this->assertContains('2001:db8:99::10/128', $lines, 'the bare host line must survive the suppress pass (canonical /128 form)');
		$this->assertCount(65, $lines, '64 covering CIDRs + the untouched bare host');
	}

	public function testMalformedMemberLineDroppedAndLogged(): void
	{
		$file     = $this->makeTempFile("2001:db8::5353/128\nnot-an-ip/64\n");
		$suppfile = $this->makeTempFile('');

		$ok = pfb_suppress_file_v6($file, $suppfile);

		$this->assertTrue($ok);
		$lines = file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
		$this->assertSame(['2001:db8::5353/128'], $lines, 'the malformed line must be dropped; the valid line publishes unchanged');

		$logged = file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('not-an-ip/64', $logged, 'the dropped token must be named in the log');
	}

	public function testAtomicPublishLeavesNoTmpFileBehind(): void
	{
		$file     = $this->makeTempFile("2001:db8::/64\n");
		$suppfile = $this->makeTempFile("2001:db8::5353/128\n");

		$ok = pfb_suppress_file_v6($file, $suppfile);

		$this->assertTrue($ok);
		$this->assertFileDoesNotExist($file . '.tmp', 'the tmp+rename publish must never leave a stray .tmp file behind');
		$this->assertSame([], glob($file . '.*'), 'the pass must not leave its own temp file behind');
	}

	/**
	 * Scenario: the member file's folder cannot be written, and another pass's
	 * temp file sits beside the member file.
	 * Then the step fails, the member file is left as it was, the other pass's
	 * temp file keeps its content, and the step leaves no temp file of its own.
	 */
	public function testAnUnwritableFolderFailsTheStepAndLeavesAnotherPassesTempFile(): void
	{
		$dir = sys_get_temp_dir() . '/pfb_v6ro_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($dir));
		$original = "2001:db8::/64\n";
		$file     = "{$dir}/feedv6.txt";
		$other    = "{$file}.tmp";
		file_put_contents($file, $original);
		file_put_contents($other, 'another pass is writing this');
		$suppfile = $this->makeTempFile("2001:db8::5353/128\n");
		$before   = glob(sys_get_temp_dir() . '/feedv6.txt.*');
		chmod($dir, 0555);

		try {
			$ok = pfb_test_as_unprivileged(
				fn () => @pfb_suppress_file_v6($file, $suppfile),
				[$dir, $file, $other, $suppfile]
			);

			$this->assertFalse($ok, 'a temp file that cannot be made beside the member file must fail the step');
			$this->assertSame($original, file_get_contents($file), 'the previous member file stays');
			$this->assertSame('another pass is writing this', file_get_contents($other),
				'a temp file this pass did not create must keep its content');
			$this->assertSame([$other], glob("{$file}.*"), 'no temp file of this pass stays beside the member file');
			$this->assertSame($before, glob(sys_get_temp_dir() . '/feedv6.txt.*'),
				'no temp file of this pass stays in the system temp folder');
		} finally {
			chmod($dir, 0755);
			@unlink($other);
			@unlink($file);
			@rmdir($dir);
		}
	}

	/** issue #3158: a no-op remainder must not rewrite the member file. */
	public function testIdenticalRemainderDoesNotMoveMtime(): void
	{
		$file     = $this->makeTempFile("2001:db8::/64\n");
		$suppfile = $this->makeTempFile("2001:db9::/64\n");
		$before   = time() - 3600;
		touch($file, $before);
		clearstatcache(TRUE, $file);
		$this->assertSame($before, filemtime($file), 'before: forced mtime must take');

		$ok = pfb_suppress_file_v6($file, $suppfile);

		clearstatcache(TRUE, $file);
		$this->assertTrue($ok);
		$this->assertSame("2001:db8::/64\n", file_get_contents($file));
		$this->assertSame($before, filemtime($file),
			'byte-identical remainder must not republish (mtime unchanged)');
	}

	/** issue #3158: a real carve still publishes and moves mtime. */
	public function testChangedRemainderPublishesAndMovesMtime(): void
	{
		$file     = $this->makeTempFile("2001:db8::1/128\n2001:db8::2/128\n");
		$suppfile = $this->makeTempFile("2001:db8::1/128\n");
		$before   = time() - 3600;
		touch($file, $before);
		clearstatcache(TRUE, $file);
		$this->assertSame($before, filemtime($file), 'before: forced mtime must take');

		$ok = pfb_suppress_file_v6($file, $suppfile);

		clearstatcache(TRUE, $file);
		$this->assertTrue($ok);
		$this->assertSame("2001:db8::2/128\n", file_get_contents($file));
		$this->assertGreaterThan($before, filemtime($file),
			'a real carve must publish (mtime moves)');
	}

	/**
	 * issue #3158: the skip path removes its own temp file and leaves a temp
	 * file it did not create.
	 */
	public function testIdenticalRemainderLeavesAnotherPassesTempFile(): void
	{
		$file     = $this->makeTempFile("2001:db8::/64\n");
		$suppfile = $this->makeTempFile("2001:db9::/64\n");
		$tmp      = $file . '.tmp';
		file_put_contents($tmp, 'another pass is writing this');
		$this->tmpfiles[] = $tmp;
		$before = time() - 3600;
		touch($file, $before);
		clearstatcache(TRUE, $file);
		$this->assertSame($before, filemtime($file), 'before: forced mtime must take');

		$ok = pfb_suppress_file_v6($file, $suppfile);

		clearstatcache(TRUE, $file);
		$this->assertTrue($ok);
		$this->assertSame("2001:db8::/64\n", file_get_contents($file));
		$this->assertSame($before, filemtime($file),
			'byte-identical remainder must not republish (mtime unchanged)');
		$this->assertSame('another pass is writing this', file_get_contents($tmp),
			'a temp file this pass did not create must keep its content');
		$this->assertSame([$tmp], glob($file . '.*'), 'the skip path must remove its own temp file');
	}

	// =========================================================================
	// issue #5625: the member file is read in batches, and a repeated network
	// is written once
	// =========================================================================

	/** Peak memory the call adds, in bytes. */
	private function peakGrowth(callable $fn): int
	{
		gc_collect_cycles();
		memory_reset_peak_usage();
		$base = memory_get_usage();
		$fn();
		return memory_get_peak_usage() - $base;
	}

	/** 60,000 distinct IPv6 hosts, one per line, none of them suppressed. */
	private function largeMemberList(): string
	{
		$rows = '';
		for ($i = 1; $i <= 60000; $i++) {
			$rows .= sprintf("2001:db8:%x::%x\n", intdiv($i, 65536) + 1, $i % 65536 + 1);
		}
		return $rows;
	}

	/**
	 * Scenario: a member file repeats one /32 5,000 times, more than one batch,
	 * with a suppressed address inside it, and ends with another host.
	 * Then the file holds the 96 networks left of the /32 once, and the last host.
	 */
	public function testARepeatedNetworkAcrossBatchesIsPublishedOnce(): void
	{
		$rows = '';
		for ($i = 1; $i <= 5000; $i++) {
			$rows .= sprintf("2001:db8::%x/32\n", $i);
		}
		$file     = $this->makeTempFile($rows . "2001:db9::1\n");
		$suppfile = $this->makeTempFile("2001:db8::5353/128\n");

		$this->assertTrue(pfb_suppress_file_v6($file, $suppfile));

		$lines = file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
		$this->assertCount(97, $lines, '96 networks once plus the last host; got ' . count($lines) . ' rows');
		$this->assertCount(97, array_unique($lines));
		$this->assertSame('2001:db9::1/128', end($lines), 'the host after the repeated rows is kept');
	}

	/**
	 * Scenario: a member file of 60,000 hosts is suppressed.
	 * Then the step holds a bounded batch, not the whole file: it adds less than
	 * 8 MB of memory (reading the whole file adds about 30 MB), and every host is kept.
	 */
	public function testALargeMemberFileIsSuppressedInBoundedMemory(): void
	{
		$file     = $this->makeTempFile($this->largeMemberList());
		$suppfile = $this->makeTempFile("2001:db9::5353/128\n");

		$ok = NULL;
		$growth = $this->peakGrowth(static function () use ($file, $suppfile, &$ok): void {
			$ok = pfb_suppress_file_v6($file, $suppfile);
		});

		$this->assertTrue($ok);
		$this->assertLessThan(8 * 1048576, $growth, 'suppression added ' . round($growth / 1048576, 1) . ' MB of memory');
		$this->assertSame(60000, pfb_count_lines($file));
	}

	/**
	 * Scenario: the update pass suppresses a 60,000-host IPv6 member list.
	 * Then its Pre and Suppress counts are logged as before, and counting the
	 * file does not load it: the step adds less than 2 MB of memory (loading the
	 * file to count it adds about 4.7 MB).
	 */
	public function testTheUpdatePassCountsALargeMemberFileWithoutLoadingIt(): void
	{
		$dir = sys_get_temp_dir() . '/pfb_v6member_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($dir));
		$this->tmpfiles[] = "{$dir}/feedv6.txt";
		file_put_contents("{$dir}/feedv6.txt", $this->largeMemberList());
		$suppfile = $this->makeTempFile("2001:db9::5353/128\n");
		$saved = [];
		foreach (['supp', 'supp_update', 'supptxt_v6'] as $k) {
			$saved[$k] = array_key_exists($k, $GLOBALS['pfb']) ? [$GLOBALS['pfb'][$k]] : NULL;
		}
		$GLOBALS['pfb']['supp']        = PfbToggle::On;
		$GLOBALS['pfb']['supp_update'] = TRUE;
		$GLOBALS['pfb']['supptxt_v6']  = $suppfile;

		try {
			$runonce = FALSE;
			$growth = $this->peakGrowth(static function () use ($dir, &$runonce): void {
				pfb_ip_suppress_member('feedv6', '_v6', $dir, TRUE, $runonce);
			});

			$log = (string) file_get_contents($GLOBALS['pfb']['log']);
			$this->assertMatchesRegularExpression('/^feedv6 +60000 +60000 *$/m', $log, "log: {$log}");
			$this->assertLessThan(2 * 1048576, $growth, 'the step added ' . round($growth / 1048576, 1) . ' MB of memory');
		} finally {
			foreach ($saved as $k => $v) {
				if ($v === NULL) {
					unset($GLOBALS['pfb'][$k]);
				} else {
					$GLOBALS['pfb'][$k] = $v[0];
				}
			}
			@unlink("{$dir}/feedv6.txt");
			@rmdir($dir);
		}
	}

	/**
	 * Scenario: the disk fills while the remainder is written (a file-size limit
	 * cuts the write short).
	 * Then the step fails, the member file is left as it was, its own temp file
	 * is removed, and another pass's temp file keeps its content.
	 */
	public function testAShortWriteKeepsThePreviousMemberFile(): void
	{
		$original = "2001:db8::/64\n";
		$file     = $this->makeTempFile($original);
		$suppfile = $this->makeTempFile("2001:db8::5353/128\n");
		$other    = $file . '.tmp';
		file_put_contents($other, 'another pass is writing this');
		$this->tmpfiles[] = $other;

		pcntl_signal(SIGXFSZ, SIG_IGN);
		$this->assertTrue(posix_setrlimit(POSIX_RLIMIT_FSIZE, 512, -1), 'the file-size limit could not be set');
		try {
			$ok = pfb_suppress_file_v6($file, $suppfile);
		} finally {
			posix_setrlimit(POSIX_RLIMIT_FSIZE, -1, -1);
			pcntl_signal(SIGXFSZ, SIG_DFL);
		}

		$this->assertFalse($ok, 'a remainder that was not written in full must not publish');
		$this->assertSame($original, file_get_contents($file), 'the previous member file stays');
		$this->assertSame('another pass is writing this', file_get_contents($other),
			'a temp file this pass did not create must keep its content');
		$this->assertSame([$other], glob($file . '.*'), 'the failed pass must remove its own temp file');
	}

	/**
	 * Scenario: another pass holds a lock on its temp file beside the member file.
	 * Then the step publishes its own remainder, and the other pass's temp file
	 * keeps its content.
	 */
	public function testAnotherPassesLockedTempFileIsLeftAlone(): void
	{
		$file     = $this->makeTempFile("2001:db8::1/128\n2001:db8::2/128\n");
		$suppfile = $this->makeTempFile("2001:db8::1/128\n");
		$tmp      = $file . '.tmp';
		$this->tmpfiles[] = $tmp;
		file_put_contents($tmp, 'another pass is writing this');
		$holder   = fopen($tmp, 'r+');
		$this->assertNotFalse($holder);
		$this->assertTrue(flock($holder, LOCK_EX), 'before: the other pass has the lock');

		try {
			$ok = pfb_suppress_file_v6($file, $suppfile);
		} finally {
			flock($holder, LOCK_UN);
			fclose($holder);
		}

		$this->assertTrue($ok, 'the step does not depend on the other pass');
		$this->assertSame("2001:db8::2/128\n", file_get_contents($file));
		$this->assertSame('another pass is writing this', file_get_contents($tmp),
			'a temp file this pass did not create must keep its content');
	}

	/**
	 * Scenario: the temp name beside the member file is a second name of the
	 * published member file itself (a link to the same file).
	 * Then the step still reads the whole member list and publishes its
	 * remainder; the published list is never emptied.
	 */
	public function testATempNameLinkedToThePublishedListCannotEmptyIt(): void
	{
		$file     = $this->makeTempFile("2001:db8::1/128\n2001:db8::2/128\n2001:db8::3/128\n");
		$suppfile = $this->makeTempFile("2001:db8::1/128\n");
		$tmp      = $file . '.tmp';
		$this->tmpfiles[] = $tmp;
		$this->assertTrue(link($file, $tmp), 'before: the temp name links to the member file');

		$ok = pfb_suppress_file_v6($file, $suppfile);

		$this->assertTrue($ok);
		$this->assertSame("2001:db8::2/128\n2001:db8::3/128\n", file_get_contents($file),
			'the published list holds the remainder of the whole member list');
	}

	/**
	 * Scenario: the publish step fails (the member path is a folder, so the
	 * rename is refused).
	 * Then the step returns FALSE, leaves the Pre and Suppress counts unset,
	 * and leaves no temp file of its own.
	 */
	public function testAFailedPublishLeavesTheCountsUnset(): void
	{
		$dir = sys_get_temp_dir() . '/pfb_v6dir_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($dir));
		$suppfile = $this->makeTempFile("2001:db8::5353/128\n");
		$pre  = -1;
		$post = -1;

		try {
			$ok = @pfb_suppress_file_v6($dir, $suppfile, $pre, $post);

			$this->assertFalse($ok);
			$this->assertSame(-1, $pre, 'Pre is set only on a publish');
			$this->assertSame(-1, $post, 'Suppress is set only on a publish');
			$this->assertSame([], glob($dir . '.*'), 'no temp file of this pass stays');
		} finally {
			foreach (glob($dir . '.*') ?: [] as $left) {
				@unlink($left);
			}
			@rmdir($dir);
		}
	}

	/**
	 * Load a copy of pfb_suppress_file_v6() in namespace $ns, where the PHP
	 * functions named in $overrides are replaced, to make one file call fail.
	 *
	 * @return callable the namespaced copy
	 */
	private function suppressWith(string $ns, string $overrides): callable
	{
		$fn = "{$ns}\\pfb_suppress_file_v6";
		if (!function_exists($fn)) {
			$src   = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc');
			$start = strpos($src, "\nfunction pfb_suppress_file_v6(");
			$this->assertNotFalse($start, 'pfb_suppress_file_v6() not found');
			$end = strpos($src, "\n}\n", $start);
			$this->assertNotFalse($end);
			eval("namespace {$ns};\n{$overrides}\n" . substr($src, $start, $end - $start + 3));
		}
		return $fn;
	}

	/** @return array<int,array{int}> member lines read before the read fails */
	public static function failedReadPoints(): array
	{
		return ['at the first line' => [0], 'part-way' => [300]];
	}

	/**
	 * Scenario: reading the member file fails part-way (an I/O error, after
	 * which PHP reports end of file).
	 * Then the step fails and the previous member file stays as it was.
	 */
	#[DataProvider('failedReadPoints')]
	public function testAReadThatFailsKeepsThePreviousMemberFile(int $lines): void
	{
		$rows = '';
		for ($i = 1; $i <= 1000; $i++) {
			$rows .= sprintf("2001:db8::%x\n", $i);
		}
		$file     = $this->makeTempFile($rows);
		$suppfile = $this->makeTempFile("2001:db8::1/128\n");
		$suppress = $this->suppressWith('PfbV6ReadFails', <<<'PHP'
			function fgets($h, ...$a) {
				if (($GLOBALS['pfb_test_lines_left']--) <= 0) {
					$GLOBALS['pfb_test_read_failed'] = TRUE;
					return FALSE;
				}
				return \fgets($h, ...$a);
			}
			function feof($h): bool {
				return !empty($GLOBALS['pfb_test_read_failed']) || \feof($h);
			}
			PHP);
		$GLOBALS['pfb_test_lines_left']  = $lines;
		$GLOBALS['pfb_test_read_failed'] = FALSE;

		try {
			$ok = $suppress($file, $suppfile);
		} finally {
			unset($GLOBALS['pfb_test_lines_left'], $GLOBALS['pfb_test_read_failed']);
		}

		$this->assertFalse($ok, 'a member file not read to its end must not publish');
		$this->assertSame($rows, file_get_contents($file), 'the previous member file stays');
		$this->assertSame([], glob($file . '.*'), 'the failed pass must remove its own temp file');
	}

	/**
	 * Scenario: closing the written temp file fails.
	 * Then the step fails and the previous member file stays as it was.
	 */
	public function testATempFileThatFailsToCloseKeepsThePreviousMemberFile(): void
	{
		$original = "2001:db8::1/128\n2001:db8::2/128\n";
		$file     = $this->makeTempFile($original);
		$suppfile = $this->makeTempFile("2001:db8::1/128\n");
		$suppress = $this->suppressWith('PfbV6CloseFails', <<<'PHP'
			function fclose($h): bool {
				$written = strpbrk(stream_get_meta_data($h)['mode'], 'wxca+') !== FALSE;
				\fclose($h);
				return !$written;
			}
			PHP);

		$this->assertFalse($suppress($file, $suppfile), 'a temp file that did not close cleanly must not publish');
		$this->assertSame($original, file_get_contents($file), 'the previous member file stays');
		$this->assertSame([], glob($file . '.*'), 'the failed pass must remove its own temp file');
	}

	/**
	 * Scenario: the rename that publishes the remainder is refused.
	 * Then the step fails, the member file stays, the Pre and Suppress counts
	 * are left unset, and no temp file of this pass stays.
	 */
	public function testARefusedRenameLeavesTheCountsUnset(): void
	{
		$original = "2001:db8::1/128\n2001:db8::2/128\n";
		$file     = $this->makeTempFile($original);
		$suppfile = $this->makeTempFile("2001:db8::1/128\n");
		$suppress = $this->suppressWith('PfbV6RenameFails', <<<'PHP'
			function rename(string $from, string $to): bool {
				return FALSE;
			}
			PHP);
		$pre  = -1;
		$post = -1;

		$this->assertFalse($suppress($file, $suppfile, $pre, $post));
		$this->assertSame(-1, $pre, 'Pre is set only on a publish');
		$this->assertSame(-1, $post, 'Suppress is set only on a publish');
		$this->assertSame($original, file_get_contents($file), 'the previous member file stays');
		$this->assertSame([], glob($file . '.*'), 'no temp file of this pass stays');
	}

	/** Make a leftover temp file of an earlier pass on $file, $age seconds old. */
	private function leftover(string $file, int $age): string
	{
		$path = $file . '.pfbv6.' . bin2hex(random_bytes(8));
		file_put_contents($path, "2001:db8::dead/128\n");
		touch($path, time() - $age);
		$this->tmpfiles[] = $path;
		return $path;
	}

	/**
	 * Scenario: an earlier pass on this member file was stopped and left its
	 * temp file two hours ago; a plain .tmp file of the same age sits beside it.
	 * Then the step removes the leftover temp file and keeps the plain .tmp file.
	 */
	public function testAStaleTempFileOfAnEarlierPassIsRemoved(): void
	{
		$file     = $this->makeTempFile("2001:db8::1/128\n2001:db8::2/128\n");
		$suppfile = $this->makeTempFile("2001:db8::1/128\n");
		$stale    = $this->leftover($file, 7200);
		$foreign  = $file . '.tmp';
		file_put_contents($foreign, 'not written by a suppression pass');
		touch($foreign, time() - 7200);
		$this->tmpfiles[] = $foreign;

		$this->assertTrue(pfb_suppress_file_v6($file, $suppfile));

		$this->assertFileDoesNotExist($stale, 'a leftover temp file of an earlier pass is removed');
		$this->assertSame('not written by a suppression pass', file_get_contents($foreign),
			'a file this code did not name is kept');
		$this->assertSame([$foreign], glob($file . '.*'));
	}

	/**
	 * Scenario: another pass on this member file wrote its temp file a minute ago.
	 * Then the step keeps that file.
	 */
	public function testAFreshTempFileOfAnotherPassIsKept(): void
	{
		$file     = $this->makeTempFile("2001:db8::1/128\n2001:db8::2/128\n");
		$suppfile = $this->makeTempFile("2001:db8::1/128\n");
		$fresh    = $this->leftover($file, 60);

		$this->assertTrue(pfb_suppress_file_v6($file, $suppfile));

		$this->assertSame("2001:db8::dead/128\n", file_get_contents($fresh), 'a pass that may still run keeps its temp file');
		$this->assertSame([$fresh], glob($file . '.*'));
	}

	/**
	 * Scenario: a member file with a 200-character name has a stale leftover
	 * temp file.
	 * Then the step publishes the remainder and removes the leftover, leaving
	 * only the member file in its folder.
	 */
	public function testALongMemberNameStillClearsItsStaleTempFile(): void
	{
		$dir = sys_get_temp_dir() . '/pfb_v6long_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($dir));
		$file = $dir . '/' . str_repeat('m', 196) . '.txt';
		file_put_contents($file, "2001:db8::1/128\n2001:db8::2/128\n");
		$suppfile = $this->makeTempFile("2001:db8::1/128\n");

		try {
			$stale = $this->leftover($file, 7200);
			$this->assertTrue(pfb_suppress_file_v6($file, $suppfile));

			$this->assertSame("2001:db8::2/128\n", file_get_contents($file));
			$this->assertFileDoesNotExist($stale);
			$this->assertSame([basename($file)], array_values(array_diff(scandir($dir), ['.', '..'])));
		} finally {
			foreach (glob($dir . '/*') ?: [] as $left) {
				@unlink($left);
			}
			@rmdir($dir);
		}
	}

	/**
	 * Scenario: one suppressed address leaves a remainder the same size as the
	 * member list (a /127 becomes a /128).
	 * Then the new remainder is published; only an identical one is kept as is.
	 */
	public function testASameSizeRemainderIsPublished(): void
	{
		$file     = $this->makeTempFile("2001:db8::/127\n");
		$suppfile = $this->makeTempFile("2001:db8::1/128\n");

		$this->assertTrue(pfb_suppress_file_v6($file, $suppfile));

		$this->assertSame("2001:db8::/128\n", file_get_contents($file));
	}

	/**
	 * Scenario: the member file has blank rows.
	 * Then Pre counts only the entries.
	 */
	public function testBlankRowsAreNotCountedInPre(): void
	{
		$file     = $this->makeTempFile("2001:db8::1/128\n\n2001:db8::2/128\n\n");
		$suppfile = $this->makeTempFile("2001:db9::1/128\n");
		$pre  = -1;
		$post = -1;

		$this->assertTrue(pfb_suppress_file_v6($file, $suppfile, $pre, $post));

		$this->assertSame(2, $pre);
		$this->assertSame(2, $post);
	}

	/**
	 * Scenario: a carve publishes a new member list.
	 * Then the list has the mode a newly written file gets (0666 less the umask),
	 * as before, so the processes that read it still can.
	 */
	public function testThePublishedListKeepsTheUsualFileMode(): void
	{
		$file     = $this->makeTempFile("2001:db8::1/128\n2001:db8::2/128\n");
		$suppfile = $this->makeTempFile("2001:db8::1/128\n");
		$old      = umask(0022);

		try {
			$this->assertTrue(pfb_suppress_file_v6($file, $suppfile));
		} finally {
			umask($old);
		}

		clearstatcache(TRUE, $file);
		$this->assertSame('0644', sprintf('%04o', fileperms($file) & 0777));
	}
}
