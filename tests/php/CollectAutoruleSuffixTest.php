<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * pfb_collect_autorule_suffix() — scans the firewall 'filter/rule' entries for an
 * already-deployed pfB_ rule and, when one exists, extracts its suffix so
 * sync_package_pfblockerng() can preserve it instead of silently re-applying the
 * currently configured suffix setting (issue #713).
 *
 * Two compounding defects in the original inline code made the "preserve
 * existing suffix" branch permanently unreachable:
 *   (a) $pfbfound was declared FALSE and never set TRUE anywhere in the loop,
 *       so the caller's "!$pfbfound" guard was always TRUE.
 *   (b) the suffix-collection guard was inverted — "!empty($pfb_suffix_match)"
 *       required the match to ALREADY be non-empty before it could be set, a
 *       chicken-and-egg deadlock that left $pfb_suffix_match permanently ''.
 *
 * This helper fixes both: 'found' is set TRUE exactly when a rule's descr
 * matches the pfBlockerNG auto-rule naming pattern, and the collection guard
 * is the correct "empty($suffix)" (collect the FIRST pre-existing suffix, then
 * stop overwriting it).
 */
#[CoversFunction('pfb_collect_autorule_suffix')]
final class CollectAutoruleSuffixTest extends TestCase
{
	/**
	 * A rule whose descr carries the pfBlockerNG auto-rule pattern
	 * ('pfB_<Type><suffix>') is both detected ('found' = TRUE) and yields its
	 * suffix — the exact case the pre-fix code could never produce.
	 */
	public function testExistingPfbRuleIsFoundAndItsSuffixExtracted(): void
	{
		$rules = [
			['descr' => 'user rule, not pfB'],
			['descr' => 'pfB_Deny auto rule', 'source' => ['address' => 'pfB_Deny']],
		];

		$result = pfb_collect_autorule_suffix($rules);

		$this->assertTrue(
			$result['found'],
			'a pre-existing pfB_ rule must be detected (found = TRUE) so the caller preserves its suffix'
		);
		$this->assertSame(
			' auto rule',
			$result['suffix'],
			"the suffix captured after 'pfB_<Type>' must be extracted verbatim"
		);
	}

	/**
	 * No pfB_-descr rule anywhere in the set -> nothing found, empty suffix.
	 * Paired with the case above so a green result there is proven to be a
	 * real branch and not an always-FALSE/empty path.
	 */
	public function testNoExistingPfbRuleReturnsNotFoundAndEmptySuffix(): void
	{
		$rules = [
			['descr' => 'user rule one'],
			['descr' => 'user rule two'],
		];

		$result = pfb_collect_autorule_suffix($rules);

		$this->assertFalse($result['found'], 'no pfB_ rule present must leave found = FALSE');
		$this->assertSame('', $result['suffix'], 'no pfB_ rule present must leave suffix empty');
	}

	/**
	 * Only the FIRST pre-existing suffix is collected — a later differently
	 * suffixed pfB_ rule must not overwrite it (the fixed 'empty($suffix)'
	 * guard stops collecting once a suffix is set).
	 */
	public function testOnlyFirstPreexistingSuffixIsCollected(): void
	{
		$rules = [
			['descr' => 'pfB_Deny auto rule', 'source' => ['address' => 'pfB_Deny']],
			['descr' => 'pfB_Permit AR', 'destination' => ['address' => 'pfB_Permit']],
		];

		$result = pfb_collect_autorule_suffix($rules);

		$this->assertTrue($result['found']);
		$this->assertSame(
			' auto rule',
			$result['suffix'],
			'the FIRST matching suffix must win; a later differently-suffixed rule must not overwrite it'
		);
	}

	/**
	 * A rule missing the 'descr' key entirely must not error and must not be
	 * mistaken for a match.
	 */
	public function testRuleWithoutDescrKeyIsIgnored(): void
	{
		$rules = [
			['action' => 'pass'],
		];

		$result = pfb_collect_autorule_suffix($rules);

		$this->assertFalse($result['found']);
		$this->assertSame('', $result['suffix']);
	}

	/** A rule the user wrote, even one described pfB_, does not name the automatic rules (issue #6259). */
	public function testAHandWrittenRuleDoesNotSetTheSuffix(): void
	{
		$rules = [
			['descr' => 'pfB_mine allow the printer', 'source' => ['any' => '']],
			['descr' => 'pfB_mine AR', 'source' => ['any' => '']],
			['descr' => 'pfB_Other_v4 AR of the printer', 'source' => ['address' => 'pfB_Other_v4']],
			['descr' => 'pfB_PRI1_v4 auto rule', 'source' => ['address' => 'pfB_PRI1_v4']],
		];

		$result = pfb_collect_autorule_suffix($rules);

		$this->assertTrue($result['found']);
		$this->assertSame(' auto rule', $result['suffix']);
	}

	/** Rules made without a suffix leave the choice to the setting, or to a rule that has one. */
	public function testAMadeRuleWithoutASuffixDoesNotCount(): void
	{
		$plain = ['descr' => 'pfB_PRI1_v4', 'destination' => ['address' => 'pfB_PRI1_v4']];

		$this->assertSame(['found' => FALSE, 'suffix' => ''], pfb_collect_autorule_suffix([$plain]));
		$this->assertSame(['found' => TRUE, 'suffix' => ' AR'],
			pfb_collect_autorule_suffix([$plain, ['descr' => 'pfB_Other_v4 AR', 'source' => ['address' => 'pfB_Other_v4']]]));
	}
}
