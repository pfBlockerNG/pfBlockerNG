<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #5775 — once pMax has collapsed a /24, turning pRep off (and, with it, dRep and De-Duplication)
 * used to skip the recompute, so the deny lists kept the /24 until a Force Reload. A pending record asks
 * for one more pass under the settings that are on now. A quiet pass with nothing pending still skips.
 *
 * Feature: one recompute after the last Reputation / De-Duplication setting is turned off
 *   Scenario: pRep, dRep and De-Duplication off, and the record remains → one IPv4 pass, dedup off
 *   Scenario: only dRep, or only De-Duplication, is still on → that pass uses the setting that remains
 *   Scenario: pRep is still on, or no record remains → no extra pass
 *   Scenario: a feed change that already runs the pass is not marked as that extra pass
 */
final class IpRecomputeCollapsedRestoreTest extends TestCase
{
	public function testQuietUpdateRestoresFromSnapshotsWhenEverySettingIsOff(): void
	{
		$m = pfb_ip_recompute_matrix(false, false, false, false, true, false);
		$this->assertTrue($m['invoke_v4'], 'a pending pMax record runs one IPv4 recompute');
		$this->assertFalse($m['invoke_v6'], 'De-Duplication is off, so IPv6 is not part of this pass');
		$this->assertSame('off', $m['dedup'], 'the pass reads each snapshot, not the de-duplicated .res');
		$this->assertSame('off', $m['repmode']);
		$this->assertFalse($m['legacy_pmax_followup']);
		$this->assertTrue($m['restore_collapsed']);
		$this->assertSame('0', pfb_ip_recompute_followup('v4', $m, '2'), 'follow-up 0 drops the record after the pass');
	}

	public function testDrepStillOnRecomputesInDmaxMode(): void
	{
		$m = pfb_ip_recompute_matrix(false, false, true, false, true, false);
		$this->assertTrue($m['invoke_v4']);
		$this->assertFalse($m['invoke_v6']);
		$this->assertSame('off', $m['dedup']);
		$this->assertSame('dmax', $m['repmode'], 'dRep is still on, so this pass applies dMax and not pMax');
		$this->assertFalse($m['legacy_pmax_followup']);
		$this->assertTrue($m['restore_collapsed']);
	}

	public function testDedupStillOnRecomputesBothFamilies(): void
	{
		$m = pfb_ip_recompute_matrix(false, false, false, false, true, true);
		$this->assertTrue($m['invoke_v4']);
		$this->assertTrue($m['invoke_v6']);
		$this->assertSame('on', $m['dedup']);
		$this->assertSame('off', $m['repmode']);
		$this->assertFalse($m['legacy_pmax_followup']);
		$this->assertTrue($m['restore_collapsed']);
	}

	public function testPrepStillOnDoesNotUndoTheCollapse(): void
	{
		$m = pfb_ip_recompute_matrix(false, false, false, true, true, false);
		$this->assertFalse($m['invoke_v4'], 'pRep is still on, so a quiet Update leaves the /24s');
		$this->assertFalse($m['invoke_v6']);
		$this->assertFalse($m['restore_collapsed']);
	}

	public function testNoRecordDoesNotRunAnExtraPass(): void
	{
		$m = pfb_ip_recompute_matrix(false, false, false, false, false, false);
		$this->assertFalse($m['invoke_v4']);
		$this->assertFalse($m['invoke_v6']);
		$this->assertFalse($m['restore_collapsed'], 'the Update after the record is gone runs nothing extra');
	}

	public function testAFeedChangeThatAlreadyRecomputesIsNotTheExtraPass(): void
	{
		$m = pfb_ip_recompute_matrix(false, true, true, false, true, false);
		$this->assertTrue($m['invoke_v4']);
		$this->assertSame('dmax', $m['repmode']);
		$this->assertFalse($m['legacy_pmax_followup']);
		$this->assertFalse($m['restore_collapsed'], 'dRep on and a feed change already republishes the lists');
	}

	public function testTheUpdateWiresThePendingRecordIntoThatPass(): void
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$this->assertStringContainsString('pmax.applied', $source, 'the follow-up group record is the pending signal');
		$this->assertStringContainsString('pmax.held', $source, 'in-recompute pMax leaves this marker instead of group lines');
		$this->assertGreaterThanOrEqual(
			2,
			substr_count($source, 'restore_collapsed'),
			'the extra pass turns Suppression on and reads every member so only a changed table is replaced'
		);
	}
}
