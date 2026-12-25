<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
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
		$m = pfb_ip_recompute_matrix(FALSE, FALSE, FALSE, FALSE, TRUE, FALSE);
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
		$m = pfb_ip_recompute_matrix(FALSE, FALSE, TRUE, FALSE, TRUE, FALSE);
		$this->assertTrue($m['invoke_v4']);
		$this->assertFalse($m['invoke_v6']);
		$this->assertSame('off', $m['dedup']);
		$this->assertSame('dmax', $m['repmode'], 'dRep is still on, so this pass applies dMax and not pMax');
		$this->assertFalse($m['legacy_pmax_followup']);
		$this->assertTrue($m['restore_collapsed']);
	}

	public function testDedupStillOnRecomputesBothFamilies(): void
	{
		$m = pfb_ip_recompute_matrix(FALSE, FALSE, FALSE, FALSE, TRUE, TRUE);
		$this->assertTrue($m['invoke_v4']);
		$this->assertTrue($m['invoke_v6']);
		$this->assertSame('on', $m['dedup']);
		$this->assertSame('off', $m['repmode']);
		$this->assertFalse($m['legacy_pmax_followup']);
		$this->assertTrue($m['restore_collapsed']);
	}

	public function testPrepStillOnDoesNotUndoTheCollapse(): void
	{
		$m = pfb_ip_recompute_matrix(FALSE, FALSE, FALSE, TRUE, TRUE, FALSE);
		$this->assertFalse($m['invoke_v4'], 'pRep is still on, so a quiet Update leaves the /24s');
		$this->assertFalse($m['invoke_v6']);
		$this->assertFalse($m['restore_collapsed']);
	}

	public function testNoRecordDoesNotRunAnExtraPass(): void
	{
		$m = pfb_ip_recompute_matrix(FALSE, FALSE, FALSE, FALSE, FALSE, FALSE);
		$this->assertFalse($m['invoke_v4']);
		$this->assertFalse($m['invoke_v6']);
		$this->assertFalse($m['restore_collapsed'], 'the Update after the record is gone runs nothing extra');
	}

	public function testAFeedChangeThatAlreadyRecomputesIsNotTheExtraPass(): void
	{
		$m = pfb_ip_recompute_matrix(FALSE, TRUE, TRUE, FALSE, TRUE, FALSE);
		$this->assertTrue($m['invoke_v4']);
		$this->assertSame('dmax', $m['repmode']);
		$this->assertFalse($m['legacy_pmax_followup']);
		$this->assertFalse($m['restore_collapsed'], 'dRep on and a feed change already republishes the lists');
	}

	/**
	 * issue #6007: De-Duplication, dRep and pRep as they are now, whether a feed changed, and the families whose last recompute
	 * used other settings => IPv4 runs, IPv6 runs, De-Duplication, Reputation mode, pMax follow-up, lists get rows back.
	 *
	 * @return array<string, array{bool, bool, bool, bool, bool, bool, array{bool, bool, string, string, bool, bool}}>
	 */
	public static function changedSettingsProvider(): array
	{
		return [
			'all off, both families'              => [FALSE, FALSE, FALSE, FALSE, TRUE, TRUE, [TRUE, TRUE, 'off', 'off', FALSE, TRUE]],
			'all off, IPv6 alone'                 => [FALSE, FALSE, FALSE, FALSE, FALSE, TRUE, [FALSE, TRUE, 'off', 'off', FALSE, TRUE]],
			'all off, IPv4 alone'                 => [FALSE, FALSE, FALSE, FALSE, TRUE, FALSE, [TRUE, FALSE, 'off', 'off', FALSE, TRUE]],
			'pRep on, both families'              => [FALSE, FALSE, TRUE, FALSE, TRUE, TRUE, [TRUE, TRUE, 'off', 'pmax', FALSE, TRUE]],
			'pRep on, IPv6 alone'                 => [FALSE, FALSE, TRUE, FALSE, FALSE, TRUE, [FALSE, TRUE, 'off', 'off', FALSE, TRUE]],
			'dRep and pRep on, IPv4 alone'        => [FALSE, TRUE, TRUE, FALSE, TRUE, FALSE, [TRUE, FALSE, 'off', 'dmax', TRUE, TRUE]],
			'De-Duplication on, dMax turned off'  => [TRUE, FALSE, FALSE, FALSE, TRUE, FALSE, [TRUE, TRUE, 'on', 'off', FALSE, TRUE]],
			'De-Duplication on, IPv6 alone'       => [TRUE, FALSE, FALSE, FALSE, FALSE, TRUE, [TRUE, TRUE, 'on', 'off', FALSE, TRUE]],
			'De-Duplication on again, with pRep'  => [TRUE, FALSE, TRUE, FALSE, TRUE, TRUE, [TRUE, TRUE, 'on', 'pmax', FALSE, TRUE]],
			'pRep on and a changed feed'          => [FALSE, FALSE, TRUE, TRUE, TRUE, TRUE, [TRUE, TRUE, 'off', 'pmax', FALSE, TRUE]],
			'pRep on, a changed feed, IPv4 alone' => [FALSE, FALSE, TRUE, TRUE, TRUE, FALSE, [TRUE, FALSE, 'off', 'pmax', FALSE, TRUE]],
			'De-Duplication on, a changed feed'   => [TRUE, FALSE, FALSE, TRUE, TRUE, TRUE, [TRUE, TRUE, 'on', 'off', FALSE, TRUE]],
			'nothing changed'                     => [FALSE, FALSE, TRUE, FALSE, FALSE, FALSE, [FALSE, FALSE, 'off', 'off', FALSE, FALSE]],
		];
	}

	#[DataProvider('changedSettingsProvider')]
	public function testAFamilyWhoseSettingsChangedRunsUnderTheSettingsOfNow(bool $dup, bool $drep, bool $prep, bool $feed, bool $v4,
	    bool $v6, array $want): void
	{
		$m = pfb_ip_recompute_matrix($dup && $feed, $feed, $drep, $prep, FALSE, $dup, $v4, $v6);
		$this->assertSame($want, [$m['invoke_v4'], $m['invoke_v6'], $m['dedup'], $m['repmode'], $m['legacy_pmax_followup'], $m['restore_collapsed']]);
	}

	/** @return array<string, array{string, bool, bool, ?string, bool}> the family, De-Duplication and dRep now, the record, changed */
	public static function recordProvider(): array
	{
		return [
			'as recorded, all off'                       => ['v4', FALSE, FALSE, "end\n", FALSE],
			'as recorded, both on'                       => ['v4', TRUE, TRUE, "dedup dmax end\n", FALSE],
			'De-Duplication turned off'                  => ['v4', FALSE, TRUE, "dedup dmax end\n", TRUE],
			'De-Duplication turned on'                   => ['v4', TRUE, FALSE, "end\n", TRUE],
			'dMax turned off'                            => ['v4', TRUE, FALSE, "dedup dmax end\n", TRUE],
			'dMax turned on'                             => ['v4', TRUE, TRUE, "dedup end\n", TRUE],
			'IPv6 has no dMax'                           => ['v6', TRUE, TRUE, "dedup end\n", FALSE],
			'IPv6, De-Duplication turned off'            => ['v6', FALSE, TRUE, "dedup end\n", TRUE],
			'no record, De-Duplication off'              => ['v4', FALSE, FALSE, NULL, TRUE],
			'no record: dMax may have been turned off'   => ['v4', TRUE, FALSE, NULL, TRUE],
			'a record that was cut off'                  => ['v4', TRUE, FALSE, 'dedup', TRUE],
			'an empty record'                            => ['v6', TRUE, FALSE, '', TRUE],
		];
	}

	#[DataProvider('recordProvider')]
	public function testTheRecordOfTheLastRecomputeSaysWhetherTheSettingsChanged(string $family, bool $dup, bool $drep, ?string $record, bool $want): void
	{
		$dir = sys_get_temp_dir() . '/pfb_state_' . bin2hex(random_bytes(4));
		mkdir($dir);
		try {
			if ($record !== NULL) {
				file_put_contents("{$dir}/recompute_{$family}.state", $record);
			}
			$this->assertFalse(pfb_ip_recompute_settings_changed($family, $dup, $drep, $dir, "{$dir}/members"), 'no recompute ever ran: nothing to undo');
			touch("{$dir}/members");
			$this->assertSame($want, pfb_ip_recompute_settings_changed($family, $dup, $drep, $dir, "{$dir}/members"));
		} finally {
			array_map('unlink', glob("{$dir}/*") ?: []);
			rmdir($dir);
		}
	}

	/** issue #6007: pRep and De-Duplication turned off together, dRep still on: the /24 record of pMax does not hide IPv6. */
	public function testThePendingPmaxRecordLeavesIpv6ItsPass(): void
	{
		$m = pfb_ip_recompute_matrix(FALSE, FALSE, TRUE, FALSE, TRUE, FALSE, TRUE, TRUE);
		$this->assertSame([TRUE, TRUE, 'off', 'dmax', FALSE, TRUE], [$m['invoke_v4'], $m['invoke_v6'], $m['dedup'], $m['repmode'],
			$m['legacy_pmax_followup'], $m['restore_collapsed']]);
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
