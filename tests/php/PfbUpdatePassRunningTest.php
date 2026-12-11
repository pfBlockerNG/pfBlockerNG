<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * pfb_update_pass_running — the log-maintenance gate's "is an update pass running right now"
 * guard (issue #573 review finding, PR #790). Deliberately not every pfBlockerNG verb:
 * it EXCLUDES 'tick' (the gate's caller before issue #4599, which would
 * always see itself in `ps` and permanently close its own gate) and INCLUDES 'dcc'/'bl'
 * (both append to $pfb['extraslog'] for potentially minutes, so a dispatched/running dcc
 * or bl pass must also hold pfblockerng_maintenance()'s log-maintenance gate closed).
 *
 * $ps_lines is injected (bypassing exec()) so every branch is asserted deterministically,
 * off-appliance, with no live `ps` dependency.
 *
 * Branch coverage: every verb pfb_update_pass_running() must recognise as an update pass
 * (cron/update/updateip/updatednsbl/pfb_trigger/forcecheck/dcc/bl) gets its own TRUE case;
 * 'tick' (deliberately excluded) and an unrelated/empty ps snapshot get FALSE cases.
 */
#[CoversFunction('pfb_update_pass_running')]
final class PfbUpdatePassRunningTest extends TestCase
{
	private function psLine(string $verb): array
	{
		return ["  1234  -  Ss    0:00.12 /usr/local/bin/php /usr/local/www/pfblockerng/pfblockerng.php {$verb}"];
	}

	public function testCronLineIsRunning(): void
	{
		$this->assertTrue(pfb_update_pass_running($this->psLine('cron')));
	}

	public function testUpdateLineIsRunning(): void
	{
		$this->assertTrue(pfb_update_pass_running($this->psLine('update')));
	}

	public function testUpdateipLineIsRunning(): void
	{
		$this->assertTrue(pfb_update_pass_running($this->psLine('updateip')));
	}

	public function testUpdatednsblLineIsRunning(): void
	{
		$this->assertTrue(pfb_update_pass_running($this->psLine('updatednsbl')));
	}

	public function testPfbTriggerLineIsRunning(): void
	{
		$this->assertTrue(pfb_update_pass_running($this->psLine('pfb_trigger')));
	}

	public function testForcecheckLineIsRunning(): void
	{
		$this->assertTrue(pfb_update_pass_running($this->psLine('forcecheck')));
	}

	/** dcc appends to $pfb['extraslog'] -- must hold the log-maintenance gate closed. */
	public function testDccLineIsRunning(): void
	{
		$this->assertTrue(pfb_update_pass_running($this->psLine('dcc')));
	}

	/** bl appends to $pfb['extraslog'] -- must hold the log-maintenance gate closed. */
	public function testBlLineIsRunning(): void
	{
		$this->assertTrue(pfb_update_pass_running($this->psLine('bl')));
	}

	/** Issue #3941: an Update Core runs is the `core_update` verb of pfblockerng.inc, which holds the gate closed as the CLI verbs do. */
	public function testACoreUpdateLineIsRunning(): void
	{
		$line = ['  1234  -  Is    0:00.12 /usr/local/bin/php -d display_errors=stderr -f /usr/local/pkg/pfblockerng/pfblockerng.inc core_update'];

		$this->assertTrue(pfb_update_pass_running($line));
		$this->assertFalse(pfb_update_pass_running(['  1234  -  Is    0:00.12 /usr/local/bin/php -f /usr/local/pkg/pfblockerng/pfblockerng.inc core_settings']), 'the settings adapter is no update');
	}

	/**
	 * 'tick' is deliberately EXCLUDED: the only caller was the tick itself (retired by issue #4599), so
	 * a ps snapshot always contains the running tick's own line -- including 'tick' here
	 * would make the log-maintenance gate permanently closed.
	 */
	public function testTickOnlyLineIsNotRunning(): void
	{
		$this->assertFalse(pfb_update_pass_running($this->psLine('tick')));
	}

	/**
	 * The SCHEDULED tick runs as the 'cron-tick' verb (issue #1204) and must be excluded
	 * for the same reason 'tick' is: it is the log-maintenance gate's own caller. A verb
	 * prefix match ('cron' + a word boundary the hyphen satisfies) would leave the gate
	 * permanently closed on every real box, silently stopping scheduled log maintenance.
	 */
	public function testCronTickLineIsNotRunning(): void
	{
		$this->assertFalse(pfb_update_pass_running($this->psLine('cron-tick')));
	}

	/** The legacy 'cron' verb still counts as a running pass, hyphen-suffix guard notwithstanding. */
	public function testCronLineWithTrailingArgsIsRunning(): void
	{
		$this->assertTrue(pfb_update_pass_running($this->psLine('cron >> /var/log/pfblockerng/pfblockerng.log')));
	}

	public function testUnrelatedProcessLineIsNotRunning(): void
	{
		$this->assertFalse(pfb_update_pass_running(['  999  -  Ss    0:00.01 /usr/sbin/cron -s']));
	}

	public function testEmptyPsSnapshotIsNotRunning(): void
	{
		$this->assertFalse(pfb_update_pass_running([]));
	}
}
