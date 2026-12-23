<?php

declare(strict_types=1);

require_once __DIR__ . '/FilterlogDaemonTrait.php';

use PHPUnit\Framework\TestCase;

/**
 * An edited firewall rule keeps its tracker. The daemon reads the rules again once pfSense has reloaded the filter, which it sees by the
 * time of filter_reload_status; without that, a row names the side and alias the rule had before.
 */
final class FilterlogFilterReloadTest extends TestCase
{
	use FilterlogDaemonTrait;

	private const TRACKER = '5418301';
	private const LISTED = '203.0.113.10';
	private const SERVER = '198.51.100.20';

	private string $root;

	/** @var resource */
	private $input;

	private int $rows = 0;

	/** Given a rule with its alias as the source, when the user swaps source and destination, then the next row changes sides. */
	public function testASwappedRuleChangesTheSideOfTheNextRow(): void
	{
		$rows = $this->drive(function (): void {
			$this->packet('80');
			$this->rules('from any to <pfB_Threats_v4:1>');
			$this->reloaded(20);
			$this->packet('81');
		});
		$this->assertRows([['in', 'pfB_Threats_v4', '+'], ['out', 'pfB_Threats_v4', '+']], $rows);
	}

	/** The packet is the one before again, but the rule names another alias now: the row is no copy of the earlier one. */
	public function testTheSamePacketAfterAnEditIsNoRepeatOfTheOldRow(): void
	{
		$rows = $this->drive(function (): void {
			$this->packet('80');
			$this->rules('from <pfB_Other_v4:1> to any');
			$this->reloaded(20);
			$this->packet('80');
		});
		$this->assertRows([['in', 'pfB_Threats_v4', '+'], ['in', 'pfB_Other_v4', '+']], $rows);
	}

	/** A tracker that was not in the rules is looked up again after a reload. */
	public function testARuleAddedByAReloadIsFoundAlthoughItsTrackerWasUnknown(): void
	{
		$rows = $this->drive(function (): void {
			$this->packet('80');
			$this->line('80', '5418302');	// no such rule: no row
			$this->packet('81');	// the daemon is past that line
			$this->rules('from <pfB_Threats_v4:1> to any', '5418302');
			$this->reloaded(20);
			$this->packet('80', '5418302');
		});
		$this->assertRows([['in', 'pfB_Threats_v4', '+'], ['in', 'pfB_Threats_v4', '+'], ['in', 'pfB_Threats_v4', '+']], $rows);
	}

	/** One reload costs one look at the rules, however many packets follow it. */
	public function testOneReloadReadsTheRulesOnce(): void
	{
		$rows = $this->drive(function (): void {
			$this->packet('80');
			$before = $this->reads();
			$this->reloaded(20);
			foreach (['81', '82', '83', '84'] as $port) {
				$this->packet($port);
			}
			$this->assertSame($before + 1, $this->reads(), 'pfctl calls after one reload and four packets');
		});
		$this->assertCount(5, $rows);
	}

	/**
	 * The time has whole seconds, and pfSense writes the file several times in one reload. As long as a further write could have the same
	 * time, the rules are not read; the first packet after that second reads them.
	 */
	public function testAReloadOfThisSecondIsReadOnALaterPacket(): void
	{
		$rows = $this->drive(function (): void {
			$this->packet('80');
			$this->rules('from any to <pfB_Threats_v4:1>');
			$this->reloaded(-3600);
			$this->packet('81');
			$this->reloaded(20);
			$this->packet('82');
		});
		$this->assertRows([['in', 'pfB_Threats_v4', '+'], ['in', 'pfB_Threats_v4', '+'], ['out', 'pfB_Threats_v4', '+']], $rows);
	}

	/**
	 * pfctl gives no rules while pf is busy: the daemon goes on with the ones it has, and a later packet tries again. It tries once a
	 * second at most, however many packets are logged.
	 */
	public function testRulesThatCannotBeReadLeaveTheOldOnesUntilALaterSecond(): void
	{
		$rows = $this->drive(function (): void {
			$this->packet('80');
			file_put_contents("{$this->root}/rules.txt", "pfctl: DIOCGETRULES: Device busy\n");
			$before = $this->reads();
			$from = time();
			$this->reloaded(20);
			foreach (range(81, 100) as $port) {
				$this->packet((string) $port);
			}
			$tries = $this->reads() - $before;
			$this->assertGreaterThanOrEqual(1, $tries, 'the rules are read after the reload');
			$this->assertLessThanOrEqual(time() - $from + 1, $tries, 'pfctl calls for 20 packets, one for each second');
			$this->rules('from any to <pfB_Threats_v4:1>');
			for ($last = time(); time() === $last;) {
				usleep(10000);
			}
			$this->packet('101');
		});
		$this->assertCount(22, $rows);
		$this->assertRows([['in', 'pfB_Threats_v4', '+'], ['out', 'pfB_Threats_v4', '+']], array_slice($rows, -2));
	}

	/** The rules and the firewall's own addresses are read together: a rule with an alias on both sides needs the addresses. */
	public function testTheOwnAddressesAreReadWithTheRules(): void
	{
		$rows = $this->drive(function (): void {
			$this->rules('from <pfB_Threats_v4:1> to <pfB_Servers_v4:1>');
			$this->packet('80', dst: '10.0.0.1');
		});
		$this->assertRows([['in', 'pfB_Threats_v4', '+']], $rows);
	}

	/** After a boot there is no file yet: that is no reload, and no reason for a warning. */
	public function testAMissingFileIsNoReload(): void
	{
		$rows = $this->drive(function (): void {
			unlink("{$this->root}/filter_reload_status");
			$this->packet('80');
			$before = $this->reads();
			$this->packet('81');
			$this->assertSame($before, $this->reads(), 'pfctl calls without the file');
		});
		$this->assertCount(2, $rows);
	}

	/**
	 * Runs the daemon on what $steps does. The listed host is 203.0.113.10; the rule starts with its alias as the source.
	 *
	 * @param callable(): void $steps
	 * @return list<list<string>> direction, alias and repeat marker of each row
	 */
	private function drive(callable $steps): array
	{
		$rule = ['tracker' => self::TRACKER, 'action' => 'block', 'alias' => 'pfB_Threats_v4'];
		$run = $this->runFilterlogLines(
			[$rule],
			[],
			['deny/Abuse_v4.txt' => self::LISTED . "\n"],
			beforeStart: function (string $root): void {
				$this->root = $root;
				$this->reloaded(40);
				rename("{$root}/pfctl", "{$root}/pfctl.real");
				file_put_contents("{$root}/pfctl", "#!/bin/sh\necho \"\$*\" >> '{$root}/pfctl.calls'\nexec '{$root}/pfctl.real' \"\$@\"\n");
				chmod("{$root}/pfctl", 0755);
			},
			beforeInputEnds: function (string $root, $input) use ($steps): void {
				$this->input = $input;
				$steps();
			},
			pfb: ['filter_reload_status' => '{root}/filter_reload_status']
		);
		$this->assertSame('', $run['stderr'], 'the daemon warns about nothing');
		return array_map(static function (array $row): array {
			$f = str_getcsv($row['line'], ',', '"', '');
			return [$f[12], $f[14], $row['dup']];
		}, $this->parseIpLog($run['logs']['block']));
	}

	/** pfSense wrote the status of a filter reload, $age seconds ago. */
	private function reloaded(int $age): void
	{
		touch("{$this->root}/filter_reload_status", time() - $age);
	}

	private function rules(string $match, string $tracker = self::TRACKER): void
	{
		file_put_contents("{$this->root}/rules.txt", "@1(0) block drop in log quick on em0 inet {$match} label \"USER_RULE\" ridentifier {$tracker}\n");
	}

	private function reads(): int
	{
		return substr_count((string) file_get_contents("{$this->root}/pfctl.calls"), "-vvsr\n");
	}

	private function line(string $dport, string $tracker, string $dst = self::SERVER): void
	{
		fwrite($this->input, $this->filterlogLine([
			'tracker' => $tracker,
			'stamp' => $this->bsdPrefix(time() - 60),
			'src' => self::LISTED,
			'dst' => $dst,
			'dport' => $dport,
		], 'block') . "\n");
		fflush($this->input);
	}

	/** Sends a packet and waits for its row. */
	private function packet(string $dport, string $tracker = self::TRACKER, string $dst = self::SERVER): void
	{
		$this->line($dport, $tracker, $dst);
		$this->rows++;
		$deadline = microtime(TRUE) + self::FILTERLOG_WATCHDOG_S;
		while (substr_count((string) @file_get_contents("{$this->root}/log/ip_block.log"), "\n") < $this->rows) {
			if (microtime(TRUE) > $deadline) {
				$this->fail("STUCK/ENVIRONMENT: no row {$this->rows} in ip_block.log");
			}
			usleep(5000);
		}
	}

	/**
	 * @param list<list<string>> $expect
	 * @param list<list<string>> $rows
	 */
	private function assertRows(array $expect, array $rows): void
	{
		$this->assertSame($expect, $rows, 'direction, alias and repeat marker of each row');
	}
}
