<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/FilterlogDaemonTrait.php';

/**
 * Issue #6771: the IP log daemon ended on the first event of an IPv6 address in a listed network, because the lookup
 * calls a function of a file that pfblockerng.inc loaded only after its command dispatch.
 *
 * The rc script starts the daemon as `tail ... | php -f pfblockerng.inc filterlog`, so the command runs while the file is
 * still loading. The PHPUnit bootstrap loads the whole package first, and hides the fault. Here a fresh PHP process
 * without that bootstrap loads the real pfblockerng.inc with the 'filterlog' argument and reads events from its stdin.
 */
final class FilterlogCommandTest extends TestCase
{
	use FilterlogDaemonTrait;

	private const WATCHDOG_SECONDS = 30;

	/**
	 * Given a listed IPv6 network and a listed IPv4 network,
	 * When the 'filterlog' command reads a block of an address in the first, then one in the second,
	 * Then ip_block.log has both rows, each with its list: the daemon went on after the IPv6 event.
	 */
	public function testTheFilterlogCommandLogsAnIpv6EventAndTheEventAfterIt(): void
	{
		$root = sys_get_temp_dir() . '/pfb_filterlog_command_' . bin2hex(random_bytes(8));
		$this->filterlogRoots[] = $root;
		$deny = "{$root}/db/pfblockerng/deny";
		$this->assertTrue(mkdir($deny, 0777, TRUE));
		file_put_contents("{$deny}/pfB_Six_v6.txt", "2001:db8:aa::/48\n");
		file_put_contents("{$deny}/pfB_Four_v4.txt", "198.51.100.0/24\n");

		$six = ['tracker' => '1770000006', 'action' => 'block', 'alias' => 'pfB_Six_v6'];
		$four = ['tracker' => '1770000004', 'action' => 'block', 'alias' => 'pfB_Four_v4'];
		file_put_contents("{$root}/rules.txt", $this->ruleLine($six) . "\n" . $this->ruleLine($four) . "\n");
		copy(__DIR__ . '/fixtures/fake_pfctl.sh', "{$root}/pfctl");
		chmod("{$root}/pfctl", 0755);
		$packet = ['stamp' => $this->bsdPrefix(time()), 'dport' => '443'];
		file_put_contents("{$root}/events.txt",
			$this->filterlogLine($packet + ['ipver' => '6', 'tracker' => $six['tracker'], 'src' => '2001:db8:aa::7'], 'block') . "\n"
			. $this->filterlogLine($packet + ['tracker' => $four['tracker'], 'src' => '198.51.100.7'], 'block') . "\n");

		$timeout = (string) ($GLOBALS['pfb']['timeout'] ?? '/usr/bin/timeout');
		$command = 'cat ' . escapeshellarg("{$root}/events.txt") . ' | PFB_FAKE_RULES=' . escapeshellarg("{$root}/rules.txt")
			. ' ' . escapeshellarg($timeout) . ' -s TERM -k 2 ' . self::WATCHDOG_SECONDS . ' ' . escapeshellarg(PHP_BINARY)
			. ' -d disable_functions=file_exists -d display_errors=stderr '
			. escapeshellarg(__DIR__ . '/bin/cli_dispatch_entry.php') . ' filterlog ' . escapeshellarg($root) . ' 2>&1';
		exec($command, $output, $status);
		$rendered = implode("\n", $output);

		$log = (string) @file_get_contents("{$root}/log/pfblockerng/ip_block.log");
		$this->assertSame(0, $status, $rendered);
		$this->assertSame([
			['alias' => 'pfB_Six_v6', 'entry' => '2001:db8:aa::/48', 'feed' => 'pfB_Six_v6'],
			['alias' => 'pfB_Four_v4', 'entry' => '198.51.100.0/24', 'feed' => 'pfB_Four_v4'],
		], $this->projectRows($this->parseIpLog($log), ['alias', 'entry', 'feed']), "{$log}\n{$rendered}");
	}
}
