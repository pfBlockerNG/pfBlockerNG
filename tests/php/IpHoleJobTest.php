<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Core's iphole job (issue #1508, owner 2026-12-14): Core decides when an address leaves or re-enters a table, and the Outpost
 * carries it out. pfb_ip_hole_run() changes the live pf table and the table's alias file (the mirror a filter reload serves)
 * together, under the feed-pass lock: 'punch' takes the address out of both, 'restore' puts it back into both. It decides
 * nothing: a failure is its exit status, which Core retries or reports.
 */
#[CoversFunction('pfb_ip_hole_run')]
final class IpHoleJobTest extends TestCase
{
	private string $tmp;
	private string $dbdir;
	private string $aliasdir;
	private string $shim;
	private string $logPath;
	private string $rulesPath;
	private string $showRulePath;
	private string $table = 'pfB_Test_v4';
	private bool $hadPfb = FALSE;
	private array $originalPfb = [];
	private array $rawFps = [];

	protected function setUp(): void
	{
		$this->hadPfb      = array_key_exists('pfb', $GLOBALS);
		$this->originalPfb = $GLOBALS['pfb'] ?? [];
		$this->tmp         = sys_get_temp_dir() . '/pfb_ip_hole_' . getmypid() . '_' . bin2hex(random_bytes(6));
		$this->dbdir       = "{$this->tmp}/db";
		$this->aliasdir    = "{$this->tmp}/alias";
		mkdir($this->dbdir, 0777, TRUE);
		mkdir($this->aliasdir, 0777, TRUE);
		$this->logPath      = "{$this->tmp}/calls.log";
		$this->rulesPath    = "{$this->tmp}/rules.tsv";
		$this->showRulePath = "{$this->tmp}/show_rule.txt";
		putenv("PFB_TEST_LOG={$this->logPath}");
		putenv("PFB_TEST_RULES={$this->rulesPath}");
		putenv("PFB_TEST_SHOW_RULE={$this->showRulePath}");
		$this->shim = "{$this->tmp}/pfctl_shim.sh";
		file_put_contents($this->shim, <<<'SH'
#!/bin/sh
table=""; op=""; entry=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		-t) table="$2"; shift 2 ;;
		-T) op="$2"; shift 2 ;;
		*) entry="$1"; shift ;;
	esac
done
printf '%s|%s|%s\n' "$op" "$table" "$entry" >> "$PFB_TEST_LOG"
if [ -n "$PFB_TEST_BREAK" ] && [ "$op" = "delete" ]; then
	rm -f "$PFB_TEST_BREAK" && mkdir "$PFB_TEST_BREAK"
fi
if [ "$op" = "show" ]; then
	[ -f "$PFB_TEST_SHOW_RULE" ] && cat "$PFB_TEST_SHOW_RULE"
	exit 0
fi
if [ -f "$PFB_TEST_RULES" ]; then
	while IFS='|' read -r r_op r_entry r_rc r_err; do
		if [ "$r_op" = "$op" ] && [ "$r_entry" = "$entry" ]; then
			printf '%s\n' "$r_err" >&2
			exit "$r_rc"
		fi
	done < "$PFB_TEST_RULES"
fi
printf '1/1 addresses %s.\n' "$op"
exit 0
SH
		);
		chmod($this->shim, 0755);
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], [
			'dbdir'  => $this->dbdir, 'outpostdir' => $this->dbdir,
			'log'    => "{$this->tmp}/pfblockerng.log",
			'errlog' => "{$this->tmp}/error.log",
		]);
	}

	protected function tearDown(): void
	{
		foreach ($this->rawFps as $fp) {
			@flock($fp, LOCK_UN);
			@fclose($fp);
		}
		unset($GLOBALS['pfb_feed_pass_lock']);
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->originalPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
		putenv('PFB_TEST_LOG');
		putenv('PFB_TEST_RULES');
		putenv('PFB_TEST_SHOW_RULE');
		putenv('PFB_TEST_BREAK');
		rmdir_recursive($this->tmp);
	}

	private function mirror(): string
	{
		return "{$this->aliasdir}/{$this->table}.txt";
	}

	/** @return list<string> */
	private function mirrored(): array
	{
		return array_values(array_filter(explode("\n", (string) file_get_contents($this->mirror()))));
	}

	/** @return list<string> */
	private function calls(): array
	{
		$content = trim((string) @file_get_contents($this->logPath));
		return $content === '' ? [] : explode("\n", $content);
	}

	private function hole(string $op, string $ip, string $table = ''): int
	{
		return pfb_ip_hole_run($this->shim, $this->aliasdir, $this->dbdir, $op, $table === '' ? $this->table : $table, $ip);
	}

	public function testAPunchTakesTheAddressOutOfTheLiveTableAndTheMirrorTogether(): void
	{
		file_put_contents($this->showRulePath, "203.0.113.0/24\n");
		file_put_contents($this->mirror(), "198.51.100.1\n203.0.113.0/24\n");

		$this->assertSame(0, $this->hole('punch', '203.0.113.5'));

		$calls = $this->calls();
		$this->assertSame('show|pfB_Test_v4|', $calls[0]);
		$this->assertSame('delete|pfB_Test_v4|203.0.113.0/24', end($calls), 'the containing entry goes last, after its rest is added');
		$mirror = $this->mirrored();
		$this->assertContains('198.51.100.1', $mirror, 'every other row stays');
		$this->assertNotContains('203.0.113.0/24', $mirror);
		$this->assertCount(9, $mirror, 'the /24 is replaced by the 8 prefixes of the rest of it');
		foreach ($mirror as $row) {
			$cidr = str_contains($row, '/') ? $row : "{$row}/32";
			$this->assertFalse(ip_in_subnet('203.0.113.5', $cidr), "the mirror row {$row} still holds the address");
		}
	}

	public function testAPunchOfAnAddressTheLiveTableNoLongerHoldsStillCarvesTheMirror(): void
	{
		file_put_contents($this->mirror(), "203.0.113.5\n198.51.100.1\n");

		$this->assertSame(0, $this->hole('punch', '203.0.113.5'));

		$this->assertSame(['show|pfB_Test_v4|'], $this->calls());
		$this->assertSame(['198.51.100.1'], $this->mirrored());
	}

	public function testAPunchOfAnAddressNeitherTheLiveTableNorTheMirrorHoldsIsDone(): void
	{
		// review of #4702: a punch done once is done, so Core may send it again (it checks #1470 itself, from its own set)
		file_put_contents($this->mirror(), "198.51.100.1\n");
		$before = file_get_contents($this->mirror());

		$this->assertSame(0, $this->hole('punch', '203.0.113.5'));

		$this->assertSame(['show|pfB_Test_v4|'], $this->calls());
		$this->assertSame($before, file_get_contents($this->mirror()), 'the mirror is left as it was');
	}

	public function testAPunchWhoseMirrorCannotBeWrittenPutsTheAddressBackIntoTheLiveTable(): void
	{
		// review of #4702: the live table and the mirror change together, or neither stays changed
		file_put_contents($this->showRulePath, "203.0.113.0/24\n");
		file_put_contents($this->mirror(), "203.0.113.0/24\n");
		putenv("PFB_TEST_BREAK={$this->mirror()}");

		$this->assertSame(1, $this->hole('punch', '203.0.113.5'));

		$calls = $this->calls();
		$this->assertSame('delete|pfB_Test_v4|203.0.113.0/24', $calls[count($calls) - 2]);
		$this->assertSame('add|pfB_Test_v4|203.0.113.5', end($calls), 'the address is put back after the punch');
	}

	public function testAnIPv6PunchAndRestoreChangeTheLiveTableAndTheMirrorTogether(): void
	{
		$this->table = 'pfB_Test_v6';
		file_put_contents($this->showRulePath, "2001:db8::/126\n");
		file_put_contents($this->mirror(), "2001:db8::/126\n");

		$this->assertSame(0, $this->hole('punch', '2001:db8::1'));

		$this->assertSame('delete|pfB_Test_v6|2001:db8::/126', end($this->calls()));
		$mirror = $this->mirrored();
		$this->assertNotContains('2001:db8::/126', $mirror);
		foreach ($mirror as $row) {
			$this->assertFalse(ip_in_subnet('2001:db8::1', str_contains($row, '/') ? $row : "{$row}/128"), "the mirror row {$row} still holds the address");
		}
		$this->assertNotSame([], $mirror, 'the rest of the /126 stays');

		$this->assertSame(0, $this->hole('restore', '2001:db8::1'));

		$this->assertSame('add|pfB_Test_v6|2001:db8::1', end($this->calls()));
		$this->assertContains('2001:db8::1', $this->mirrored());
	}

	public function testAPunchThatPfRefusesFailsAndLeavesTheMirror(): void
	{
		file_put_contents($this->showRulePath, "203.0.113.5\n");
		file_put_contents($this->mirror(), "203.0.113.5\n");
		file_put_contents($this->rulesPath, "delete|203.0.113.5|1|pfctl: Table does not exist.\n");

		$this->assertSame(1, $this->hole('punch', '203.0.113.5'));

		$this->assertSame(['203.0.113.5'], $this->mirrored());
	}

	public function testARestorePutsTheAddressBackIntoTheLiveTableAndTheMirror(): void
	{
		file_put_contents($this->mirror(), "198.51.100.1\n");

		$this->assertSame(0, $this->hole('restore', '203.0.113.5'));

		$this->assertSame(['add|pfB_Test_v4|203.0.113.5'], $this->calls());
		$this->assertSame(['198.51.100.1', '203.0.113.5'], $this->mirrored());
	}

	public function testARestoreThatPfRefusesFailsAndLeavesTheMirror(): void
	{
		file_put_contents($this->mirror(), "198.51.100.1\n");
		file_put_contents($this->rulesPath, "add|203.0.113.5|1|pfctl: Table does not exist.\n");

		$this->assertSame(1, $this->hole('restore', '203.0.113.5'));

		$this->assertSame(['198.51.100.1'], $this->mirrored());
	}

	public function testABusyFeedPassLockRunsNothingAndSaysSoByItsStatus(): void
	{
		file_put_contents($this->mirror(), "203.0.113.5\n");
		$holder = fopen("{$this->dbdir}/pfb_feed_pass.lock", 'c');
		$this->rawFps[] = $holder;
		$this->assertTrue(flock($holder, LOCK_EX));

		$this->assertSame(75, $this->hole('punch', '203.0.113.5'));

		$this->assertSame([], $this->calls());
		$this->assertSame(['203.0.113.5'], $this->mirrored());
	}

	public function testArgumentsOutsideTheJobAreRefusedAndRunNothing(): void
	{
		foreach ([['flush', '203.0.113.5', ''], ['punch', 'not-an-ip', ''], ['restore', '203.0.113.5', 'x; rm -rf /'], ['punch', '203.0.113.5', '../etc_v4']] as [$op, $ip, $table]) {
			$this->assertSame(2, $this->hole($op, $ip, $table), "{$op} {$ip} {$table}");
		}
		$this->assertSame([], $this->calls());
	}

	public function testTheJobWrapperRunsTheCliVerbAndDecidesNothing(): void
	{
		$lines = file(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfb_core_iphole.sh', FILE_IGNORE_NEW_LINES);
		$this->assertSame('#!/bin/sh', $lines[0]);
		$this->assertSame('exec /usr/local/bin/php -d display_errors=stderr -f /usr/local/pkg/pfblockerng/pfblockerng.inc core_iphole "$@"', end($lines));
	}
}
