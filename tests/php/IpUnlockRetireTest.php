<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Review of #4702: the IP unlocks a release before issue #1508 kept in /tmp/ip_unlock took the address out of the live table
 * alone, and its next Update put every one back. Core does not know them, so the upgrade blocks each address again where its
 * table's alias file still holds it, and removes the file.
 */
#[CoversFunction('pfb_ip_unlock_retire')]
final class IpUnlockRetireTest extends TestCase
{
	private string $tmp;

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_ip_unlock_retire_' . getmypid() . '_' . bin2hex(random_bytes(6));
		mkdir("{$this->tmp}/alias", 0777, TRUE);
		file_put_contents("{$this->tmp}/pfctl", "#!/bin/sh\necho \"\$*\" >> {$this->tmp}/calls.log\necho '1/1 addresses added.'\n");
		chmod("{$this->tmp}/pfctl", 0755);
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->tmp);
	}

	/**
	 * The live table $table after the pfctl calls made, from $start: each add and delete replayed in order.
	 *
	 * @param  list<string> $start
	 * @return list<string>
	 */
	private function liveAfter(string $table, array $start): array
	{
		$live = $start;
		foreach (file("{$this->tmp}/calls.log", FILE_IGNORE_NEW_LINES) ?: [] as $call) {
			[, $t, , $op, $entry] = explode(' ', $call);
			if ($t !== $table) {
				continue;
			}
			$live = $op === 'add' ? [...$live, $entry] : array_values(array_diff($live, [$entry]));
		}
		sort($live);
		return array_values(array_unique($live));
	}

	public function testEachOldUnlockIsBlockedAgainWhereItsAliasFileHoldsItAndTheFileGoes(): void
	{
		// review round 2 of #4702: the old punch replaced each containing entry by the rest of it in the live table alone, so
		// the live table is put back entry for entry, as the alias file holds it. The alias file is the body the Outpost's
		// cursor records, so a feed that later drops the /24 sends `-T delete 203.0.113.0/24`, which must leave none of it
		// blocked.
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v4.txt", "203.0.113.0/24\n");
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v6.txt", "2001:db8::/64\n");
		file_put_contents("{$this->tmp}/ip_unlock", "203.0.113.5,pfB_Deny_v4\n198.51.100.9,pfB_Deny_v4\n2001:db8::7,pfB_Deny_v6\n"
			. "192.0.2.1,pfB_Gone_v4\n192.0.2.2,x; rm -rf /\n");
		$v4 = pfb_live_punch_plan('203.0.113.5', ['203.0.113.0/24'])['add'];
		$v6 = pfb_live_punch_plan('2001:db8::7', ['2001:db8::/64'])['add'];

		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/ip_unlock");

		$this->assertSame(['203.0.113.0/24'], $this->liveAfter('pfB_Deny_v4', $v4), 'the v4 table is not what its alias file holds');
		$this->assertSame(['2001:db8::/64'], $this->liveAfter('pfB_Deny_v6', $v6), 'the v6 table is not what its alias file holds');
		$this->assertSame([], array_values(array_diff($this->liveAfter('pfB_Deny_v4', $v4), ['203.0.113.0/24'])),
			'after the feed drops the /24, part of it stays blocked');
		$this->assertDoesNotMatchRegularExpression('/pfB_Gone_v4|rm -rf/', (string) file_get_contents("{$this->tmp}/calls.log"));
		$this->assertFileDoesNotExist("{$this->tmp}/ip_unlock");
	}

	public function testAnOldUnlockWhoseTableCannotBePutBackStaysForTheNextTry(): void
	{
		// Codex review of #4702: a failed put-back must not lose the record. Core never learns of these unlocks, and the alias
		// file still matches the Outpost's cursor, so no later Update replaces the table: the record is the only trace left.
		file_put_contents("{$this->tmp}/pfctl", "#!/bin/sh\necho \"\$*\" >> {$this->tmp}/calls.log\n"
			. "case \"\$*\" in *pfB_Bad_v4*) echo 'pfctl: Table does not exist.'; exit 1;; esac\necho '1/1 addresses added.'\n");
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v4.txt", "203.0.113.0/24\n");
		file_put_contents("{$this->tmp}/alias/pfB_Bad_v4.txt", "198.51.100.0/24\n");
		file_put_contents("{$this->tmp}/ip_unlock", "203.0.113.5,pfB_Deny_v4\n198.51.100.9,pfB_Bad_v4\n");

		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/ip_unlock");

		$this->assertFileExists("{$this->tmp}/ip_unlock", 'the unlock whose put-back failed was dropped');
		$this->assertSame(['198.51.100.9,pfB_Bad_v4'], file("{$this->tmp}/ip_unlock", FILE_IGNORE_NEW_LINES),
			'only the unlock whose put-back failed stays');
	}

	public function testNoFileChangesNothing(): void
	{
		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/ip_unlock");

		$this->assertFileDoesNotExist("{$this->tmp}/calls.log");
	}
}
