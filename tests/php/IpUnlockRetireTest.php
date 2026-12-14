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

	public function testEachOldUnlockIsBlockedAgainWhereItsAliasFileHoldsItAndTheFileGoes(): void
	{
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v4.txt", "203.0.113.0/24\n");
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v6.txt", "2001:db8::/64\n");
		file_put_contents("{$this->tmp}/ip_unlock", "203.0.113.5,pfB_Deny_v4\n198.51.100.9,pfB_Deny_v4\n2001:db8::7,pfB_Deny_v6\n"
			. "192.0.2.1,pfB_Gone_v4\n192.0.2.2,x; rm -rf /\n");

		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/ip_unlock");

		$this->assertSame(['-t pfB_Deny_v4 -T add 203.0.113.5', '-t pfB_Deny_v6 -T add 2001:db8::7'],
			file("{$this->tmp}/calls.log", FILE_IGNORE_NEW_LINES));
		$this->assertFileDoesNotExist("{$this->tmp}/ip_unlock");
	}

	public function testNoFileChangesNothing(): void
	{
		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/ip_unlock");

		$this->assertFileDoesNotExist("{$this->tmp}/calls.log");
	}
}
