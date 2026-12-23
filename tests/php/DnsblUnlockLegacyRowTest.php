<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The Unlock action no longer writes a leading '.' or '-' name to the DNSBL unlock store, but a store kept from before
 * may hold one. Such a row is read like any other domain row, so it stays listed in the Unlocked panel (where its padlock
 * locks it again) and keeps the store file, whose presence makes the next Cron run rebuild user_unlock. It never reaches
 * the build manifest's user_unlock: there '.com' would allow every name under com.
 */
#[CoversFunction('pfb_unlock')]
#[CoversFunction('pfb_dnsbl_unlock_lines')]
final class DnsblUnlockLegacyRowTest extends TestCase
{
	private string $tmp;

	private string $store;

	/** @var array<string, mixed> */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_dnsbl_unlock_legacy_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		$this->store = "{$this->tmp}/dnsbl_unlock";
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$GLOBALS['pfb']['dnsbl_unlock'] = $this->store;
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/pfblockerng.errlog";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->tmp);
	}

	public function testStoreHoldingOnlyALeadingDotRowIsListedAndKept(): void
	{
		file_put_contents($this->store, ".com,python\n");

		$this->assertSame(['.com' => 'python'], pfb_unlock('read', 'dnsbl', '', '', ''));

		clearstatcache();
		$this->assertFileExists($this->store, 'the store file is what makes the next Cron run rebuild user_unlock');
		$this->assertSame(".com,python\n", file_get_contents($this->store));
	}

	public function testManifestUnlockLinesOmitLeadingDotAndHyphenRows(): void
	{
		file_put_contents($this->store, "ads.example,python\n.com,python\n-x.example,DNSBL\n");

		$this->assertSame(['ads.example'], pfb_dnsbl_unlock_lines());
		$this->assertSame("ads.example,python\n.com,python\n-x.example,DNSBL\n", file_get_contents($this->store),
			'the rows stay in the store for the Unlocked panel');
		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('pfb_dnsbl_unlock_lines', $log);
		$this->assertStringContainsString('[ .com ]', $log);
		$this->assertStringContainsString('[ -x.example ]', $log);
	}

	public function testOrdinaryRowStillReachesTheManifest(): void
	{
		file_put_contents($this->store, "ads.example,python\ntrack.example.net,DNSBL\n");

		$this->assertSame(['ads.example', 'track.example.net'], pfb_dnsbl_unlock_lines());
	}

	/**
	 * The Unlocked panel keys a row as stored and Re-Lock posts the checked name, so a row whose checked name differs
	 * from its stored text (an invisible character after the root dot) could never be locked again: it is dropped.
	 */
	public function testRowWithAnInvisibleCharacterAfterItsRootDotIsNeitherListedNorUnlocked(): void
	{
		file_put_contents($this->store, "ads.example.\u{FE00},DNSBL\ntrack.example.net,DNSBL\n");

		$this->assertSame(['track.example.net' => 'DNSBL'], pfb_unlock('read', 'dnsbl', '', '', ''));
		$this->assertSame(['track.example.net'], pfb_dnsbl_unlock_lines());
	}

	/**
	 * A row with no name could never be locked again from the panel: it is dropped, and a store holding only such a row
	 * is removed.
	 */
	public function testRowWithNoNameIsNeitherListedNorKept(): void
	{
		file_put_contents($this->store, ",DNSBL\n   ,DNSBL\n\u{FE00},DNSBL\ntrack.example.net,DNSBL\n");
		$this->assertSame(['track.example.net' => 'DNSBL'], pfb_unlock('read', 'dnsbl', '', '', ''));
		$this->assertSame(['track.example.net'], pfb_dnsbl_unlock_lines());

		file_put_contents($this->store, ",DNSBL\n");
		$this->assertSame([], pfb_unlock('read', 'dnsbl', '', '', ''));
		clearstatcache();
		$this->assertFileDoesNotExist($this->store);
	}

	public function testLeadingDotRowLocksAgainFromThePanel(): void
	{
		file_put_contents($this->store, "ads.example,python\n.com,python\n");
		$listed = pfb_unlock('read', 'dnsbl', '', '', '');
		$this->assertSame(['ads.example' => 'python', '.com' => 'python'], $listed);

		pfb_unlock('lock', 'dnsbl', $listed, '.com', '');

		$this->assertSame(['ads.example' => 'python'], pfb_unlock('read', 'dnsbl', '', '', ''));
		$this->assertSame(['ads.example'], pfb_dnsbl_unlock_lines());
	}
}
