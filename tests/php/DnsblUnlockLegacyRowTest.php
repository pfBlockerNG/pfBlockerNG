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
	 * A store row ads.example. followed by U+FE00 is read as ads.example., the checked name, so the Unlocked panel
	 * lists it, user_unlock allows it, and Re-Lock of that name removes it. Reading does not rewrite the store: the
	 * row takes effect without being entered again.
	 */
	public function testRowWithAnInvisibleCharacterAfterItsRootDotUnlocksAndLocksAgain(): void
	{
		$stored = "ads.example.\u{FE00},DNSBL\ntrack.example.net,DNSBL\n";
		file_put_contents($this->store, $stored);

		$listed = pfb_unlock('read', 'dnsbl', '', '', '');
		$this->assertSame(['ads.example.' => 'DNSBL', 'track.example.net' => 'DNSBL'], $listed,
			'the panel lists the checked name, which Re-Lock posts');
		$this->assertSame(['ads.example.', 'track.example.net'], pfb_dnsbl_unlock_lines(),
			'user_unlock gets the checked name, so ads.example. is allowed');
		$this->assertSame($stored, file_get_contents($this->store),
			'the stored row takes effect without being entered again');

		pfb_unlock('lock', 'dnsbl', $listed, 'ads.example.', '');

		$this->assertSame(['track.example.net' => 'DNSBL'], pfb_unlock('read', 'dnsbl', '', '', ''));
		$this->assertSame(['track.example.net'], pfb_dnsbl_unlock_lines());
		$this->assertStringNotContainsString("\u{FE00}", (string) file_get_contents($this->store));
	}

	/**
	 * Unlock of the marked name writes the checked name. The whitelist delete and the unlock drop then remove that
	 * name, the same name those paths post.
	 */
	public function testUnlockOfAMarkedNameWritesTheCheckedNameAndTheDropRemovesIt(): void
	{
		pfb_unlock('unlock', 'dnsbl', [], "ads.example.\u{FE00}", 'DNSBL');

		$this->assertSame("ads.example.,DNSBL\n", file_get_contents($this->store));
		$listed = pfb_unlock('read', 'dnsbl', '', '', '');
		$this->assertSame(['ads.example.' => 'DNSBL'], $listed);
		$this->assertSame(['ads.example.'], pfb_dnsbl_unlock_lines());

		$left = pfb_alerts_unlock_drop('dnsbl', $listed, ['ads.example.']);
		$this->assertSame([], $left);
		$this->assertSame([], pfb_unlock('read', 'dnsbl', '', '', ''));
		clearstatcache();
		$this->assertFileDoesNotExist($this->store);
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
