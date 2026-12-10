<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4450: an upgrade from 4.0 keeps the driver files 4.0 left in Core's database folder. The install copies each one
 * into the driver's folder: only a regular file of the expected owner with one link, never through a link, never over a
 * newer copy, and never writing in Core's folder, which after the privilege drop (#4229) another user controls.
 */
#[CoversFunction('pfb_outpost_adopt')]
final class OutpostAdoptTest extends TestCase
{
	/** The driver files a 4.0 install keeps in /var/db/pfblockerng (v4.0.0.b8). */
	private const FROM_4_0 = [
		'pfb_due_ledger.json', 'pfb_sync_status.json', 'pfb_sync_findings.json', 'pfb_sync_send.json', 'pfb_sync_receive.json',
		'pfb_sync_copied.json', '.pfb_cron_disable', '.pfb_software_panel', 'software_update.json',
	];

	/** issue #4450 (owner, issuecomment-7585929159): the settings snapshots are root's at the top of that folder, and stay there. */
	private const SNAPSHOTS = ['settings-3.3.xml', 'settings-4.0.xml', 'settings-4.1.xml'];

	private string $base = '';

	private string $core = '';

	private string $driver = '';

	private int $me = 0;

	protected function setUp(): void
	{
		$this->base = sys_get_temp_dir() . '/pfbadopt' . bin2hex(random_bytes(4));
		$this->core = "{$this->base}/core";
		$this->driver = "{$this->base}/driver";
		$this->assertTrue(mkdir($this->core, 0755, TRUE) && mkdir($this->driver, 0755, TRUE));
		$this->me = posix_geteuid();
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->base);
	}

	/** @return array<string, string> name => content of every entry in $dir */
	private static function contents(string $dir): array
	{
		$out = [];
		foreach (array_diff(scandir($dir), ['.', '..']) as $name) {
			$out[$name] = is_link("{$dir}/{$name}") ? 'link -> ' . readlink("{$dir}/{$name}") : (string) file_get_contents("{$dir}/{$name}");
		}
		ksort($out);
		return $out;
	}

	public function testEveryDriverFileA40InstallLeftIsCopiedAndCoresFolderIsLeftAsItWas(): void
	{
		foreach ([...self::FROM_4_0, ...self::SNAPSHOTS] as $name) {
			file_put_contents("{$this->core}/{$name}", "4.0 {$name}");
		}
		file_put_contents("{$this->core}/masterfile", 'Core data');
		$before = self::contents($this->core);

		$adopted = pfb_outpost_adopt($this->core, $this->driver, $this->me);

		$expected = [];
		foreach (self::FROM_4_0 as $name) {
			$expected[$name] = "4.0 {$name}";
		}
		ksort($expected);
		$this->assertSame($expected, self::contents($this->driver), "the driver's folder does not hold exactly the 4.0 driver files");
		$this->assertSame(array_keys($expected), $adopted);
		$this->assertSame($before, self::contents($this->core), "Core's folder changed");
	}

	public function testACopyIsPrivateToRootAndKeepsTheSourcesTime(): void
	{
		file_put_contents("{$this->core}/pfb_due_ledger.json", '{}');
		chmod("{$this->core}/pfb_due_ledger.json", 0644);
		touch("{$this->core}/pfb_due_ledger.json", 1700000000);

		pfb_outpost_adopt($this->core, $this->driver, $this->me);

		clearstatcache();
		$this->assertSame(0600, fileperms("{$this->driver}/pfb_due_ledger.json") & 0777);
		$this->assertSame(1700000000, filemtime("{$this->driver}/pfb_due_ledger.json"));
	}

	public function testALinkAtADriverFilesNameIsNeverFollowed(): void
	{
		file_put_contents("{$this->base}/secret", 'root only');
		symlink("{$this->base}/secret", "{$this->core}/pfb_due_ledger.json");
		file_put_contents("{$this->base}/other", 'root only');
		link("{$this->base}/other", "{$this->core}/pfb_sync_status.json");

		$this->assertSame([], pfb_outpost_adopt($this->core, $this->driver, $this->me));

		$this->assertSame([], self::contents($this->driver), 'a link was followed into the driver\'s folder');
		$this->assertSame('root only', file_get_contents("{$this->base}/secret"));
	}

	public function testAFileOfAnotherOwnerIsRefused(): void
	{
		file_put_contents("{$this->core}/pfb_due_ledger.json", 'planted');

		$this->assertSame([], pfb_outpost_adopt($this->core, $this->driver, $this->me + 1));

		$this->assertSame([], self::contents($this->driver));
	}

	public function testANewerCopyInTheDriversFolderIsKeptAndAnOlderOneReplaced(): void
	{
		file_put_contents("{$this->core}/pfb_due_ledger.json", 'old 4.0 ledger');
		touch("{$this->core}/pfb_due_ledger.json", 1700000000);
		file_put_contents("{$this->driver}/pfb_due_ledger.json", 'live ledger');
		touch("{$this->driver}/pfb_due_ledger.json", 1700000500);
		file_put_contents("{$this->core}/pfb_sync_status.json", 'a 4.0 run after a downgrade');
		touch("{$this->core}/pfb_sync_status.json", 1700000900);
		file_put_contents("{$this->driver}/pfb_sync_status.json", 'before the downgrade');
		touch("{$this->driver}/pfb_sync_status.json", 1700000100);

		$this->assertSame(['pfb_sync_status.json'], pfb_outpost_adopt($this->core, $this->driver, $this->me));

		$this->assertSame(['pfb_due_ledger.json' => 'live ledger', 'pfb_sync_status.json' => 'a 4.0 run after a downgrade'],
			self::contents($this->driver));
	}

	public function testNothingToAdoptChangesNothing(): void
	{
		$this->assertSame([], pfb_outpost_adopt($this->core, $this->driver, $this->me));
		$this->assertSame([], self::contents($this->driver));
	}
}
