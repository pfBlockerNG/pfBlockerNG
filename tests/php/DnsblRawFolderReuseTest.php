<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A finished folder of lists that is on the disk is used again only when the folder and its files are plain ones of this
 * process's user. Otherwise the lists go to a new folder with a free name, and the manifest names that one. The folder that
 * is there is never changed, because the manifest in use can name it.
 *
 * Only root can give a file another owner, so the 'raw_lstat' operation reports the owner here.
 */
#[CoversFunction('pfb_unbound_python_sources')]
#[CoversFunction('pfb_unbound_py_generation_own')]
#[CoversFunction('pfb_unbound_py_gc')]
#[CoversFunction('pfb_unbound_py_teardown_raw_set')]
final class DnsblRawFolderReuseTest extends TestCase
{
	private const BYTES_PER_ENTRY = 320;
	private const HEADROOM = 64 * 1024 * 1024;

	private string $tmp;
	/** @var array<string,array{bool,mixed}> */
	private array $saved = [];

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'pfb_test_sysctl', 'pfb_test_file_notices'] as $name) {
			$this->saved[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$this->tmp = (string) realpath(sys_get_temp_dir()) . '/pfb_rawfolder_' . bin2hex(random_bytes(6));
		foreach (['dnsbl', 'db', 'outside'] as $sub) {
			mkdir("{$this->tmp}/{$sub}", 0755, TRUE);
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], [
			'log'                => "{$this->tmp}/pfblockerng.log",
			'errlog'             => "{$this->tmp}/error.log",
			'dnsbldir'           => $this->tmp,
			'dbdir'              => "{$this->tmp}/db",
			'dnsdir'             => "{$this->tmp}/dnsbl",
			'unbound_py_rawdir'  => "{$this->tmp}/pfb_py_raw",
			'unbound_py_sources' => "{$this->tmp}/pfb_py_sources.json",
			'unbound_py_top1m'   => "{$this->tmp}/pfb_py_top1m.txt",
			'unbound_py_wh'      => "{$this->tmp}/pfb_py_whitelist.txt",
			'unbound_py_hsts'    => "{$this->tmp}/pfb_py_hsts.txt",
			'unbound_py_psl'     => "{$this->tmp}/dnsbl_psl",
			'unbound_py_count'   => "{$this->tmp}/pfb_py_count",
			'dnsbl_unlock'       => "{$this->tmp}/dnsbl_unlock",
			'dnsbl_top1m'        => PfbToggle::Off,
			'dnsbl_tld_wildcard' => '',
			'dnsbl_publish_retry' => FALSE,
			'dnsblconfig'        => ['tld_wildcard_blacklist' => '', 'tld_wildcard_exclusion' => '', 'whitelist' => ''],
		]);
		unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $name => [$had, $value]) {
			if ($had) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		rmdir_recursive($this->tmp);
	}

	/** @param array<string,int> $lists header => number of names */
	private function publish(array $lists, array $ops = []): array|false
	{
		$feeds = [];
		foreach ($lists as $header => $count) {
			$rows = '';
			for ($i = 0; $i < $count; $i++) {
				$rows .= pfb_dnsbl_ndjson_emit_row(PfbDnsblRowKind::Domain, "{$header}{$i}.example.com");
			}
			file_put_contents("{$this->tmp}/dnsbl/{$header}.txt", $rows);
			$feeds[] = pfb_feed_manifest_row($header, 'Group', '1', 'feed');
		}
		$this->feeds = $feeds;
		return pfb_unbound_python_sources($feeds, $ops);
	}

	/** @var list<array<string,mixed>> the rows of the last publication */
	private array $feeds = [];

	/** What is below $path belongs to another user. */
	private static function anotherOwner(string $path): array
	{
		return ['raw_lstat' => static function (string $name) use ($path): array|false {
			$stat = @lstat($name);
			if ($stat !== FALSE && ($name === $path || str_starts_with($name, "{$path}/"))) {
				$stat['uid'] = posix_geteuid() + 1;
			}
			return $stat;
		}];
	}

	private function manifest(): string
	{
		return (string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']);
	}

	private function folder(array|false $manifest): string
	{
		$this->assertIsArray($manifest, (string) @file_get_contents($GLOBALS['pfb']['errlog']));
		$raw = $manifest['feeds'][0]['raw'];
		$this->assertMatchesRegularExpression('/^pfb_py_raw\.[0-9a-f]{32}\/[a-z]+\.raw$/D', $raw, 'every reader and the cleanup know this form of the name');
		return "{$this->tmp}/" . dirname($raw);
	}

	/** @return list<string> */
	private function rawFolders(): array
	{
		return glob("{$this->tmp}/pfb_py_raw*") ?: [];
	}

	/** Make the folder one that is not used again. @return array operations for the publication */
	private function spoil(string $folder, string $kind): array
	{
		switch ($kind) {
			case 'folder link':
				rename($folder, "{$this->tmp}/outside/lists");
				symlink("{$this->tmp}/outside/lists", $folder);
				return [];
			case 'file link':
				rename("{$folder}/list.raw", "{$this->tmp}/outside/list.raw");
				symlink("{$this->tmp}/outside/list.raw", "{$folder}/list.raw");
				return [];
			case 'folder owner':
				$ops = self::anotherOwner($folder);
				return ['raw_lstat' => static fn (string $name): array|false => $name === $folder ? $ops['raw_lstat']($name) : @lstat($name)];
			default:
				return self::anotherOwner("{$folder}/list.raw");
		}
	}

	public static function spoiled(): array
	{
		return ['a link to a folder' => ['folder link'], 'a file that is a link' => ['file link'],
			'a folder of another user' => ['folder owner'], 'a file of another user' => ['file owner']];
	}

	#[DataProvider('spoiled')]
	public function testListsGoToANewFolderWhenTheOneThereIsNotAPlainOneOfThisUser(string $kind): void
	{
		$old = $this->folder($this->publish(['list' => 3]));
		$content = file_get_contents("{$old}/list.raw");
		$this->assertCount(1, $this->rawFolders(), 'before-state');
		$ops = $this->spoil($old, $kind);

		$new = $this->folder($this->publish(['list' => 3], $ops));

		$this->assertNotSame($old, $new);
		$this->assertSame($content, file_get_contents("{$new}/list.raw"));
		$this->assertTrue(is_dir($new) && !is_link($new) && !is_link("{$new}/list.raw"));
		$this->assertSame($content, file_get_contents("{$old}/list.raw"), 'the folder that is there is not changed');
		$both = [$old, $new];
		sort($both);
		$this->assertSame($both, $this->rawFolders(), 'nothing else is left');
		$this->assertStringContainsString('"' . basename($new) . '/list.raw"', $this->manifest());
	}

	public function testAPlainFolderOfThisUserIsUsedAgain(): void
	{
		$old = $this->folder($this->publish(['list' => 3]));
		$inode = fileinode("{$old}/list.raw");
		$manifest = $this->manifest();

		$new = $this->folder($this->publish(['list' => 3]));

		$this->assertSame($old, $new);
		$this->assertSame($inode, fileinode("{$new}/list.raw"));
		$this->assertSame($manifest, $this->manifest());
	}

	/** The manifest in use names a folder that is there at every moment, also when the publication fails after that. */
	#[DataProvider('spoiled')]
	public function testTheFolderInUseStaysWhenThePublicationFails(string $kind): void
	{
		$old = $this->folder($this->publish(['list' => 3]));
		$content = file_get_contents("{$old}/list.raw");
		$manifest = $this->manifest();
		$ops = $this->spoil($old, $kind);
		$seen = NULL;
		$ops['manifest_atomic'] = ['rename' => function (string $from, string $to) use ($old, &$seen): bool {
			$seen = @file_get_contents("{$old}/list.raw");
			return FALSE;
		}];

		$this->assertFalse($this->publish(['list' => 3], $ops));

		$this->assertSame($content, $seen, 'readable until the manifest changes');
		$this->assertSame($manifest, $this->manifest());
		$this->assertSame($content, file_get_contents("{$old}/list.raw"));
		$this->assertSame([$old], $this->rawFolders(), 'the new folder is gone again');
	}

	/** An Update without a change publishes nothing and has nothing to load, before and after the cleanup. */
	#[DataProvider('spoiled')]
	public function testNothingIsPublishedOrLoadedAgainAfterThat(string $kind): void
	{
		$old = $this->folder($this->publish(['list' => 3]));
		$new = $this->folder($this->publish(['list' => 3], $this->spoil($old, $kind)));
		$fingerprint = pfb_dnsbl_reload_fingerprint($GLOBALS['pfb']);
		$manifest = $this->manifest();
		$this->assertFalse(pfb_dnsbl_manifest_outdated($this->feeds), 'the manifest is up to date');

		$this->assertTrue(pfb_unbound_py_gc(TRUE));

		$this->assertSame([$new], $this->rawFolders(), 'the cleanup removes the folder that is not used');
		$this->assertFalse(pfb_dnsbl_manifest_outdated($this->feeds));
		$this->assertSame($fingerprint, pfb_dnsbl_reload_fingerprint($GLOBALS['pfb']));
		$this->assertSame($manifest, $this->manifest());
		$this->assertTrue(pfb_unbound_py_gc(TRUE));
		$this->assertSame([$new], $this->rawFolders());
		$this->assertSame('', (string) @file_get_contents($GLOBALS['pfb']['errlog']), 'no error is logged');
	}

	/** The usual name comes back with a later publication, and stays. */
	public function testALaterPublicationUsesTheUsualNameAgain(): void
	{
		$usual = $this->folder($this->publish(['list' => 3]));
		$new = $this->folder($this->publish(['list' => 3], $this->spoil($usual, 'folder link')));
		$this->assertNotSame($usual, $new, 'before-state');
		$this->assertTrue(pfb_unbound_py_gc(TRUE));

		$this->assertSame($usual, $this->folder($this->publish(['list' => 3])));
		$this->assertTrue(pfb_unbound_py_gc(TRUE));
		$manifest = $this->manifest();
		$this->assertSame($usual, $this->folder($this->publish(['list' => 3])));

		$this->assertSame($manifest, $this->manifest());
		$this->assertSame([$usual], $this->rawFolders());
	}

	public function testTurningDnsblOffRemovesBothFolders(): void
	{
		$old = $this->folder($this->publish(['list' => 3]));
		$this->folder($this->publish(['list' => 3], $this->spoil($old, 'folder link')));
		$this->assertCount(2, $this->rawFolders(), 'before-state');

		$this->assertTrue(pfb_unbound_py_teardown_raw_set());

		$this->assertSame([], $this->rawFolders());
		$this->assertFileExists("{$this->tmp}/outside/lists/list.raw", 'what a link points to stays');
	}

	/** A feed that waits for RAM is published by every Update: its last list is copied once, and then nothing changes any more. */
	public function testTheLastListOfAWaitingFeedIsCopiedFromAFolderOfAnotherUser(): void
	{
		$old = $this->folder($this->publish(['big' => 10, 'small' => 5]));
		$inode = fileinode("{$old}/big.raw");
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (self::HEADROOM + 100 * self::BYTES_PER_ENTRY);
		$lists = ['big' => 1000, 'small' => 6];

		$new = $this->folder($this->publish($lists, self::anotherOwner($old)));

		$this->assertCount(10, file("{$new}/big.raw"), 'the feed waits');
		$this->assertNotSame($inode, fileinode("{$new}/big.raw"), 'a file of its own');
		$this->assertTrue(pfb_unbound_py_gc(TRUE));
		$manifest = $this->manifest();
		$inode = fileinode("{$new}/big.raw");
		for ($i = 0; $i < 2; $i++) {
			$this->assertSame($new, $this->folder($this->publish($lists)));
		}
		$this->assertSame($manifest, $this->manifest());
		$this->assertSame($inode, fileinode("{$new}/big.raw"));
	}

	/** Without that, the last list is the same file under a second name, which takes no room, and such a folder is used again. */
	public function testTheLastListOfAWaitingFeedIsASecondNameOfThisUsersFile(): void
	{
		$old = $this->folder($this->publish(['big' => 10, 'small' => 5]));
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (self::HEADROOM + 100 * self::BYTES_PER_ENTRY);
		$lists = ['big' => 1000, 'small' => 6];

		$new = $this->folder($this->publish($lists));

		$this->assertSame(fileinode("{$old}/big.raw"), fileinode("{$new}/big.raw"));
		$this->assertSame($new, $this->folder($this->publish($lists)));
	}
}
