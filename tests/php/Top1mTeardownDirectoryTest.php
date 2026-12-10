<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

#[CoversFunction('pfb_unbound_py_teardown_raw_set')]
final class Top1mTeardownDirectoryTest extends TestCase
{
	private string $tmp;
	private array $originalPfb = [];
	private bool $hadPfb = FALSE;

	protected function setUp(): void
	{
		$this->hadPfb = array_key_exists('pfb', $GLOBALS);
		$this->originalPfb = $GLOBALS['pfb'] ?? [];
		$this->tmp = sys_get_temp_dir() . '/pfb_top1m_teardown_' . uniqid('', TRUE);
		$this->assertTrue(mkdir("{$this->tmp}/db", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/unbound", 0777, TRUE));
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], [
			'log'                => "{$this->tmp}/pfblockerng.log",
			'errlog'             => "{$this->tmp}/error.log",
			'unbound_py_sources' => "{$this->tmp}/pfb_py_sources.json",
			'unbound_py_rawdir'  => "{$this->tmp}/pfb_py_raw",
			'unbound_py_top1m'   => "{$this->tmp}/unbound/pfb_py_top1m.txt",
			'dbdir'              => "{$this->tmp}/db", 'outpostdir' => "{$this->tmp}/db",
		]);
	}

	protected function tearDown(): void
	{
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->originalPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
		rmdir_recursive($this->tmp);
	}

	/**
	 * The teardown removes the Resolver's TOP1M files. issue #4450: it leaves Core's folder alone, where the TOP1M download's
	 * validators and staging files are Core's (Core drops them itself when the provider changes).
	 */
	public function testTeardownRemovesTheResolversTop1mFilesAndLeavesCoresFolderAlone(): void
	{
		$base = "{$GLOBALS['pfb']['dbdir']}/top-1m.csv.zip";
		$fixed = $GLOBALS['pfb']['unbound_py_top1m'];
		$exactArtifacts = [$fixed, dirname($fixed) . '/.pfbtop1m_prev_file'];
		foreach ($exactArtifacts as $artifact) {
			$this->assertNotFalse(file_put_contents($artifact, 'owned'), "seed {$artifact}");
		}
		$fixedStage = dirname($fixed) . '/.pfbtop1m_stage_nonempty';
		$this->assertTrue(mkdir($fixedStage, 0777, TRUE));
		$this->assertNotFalse(file_put_contents("{$fixedStage}/candidate", 'owned'));
		$linkTarget = "{$this->tmp}/link-target";
		$this->assertTrue(mkdir($linkTarget));
		$this->assertNotFalse(file_put_contents("{$linkTarget}/keep", 'keep'));
		$link = dirname($fixed) . '/.pfbtop1m_link';
		$this->assertTrue(symlink($linkTarget, $link));

		$cores = [
			"{$base}.orig", "{$base}.xxhash128", "{$base}.md5", "{$base}.source", "{$base}.orig.etag", "{$base}.orig.lastmod",
			"{$GLOBALS['pfb']['dbdir']}/.pfbtop1m_active_file",
			"{$GLOBALS['pfb']['dbdir']}/top-1m.csv",
			"{$GLOBALS['pfb']['dbdir']}/pfbalexawhitelist.txt",
			"{$this->tmp}/.pfbtop1m_outside",
			dirname($fixed) . '/pfbtop1m_decoy',
		];
		foreach ($cores as $path) {
			$this->assertNotFalse(file_put_contents($path, 'keep'), "seed {$path}");
		}
		$dbStage = "{$GLOBALS['pfb']['dbdir']}/.pfbtop1m_base_nonempty";
		$this->assertTrue(mkdir("{$dbStage}/nested", 0777, TRUE));
		$this->assertNotFalse(file_put_contents("{$dbStage}/nested/raw", 'keep'));

		$this->assertTrue(pfb_unbound_py_teardown_raw_set(), "teardown must remove every one of the Resolver's TOP1M files");

		foreach ($exactArtifacts as $artifact) {
			$this->assertFalse(file_exists($artifact) || is_link($artifact), "removed {$artifact}");
		}
		$this->assertDirectoryDoesNotExist($fixedStage);
		$this->assertFalse(file_exists($link) || is_link($link), 'symlink removed without following it');
		$this->assertSame('keep', file_get_contents("{$linkTarget}/keep"), 'symlink target preserved');
		foreach ($cores as $path) {
			$this->assertSame('keep', file_get_contents($path), "{$path} is left alone");
		}
		$this->assertSame('keep', file_get_contents("{$dbStage}/nested/raw"), "Core's staging folder is left alone");
		$this->assertTrue(pfb_unbound_py_teardown_raw_set(), 'second teardown is idempotent');
	}
}
