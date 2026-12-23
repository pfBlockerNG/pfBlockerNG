<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * pfSense's rmdir_recursive() passes every path it walks through glob(). A Blacklist archive
 * member named '.*' plus '/domains' matches the extraction filter but neither flattening rule, so
 * tar makes a folder named '.*' in the stage; walking it with rmdir_recursive() globs '<stage>/.*', which also
 * returns '<stage>/..', the folder that holds the deny feeds and masterfile. Such a member is
 * refused before extraction, and a stage is removed without glob() whatever it holds.
 *
 * The removal cases run in a child PHP process that defines pfSense's own rmdir_recursive()
 * (pfsense-utils.inc, master 9363ac5b) before the test bootstrap, whose double does not glob.
 */
#[CoversFunction('pfb_blacklist_unsafe_member')]
#[CoversFunction('pfb_stage_publish_dir')]
#[CoversFunction('pfb_blacklist_tar_finalize_staged')]
final class BlacklistStageDotMemberTest extends TestCase
{
	private const ROOT = __DIR__ . '/../..';

	private const PFSENSE_RMDIR_RECURSIVE = <<<'PHP'
function rmdir_recursive($path, $follow_links=false) {
	$to_do = glob($path);
	if (!is_array($to_do)) {
		$to_do = array($to_do);
	}
	foreach ($to_do as $workingdir) { // Handle wildcards by foreaching.
		if (file_exists($workingdir)) {
			if (is_dir($workingdir)) {
				$dir = opendir($workingdir);
				while ($entry = readdir($dir)) {
					if (is_file("{$workingdir}/{$entry}") || ((!$follow_links) && is_link("{$workingdir}/{$entry}"))) {
						unlink("{$workingdir}/{$entry}");
					} elseif (is_dir("{$workingdir}/{$entry}") && $entry != '.' && $entry != '..') {
						rmdir_recursive("{$workingdir}/{$entry}");
					}
				}
				closedir($dir);
				rmdir($workingdir);
			} elseif (is_file($workingdir)) {
				unlink($workingdir);
			}
		}
	}
	return;
}
PHP;

	private string $root;

	protected function setUp(): void
	{
		$this->root = sys_get_temp_dir() . '/pfb_bl_dot_' . getmypid() . '_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->root, 0700, TRUE));
	}

	protected function tearDown(): void
	{
		$this->removeTree($this->root);
	}

	private function removeTree(string $path): void
	{
		if (!file_exists($path) && !is_link($path)) {
			return;
		}
		if (is_dir($path) && !is_link($path)) {
			foreach (array_diff(scandir($path) ?: [], ['.', '..']) as $entry) {
				$this->removeTree($path . '/' . $entry);
			}
			rmdir($path);
			return;
		}
		unlink($path);
	}

	private function bsdtar(): string
	{
		$bin = trim((string) shell_exec('command -v bsdtar'));
		$this->assertNotSame('', $bin, 'bsdtar (libarchive-tools) runs the shipped extraction flags');
		return $bin;
	}

	/** Build a tar archive holding $members (path => content) with the members in that order. */
	private function archive(array $members): string
	{
		$src = $this->root . '/src_' . bin2hex(random_bytes(4));
		foreach ($members as $name => $content) {
			$this->assertTrue(is_dir(dirname($src . '/' . $name)) || mkdir(dirname($src . '/' . $name), 0700, TRUE));
			file_put_contents($src . '/' . $name, $content);
		}
		$archive = $this->root . '/ut1.tar';
		$list = implode(' ', array_map('escapeshellarg', array_keys($members)));
		exec(escapeshellarg($this->bsdtar()) . ' -C ' . escapeshellarg($src) . ' -cf ' . escapeshellarg($archive) . " {$list} 2>&1", $out, $rc);
		$this->assertSame(0, $rc, implode("\n", $out));
		$this->removeTree($src);
		return $archive;
	}

	/**
	 * Publish $archive into <db>/ut1 the way the Blacklist tar arm does, in a child process that
	 * uses pfSense's rmdir_recursive(). <db> also holds a deny feed and a masterfile.
	 *
	 * @return array{published: bool, left: list<string>}
	 */
	private function publish(string $archive): array
	{
		$db = $this->root . '/db';
		mkdir($db . '/deny', 0700, TRUE);
		file_put_contents($db . '/deny/pfB_feed.txt', "1.2.3.4\n");
		file_put_contents($db . '/masterfile', "pfB_feed 1.2.3.4\n");
		mkdir($db . '/ut1', 0700);
		file_put_contents($db . '/ut1/ut1_live', "live.example\n");

		$bootstrap = var_export(realpath(self::ROOT . '/tests/php/bootstrap.php'), TRUE);
		$args = var_export([$db, $archive, $this->bsdtar()], TRUE);
		$rmdir = self::PFSENSE_RMDIR_RECURSIVE;
		$script = <<<PHP
<?php
{$rmdir}
require {$bootstrap};
[\$db, \$archive, \$tar] = {$args};
\$filename = 'ut1';
// The Blacklist arm's extraction filter and flattening rules.
\$cmd = "--include='*domains' -s',.*/\\\\(.*\\\\)/\\\\(.*\\\\)/domains,{\$filename}_\\\\1_\\\\2,' -s',.*/\\\\(.*\\\\)/domains,{\$filename}_\\\\1,'";
\$published = pfb_stage_publish_dir("{\$db}/{\$filename}", static function (string \$staged) use (\$archive, \$filename, \$cmd, \$tar): int {
	exec(escapeshellarg(\$tar) . ' -xf ' . escapeshellarg(\$archive) . ' ' . PFB_TAR_EXTRACT_FLAGS . " {\$cmd} -C " . escapeshellarg("{\$staged}/") . ' >/dev/null 2>&1', \$output, \$retval);
	return pfb_blacklist_tar_finalize_staged(\$staged, \$filename, \$retval);
});
\$left = [];
\$walk = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(\$db, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::SELF_FIRST);
foreach (\$walk as \$entry) {
	\$left[] = \$walk->getSubPathName();
}
sort(\$left);
echo json_encode(['published' => \$published, 'left' => \$left]);
PHP;
		$file = $this->root . '/run.php';
		file_put_contents($file, $script);
		exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($file) . ' 2>&1', $out, $rc);
		$result = json_decode((string) end($out), TRUE);
		$this->assertIsArray($result, 'child output: ' . implode("\n", $out));
		return $result;
	}

	public function testARefusedStageHoldingADotStarFolderIsRemovedWithoutTouchingItsNeighbours(): void
	{
		$result = $this->publish($this->archive(['.*/domains' => "listed.example\n"]));

		$this->assertFalse($result['published'], 'an archive with no category publishes nothing');
		$this->assertSame(
			['deny', 'deny/pfB_feed.txt', 'masterfile', 'ut1', 'ut1/ut1_live'],
			$result['left'],
			'the deny feed, the masterfile and the live categories stay; the stage is gone'
		);
	}

	public function testAPublishedStageHoldingADotStarFolderLeavesItsNeighboursAlone(): void
	{
		$result = $this->publish($this->archive([
			'blacklists/adult/domains' => "adult.example\n",
			'.*/domains' => "listed.example\n",
		]));

		foreach (['deny', 'deny/pfB_feed.txt', 'masterfile'] as $kept) {
			$this->assertContains($kept, $result['left'], "{$kept} outside the stage is untouched");
		}
		$this->assertSame([], preg_grep('/^\.pfbstage/', $result['left']), 'no stage or backup is left behind');
	}

	public function testAMemberNamedLikeAGlobOrADotEntryIsRefusedBeforeExtraction(): void
	{
		$archive = $this->archive(['blacklists/adult/domains' => "a\n", '.*/domains' => "b\n"]);
		$this->assertSame('.*/domains', pfb_archive_member_scan($archive, 'application/x-tar', 'pfb_blacklist_unsafe_member')['unsafe']);

		foreach (['.*/domains', 'a?/domains', 'blacklists/[ab]/domains', 'x*/domains', '.hidden/domains', 'blacklists/.adult/domains', 'blacklists/adult/.domains'] as $member) {
			$this->assertSame($member, pfb_blacklist_unsafe_member(['blacklists/adult/domains', $member]), $member);
		}
	}

	public function testABackslashInAMemberNameIsRefused(): void
	{
		// bsdtar strips the backslash when it extracts, so a listed 'x/\.y' would come out as 'x/.y'.
		// The name is checked as listed: bsdtar also strips it when it builds an archive, so this test
		// cannot make such an archive and passes the listed name directly.
		$this->assertSame('x/\\.y/domains', pfb_blacklist_unsafe_member(['blacklists/adult/domains', 'x/\\.y/domains']));
		$this->assertSame('\\.hidden/domains', pfb_blacklist_unsafe_member(['\\.hidden/domains']));
	}

	public function testOrdinaryUt1MemberNamesPass(): void
	{
		$this->assertNull(pfb_blacklist_unsafe_member([
			'blacklists/README', 'blacklists/global_usage', 'blacklists/adult/', 'blacklists/adult/domains',
			'blacklists/adult/urls', 'blacklists/social_networks/domains', 'blacklists/ads.v2/domains',
		]));
	}

	public function testTheGenericChecksStillApply(): void
	{
		$this->assertSame('unlistable-archive', pfb_blacklist_unsafe_member(NULL));
		$this->assertSame('../domains', pfb_blacklist_unsafe_member(['../domains']));
	}

	public function testBothBlacklistTarArmsUseTheBlacklistMemberCheck(): void
	{
		$source = (string) file_get_contents(self::ROOT . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');

		$this->assertSame(2, substr_count($source, "pfb_archive_member_scan(\$file_dwn, \$file_type, 'pfb_blacklist_unsafe_member')"));
		$this->assertSame(0, substr_count($source, "pfb_archive_member_scan(\$file_dwn, \$file_type, 'pfb_archive_unsafe_member')"));
	}
}
