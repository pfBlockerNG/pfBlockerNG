<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/HttpFixtureReadiness.php';

/**
 * pfSense's rmdir_recursive() passes every path it walks through glob(). A GeoIP or TOP1M archive
 * member under a folder named '.*' makes that folder in a stage; removing the stage with
 * rmdir_recursive() globs '<stage>/.*', which also returns '<stage>/..', and empties the folder
 * the stage sits in (the GeoIP share, or the database folder next to the TOP1M list). Those stages
 * are removed without glob() instead.
 *
 * Each case runs in a child PHP process that defines pfSense's own rmdir_recursive()
 * (pfsense-utils.inc, master 9363ac5b) before the test bootstrap, whose double does not glob.
 */
#[CoversFunction('pfb_stage_publish_dir_merge')]
#[CoversFunction('pfb_download')]
#[CoversFunction('pfb_unbound_py_teardown_raw_set')]
final class StageRemovalGlobTest extends TestCase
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

	/** @var resource|null */
	private $server = NULL;

	protected function setUp(): void
	{
		$this->root = sys_get_temp_dir() . '/pfb_stage_glob_' . getmypid() . '_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->root, 0700, TRUE));
	}

	protected function tearDown(): void
	{
		if (is_resource($this->server)) {
			proc_terminate($this->server);
			proc_close($this->server);
			$this->server = NULL;
		}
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

	/** @return list<string> every path under $dir, relative and sorted */
	private function tree(string $dir): array
	{
		$left = [];
		if (!is_dir($dir)) {
			return $left;
		}
		$walk = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::SELF_FIRST);
		foreach ($walk as $entry) {
			$left[] = $walk->getSubPathName();
		}
		sort($left);
		return $left;
	}

	/** Run $body in a child PHP process with pfSense's rmdir_recursive(); $body sees $args. */
	private function runChild(string $body, array $args): string
	{
		$bootstrap = var_export(realpath(self::ROOT . '/tests/php/bootstrap.php'), TRUE);
		$argsCode = var_export($args, TRUE);
		$script = "<?php\n" . self::PFSENSE_RMDIR_RECURSIVE . "\nrequire {$bootstrap};\n\$args = {$argsCode};\n{$body}\n";
		$file = $this->root . '/child.php';
		file_put_contents($file, $script);
		exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($file) . ' 2>&1', $out, $rc);
		return implode("\n", $out);
	}

	public function testARefusedGeoipMergeHoldingADotStarFolderLeavesTheLiveShare(): void
	{
		$src = $this->root . '/src';
		mkdir($src . '/top/.*', 0700, TRUE);
		mkdir($src . '/top/ccdir', 0700, TRUE);
		file_put_contents($src . '/top/.*/x', "x\n");
		file_put_contents($src . '/top/ccdir/y', "y\n");
		$archive = $this->root . '/geoip.tar.gz';
		exec(escapeshellarg(pfb_test_tar()) . ' -C ' . escapeshellarg($src) . ' -czf ' . escapeshellarg($archive) . " 'top/.*/x' top/ccdir/y 2>&1", $out, $rc);
		$this->assertSame(0, $rc, implode("\n", $out));

		$share = $this->root . '/share';
		mkdir($share . '/ccdir', 0700, TRUE);
		file_put_contents($share . '/GeoLite2-Country.mmdb', "mmdb\n");
		file_put_contents($share . '/ccdir/US.txt', "1.2.3.0/24\n");
		$before = $this->tree($share);

		$out = $this->runChild(<<<'PHP'
[$share, $archive, $tar] = $args;
$published = pfb_stage_publish_dir_merge($share, static function (string $staged) use ($archive, $tar): int {
	exec(escapeshellarg($tar) . ' -xf ' . escapeshellarg($archive) . ' ' . PFB_TAR_EXTRACT_FLAGS . ' --strip=1 -C ' . escapeshellarg($staged) . ' >/dev/null 2>&1', $o, $rc);
	return $rc;
}, TRUE, PFB_GEOIP_MEMBER_NAMES);
echo $published ? 'published' : 'refused';
PHP, [$share, $archive, pfb_test_tar()]);

		$this->assertStringEndsWith('refused', $out, 'a folder member refuses the GeoIP merge');
		$this->assertSame($before, $this->tree($share), 'the live GeoIP share keeps every file; the stage is gone');
	}

	/** Serve $source as $type on a loopback port; returns the port. */
	private function serve(string $source, string $type = 'application/zip'): int
	{
		$router = "{$this->root}/router.php";
		$routerSrc = <<<'PHP'
<?php
$uri = $_SERVER['REQUEST_URI'] ?? '';
if ($uri === '/__pfb_ready' || str_starts_with($uri, '/__pfb_ready/')) {
	if ($uri === '/__pfb_ready') {
		echo getenv('READY_TOKEN');
	}
	return;
}
header('Content-Type: ' . %s);
readfile(%s);
PHP;
		$this->assertNotFalse(file_put_contents($router, sprintf($routerSrc, var_export($type, TRUE), var_export($source, TRUE))));
		$failures = [];
		for ($try = 0; $try < 10; $try++) {
			$nonce = bin2hex(random_bytes(16));
			$stderr = "{$this->root}/server-{$try}.stderr";
			$proc = proc_open(
				['php', '-S', '127.0.0.1:0', $router],
				[1 => ['file', '/dev/null', 'w'], 2 => ['file', $stderr, 'w']],
				$pipes,
				$this->root,
				['READY_TOKEN' => $nonce, 'PATH' => (string) getenv('PATH')]
			);
			if (!is_resource($proc)) {
				$failures[] = 'proc_open failed';
				continue;
			}
			$candidate = pfb_test_http_fixture_port($stderr);
			for ($poll = 0; $poll < 40; $poll++) {
				if (pfb_test_http_fixture_event_received($candidate, $nonce)) {
					$this->server = $proc;
					return $candidate;
				}
				usleep(50000);
			}
			proc_terminate($proc);
			proc_close($proc);
			$failures[] = "port {$candidate}: " . trim((string) @file_get_contents($stderr));
		}
		$this->fail('loopback HTTP fixture unavailable; ' . implode(' | ', $failures));
	}

	/** Run pfb_download() for TOP1M in a child with pfSense's rmdir_recursive(); 'published' or 'refused'. */
	private function downloadTop1m(string $db, string $url): string
	{
		return $this->runChild(<<<'PHP'
[$db, $url] = $args;
$GLOBALS['config'] = [];
$GLOBALS['pfb']['dbdir'] = $db;
$GLOBALS['pfb']['log'] = dirname($db) . '/pfblockerng.log';
$GLOBALS['pfb']['errlog'] = dirname($db) . '/error.log';
$GLOBALS['pfb']['pnow'] = 'now';
$GLOBALS['pfb']['mime_types'] = $GLOBALS['pfb_shipped_mime_types'] ?? $GLOBALS['pfb']['mime_types'] ?? [];
$GLOBALS['pfb']['dnsbl_top1m_type'] = PfbTop1mSource::Tranco;
$GLOBALS['pfb']['unbound_py_top1m'] = dirname($db) . '/fixed-top1m.txt';
$result = pfb_download(new PfbDownloadRequest(
	listUrl: $url,
	downloadPath: "{$db}/top-1m.csv.zip",
	flex: FALSE,
	header: "{$db}/top-1m.csv",
	format: '',
	logType: 1,
	timeout: 30,
	type: 'top1m',
));
echo $result->success ? 'published' : 'refused';
PHP, [$db, $url]);
	}

	public function testARefusedTop1mStageHoldingADotStarFolderLeavesTheDatabaseFolder(): void
	{
		// One member, so it is checked like a single list; the header-only body fails the provider check.
		$archive = $this->root . '/top-1m.zip';
		$zip = new ZipArchive();
		$this->assertTrue($zip->open($archive, ZipArchive::CREATE | ZipArchive::OVERWRITE));
		$this->assertTrue($zip->addFromString('.*/top-1m.csv', "rank,domain\n"));
		$this->assertTrue($zip->close());
		$port = $this->serve($archive);

		$db = $this->root . '/db';
		mkdir($db . '/deny', 0700, TRUE);
		file_put_contents($db . '/deny/pfB_feed.txt', "1.2.3.4\n");
		file_put_contents($db . '/masterfile', "pfB_feed 1.2.3.4\n");
		file_put_contents($db . '/top-1m.csv', "1,old.example\n");
		$before = $this->tree($db);

		$out = $this->downloadTop1m($db, "http://127.0.0.1:{$port}/top-1m.csv.zip");

		$this->assertStringEndsWith('refused', $out, 'a header-only list is refused');
		$this->assertStringContainsString('semantic_invalid', (string) @file_get_contents($this->root . '/pfblockerng.log'), 'the stage reached the provider check');
		$after = $this->tree($db);
		foreach ($before as $kept) {
			$this->assertContains($kept, $after, "{$kept} beside the TOP1M stage is untouched");
		}
		$this->assertSame("1,old.example\n", file_get_contents($db . '/top-1m.csv'), 'the published list is kept');
		$this->assertSame([], preg_grep('/^\.pfbtop1m/', $after), 'no stage or backup is left behind');
	}

	/** @return array<string, array{0: string, 1: string}> */
	public static function top1mDownloadTypes(): array
	{
		return [
			'gzip arm'  => ['application/gzip', 'gzip'],
			'plain arm' => ['text/plain', 'plain'],
		];
	}

	/**
	 * A folder at the TOP1M path (only the zip arm's folder mode makes one) may hold a '.*' folder
	 * from an earlier archive. The gzip and plain arms move it aside as the active backup and
	 * remove that backup once the new list is published.
	 */
	#[DataProvider('top1mDownloadTypes')]
	public function testTheActiveBackupOfATop1mFolderIsRemovedWithoutGlob(string $type, string $encoding): void
	{
		$list = "1,new.example.com\n";
		$body = $this->root . '/served';
		file_put_contents($body, $encoding === 'gzip' ? gzencode($list) : $list);
		$port = $this->serve($body, $type);

		$db = $this->root . '/db';
		mkdir($db . '/deny', 0700, TRUE);
		file_put_contents($db . '/deny/pfB_feed.txt', "1.2.3.4\n");
		file_put_contents($db . '/masterfile', "pfB_feed 1.2.3.4\n");
		mkdir($db . '/top-1m.csv/.*', 0700, TRUE);
		file_put_contents($db . '/top-1m.csv/.*/x', "x\n");

		$out = $this->downloadTop1m($db, "http://127.0.0.1:{$port}/top-1m.csv.zip");

		$this->assertStringEndsWith('published', $out, 'a valid list is published');
		$after = $this->tree($db);
		foreach (['deny', 'deny/pfB_feed.txt', 'masterfile'] as $kept) {
			$this->assertContains($kept, $after, "{$kept} beside the TOP1M backup is untouched");
		}
		$this->assertSame($list, file_get_contents($db . '/top-1m.csv'), 'the new list is published');
		$this->assertSame([], preg_grep('/^\.pfbtop1m/', $after), 'no stage or backup is left behind');
	}

	/** @return array<string, array{0: string, 1: string}> */
	public static function top1mLinkDownloadTypes(): array
	{
		return [
			'gzip arm'  => ['application/gzip', 'gzip'],
			'plain arm' => ['text/plain', 'plain'],
			'zip arm'   => ['application/zip', 'zip'],
		];
	}

	/**
	 * Scenario: the TOP1M path is a link to a folder an admin keeps elsewhere.
	 * Given that link, when a valid list is published, each arm moves the link aside as the active
	 * backup. Then the link itself is removed once the new list is in place, no '.pfbtop1m_active_*'
	 * link is left behind, and the folder it pointed at keeps its files.
	 */
	#[DataProvider('top1mLinkDownloadTypes')]
	public function testALinkedTop1mActiveBackupIsRemovedAndItsTargetKept(string $type, string $encoding): void
	{
		$list = "1,new.example.com\n";
		$body = $this->root . '/served';
		if ($encoding === 'zip') {
			// Folder mode: the member's first path part is stripped into the published folder.
			$zip = new ZipArchive();
			$this->assertTrue($zip->open($body, ZipArchive::CREATE | ZipArchive::OVERWRITE));
			$this->assertTrue($zip->addFromString('top/top-1m.csv', $list));
			$this->assertTrue($zip->close());
		} else {
			file_put_contents($body, $encoding === 'gzip' ? gzencode($list) : $list);
		}
		$port = $this->serve($body, $type);

		$elsewhere = $this->root . '/elsewhere';
		mkdir($elsewhere, 0700, TRUE);
		file_put_contents($elsewhere . '/keep', "keep\n");
		$db = $this->root . '/db';
		mkdir($db, 0700, TRUE);
		file_put_contents($db . '/masterfile', "pfB_feed 1.2.3.4\n");
		$this->assertTrue(symlink($elsewhere, $db . '/top-1m.csv'));

		$out = $this->downloadTop1m($db, "http://127.0.0.1:{$port}/top-1m.csv.zip");

		$this->assertStringEndsWith('published', $out, 'a valid list is published');
		$after = $this->tree($db);
		$this->assertSame([], preg_grep('/^\.pfbtop1m/', $after), 'no stage, backup or backup link is left behind');
		$this->assertFalse(is_link($db . '/top-1m.csv'), 'the new list replaces the link');
		$this->assertContains('masterfile', $after, 'the database folder is untouched');
		$this->assertSame(['keep'], $this->tree($elsewhere), 'the folder the link pointed at keeps its files');
	}

	/**
	 * Scenario: a TOP1M download was interrupted and left its zip stage, holding a '.*' folder,
	 * in the database folder and beside the fixed TOP1M file. When TOP1M is turned off, the
	 * teardown removes every '.pfbtop1m_*' entry it finds. Then those stages are gone and both
	 * folders they sat in keep every other file.
	 */
	public function testTheTop1mTeardownRemovesALeftoverDotStarStageWithoutGlob(): void
	{
		$db = $this->root . '/db';
		$unbound = $this->root . '/unbound';
		foreach ([$db, $unbound] as $dir) {
			mkdir($dir . '/.pfbtop1m_left/.*', 0700, TRUE);
			file_put_contents($dir . '/.pfbtop1m_left/.*/x', "x\n");
			file_put_contents($dir . '/keep', "keep\n");
		}
		mkdir($db . '/deny', 0700, TRUE);
		file_put_contents($db . '/deny/pfB_feed.txt', "1.2.3.4\n");

		$out = $this->runChild(<<<'PHP'
[$root, $db, $unbound] = $args;
$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], [
	'log'                     => "{$root}/pfblockerng.log",
	'errlog'                  => "{$root}/error.log",
	'unbound_py_sources'      => "{$root}/pfb_py_sources.json",
	'unbound_py_count'        => "{$root}/pfb_py_count",
	'unbound_py_regex_count'  => "{$root}/pfb_py_regex_count",
	'unbound_py_reject_stats' => "{$root}/pfb_py_reject_stats.json",
	'unbound_py_rawdir'       => "{$root}/pfb_py_raw",
	'unbound_py_top1m'        => "{$unbound}/pfb_py_top1m.txt",
	'dbdir'                   => $db,
]);
echo pfb_unbound_py_teardown_raw_set() ? 'removed' : 'failed';
PHP, [$this->root, $db, $unbound]);

		$this->assertStringEndsWith('removed', $out, 'the teardown reports every TOP1M artifact removed');
		$this->assertSame(['deny', 'deny/pfB_feed.txt', 'keep'], $this->tree($db), 'the database folder keeps its files; the stage is gone');
		$this->assertSame(['keep'], $this->tree($unbound), 'the fixed TOP1M file\'s folder keeps its files; the stage is gone');
	}

	/**
	 * @return list<array{line: int, calls: list<string>}> each `$type == 'top1m'` arm of the
	 * source: its first line and every function it calls, in order
	 */
	private static function top1mArms(string $source): array
	{
		$tokens = array_values(array_filter(
			token_get_all($source),
			static fn ($t): bool => !is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], TRUE)
		));
		$text = static fn ($t): string => is_array($t) ? $t[1] : $t;
		$arms = [];
		$count = count($tokens);
		for ($i = 0; $i + 4 < $count; $i++) {
			if (!is_array($tokens[$i]) || $tokens[$i][1] !== '$type' || $text($tokens[$i + 1]) !== '=='
			    || $text($tokens[$i + 2]) !== "'top1m'" || $text($tokens[$i + 3]) !== ')' || $text($tokens[$i + 4]) !== '{') {
				continue;
			}
			$depth = 0;
			$calls = [];
			for ($j = $i + 4; $j < $count; $j++) {
				if ($tokens[$j] === '{' || (is_array($tokens[$j]) && in_array($tokens[$j][0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], TRUE))) {
					$depth++;
				} elseif ($tokens[$j] === '}') {
					if (--$depth === 0) {
						break;
					}
				} elseif (is_array($tokens[$j]) && $tokens[$j][0] === T_STRING && $text($tokens[$j + 1] ?? '') === '(') {
					$calls[] = $tokens[$j][1];
				}
			}
			$arms[] = ['line' => $tokens[$i][2], 'calls' => $calls];
		}
		return $arms;
	}

	/**
	 * Every folder the TOP1M arms remove (stage, published folder, active backup, baseline backup)
	 * goes through the one helper that does not glob, so none of the gzip, zip and plain arms
	 * calls pfSense's rmdir_recursive(). The behaviour cases above reach a few of these
	 * removals; this pins the rest, which sit on failure paths a test cannot reach.
	 */
	public function testNoTop1mArmCallsRmdirRecursive(): void
	{
		$arms = self::top1mArms((string) file_get_contents(self::ROOT . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc'));

		$this->assertCount(3, $arms, 'the gzip, zip and plain TOP1M arms are found');
		foreach ($arms as $arm) {
			$this->assertContains('pfb_stage_publish_dir_remove', $arm['calls'], "the TOP1M arm at line {$arm['line']} removes its folders with the helper");
			$this->assertNotContains('rmdir_recursive', $arm['calls'], "the TOP1M arm at line {$arm['line']} calls no rmdir_recursive()");
		}
	}
}
