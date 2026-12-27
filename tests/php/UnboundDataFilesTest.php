<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The files PHP keeps in the Resolver's folder for the Python module are written as a whole, as a new file with mode 0640,
 * and only when their content changes.
 */
#[CoversFunction('pfb_unbound_python')]
#[CoversFunction('pfb_unbound_python_whitelist')]
#[CoversFunction('pfblockerng_ss_refresh')]
#[CoversFunction('pfb_unbound_py_atomic_write')]
#[CoversFunction('pfb_unbound_py_top1m_atomic_copy')]
final class UnboundDataFilesTest extends TestCase
{
	private const SS_ROWS = "duckduckgo.com,cname,safe.duckduckgo.com,192.0.2.1,\nwww.youtube.com,192.0.2.2,\n";

	private string $dir;
	/** @var array<string,array{bool,mixed}> */
	private array $saved = [];

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'g'] as $name) {
			$this->saved[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$this->dir = sys_get_temp_dir() . '/pfb_data_files_' . bin2hex(random_bytes(6));
		mkdir("{$this->dir}/db", 0755, TRUE);
		mkdir("{$this->dir}/bin");
		$GLOBALS['config'] = [];
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], [
			'logdir'             => $this->dir,
			'log'                => "{$this->dir}/pfblockerng.log",
			'errlog'             => "{$this->dir}/error.log",
			'dnsbldir'           => $this->dir,
			'dnsbl_file'         => "{$this->dir}/pfb_dnsbl",
			'dbdir'              => "{$this->dir}/db",
			'unbound_py_sources' => "{$this->dir}/pfb_py_sources.json",
			'unbound_py_conf'    => "{$this->dir}/pfb_unbound.ini",
			'unbound_py_wh'      => "{$this->dir}/pfb_py_whitelist.txt",
			'unbound_py_ss'      => "{$this->dir}/pfb_py_ss.txt",
			'unbound_py_module_src' => ["{$this->dir}/pfb_unbound.py"],
			'unbound_py_module_applied' => "{$this->dir}/pfb_py_module.applied",
			'grep'               => $this->program('grep', 'echo mounted'),	// the mounts of the module are there
			'drill'              => $this->program('drill', "[ \"\$1\" = A ] && printf 'safe.duckduckgo.com.\\t300\\tIN\\tA\\t192.0.2.99\\n'; exit 0"),
			'timeout'            => $this->program('timeout', 'while [ $# -gt 0 ] && [ "$1" != /bin/sh ]; do shift; done; exec "$@"'),
			'dnsbl_publish_refused' => FALSE,
			'pending_marker'     => "{$this->dir}/pending",
		]);
		PfbConfig::writeSectionSystem('installedpackages/pfblockerng/config/0',
			['pfb_min' => '0', 'pfb_hour' => '0', 'pfb_dailystart' => '0', 'skipfeed' => '0']);
		PfbConfig::writeSectionSystem('installedpackages/pfblockerngipsettings/config/0', [
			'suppression' => '', 'database_cc' => '', 'asn_token' => '', 'maxmind_account' => '',
			'maxmind_key' => '', 'maxmind_locale' => 'en', 'asn_reporting' => 'disabled',
		]);
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '192.0.2.53');
		PfbConfig::writeSectionSystem('installedpackages/pfblockerngdnsblsettings/config/0', [
			'pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443',
			'top1m_enable' => '', 'pfb_py_reply' => '', 'pfb_regex' => '', 'pfb_regex_list' => '',
			'pfb_cname' => '', 'tld_allow' => '', 'tld_wildcard' => '', 'pfb_hsts' => '',
			'pfb_gp' => '', 'pfb_gp_bypass_list' => '', 'whitelist' => base64_encode('allowed.example.org'), 'pfb_py_nolog' => '',
			'pfb_noaaaa' => '', 'pfb_noaaaa_list' => '', 'pfb_dnsbl' => '', 'pfb_dnsvip_auto' => '', 'dnsbl_interface' => 'lo0',
		]);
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
		rmdir_recursive($this->dir);
	}

	private function program(string $name, string $body): string
	{
		$path = "{$this->dir}/bin/{$name}";
		file_put_contents($path, "#!/bin/sh\n{$body}\n");
		chmod($path, 0755);
		return $path;
	}

	/** @return array<string, array{string, callable():mixed, string, string}> the file, what writes it, its earlier content, a part of the new one */
	public static function writers(): array
	{
		return [
			'the settings'              => ['pfb_unbound.ini', static fn () => pfb_unbound_python('enabled'), "[MAIN]\n", 'python_hsts'],
			'the Whitelist'             => ['pfb_py_whitelist.txt', static fn () => pfb_unbound_python('enabled'), "old.example.org,0\n", "allowed.example.org,0\n"],
			'the Whitelist from Alerts' => ['pfb_py_whitelist.txt', static fn () => pfb_unbound_python_whitelist('alerts'), "old.example.org,0\n", "allowed.example.org,0\n"],
			'the SafeSearch refresh'    => ['pfb_py_ss.txt', static fn () => pfblockerng_ss_refresh(), self::SS_ROWS,
				"duckduckgo.com,cname,safe.duckduckgo.com,192.0.2.99,\nwww.youtube.com,192.0.2.2,\n"],
		];
	}

	/** A reader that has the file open keeps the earlier content. */
	#[DataProvider('writers')]
	public function testAChangeIsWrittenAsANewFile(string $name, callable $write, string $before, string $after): void
	{
		$path = "{$this->dir}/{$name}";
		file_put_contents($path, $before);
		$reader = fopen($path, 'rb');

		$write();

		$this->assertStringContainsString($after, (string) file_get_contents($path));
		$this->assertSame($before, stream_get_contents($reader));
		$this->assertTrue(pfb_own_file($path));
		$this->assertSame(0640, fileperms($path) & 07777);
		$this->assertSame([], glob("{$this->dir}/.pfbpub_*"), 'nothing is left beside it');
	}

	/** The Alerts page writes the Whitelist too. When it cannot, the next Update does. */
	public function testAWhitelistThatAlertsCannotWriteStaysPending(): void
	{
		$GLOBALS['pfb']['unbound_py_wh'] = "{$this->dir}/missing/pfb_py_whitelist.txt";

		pfb_unbound_python_whitelist('alerts');

		$this->assertTrue(pfb_pending_changes());
		$this->assertStringContainsString('DNSBL Whitelist could not be saved', (string) @file_get_contents($GLOBALS['pfb']['log']));
	}

	/** @return array<string, array{string, callable():mixed, string, string}> the refresh only updates a list that is there */
	public static function writersOfAMissingFile(): array
	{
		return array_filter(self::writers(), static fn (array $case): bool => $case[0] !== 'pfb_py_ss.txt');
	}

	#[DataProvider('writersOfAMissingFile')]
	public function testAFolderAtTheNameIsReplaced(string $name, callable $write, string $before, string $after): void
	{
		mkdir("{$this->dir}/{$name}/in", 0755, TRUE);

		$write();

		$this->assertTrue(pfb_own_file("{$this->dir}/{$name}"));
		$this->assertStringContainsString($after, (string) file_get_contents("{$this->dir}/{$name}"));
	}

	/** The settings carry the time they were written. It alone is no change. */
	public function testNoChangeWritesNothingAndAsksForNoRestart(): void
	{
		$this->assertTrue(pfb_unbound_python('enabled'), 'the first call writes both files');
		file_put_contents($GLOBALS['pfb']['unbound_py_conf'],
			preg_replace('/File created: \S+ \S+/', 'File created: 2020-01-01 00:00:00', (string) file_get_contents($GLOBALS['pfb']['unbound_py_conf'])));
		$files = [$GLOBALS['pfb']['unbound_py_conf'], $GLOBALS['pfb']['unbound_py_wh']];
		$before = array_map(self::identity(...), $files);

		$this->assertFalse(pfb_unbound_python('enabled'));

		$this->assertSame($before, array_map(self::identity(...), $files));
		$this->assertStringContainsString('2020-01-01', (string) file_get_contents($files[0]));
	}

	/** Nothing was written, so the Resolver has nothing new to load. The next pass writes it. */
	public function testAFailedWriteAsksForNoRestart(): void
	{
		$this->assertTrue(pfb_unbound_python('enabled'), 'the first call also sets the script of the Resolver');
		foreach (['unbound_py_conf', 'unbound_py_wh'] as $key) {
			$GLOBALS['pfb'][$key] = "{$this->dir}/missing/{$key}";	// its folder is not there
		}

		$this->assertFalse(pfb_unbound_python('enabled'));
		$this->assertTrue(pfb_pending_changes());

		mkdir("{$this->dir}/missing");
		$this->assertTrue(pfb_unbound_python('enabled'));
		$this->assertTrue(pfb_own_file($GLOBALS['pfb']['unbound_py_conf']) && pfb_own_file($GLOBALS['pfb']['unbound_py_wh']));
	}

	/** The marker holds "accounting" while a reload waits for the statistics; a request for a reload keeps that. */
	public function testAReloadRequestKeepsTheMarkersContent(): void
	{
		file_put_contents($GLOBALS['pfb']['unbound_py_ss'], self::SS_ROWS);
		file_put_contents("{$GLOBALS['pfb']['dnsbl_file']}.reload", 'accounting');

		pfblockerng_ss_refresh();

		$this->assertSame('accounting', file_get_contents("{$GLOBALS['pfb']['dnsbl_file']}.reload"));
	}

	/** @return array<string, array{callable(string):mixed}> */
	public static function otherMarkers(): array
	{
		return [
			'missing' => [static fn (string $marker) => NULL],
			'a link' => [static fn (string $marker) => symlink("{$marker}.absent", $marker)],
			'a folder' => [static fn (string $marker) => mkdir("{$marker}/in", 0755, TRUE)],
			'a file with a second name' => [static fn (string $marker) => file_put_contents($marker, 'accounting') && link($marker, "{$marker}.second")],
		];
	}

	#[DataProvider('otherMarkers')]
	public function testAReloadRequestMakesAnEmptyMarkerOfItsOwn(callable $make): void
	{
		$marker = "{$GLOBALS['pfb']['dnsbl_file']}.reload";
		file_put_contents($GLOBALS['pfb']['unbound_py_ss'], self::SS_ROWS);
		$make($marker);

		pfblockerng_ss_refresh();

		$this->assertTrue(pfb_own_file($marker));
		$this->assertSame('', file_get_contents($marker));
		$this->assertFileDoesNotExist("{$marker}.absent");
	}

	/** The same addresses, or a list that is not the package's own file. */
	public function testARefreshWithoutAChangeWritesNothing(): void
	{
		$path = $GLOBALS['pfb']['unbound_py_ss'];
		file_put_contents($path, str_replace('192.0.2.1,', '192.0.2.99,', self::SS_ROWS));
		$before = self::identity($path);
		pfblockerng_ss_refresh();
		$this->assertSame($before, self::identity($path));

		file_put_contents("{$this->dir}/other", self::SS_ROWS);
		unlink($path);
		symlink("{$this->dir}/other", $path);
		pfblockerng_ss_refresh();
		$this->assertSame(self::SS_ROWS, file_get_contents("{$this->dir}/other"));
		$this->assertTrue(is_link($path));

		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbl_file']}.reload");
	}

	/** @return array<string, array{callable(string,string,array):bool}> */
	public static function publishers(): array
	{
		return [
			'a data file' => [static fn (string $path, string $source, array $ops): bool => pfb_unbound_py_atomic_write($path, 'x', $ops)],
			'the TOP1M list' => [static fn (string $path, string $source, array $ops): bool => pfb_unbound_py_top1m_atomic_copy($source, $path, $ops)],
		];
	}

	/** PHP makes a temporary file in the system's folder when it cannot make it beside the target. That one is not used. */
	#[DataProvider('publishers')]
	public function testAFileIsOnlyPublishedFromItsOwnFolder(callable $publish): void
	{
		file_put_contents("{$this->dir}/source", "one.example.org\n");
		$renamed = [];
		$ops = ['rename' => static function (string $from, string $to) use (&$renamed): bool {
			$renamed[] = $from;
			return @rename($from, $to);
		}, 'metadata' => static fn (string $file): bool => TRUE];	// only root can give the file its owner

		$this->assertFalse($publish("{$this->dir}/missing/file", "{$this->dir}/source", $ops));
		$this->assertSame([], $renamed);

		$this->assertTrue($publish("{$this->dir}/file", "{$this->dir}/source", $ops));
		$this->assertSame([$this->dir], array_map('dirname', $renamed));
	}

	/** @return array{int,int,int} */
	private static function identity(string $path): array
	{
		clearstatcache();
		$stat = stat($path);
		return [$stat['ino'], $stat['mtime'], $stat['ctime']];
	}
}
