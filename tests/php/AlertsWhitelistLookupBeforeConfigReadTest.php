<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Whitelist action of Reports asks an external DNS server for the domain's CNAMEs, which can take 30 seconds. The page
 * writes back the configuration it read, so that wait must not sit between the read and the write: a save another request
 * makes while the lookup runs is still there after the whitelist save.
 *
 * The shipped page runs in a process of its own. config.xml is a file there: config_read_file() reads it, write_config()
 * writes it whole and ends the run. The drill stand-in saves another setting to that file while the page waits for it.
 */
#[CoversFunction('pfb_alerts_cname_lookup')]
#[CoversFunction('pfb_external_dns')]
final class AlertsWhitelistLookupBeforeConfigReadTest extends TestCase
{
	private const ROOT = __DIR__ . '/../..';
	private const PAGE = self::ROOT . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php';

	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_alerts_lookup_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700, TRUE);
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
	}

	/**
	 * Run the page for $post over a stored configuration whose DNSBL Category is off.
	 *
	 * @param array<string, mixed> $post
	 * @param array<string, mixed> $global the stored Alerts settings
	 * @return array{config: array<string, mixed>, lookups: list<string>, writes: int, reads: int, output: string}
	 */
	private function runPage(array $post, array $global = ['pfbextdns' => '192.0.2.53']): array
	{
		$disk = "{$this->dir}/config.json";
		file_put_contents($disk, json_encode(['installedpackages' => [
			'pfblockerngglobal'    => $global,
			'pfblockerngblacklist' => ['blacklist_enable' => 'Disable'],
			'pfblockerngdnsblsettings' => ['config' => [0 => ['whitelist' => base64_encode("kept.example.org\r\n")]]],
			'pfblockerngdnsbl'     => ['config' => [0 => ['aliasname' => 'Mine', 'action' => 'unbound', 'custom' => '']]],
		]], JSON_THROW_ON_ERROR));
		$asked = "{$this->dir}/lookups";
		$save = '$c = json_decode(file_get_contents($argv[1]), TRUE);'
			. '$c["installedpackages"]["pfblockerngblacklist"]["blacklist_enable"] = "Enable";'
			. 'file_put_contents($argv[1], json_encode($c));';
		$drill = $this->fixture('drill', 'printf "%s\n" "$*" >> ' . escapeshellarg($asked) . "\n"
			. escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($save) . ' ' . escapeshellarg($disk) . "\n"
			. "printf ';; ANSWER SECTION:\\nads.example.com.\\t300\\tIN\\tCNAME\\tedge.example.net.\\n\\n'\n");
		$timeout = $this->fixture('timeout', "shift 5\n\"\$@\"\n");

		$source = preg_replace('/^\s*require_once\(.*\);\s*$/m', '', (string) file_get_contents(self::PAGE));
		file_put_contents("{$this->dir}/page.php", $source);
		$counts = "{$this->dir}/counts.json";
		$vars = '';
		foreach (['root' => self::ROOT, 'post' => $post, 'disk' => $disk, 'counts' => $counts, 'page' => "{$this->dir}/page.php",
			'tools' => ['drill' => $drill, 'timeout' => $timeout,
				'dnsbl_psl' => self::ROOT . '/src/usr/local/pkg/pfblockerng/dnsbl_psl'], 'tmp' => $this->dir] as $name => $value) {
			$vars .= "\${$name} = " . var_export($value, TRUE) . ";\n";
		}
		file_put_contents("{$this->dir}/run.php", "<?php\n{$vars}" . <<<'PHP'
require $root . '/tests/php/bootstrap.php';
require_once $root . '/src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';
error_reporting(0);
$_POST = $_REQUEST = $post;
$_SERVER['REQUEST_METHOD'] = $post === [] ? 'GET' : 'POST';
$GLOBALS['pfb'] = $tools + $GLOBALS['pfb'];
$GLOBALS['g']['tmp_path'] = $tmp;
$GLOBALS['pfb']['errlog'] = $GLOBALS['pfb']['log'] = "{$tmp}/log";
$n = ['reads' => 0, 'writes' => 0];
$load = static function () use ($disk): void {
	$GLOBALS['config'] = json_decode((string) file_get_contents($disk), TRUE);
};
$load();	// what guiconfig.inc read when the request started
$GLOBALS['pfb_test_config_read_hook'] = static function () use ($load, &$n): void {
	$n['reads']++;
	$load();
};
$GLOBALS['pfb_test_write_config_hook'] = static function () use ($disk, &$n): void {
	$n['writes']++;
	file_put_contents($disk, json_encode($GLOBALS['config']));
	exit;	// the save is made: what the page does with the resolver afterwards is not under test
};
register_shutdown_function(static function () use ($counts, &$n): void {
	file_put_contents($counts, json_encode($n));
});
require $page;
PHP);
		$process = proc_open([PHP_BINARY, "{$this->dir}/run.php"], [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes);
		$this->assertIsResource($process);
		$output = (string) stream_get_contents($pipes[1]);
		fclose($pipes[1]);
		proc_close($process);
		$this->assertFileExists($counts, "the page did not run to an end: {$output}");
		return [
			'config'  => json_decode((string) file_get_contents($disk), TRUE, 512, JSON_THROW_ON_ERROR)['installedpackages'],
			'lookups' => is_file($asked) ? (array) file($asked, FILE_IGNORE_NEW_LINES) : [],
			'output'  => $output,
		] + json_decode((string) file_get_contents($counts), TRUE, 512, JSON_THROW_ON_ERROR);
	}

	private function fixture(string $name, string $body): string
	{
		$path = "{$this->dir}/{$name}";
		file_put_contents($path, "#!/bin/sh\n{$body}");
		chmod($path, 0755);
		return $path;
	}

	/** @return array<string, string> */
	private static function whitelistPost(string $domain): array
	{
		return ['addwhitelistdom' => 'true', 'domain' => $domain, 'table' => 'DNSBL_Feed', 'dnsbl_wildcard' => 'false',
			'dnsbl_exclude' => 'false', 'descr' => ''];
	}

	/**
	 * Given  the DNSBL Category is off
	 * When   a domain is whitelisted and another request turns the category on while the CNAME lookup runs
	 * Then   the category is still on after the whitelist save, and the whitelist holds the domain, its CNAME and what it had
	 */
	public function testASaveMadeDuringTheLookupIsKept(): void
	{
		$run = $this->runPage(self::whitelistPost('ads.example.com'));

		$this->assertCount(1, $run['lookups'], $run['output']);
		$this->assertSame(1, $run['writes'], $run['output']);
		$this->assertSame('Enable', $run['config']['pfblockerngblacklist']['blacklist_enable'],
			'the save made while the lookup ran was written over');
		$whitelist = base64_decode($run['config']['pfblockerngdnsblsettings']['config'][0]['whitelist']);
		foreach (['kept.example.org', 'ads.example.com', 'www.ads.example.com', 'edge.example.net # CNAME for (ads.example.com)'] as $line) {
			$this->assertStringContainsString("{$line}\n", str_replace("\r", '', $whitelist) . "\n");
		}
		$this->assertSame(1, $run['reads'], 'the page still reads the configuration once itself');
	}

	/** @return array<string, array{array<string, mixed>, string}> */
	public static function dnsServers(): array
	{
		return ['the stored server' => [['pfbextdns' => '192.0.2.53'], '@192.0.2.53'], 'none stored' => [[], '@8.8.8.8']];
	}

	/** @param array<string, mixed> $global */
	#[DataProvider('dnsServers')]
	public function testTheLookupAsksTheServerOfTheAlertsSettings(array $global, string $server): void
	{
		$this->assertSame(["-- ads.example.com {$server}"], $this->runPage(self::whitelistPost('ads.example.com'), $global)['lookups']);
	}

	/** @return array<string, array{array<string, mixed>}> */
	public static function requestsWithoutALookup(): array
	{
		return [
			'page load'                => [[]],
			'refused domain'           => [self::whitelistPost('.com')],
			'no table'                 => [['table' => ''] + self::whitelistPost('ads.example.com')],
			'Block'                    => [['dnsbl_add' => 'true', 'addwhitelistdom' => '', 'dnsbl_customlist' => 'DNSBL_Mine']
				+ self::whitelistPost('ads.example.com')],
		];
	}

	/** @param array<string, mixed> $post */
	#[DataProvider('requestsWithoutALookup')]
	public function testOnlyAWhitelistPostOfAUsableDomainLooksUp(array $post): void
	{
		$run = $this->runPage($post);

		$this->assertSame([], $run['lookups']);
		$this->assertSame(1, $run['reads'], $run['output']);
	}
}
