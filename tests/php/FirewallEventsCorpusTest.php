<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4724 -- Core takes over what pfb_daemon_filterlog() writes. tests/core/fixtures/firewall_events_corpus.json holds
 * recorded filter.log lines, pfB-DNS's rows, and the log files and syslog lines they make. This test runs the real daemon over
 * the lines, so the fixture stays what PHP writes; go/pfb_core/eventlog's test holds Core to the same bytes.
 *
 * The lookups' answers come from the daemon's own caches, seeded from the fixture: the hosts of this test have no pfb-core to ask.
 */
#[CoversFunction('pfb_daemon_filterlog')]
final class FirewallEventsCorpusTest extends TestCase
{
	private const FIXTURE = __DIR__ . '/../core/fixtures/firewall_events_corpus.json';
	private const DAEMON_DEADLINE_S = 30.0;

	private string $root;

	protected function setUp(): void
	{
		$this->root = sys_get_temp_dir() . '/pfb_corpus_' . getmypid() . '_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->root), 'test setup: sandbox');
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->root);
	}

	public function testTheDaemonWritesTheCorpusRows(): void
	{
		$corpus = json_decode((string) file_get_contents(self::FIXTURE), TRUE, 512, JSON_THROW_ON_ERROR);
		foreach (['deny', 'native', 'permit', 'match/generated', 'ET', 'cc'] as $folder) {
			$this->assertTrue(mkdir("{$this->root}/{$folder}", 0777, TRUE), 'test setup: the list folders');
		}
		foreach ($corpus['lists'] as $file => $entries) {
			file_put_contents("{$this->root}/{$file}", implode("\n", $entries) . "\n");
		}
		touch("{$this->root}/cc/.pfb_generation.lock"); // the publisher's, which a reader of the country lists shares
		file_put_contents("{$this->root}/rules.txt", implode("\n", $corpus['rules']) . "\n");
		$lines = array_map(static function (array $step): string {
			return $step['line'] ?? implode(',', array_map('pfb_csv_field', $step['dns']));
		}, $corpus['steps']);

		$wrote = $this->runDaemon($lines);

		foreach (['ip_block.log', 'ip_permit.log', 'ip_match.log', 'unified.log'] as $log) {
			$this->assertSame($corpus['logs'][$log], file("{$this->root}/{$log}", FILE_IGNORE_NEW_LINES), $log);
		}
		$this->assertSame($corpus['syslog'], $wrote, 'the syslog lines');
	}

	/**
	 * Runs the real pfb_daemon_filterlog() in a child process over $lines on stdin.
	 *
	 * @param list<string> $lines
	 * @return list<string> the syslog lines
	 */
	private function runDaemon(array $lines): array
	{
		$childCode = <<<'PHP'
			[, $root, $tests] = $argv;
			require "{$tests}/bootstrap.php";
			$corpus = json_decode((string) file_get_contents("{$tests}/../core/fixtures/firewall_events_corpus.json"), TRUE);
			function convert_real_interface_to_friendly_descr($if) { global $corpus; return $corpus['interfaces'][$if] ?? $if; }
			function dhcp_is_backend($backend) { return FALSE; }
			function system_get_kea4leases() {
				global $corpus;
				$leases = [];
				foreach ($corpus['clients'] as $address => $name) {
					if (is_ipaddr($address)) {
						$leases[] = ['ip' => $address, 'hostname' => $name];
					}
				}
				return ['lease' => $leases];
			}
			date_default_timezone_set($corpus['timezone']);
			$GLOBALS['config'] = [];
			// The WAN's and the LAN's addresses are local; a port forward names its target's port
			config_set_path('interfaces', ['wan' => ['if' => 'em0', 'ipaddr' => '192.168.89.2', 'subnet' => '24']]);
			config_set_path('nat/rule', [['target' => '192.168.89.15', 'local-port' => '8080', 'descr' => $corpus['clients']['192.168.89.15:8080']]]);
			config_set_path('installedpackages/pfblockerngreputation/config/0/et_header', $corpus['etHeader']);
			PfbConfig::write('gen/log_syslog', PfbToggle::On);
			$GLOBALS['pfb_test_syslog_spy'] = TRUE;
			$GLOBALS['pfb'] = array_replace($GLOBALS['pfb'], [
				'pfctl' => "{$tests}/fixtures/fake_pfctl.sh",
				'denydir' => "{$root}/deny", 'nativedir' => "{$root}/native", 'permitdir' => "{$root}/permit", 'matchdir' => "{$root}/match",
				'matchgendir' => "{$root}/match/generated", 'etdir' => "{$root}/ET", 'ccdir' => "{$root}/cc", 'dbdir' => $root,
				'ip_blocklog' => "{$root}/ip_block.log", 'ip_permitlog' => "{$root}/ip_permit.log",
				'ip_matchlog' => "{$root}/ip_match.log", 'unilog' => "{$root}/unified.log", 'errlog' => "{$root}/error.log",
				'ip_cache' => "{$root}/ip_cache.sqlite", 'asn_cache' => "{$root}/asn_cache.sqlite", 'geoipshare' => $root, 'rdns' => FALSE,
				'asn_reporting' => '24hour', 'asn_token' => '', 'sqlite_timeout' => 1000,
			]);
			// What the GeoIP and ASN databases and the DNS answer, as the daemon caches it
			$db = pfb_open_sqlite(7, 'test');
			$generation = pfb_ip_cache_geoip_generation("{$root}/GeoLite2-Country.mmdb");
			foreach (array_keys($corpus['countries'] + $corpus['names']) as $host) {
				$row = $db->prepare('INSERT INTO ipcache ( host, q0, q1, geoip, resolved_host, alias, lists, geoip_gen, rdns_at ) '
					. "VALUES ( :host, '', '', :geoip, :name, '', '', :generation, :now );");
				foreach (['host' => $host, 'geoip' => $corpus['countries'][$host] ?? 'Unk', 'name' => $corpus['names'][$host] ?? 'Unknown',
				    'generation' => $generation, 'now' => time()] as $name => $value) {
					$row->bindValue(":{$name}", $value);
				}
				$row->execute();
			}
			$db->close();
			$db = pfb_open_sqlite(5, 'test');
			foreach ($corpus['asns'] as $host => $asn) {
				$row = $db->prepare("INSERT INTO asncache ( asn, host, timestamp ) VALUES ( :asn, :host, datetime('now', 'localtime') )");
				$row->bindValue(':asn', $asn);
				$row->bindValue(':host', $host);
				$row->execute();
			}
			$db->close();
			pfb_daemon_filterlog();
			file_put_contents("{$root}/done", json_encode($GLOBALS['pfb_test_syslog_calls'] ?? [], JSON_THROW_ON_ERROR));
			PHP;
		$proc = proc_open([PHP_BINARY, '-r', $childCode, $this->root, __DIR__],
			[0 => ['pipe', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', "{$this->root}/stderr", 'w']], $pipes,
			NULL, ['PFB_FAKE_RULES' => "{$this->root}/rules.txt", 'PATH' => getenv('PATH')]);
		$this->assertIsResource($proc, 'test setup: failed to spawn the filterlog daemon child');
		fwrite($pipes[0], implode("\n", $lines) . "\n");
		fclose($pipes[0]);
		$deadline = microtime(TRUE) + self::DAEMON_DEADLINE_S;
		while (proc_get_status($proc)['running'] && microtime(TRUE) < $deadline) {
			usleep(10000);
		}
		$stderr = (string) file_get_contents("{$this->root}/stderr");
		if (proc_get_status($proc)['running']) {
			proc_terminate($proc, 9);
			proc_close($proc);
			$this->fail("the filterlog daemon child did not complete: {$stderr}");
		}
		proc_close($proc);
		$this->assertFileExists("{$this->root}/done", "the filterlog daemon child ended early: {$stderr}");
		$calls = json_decode((string) file_get_contents("{$this->root}/done"), TRUE, 512, JSON_THROW_ON_ERROR);
		foreach ($calls as $call) {
			$this->assertSame(['pfblockerng', LOG_LOCAL6, LOG_INFO], [$call['ident'], $call['facility'], $call['severity']]);
		}
		return array_column($calls, 'body');
	}
}
