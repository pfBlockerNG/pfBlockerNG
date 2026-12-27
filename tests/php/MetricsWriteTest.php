<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/CoreStatisticsStandIn.php';

/**
 * #3522: the metrics collector, the atomic publish behind `pfblockerng.php metrics`, and the
 * enable/disable lifecycle behind the metrics lane Core runs every minute (pfb_core_metrics.sh). Core serves the DNS statistics
 * (issue #4449) from the databases each test seeds: support/CoreStatisticsStandIn.php.
 */
#[CoversFunction('pfb_metrics_collect')]
#[CoversFunction('pfb_metrics_write')]
#[CoversFunction('pfb_metrics_configure_export')]
#[CoversFunction('pfb_pfctl_tables_raw')]
final class MetricsWriteTest extends TestCase
{
	private const CRON_NEEDLE = 'pfblockerng.php metrics';
	private const MISSING     = 'is missing; is the node_exporter service running?';
	private const STALE_SENTINEL = 'leftover enabled marker';
	private const NO_SENTINEL = 'is missing, so nothing is published';
	private const SYMLINK     = 'is a symbolic link';

	private string $root;
	/** @var array<string,mixed> */
	private array $priorPfb;
	/** The databases a test seeds, which the stand-in Core serves */
	private string $dnsbl;
	private string $resolver;

	protected function setUp(): void
	{
		global $pfb;

		$this->priorPfb = $pfb;
		$this->root = sys_get_temp_dir() . '/pfb_metrics_write_' . bin2hex(random_bytes(8));
		foreach (['db', 'alias', 'log', 'etc'] as $sub) {
			mkdir("{$this->root}/{$sub}", 0777, TRUE);
		}
		$pfb['dbdir']              = "{$this->root}/db";
		$pfb['outpostdir']              = "{$this->root}/db";
		$pfb['dnsbldir']           = "{$this->root}/db";
		$pfb['schedule_state_dir'] = "{$this->root}/db";
		$pfb['aliasdir']           = "{$this->root}/alias";
		$this->dnsbl               = "{$this->root}/db/pfb_py_dnsbl.sqlite";
		$this->resolver            = "{$this->root}/db/pfb_py_resolver.sqlite";
		$pfb['log']                = "{$this->root}/log/pfblockerng.log";
		$pfb['errlog']             = "{$this->root}/log/error.log";
		$pfb['pfctl']              = "{$this->root}/pfctl";
		// DNSBL runs: package, pfB-DNS and DNSBL on
		$pfb['dnsbl']              = PfbToggle::On;
		$pfb['pfb_dns']            = PfbToggle::On;
		$pfb['enable']             = PfbToggle::On;
		// /usr/local/etc stands in: it is outside the RAM-disked /var, which is why the state lives there.
		$pfb['metrics_enabled']          = "{$this->root}/etc/pfb_metrics_enabled";
		$pfb['metrics_lock']             = "{$this->root}/etc/pfb_metrics.lock";
		$pfb['metrics_dir_missing']      = "{$this->root}/etc/pfb_metrics_dir_missing";
		$pfb['metrics_sentinel_missing'] = "{$this->root}/etc/pfb_metrics_sentinel_missing";
		$pfb['pass_status']              = "{$this->root}/etc/pfb_pass_status.json";

		// Fake pfctl: prints whatever the test wrote to pfctl.out and exits with the status in pfctl.rc.
		file_put_contents("{$this->root}/pfctl.out", '');
		file_put_contents("{$this->root}/pfctl.rc", '0');
		file_put_contents($pfb['pfctl'], "#!/bin/sh\ncat " . escapeshellarg("{$this->root}/pfctl.out") . "\nexit \$(cat " . escapeshellarg("{$this->root}/pfctl.rc") . ")\n");
		chmod($pfb['pfctl'], 0755);

		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_pf_rules'] = [];
		$GLOBALS['pfb_test_core_call'] = $this->core();
	}

	/** Core, serving the statistics of the seeded databases; $other answers any other method */
	private function core(?callable $other = NULL): Closure
	{
		return pfb_test_core_statistics($this->dnsbl, $this->resolver, $other);
	}

	protected function tearDown(): void
	{
		global $pfb;

		$pfb = $this->priorPfb;
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_pf_rules'] = [];
		unset($GLOBALS['pfb_test_core_call']);
		rmdir_recursive($this->root);
	}

	/** @param list<string> $statements */
	private function sqlite(string $path, array $statements): void
	{
		$db = new SQLite3($path);
		foreach ($statements as $sql) {
			$db->exec($sql);
		}
		$db->close();
	}

	private function logCount(string $needle): int
	{
		$log = is_file($GLOBALS['pfb']['errlog']) ? (string) file_get_contents($GLOBALS['pfb']['errlog']) : '';
		return substr_count($log, $needle);
	}

	private function missingLogCount(): int
	{
		return $this->logCount(self::MISSING);
	}

	/** @return list<array<string,mixed>> */
	private function cronItems(): array
	{
		return array_values(array_filter(
			config_get_path('cron/item', []),
			static fn (array $item): bool => str_contains($item['command'], self::CRON_NEEDLE)
		));
	}

	private function sentinel(): string
	{
		return $GLOBALS['pfb']['metrics_enabled'];
	}

	/** Turns the export on the way a sync pass does: master and option on, sentinel in place. That is what lets a write publish. */
	private function enableExport(string $dir): void
	{
		$this->wantExport(PfbToggle::On, 'on');
		pfb_metrics_configure_export(TRUE, $dir);
	}

	public function testUnrelatedPrivacySaveDoesNotReadCorruptAccounting(): void
	{
		file_put_contents($this->dnsbl, 'corrupt');
		$saved = FALSE;
		$this->assertNull(pfb_metrics_client_save(PfbToggle::Off, static function () use (&$saved): bool {
			$saved = TRUE;
			return TRUE;
		}));
		$this->assertTrue($saved);
	}

	public function testCurrentEndpointRowsCoalesceOnlySuppressedClients(): void
	{
		$this->sqlite($this->resolver, [
			'CREATE TABLE resolver (row INTEGER, totalqueries INTEGER, queries INTEGER);',
			'INSERT INTO resolver VALUES (0,20,0);',
			'CREATE TABLE dns_metric_queries (qtype TEXT, transport TEXT, listener_ip TEXT, listener_interface TEXT, client_ip TEXT, count INTEGER);',
			"INSERT INTO dns_metric_queries VALUES ('A','UDP','192.0.2.1','Län,\"\\','198.51.100.1',2),('A','UDP','192.0.2.1','Län,\"\\','198.51.100.2',3),('A','UDP','::1','Localhost','198.51.100.1',1);",
			'CREATE TABLE dns_metric_settings (row INTEGER PRIMARY KEY, client_ip INTEGER, epoch TEXT);',
			"INSERT INTO dns_metric_settings VALUES (0,1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');",
		]);
		$s = pfb_metrics_collect();
		$this->assertTrue($s['source_up']['resolver_db']);
		$this->assertCount(2, $s['resolver_detail']);
		$this->assertSame(6, array_sum(array_column($s['resolver_detail'], 'count')));
		$this->assertSame(['', ''], array_column($s['resolver_detail'], 'client_ip'));
		config_set_path('installedpackages/pfblockerng/config/0/pfb_metrics_client_ip', 'on');
		$s = pfb_metrics_collect();
		$this->assertTrue($s['source_up']['resolver_db']);
		$this->assertCount(3, $s['resolver_detail']);
		$this->assertSame('198.51.100.1', $s['resolver_detail'][0]['client_ip']);
		$this->assertSame(str_repeat('a', 32), $s['client_policy_epochs']['resolver']);
	}

	/** Core's answer to MetricsClientReconcile: $off and $on are its answers to each direction (issue #4449). */
	private function reconcile(array $off, array $on): void
	{
		$GLOBALS['pfb_test_core_call'] = $this->core(static fn (string $method, array $params): array => $method === 'MetricsClientReconcile'
		    ? ($params['on'] ? $on : $off) : ['status' => 0, 'body' => NULL, 'error' => 'no such method here']);
	}

	private static function refused(string $message): array
	{
		return ['status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => $message]], 'error' => NULL];
	}

	/** The metrics databases with the client-IP policies Core left them with: [DNSBL, Resolver], NULL for a row that is no valid policy. */
	private function policies(?int $dnsbl, ?int $resolver): void
	{
		foreach ([$this->dnsbl => $dnsbl, $this->resolver => $resolver] as $path => $policy) {
			$this->sqlite($path, [
				'CREATE TABLE dns_metric_settings (row INTEGER PRIMARY KEY, client_ip INTEGER NOT NULL, epoch TEXT NOT NULL);',
				$policy === NULL ? "INSERT INTO dns_metric_settings VALUES (0,1,'not an epoch');"
				    : "INSERT INTO dns_metric_settings VALUES (0,{$policy},'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');",
			]);
		}
	}

	/** Turning client IPs off, refused, with the way back refused too: the message says what is true (collection off until the next Update). */
	public function testARefusedOffWhoseWayBackFailsSaysCollectionStaysOff(): void
	{
		$this->policies(0, 0);
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::On);
		$this->reconcile(['status' => 200, 'body' => [], 'error' => NULL], self::refused('the DNSBL statistics: database is locked'));

		$error = (string) pfb_metrics_client_save(PfbToggle::Off, static fn (): bool => FALSE, "{$this->root}/node");

		$this->assertStringContainsString('refused the configuration write', $error);
		$this->assertStringContainsString('no metrics database permits client-IP collection', $error);
		$this->assertStringNotContainsString('still enabled', $error, 'collection is off, whatever config.xml says');
		$this->assertStringContainsString('next Update', $error);
	}

	/**
	 * Turning client IPs off fails part way (the Resolver's database is locked after the DNSBL one purged), or Core finishes after the
	 * caller stopped waiting (issue #4449): config.xml still says on, so the message says so, and that client addresses may be gone.
	 */
	public function testAFailedOffSaysCoreMayHaveDroppedClientAddressesAlready(): void
	{
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::On);
		$this->reconcile(self::refused('the Resolver statistics: database is locked'), ['status' => 200, 'body' => [], 'error' => NULL]);

		$error = (string) pfb_metrics_client_save(PfbToggle::Off, static fn (): bool => TRUE, "{$this->root}/node");

		$this->assertStringContainsString('the Resolver statistics: database is locked', $error);
		$this->assertStringContainsString('still enabled in the configuration', $error);
		$this->assertStringContainsString('may already have dropped client addresses', $error);
		$this->assertStringContainsString('retry Save', $error);
		$this->assertSame(PfbToggle::On, PfbConfig::read('gen/pfb_metrics_client_ip'));
	}

	/** On is saved, Core grants in one database only: the log names the one that collects and says the next Update fixes the other. */
	public function testTurningClientIpOnWithTheSecondDatabaseLockedLogsWhatCollects(): void
	{
		$this->policies(1, 0);
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::Off);
		$refused = self::refused('the Resolver statistics: database is locked');
		$this->reconcile($refused, $refused);

		$this->assertNull(pfb_metrics_client_save(PfbToggle::On, static fn (): bool => TRUE, "{$this->root}/node"));

		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('the Resolver statistics: database is locked', $log);
		$this->assertStringContainsString('client-IP collection is permitted in: the DNSBL statistics; the next Update applies the rest', $log);
	}

	/** A policy Core cannot report (a policy row that is no valid policy) is reported as unknown, never as off. */
	public function testAnUnreadablePolicyIsReportedAsUnknown(): void
	{
		$this->policies(1, NULL);

		$this->assertSame('client-IP collection is permitted in: the DNSBL statistics; unknown (policy unreadable) in: the Resolver statistics',
			pfb_metrics_client_collecting());
	}

	/** issue #3932: every readable database is off but one cannot be read: collection is not ruled out for it, never denied outright. */
	public function testAnUnreadablePolicyBesideOnlyDisabledOnesIsNotReportedAsNoCollection(): void
	{
		$this->policies(0, NULL);

		$this->assertSame('client-IP collection could not be ruled out in: the Resolver statistics (policy unreadable)', pfb_metrics_client_collecting());
	}

	private function clientIpPolicy(): array
	{
		$db = new SQLite3($this->dnsbl);
		$row = $db->querySingle('SELECT client_ip, epoch FROM dns_metric_settings WHERE row=0', TRUE);
		$db->close();
		return $row;
	}

	public function testARefusedConfigWriteWithNoClientIpChangeIsReportedAndLeavesTheDatabasesAlone(): void
	{
		$this->sqlite($this->dnsbl, [
			'CREATE TABLE dns_metric_settings (row INTEGER PRIMARY KEY, client_ip INTEGER NOT NULL, epoch TEXT NOT NULL);',
			"INSERT INTO dns_metric_settings VALUES (0,0,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');",
		]);

		$error = pfb_metrics_client_save(PfbToggle::Off, static fn (): bool => FALSE, "{$this->root}/node");

		$this->assertStringContainsString('refused the configuration write', (string) $error);
		$this->assertSame(['client_ip' => 0, 'epoch' => str_repeat('a', 32)], $this->clientIpPolicy(), 'nothing changed, so the epoch did not rotate');
	}

	/** @return array<string,array{string,string}> */
	public static function hostileEndpointLabels(): array
	{
		return [
			'malformed listener' => ['listener_ip', 'bad'],
			'unspecified v4' => ['listener_ip', '0.0.0.0'],
			'unspecified v6' => ['listener_ip', '::'],
			'brackets' => ['listener_ip', '[::1]'],
			'zone' => ['listener_ip', 'fe80::1%lo0'],
			'prefix' => ['listener_ip', '192.0.2.1/24'],
			'client hostname' => ['client_ip', 'host.example'],
			'client zone' => ['client_ip', 'fe80::1%lo0'],
			'control interface' => ['listener_interface', "LAN\nforged"],
			'C1 interface' => ['listener_interface', "LAN\u{0085}forged"],
			'zero width joiner interface' => ['listener_interface', "LAN\u{200D}forged"],
			'bidi mark interface' => ['listener_interface', "LAN\u{200E}forged"],
			'line separator interface' => ['listener_interface', "LAN\u{2028}forged"],
			'paragraph separator interface' => ['listener_interface', "LAN\u{2029}forged"],
			'byte order mark interface' => ['listener_interface', "LAN\u{FEFF}forged"],
			'interface without a listener' => ['listener_ip', ''],
		];
	}

	#[DataProvider('hostileEndpointLabels')]
	public function testInvalidEndpointLabelDropsOnlyItsSource(string $field, string $value): void
	{
		$row = ['listener_ip' => '192.0.2.1', 'listener_interface' => 'LAN', 'client_ip' => '198.51.100.1'];
		$row[$field] = $value;
		$values = implode(',', array_map(static fn (string $text): string => "'" . SQLite3::escapeString($text) . "'", array_values($row)));
		$this->sqlite($this->resolver, [
			'CREATE TABLE resolver (row INTEGER, totalqueries INTEGER, queries INTEGER);',
			'INSERT INTO resolver VALUES (0,5,0);',
			'CREATE TABLE dns_metric_queries (qtype TEXT, transport TEXT, listener_ip TEXT, listener_interface TEXT, client_ip TEXT, count INTEGER);',
			"INSERT INTO dns_metric_queries VALUES ('A','UDP',{$values},5);",
		]);
		$s = pfb_metrics_collect();
		$this->assertFalse($s['source_up']['resolver_db']);
		$this->assertTrue($s['source_up']['dnsbl_db']);
		$this->assertNull($s['resolver_queries']);
	}

	public function testPublisherReadsFreshSavedClientPermissionUnderLock(): void
	{
		mkdir("{$this->root}/node");
		$this->enableExport("{$this->root}/node");
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::On);
		$this->sqlite($this->resolver, [
			'CREATE TABLE dns_metric_settings (row INTEGER PRIMARY KEY, client_ip INTEGER, epoch TEXT);',
			"INSERT INTO dns_metric_settings VALUES (0,1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');",
		]);
		$GLOBALS['pfb_test_config_read_hook'] = static function (): void {
			PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::Off);
		};
		try {
			$this->assertFalse(pfb_metrics_publish('counter{client_ip="198.51.100.1"} 5', "{$this->root}/node", 10.0,
				['resolver' => str_repeat('a', 32)]));
			$this->assertFileDoesNotExist("{$this->root}/node/pfblockerng.prom");
		} finally {
			unset($GLOBALS['pfb_test_config_read_hook']);
		}
	}

	public function testClientPolicyFenceDoesNotMistakeInterfaceTextForClientLabel(): void
	{
		mkdir("{$this->root}/node");
		$this->enableExport("{$this->root}/node");
		$this->sqlite($this->resolver, [
			'CREATE TABLE resolver (row INTEGER, totalqueries INTEGER, queries INTEGER);',
			'INSERT INTO resolver VALUES (0,5,0);',
			'CREATE TABLE dns_metric_queries (qtype TEXT, transport TEXT, listener_ip TEXT, listener_interface TEXT, client_ip TEXT, count INTEGER);',
			"INSERT INTO dns_metric_queries VALUES ('A','UDP','192.0.2.1','client_ip=lab','',5);",
		]);
		$snapshot = pfb_metrics_collect();
		$body = pfb_metrics_render($snapshot);
		$this->assertStringContainsString('listener_interface="client_ip=lab"', $body);
		$this->assertStringNotContainsString(',client_ip="', $body);
		$this->assertSame(PfbToggle::Off, PfbConfig::read('gen/pfb_metrics_client_ip'));
		$this->assertTrue(pfb_metrics_publish($body, "{$this->root}/node", 10.0, $snapshot['client_policy_epochs']));
		$this->assertSame($body, file_get_contents("{$this->root}/node/pfblockerng.prom"));
	}

	public function testUnrelatedSaveWhileOnDoesNotReconcileUnavailableAccounting(): void
	{
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::On);
		file_put_contents($this->dnsbl, 'corrupt');
		$saved = FALSE;
		$this->assertNull(pfb_metrics_client_save(PfbToggle::On, static function () use (&$saved): bool {
			$saved = TRUE;
			return TRUE;
		}));
		$this->assertTrue($saved);
		$this->assertSame(PfbToggle::On, PfbConfig::read('gen/pfb_metrics_client_ip'));
	}

	public function testDatabaseOffPolicySuppressesClientDespiteSavedOnPreference(): void
	{
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::On);
		$this->sqlite($this->resolver, [
			'CREATE TABLE resolver (row INTEGER, totalqueries INTEGER, queries INTEGER);',
			'INSERT INTO resolver VALUES (0,5,0);',
			'CREATE TABLE dns_metric_queries (qtype TEXT, transport TEXT, listener_ip TEXT, listener_interface TEXT, client_ip TEXT, count INTEGER);',
			"INSERT INTO dns_metric_queries VALUES ('A','UDP','192.0.2.1','LAN','198.51.100.1',2),('A','UDP','192.0.2.1','LAN','198.51.100.2',3);",
			'CREATE TABLE dns_metric_settings (row INTEGER PRIMARY KEY, client_ip INTEGER, epoch TEXT);',
			"INSERT INTO dns_metric_settings VALUES (0,0,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');",
		]);
		$snapshot = pfb_metrics_collect();
		$this->assertTrue($snapshot['source_up']['resolver_db']);
		$this->assertSame([], $snapshot['client_policy_epochs']);
		$this->assertCount(1, $snapshot['resolver_detail']);
		$this->assertSame(5, $snapshot['resolver_detail'][0]['count']);
		$this->assertStringNotContainsString(',client_ip="', pfb_metrics_render($snapshot));
	}

	public function testDetailCountersPreserveLegacyResidual(): void
	{
		$this->sqlite($this->dnsbl, [
			'CREATE TABLE dnsbl (groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER);',
			"INSERT INTO dnsbl VALUES ('Ads', '', 5, 12);",
			'CREATE TABLE dns_metric_blocks (owner TEXT, origin TEXT, groupname TEXT NOT NULL, qtype TEXT NOT NULL, transport TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(owner,origin,groupname,qtype,transport));',
			'CREATE TABLE dnsbl_group_epochs(owner TEXT,origin TEXT,epoch TEXT);',
			"INSERT INTO dnsbl_group_epochs VALUES ('DNSBL_A','custom','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');",
			'CREATE TABLE dns_metric_totals(owner TEXT,origin TEXT,groupname TEXT,count INTEGER);',
			"INSERT INTO dns_metric_totals VALUES ('DNSBL_A','custom','Ads',5);",
			"INSERT INTO dns_metric_blocks VALUES ('DNSBL_A','custom','Ads', 'AAAA', 'DoH', 3), ('DNSBL_A','custom','Ads', 'MX', '', 2);",
		]);
		$this->sqlite($this->resolver, [
			'CREATE TABLE resolver (row INTEGER, totalqueries INTEGER, queries INTEGER);',
			'INSERT INTO resolver VALUES (0, 18, 2);',
			'CREATE TABLE dns_metric_queries (qtype TEXT NOT NULL, transport TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(qtype,transport));',
			"INSERT INTO dns_metric_queries VALUES ('AAAA', 'DoH', 4), ('HTTPS', '', 3);",
		]);

		$s = pfb_metrics_collect();
		$this->assertTrue($s['source_up']['dnsbl_db']);
		$this->assertTrue($s['source_up']['resolver_db']);
		$this->assertCount(2, $s['dnsbl_detail']);
		$this->assertCount(2, $s['resolver_detail']);
		$body = pfb_metrics_render($s);
		$this->assertStringContainsString("pfblockerng_dnsbl_blocked_queries_total{group=\"Ads\"} 7\n", $body);
		$this->assertStringContainsString("pfblockerng_dnsbl_resolver_queries_total 13\n", $body);
		$this->assertStringContainsString("pfblockerng_dnsbl_resolver_queries_total{qtype=\"HTTPS\"} 3\n", $body);
	}

	/** @return array<string,array{0:string}> */
	public static function invalidDetailProvider(): array
	{
		return [
			'negative count' => ["('A', 'UDP', -1)"],
			'noninteger count' => ["('A', 'UDP', 'bad')"],
			'exceeds aggregate' => ["('A', 'UDP', 21)"],
			'combined exceeds aggregate' => ["('A', 'UDP', 12), ('AAAA', '', 9)"],
			'duplicate series' => ["('A', 'UDP', 2), ('A', 'UDP', 3)"],
			'unknown transport' => ["('A', 'QUIC', 1)"],
			'invalid qtype' => ["('client.example', 'UDP', 1)"],
			'out of range qtype' => ["('TYPE65536', 'UDP', 1)"],
			'fractional count' => ["('A', 'UDP', 1.5)"],
			'empty qtype' => ["('', 'UDP', 1)"],
			'null qtype' => ["(NULL, 'UDP', 1)"],
			'null transport' => ["('A', NULL, 1)"],
			'null count' => ["('A', 'UDP', NULL)"],
		];
	}

	#[DataProvider('invalidDetailProvider')]
	public function testInvalidDetailsFailTheSourceInsteadOfExportingFabricatedTotals(string $values): void
	{
		$this->sqlite($this->resolver, [
			'CREATE TABLE resolver (row INTEGER, totalqueries INTEGER, queries INTEGER);',
			'INSERT INTO resolver VALUES (0, 18, 2);',
			'CREATE TABLE dns_metric_queries (qtype TEXT, transport TEXT, count INTEGER);',
			"INSERT INTO dns_metric_queries VALUES {$values};",
		]);

		$s = pfb_metrics_collect();
		$this->assertFalse($s['source_up']['resolver_db']);
		$this->assertNull($s['resolver_queries']);
		$this->assertNull($s['resolver_detail']);
		$this->assertStringNotContainsString('pfblockerng_dnsbl_resolver_queries_total', pfb_metrics_render($s));
	}

	public function testAllTransportsNumericQtypeAndDisabledHostileGroupHaveExactSum(): void
	{
		$group = "bad\"\\group\n\xFF";
		$quoted = SQLite3::escapeString($group);
		$this->sqlite($this->dnsbl, [
			'CREATE TABLE dnsbl (groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER);',
			"INSERT INTO dnsbl VALUES ('{$quoted}', '', 'disabled', 20);",
			'CREATE TABLE dns_metric_blocks (owner TEXT, origin TEXT, groupname TEXT, qtype TEXT, transport TEXT, count INTEGER);',
			'CREATE TABLE dnsbl_group_epochs(owner TEXT,origin TEXT,epoch TEXT);',
			"INSERT INTO dnsbl_group_epochs VALUES ('DNSBL_A','custom','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');",
			'CREATE TABLE dns_metric_totals(owner TEXT,origin TEXT,groupname TEXT,count INTEGER);',
			"INSERT INTO dns_metric_totals VALUES ('DNSBL_A','custom','{$quoted}',12);",
		]);
		foreach (['UDP', 'TCP', 'DoT', 'DoH', 'DoQ', ''] as $transport) {
			$this->sqlite($this->dnsbl, ["INSERT INTO dns_metric_blocks VALUES ('DNSBL_A','custom','{$quoted}', 'TYPE65535', '{$transport}', 2);"]);
		}
		$s = pfb_metrics_collect();
		$this->assertTrue($s['source_up']['dnsbl_db']);
		$this->assertCount(6, $s['dnsbl_detail']);
		$body = pfb_metrics_render($s);
		$this->assertStringNotContainsString('pfblockerng_dnsbl_group_entries', $body);
		$this->assertTrue(mb_check_encoding($body, 'UTF-8'));
		preg_match_all('/^pfblockerng_dnsbl_blocked_queries_total[^\n]* ([0-9]+)$/m', $body, $samples);
		$this->assertSame(20, array_sum(array_map('intval', $samples[1])));
		$this->assertCount(7, $samples[1]);
		foreach (['UDP', 'TCP', 'DoT', 'DoH', 'DoQ'] as $transport) {
			$this->assertStringContainsString('qtype="TYPE65535",transport="' . $transport . '"} 2', $body);
		}
		$this->assertStringContainsString('qtype="TYPE65535"} 2', $body);
	}

	public function testOrphanBlockedDetailsFailOnlyDnsblSource(): void
	{
		$this->sqlite($this->dnsbl, [
			'CREATE TABLE dnsbl (groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER);',
			"INSERT INTO dnsbl VALUES ('Ads', '', 1, 10);",
			'CREATE TABLE dns_metric_blocks (owner TEXT, origin TEXT, groupname TEXT, qtype TEXT, transport TEXT, count INTEGER);',
			'CREATE TABLE dnsbl_group_epochs(owner TEXT,origin TEXT,epoch TEXT);',
			"INSERT INTO dnsbl_group_epochs VALUES ('DNSBL_A','custom','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');",
			'CREATE TABLE dns_metric_totals(owner TEXT,origin TEXT,groupname TEXT,count INTEGER);',
			"INSERT INTO dns_metric_blocks VALUES ('DNSBL_A','custom','Gone', 'A', 'UDP', 1);",
		]);
		$s = pfb_metrics_collect();
		$this->assertFalse($s['source_up']['dnsbl_db']);
		$this->assertTrue($s['source_up']['resolver_db']);
		$this->assertNull($s['dnsbl_groups']);
		$this->assertNull($s['dnsbl_detail']);
		$this->assertStringNotContainsString('pfblockerng_dnsbl_blocked_queries_total', pfb_metrics_render($s));
	}

	public function testCollectReadsDnsblGroupsAndResolverTotals(): void
	{
		$this->sqlite($this->dnsbl, [
			'CREATE TABLE dnsbl ( groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER );',
			"INSERT INTO dnsbl VALUES ('DNSBL_Ads', '2026-10-18 10:00:00', 5000, 17);",
			"INSERT INTO dnsbl VALUES ('Upstream', '2026-10-18 10:00:00', 0, 3);",
			"INSERT INTO dnsbl VALUES ('DNSBL_Malware', '2026-10-18 10:00:00', 'disabled', 9);",
		]);
		$this->sqlite($this->resolver, [
			'CREATE TABLE resolver ( row INTEGER, totalqueries INTEGER, queries INTEGER );',
			'INSERT INTO resolver VALUES ( 0, 40, 2 );',
		]);

		$s = pfb_metrics_collect();

		$this->assertSame([
			['group' => 'DNSBL_Ads', 'entries' => 5000, 'counter' => 17],
			['group' => 'Upstream', 'entries' => 0, 'counter' => 3],
			['group' => 'DNSBL_Malware', 'entries' => NULL, 'counter' => 9],
		], $s['dnsbl_groups']);
		$this->assertSame(42, $s['resolver_queries']);
		$this->assertTrue($s['source_up']['dnsbl_db']);
		$this->assertTrue($s['source_up']['resolver_db']);
	}

	public function testTwoDnsblRowsForOneGroupGiveOneSampleAndTheLastRowWins(): void
	{
		$this->sqlite($this->dnsbl, [
			'CREATE TABLE dnsbl ( groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER );',
			"INSERT INTO dnsbl VALUES ('DNSBL_Ads', '2026-10-18 10:00:00', 5000, 17);",
			"INSERT INTO dnsbl VALUES ('DNSBL_Malware', '2026-10-18 10:00:00', 70, 1);",
			"INSERT INTO dnsbl VALUES ('DNSBL_Ads', '2026-10-18 10:05:00', 6000, 20);",
		]);

		$body = pfb_metrics_render(pfb_metrics_collect());

		$this->assertSame(1, substr_count($body, 'pfblockerng_dnsbl_blocked_queries_total{group="DNSBL_Ads"}'), 'a repeated sample makes Prometheus reject the whole file');
		$this->assertStringContainsString('pfblockerng_dnsbl_blocked_queries_total{group="DNSBL_Ads"} 20', $body);
		$this->assertSame(1, substr_count($body, 'pfblockerng_dnsbl_group_entries{group="DNSBL_Ads"}'));
		$this->assertStringContainsString('pfblockerng_dnsbl_group_entries{group="DNSBL_Ads"} 6000', $body);
		$this->assertStringContainsString('pfblockerng_dnsbl_blocked_queries_total{group="DNSBL_Malware"} 1', $body);
	}

	public function testMissingSqliteFilesGiveEmptyFamiliesAndSourceUp(): void
	{
		$s = pfb_metrics_collect();

		$this->assertSame([], $s['dnsbl_groups']);
		$this->assertNull($s['resolver_queries']);
		$this->assertTrue($s['source_up']['dnsbl_db']);
		$this->assertTrue($s['source_up']['resolver_db']);
	}

	public function testNonSqliteDnsblFileGivesNullAndSourceDown(): void
	{
		file_put_contents($this->dnsbl, str_repeat('not a sqlite database ', 64));

		$s = pfb_metrics_collect();

		$this->assertNull($s['dnsbl_groups']);
		$this->assertFalse($s['source_up']['dnsbl_db']);
	}

	/**
	 * Core answers GetDNSStatus (issue #4459) with the decider's open ledger entries, $dnsbl NULL for no DNSBL served; a NULL $ledger
	 * is a Core that does not answer. Every other Core method goes unanswered.
	 */
	private function deciderLedger(?array $ledger, bool $dnsbl = TRUE): void
	{
		$GLOBALS['pfb_test_core_call'] = $this->core(static fn (string $method): array => $method === 'GetDNSStatus' && $ledger !== NULL
		    ? ['status' => 200, 'error' => NULL, 'body' => ['instance' => str_repeat('a', 32), 'generation' => 1,
		        'outcome' => ['state' => 'serving', 'generation' => 1], 'status' => NULL,
		        'dnsbl' => $dnsbl ? ['entries' => 0, 'regex' => 0, 'rejects' => [], 'ledger' => $ledger] : NULL]]
		    : ['status' => 0, 'body' => NULL, 'error' => 'no Core here']);
	}

	public function testCoreNotAnsweringClearsTheDeciderLedgerSourceAndAnsweringIsUp(): void
	{
		$this->deciderLedger([]);
		$this->assertTrue(pfb_metrics_collect()['source_up']['py_sync_status']);

		$this->deciderLedger(NULL);
		$this->assertFalse(pfb_metrics_collect()['source_up']['py_sync_status']);
	}

	/** @return array<string,array{0:string}> */
	public static function damagedSyncLedgerProvider(): array
	{
		return [
			'not JSON'    => ['{"ip": '],
			'JSON scalar' => ['5'],
			// A list decodes to an array, and flattening it would invent a failing row.
			'JSON list'   => ['[{"ip":{"Alias_v4":{"download":{"message":"x","first_seen":1,"last_seen":2}}}}]'],
		];
	}

	#[DataProvider('damagedSyncLedgerProvider')]
	public function testDamagedSyncLedgerClearsItsSourceAndEmitsNoFailingRows(string $raw): void
	{
		file_put_contents("{$GLOBALS['pfb']['dbdir']}/pfb_sync_status.json", $raw);
		$this->deciderLedger([
			['facility' => 'dnsbl', 'item' => 'dnsbl:DNSBL_Ads', 'stage' => 'script', 'message' => 'm', 'first_seen' => 1, 'last_seen' => 2],
		]);

		$s = pfb_metrics_collect();

		$this->assertFalse($s['source_up']['sync_status']);
		$this->assertTrue($s['source_up']['py_sync_status'], 'the other ledger is independent');
		$this->assertSame([['facility' => 'dnsbl', 'feed' => 'dnsbl:DNSBL_Ads', 'stage' => 'script']], $s['feed_failing']);
	}

	public function testNonFileAtTheSyncLedgerPathClearsItsSource(): void
	{
		mkdir("{$GLOBALS['pfb']['dbdir']}/pfb_sync_status.json");

		$this->assertFalse(pfb_metrics_collect()['source_up']['sync_status']);
	}

	/** @return array<string,array{0:?string}> raw file bytes; NULL leaves the file absent */
	public static function intactSyncLedgerProvider(): array
	{
		return [
			'absent file'  => [NULL],
			'empty file'   => [''],
			'empty ledger' => ['[]'],
		];
	}

	#[DataProvider('intactSyncLedgerProvider')]
	public function testAbsentOrEmptySyncLedgerIsUpWithNoFailingRows(?string $raw): void
	{
		if ($raw !== NULL) {
			file_put_contents("{$GLOBALS['pfb']['dbdir']}/pfb_sync_status.json", $raw);
		}

		$s = pfb_metrics_collect();

		$this->assertTrue($s['source_up']['sync_status']);
		$this->assertSame([], $s['feed_failing']);
	}

	public function testSyncLedgerRowsAndHealthComeFromOneIntactFile(): void
	{
		file_put_contents("{$GLOBALS['pfb']['dbdir']}/pfb_sync_status.json", json_encode([
			'ip' => ['ipv4:Alias_v4' => ['download' => ['message' => 'x', 'first_seen' => 1, 'last_seen' => 2]]],
		]));

		$s = pfb_metrics_collect();

		$this->assertTrue($s['source_up']['sync_status']);
		$this->assertSame([['facility' => 'ip', 'feed' => 'ipv4:Alias_v4', 'stage' => 'download']], $s['feed_failing']);
	}

	public function testFeedFailingListsOpenEntriesFromBothLedgers(): void
	{
		$dbdir = $GLOBALS['pfb']['dbdir'];
		file_put_contents("{$dbdir}/pfb_sync_status.json", json_encode([
			'ip' => ['ipv4:Alias_v4' => ['download' => ['message' => 'x', 'first_seen' => 1, 'last_seen' => 2]]],
		]));
		$this->deciderLedger([
			['facility' => 'dnsbl', 'item' => 'dnsbl:DNSBL_Ads', 'stage' => 'script', 'message' => 'm', 'first_seen' => 1, 'last_seen' => 2],
		]);

		$this->assertSame([
			['facility' => 'ip', 'feed' => 'ipv4:Alias_v4', 'stage' => 'download'],
			['facility' => 'dnsbl', 'feed' => 'dnsbl:DNSBL_Ads', 'stage' => 'script'],
		], pfb_metrics_collect()['feed_failing']);
	}

	public function testTheSameFailureInBothLedgersGivesOneRowAndOneSeries(): void
	{
		file_put_contents("{$GLOBALS['pfb']['dbdir']}/pfb_sync_status.json", json_encode([
			'ip' => ['ipv4:Alias_v4' => ['download' => ['message' => 'x', 'first_seen' => 1, 'last_seen' => 2]]],
		]));
		$this->deciderLedger([
			['facility' => 'ip', 'item' => 'ipv4:Alias_v4', 'stage' => 'download', 'message' => 'm', 'first_seen' => 1, 'last_seen' => 2],
		]);

		$s = pfb_metrics_collect();

		$this->assertSame([['facility' => 'ip', 'feed' => 'ipv4:Alias_v4', 'stage' => 'download']], $s['feed_failing']);
		$this->assertSame(
			1,
			substr_count(pfb_metrics_render($s), 'pfblockerng_feed_failing{facility="ip",feed="ipv4:Alias_v4",stage="download"} 1'),
			'a repeated label set makes the whole file invalid'
		);
	}

	/** @return array{status: int, body: ?array, error: ?string} a fake Core's answer */
	private static function coreAnswers(?array $body, ?string $error = NULL): array
	{
		return ['status' => $body === NULL ? 0 : 200, 'body' => $body, 'error' => $error];
	}

	/** @param array<string, string> $feeds the stored feeds of each type, name => Update Frequency. @return array<string, string> Core's ID of each, by `<type>:<name>` */
	private static function storeFeeds(array $feeds): array
	{
		$ids = [];
		foreach (PFB_FEEDS_SECTIONS as $gtype => $section) {
			$rows = [];
			foreach ($feeds as $name => $cron) {
				$rows[] = ['id' => $id = sprintf('aaaaaaaa-1111-4111-8111-%012d', count($ids)), 'name' => $name, 'cron' => $cron, 'url' => 'https://feed.example/list'];
				$ids["{$gtype}:{$name}"] = "{$gtype}:{$id}";
			}
			config_set_path("installedpackages/{$section}/config", $rows);
		}
		return $ids;
	}

	/** Issue #3941: the per-feed last success is Core's (GetSchedule `lastSuccessfulCheck`), not a PHP state file's; a feed has its name there, not its ID (issue #6119). */
	public function testCollectMapsCoresLastSuccessfulChecksToFeedSuccess(): void
	{
		$ids = self::storeFeeds(['Ads' => '01hour']);
		$asked = [];
		$s = pfb_metrics_collect($this->core(static function (string $method, array $params = []) use (&$asked, $ids): array {
			$asked[] = $method;
			return self::coreAnswers([
				'scheduled' => TRUE, 'feeds' => NULL, 'extras' => [],
				'lastSuccessfulCheck' => [$ids['ipv4:Ads'] => 1, $ids['ipv6:Ads'] => 2, $ids['dnsbl:Ads'] => 3, 'extra:dcc' => 4, 'ipv4:cccccccc-3333-4333-8333-333333333333' => 5],
			]);
		}));

		$this->assertSame(['GetSchedule'], $asked);
		$this->assertSame(['ipv4:Ads_v4' => 1, 'ipv6:Ads_v6' => 2, 'dnsbl:Ads' => 3, 'extra:dcc' => 4], $s['feed_success'], 'a feed that is gone has no name');
		$this->assertTrue($s['source_up']['schedule_state']);
	}

	/** Issue #5886: a manual Update stamps a feed updated Never too, whose age no schedule refreshes; Core's own export leaves it out as well. */
	public function testCollectLeavesOutTheFeedsUpdatedNever(): void
	{
		$ids = self::storeFeeds(['Often' => '01hour', 'Seldom' => 'Never']);

		$s = pfb_metrics_collect($this->core(static fn (): array => self::coreAnswers(['scheduled' => TRUE, 'feeds' => NULL, 'extras' => [],
			'lastSuccessfulCheck' => array_fill_keys(array_values($ids), 1)])));

		$this->assertSame(['ipv4:Often_v4' => 1, 'ipv6:Often_v6' => 1, 'dnsbl:Often' => 1], $s['feed_success']);
		$this->assertTrue($s['source_up']['schedule_state']);
	}

	/** A time the renderer would print as a malformed sample (a string, a float) never reaches it. */
	public function testCollectDropsALastSuccessfulCheckThatIsNoIntegerTime(): void
	{
		$ids = self::storeFeeds(array_fill_keys(['A', 'B', 'C', 'D', 'E'], '01hour'));
		$s = pfb_metrics_collect($this->core(static fn (): array => self::coreAnswers([
			'scheduled' => TRUE, 'feeds' => NULL, 'extras' => [],
			'lastSuccessfulCheck' => [$ids['ipv4:A'] => 1700000000, $ids['ipv4:B'] => '1700000000', $ids['ipv4:C'] => 1.5, $ids['ipv4:D'] => NULL, $ids['ipv4:E'] => TRUE],
		])));

		$this->assertSame(['ipv4:A_v4' => 1700000000], $s['feed_success']);
		$this->assertTrue($s['source_up']['schedule_state']);
	}

	public function testCollectIgnoresTheRetiredPhpScheduleStateFile(): void
	{
		file_put_contents("{$GLOBALS['pfb']['dbdir']}/pfb_schedule_state.json", json_encode(['schema' => 1, 'items' => [
			'dnsbl:DNSBL_Ads' => ['last_successful_check' => 1700000000],
		]]));

		$s = pfb_metrics_collect($this->core(static fn (): array => self::coreAnswers(['scheduled' => TRUE, 'feeds' => NULL, 'extras' => [], 'lastSuccessfulCheck' => []])));

		$this->assertSame([], $s['feed_success'], 'a file the cutover retired is not a source');
		$this->assertTrue($s['source_up']['schedule_state']);
	}

	public function testCollectPublishesVisibleTablesAndHidesVipAndAggregatesByDefault(): void
	{
		file_put_contents("{$GLOBALS['pfb']['pfctl']}.out", implode("\n", [
			"-p-a---\tpfB_Deny_v4",
			"\tAddresses: 1200",
			"-p-a---\tpfB_DNSBL_VIPs",
			"\tAddresses: 1",
			"-p-a---\tpfB_Deny_Aggregated_v4",
			"\tAddresses: 900",
			"-p-a---\tbogon",
			"\tAddresses: 50",
			'',
		]));

		$this->assertSame(['pfB_Deny_v4' => 1200], pfb_metrics_collect()['ip_tables']);
	}

	public function testAggregateTablesAreNeverExportedWhateverTheWidgetSettingIs(): void
	{
		config_set_path('installedpackages/pfblockerngglobal/widget-show_agg', 'on');
		$GLOBALS['pfb']['show_agg'] = TRUE;	// what the widget reads: a collector that passed it on would reveal the aggregate
		file_put_contents("{$GLOBALS['pfb']['pfctl']}.out", implode("\n", [
			"-p-a---\tpfB_Deny_v4",
			"\tAddresses: 1200",
			"-p-a---\tpfB_DNSBL_VIPs",
			"\tAddresses: 1",
			"-p-a---\tpfB_Deny_Aggregated_v4",
			"\tAddresses: 900",
			'',
		]));

		$this->assertSame(['pfB_Deny_v4' => 1200], pfb_metrics_collect()['ip_tables'], 'the dashboard checkbox must not add series');
	}

	public function testRulePacketsCountVisibleAliasesOnly(): void
	{
		config_set_path('filter/rule', [
			['descr' => 'pfB_Deny_v4 block', 'tracker' => 1001, 'type' => 'block', 'source' => ['address' => 'pfB_Deny_v4']],
			['descr' => 'pfB_DNSBL VIP pass', 'tracker' => 1002, 'type' => 'pass', 'destination' => ['address' => 'pfB_DNSBL_VIPs']],
		]);
		$GLOBALS['pfb_test_pf_rules'] = [
			['tracker' => 1001, 'packets' => 42],
			['tracker' => 1002, 'packets' => 7],
		];

		$this->assertSame(['pfB_Deny_v4' => 42], pfb_metrics_collect()['ip_rule_packets']);
	}

	public function testWritePublishesRenderedFileWithMode0644(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);

		$this->assertTrue(pfb_metrics_write($dir));

		$path = "{$dir}/pfblockerng.prom";
		$this->assertFileExists($path);
		$this->assertSame(0644, fileperms($path) & 0777);
		$this->assertSame(pfb_metrics_render(pfb_metrics_collect()), file_get_contents($path));
		$this->assertSame([], glob("{$dir}/.pfbmetrics_*"), 'no temp file may survive a publish');
	}

	public function testMissingDirReturnsFalseAndLogsOncePerOutage(): void
	{
		$dir = "{$this->root}/node_exporter";
		$this->enableExport($dir);

		$this->assertFalse(pfb_metrics_write($dir));
		$this->assertFalse(pfb_metrics_write($dir));
		$this->assertSame(1, $this->missingLogCount());

		mkdir($dir);
		$this->assertTrue(pfb_metrics_write($dir));
		unlink("{$dir}/pfblockerng.prom");
		rmdir($dir);

		$this->assertFalse(pfb_metrics_write($dir));
		$this->assertSame(2, $this->missingLogCount(), 'a successful write re-arms the once-per-outage log');
	}

	public function testEnableLeavesTheSentinelAndDisableRemovesItAndThePromFile(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->assertFileDoesNotExist($this->sentinel(), 'before: the export starts disabled');

		pfb_metrics_configure_export(TRUE, $dir);
		pfb_metrics_configure_export(TRUE, $dir);

		$this->assertFileExists($this->sentinel(), 'the sentinel is what the Core lane tests before it runs the verb');
		file_put_contents("{$dir}/pfblockerng.prom", 'stale');

		pfb_metrics_configure_export(FALSE, $dir);

		$this->assertFileDoesNotExist($this->sentinel());
		$this->assertFileDoesNotExist("{$dir}/pfblockerng.prom");
	}

	/** Retiring the crontab is pfblockerng_retire_cron_jobs()'s job: neither direction may add, change or remove an entry, or call install_cron_job(). */
	public function testConfiguringTheExportNeverTouchesTheCrontab(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$legacy = '/usr/local/bin/php /usr/local/www/pfblockerng/pfblockerng.php metrics >> /dev/null 2>&1';
		config_set_path('cron/item/0', ['minute' => '*', 'hour' => '*', 'mday' => '*', 'month' => '*', 'wday' => '*', 'who' => 'root', 'command' => $legacy]);
		$calls = [];
		$GLOBALS['pfb_test_install_cron_hook'] = static function (string $command, bool $active) use (&$calls): void {
			$calls[] = [$command, $active];
		};

		try {
			pfb_metrics_configure_export(TRUE, $dir);
			pfb_metrics_configure_export(FALSE, $dir);
		} finally {
			unset($GLOBALS['pfb_test_install_cron_hook']);
		}

		$this->assertSame([], $calls, 'install_cron_job() was called');
		$this->assertSame([$legacy], array_column($this->cronItems(), 'command'), 'the crontab must be left as found');
	}

	public function testThrowingSourceIsDownWhileTheOtherSourcesStillPublish(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);
		file_put_contents("{$this->root}/pfctl.out", "-p-a---\tpfB_Deny_v4\n\tAddresses: 1200\n");
		config_set_path('filter/rule', ['not-an-array']);	// makes pfb_rule_alias_packets() throw a TypeError

		$this->assertTrue(pfb_metrics_write($dir));

		$published = (string) file_get_contents("{$dir}/pfblockerng.prom");
		$this->assertStringContainsString('pfblockerng_metrics_source_up{source="pf_rules"} 0', $published);
		$this->assertStringContainsString('pfblockerng_metrics_source_up{source="pfctl"} 1', $published);
		$this->assertStringContainsString('pfblockerng_ip_table_entries{table="pfB_Deny_v4"} 1200', $published);
		$this->assertStringNotContainsString('pfblockerng_ip_rule_packets_total', $published);
		$this->assertSame([], glob("{$dir}/.pfbmetrics_*"), 'no temp file may survive a publish');
	}

	public function testDirectoryAtTargetFailsPublishAndLeavesNoTempFile(): void
	{
		$dir = "{$this->root}/export";
		mkdir("{$dir}/pfblockerng.prom", 0777, TRUE);
		$this->enableExport($dir);

		$this->assertFalse(pfb_metrics_write($dir));
		$this->assertDirectoryExists("{$dir}/pfblockerng.prom");
		$this->assertSame([], glob("{$dir}/.pfbmetrics_*"));
	}

	public function testDisableClearsTheDirMissingMarker(): void
	{
		$marker = $GLOBALS['pfb']['metrics_dir_missing'];
		file_put_contents($marker, '');

		pfb_metrics_configure_export(FALSE, "{$this->root}/export");

		$this->assertFileDoesNotExist($marker);
	}

	public function testCorruptPassStatusReadsAsNullAndSourceDown(): void
	{
		file_put_contents($GLOBALS['pfb']['pass_status'], 'not json');

		$s = pfb_metrics_collect();

		$this->assertNull($s['pass']);
		$this->assertFalse($s['source_up']['pass_status']);
	}

	public function testACoreThatDoesNotAnswerReadsAsNullAndSourceDown(): void
	{
		$s = pfb_metrics_collect($this->core(static fn (): array => self::coreAnswers(NULL, 'the Core API did not answer: Failed to connect')));

		$this->assertNull($s['feed_success']);
		$this->assertFalse($s['source_up']['schedule_state']);
	}

	public function testACoreThatRefusesTheScheduleReadsAsNullAndSourceDown(): void
	{
		$s = pfb_metrics_collect($this->core(static fn (): array => [
			'status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => 'the settings are not initialized']], 'error' => NULL,
		]));

		$this->assertNull($s['feed_success']);
		$this->assertFalse($s['source_up']['schedule_state']);
	}

	public function testAScheduleWithoutTheLastSuccessfulCheckMapReadsAsSourceDown(): void
	{
		$s = pfb_metrics_collect($this->core(static fn (): array => self::coreAnswers(['scheduled' => TRUE, 'feeds' => NULL, 'extras' => []])));

		$this->assertNull($s['feed_success'], 'an older Core that lacks the map cannot be told from one with no success: it is down');
		$this->assertFalse($s['source_up']['schedule_state']);
	}

	public function testADeciderWithoutTheDnsblIsUpWithNoFailingRows(): void
	{
		$this->deciderLedger([], FALSE);

		$s = pfb_metrics_collect();

		$this->assertTrue($s['source_up']['py_sync_status']);
		$this->assertSame([], $s['feed_failing']);
	}

	public function testPfctlRawReportsTheExitStatusAndKeepsItsOutput(): void
	{
		file_put_contents("{$this->root}/pfctl.out", "-p-a---\tpfB_Deny_v4\n");
		file_put_contents("{$this->root}/pfctl.rc", '3');

		$rc = NULL;
		$lines = pfb_pfctl_tables_raw('', $rc);

		$this->assertSame(3, $rc);
		$this->assertSame(["-p-a---\tpfB_Deny_v4"], $lines);
	}

	public function testPfctlNonZeroExitIsDownWithNoTablesEvenWhenItPrintedOutput(): void
	{
		file_put_contents("{$this->root}/pfctl.out", "-p-a---\tpfB_Deny_v4\n\tAddresses: 1200\n");
		file_put_contents("{$this->root}/pfctl.rc", '1');

		$s = pfb_metrics_collect();

		$this->assertFalse($s['source_up']['pfctl']);
		$this->assertNull($s['ip_tables']);
	}

	public function testPfctlZeroExitWithNoOutputIsUpWithNoTables(): void
	{
		$s = pfb_metrics_collect();

		$this->assertTrue($s['source_up']['pfctl']);
		$this->assertSame([], $s['ip_tables']);
	}

	public function testMissingPfctlBinaryIsDown(): void
	{
		$GLOBALS['pfb']['pfctl'] = "{$this->root}/no-such-pfctl";

		$s = pfb_metrics_collect();

		$this->assertFalse($s['source_up']['pfctl']);
		$this->assertNull($s['ip_tables']);
	}

	/** @return array<string,array{string}> the switch that, turned off, stops DNSBL from running */
	public static function dnsblParentSwitches(): array
	{
		return ['DNSBL off' => ['dnsbl'], 'pfB-DNS off' => ['pfb_dns'], 'package off' => ['enable']];
	}

	#[DataProvider('dnsblParentSwitches')]
	public function testWithDnsblNotRunningBothDatabasesAreSkippedAndReportedUpWithNoSeries(string $switch): void
	{
		$GLOBALS['pfb'][$switch] = PfbToggle::Off;
		$this->sqlite($this->dnsbl, [
			'CREATE TABLE dnsbl ( groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER );',
			"INSERT INTO dnsbl VALUES ('DNSBL_Ads', '2026-10-18 10:00:00', 5000, 17);",
		]);
		file_put_contents($this->resolver, str_repeat('not a sqlite database ', 64));

		$s = pfb_metrics_collect();

		$this->assertNull($s['dnsbl_groups'], 'a readable database must not be read while DNSBL is off');
		$this->assertNull($s['resolver_queries']);
		$this->assertTrue($s['source_up']['dnsbl_db']);
		$this->assertTrue($s['source_up']['resolver_db'], 'a corrupt database must not be read while DNSBL is off');
		$this->assertStringNotContainsString('pfblockerng_dnsbl_', pfb_metrics_render($s));
	}

	public function testWriteWithoutTheEnabledSentinelPublishesNothing(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);

		$this->assertFalse(pfb_metrics_write($dir));

		$this->assertFileDoesNotExist("{$dir}/pfblockerng.prom");
		$this->assertSame([], glob("{$dir}/.pfbmetrics_*"));
	}

	public function testEnableCreatesTheSentinelAndDisableRemovesItWithTheCronAndTheFile(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);

		$this->assertFileDoesNotExist($this->sentinel(), 'before: the export starts disabled');
		$this->wantExport(PfbToggle::On, 'on');
		pfb_metrics_configure_export(TRUE, $dir);
		pfb_metrics_configure_export(TRUE, $dir);
		$this->assertFileExists($this->sentinel(), 'enabling must leave the sentinel');
		$this->assertTrue(pfb_metrics_write($dir));

		pfb_metrics_configure_export(FALSE, $dir);

		$this->assertFileDoesNotExist($this->sentinel());
		$this->assertFileDoesNotExist("{$dir}/pfblockerng.prom");
	}

	public function testARenderedBodyIsNotPublishedAfterTheExportIsDisabled(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);
		$body = pfb_metrics_render(pfb_metrics_collect());	// the run that began before the disable

		pfb_metrics_configure_export(FALSE, $dir);

		$this->assertFalse(pfb_metrics_publish($body, $dir));
		$this->assertFileDoesNotExist("{$dir}/pfblockerng.prom", 'a disable must not be undone by a run that started before it');
		$this->assertSame([], glob("{$dir}/.pfbmetrics_*"));
	}

	public function testPublishWaitsForTheLockAndGivesUpWhileAnotherRunHoldsIt(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);
		$held = fopen($GLOBALS['pfb']['metrics_lock'], 'c');
		$this->assertNotFalse($held);
		$this->assertTrue(flock($held, LOCK_EX));

		try {
			$this->assertFalse(pfb_metrics_publish('held', $dir, 0.05), 'a publish must not run while the lock is held elsewhere');
			$this->assertFileDoesNotExist("{$dir}/pfblockerng.prom");
		} finally {
			flock($held, LOCK_UN);
			fclose($held);
		}

		$this->assertTrue(pfb_metrics_publish('released', $dir, 0.05));
		$this->assertSame('released', file_get_contents("{$dir}/pfblockerng.prom"));
	}

	public function testEnableProceedsWithoutTheLockWhenItIsWedged(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$held = fopen($GLOBALS['pfb']['metrics_lock'], 'c');
		$this->assertNotFalse($held);
		$this->assertTrue(flock($held, LOCK_EX));

		try {
			pfb_metrics_configure_export(TRUE, $dir, 0.05);
		} finally {
			flock($held, LOCK_UN);
			fclose($held);
		}

		$this->assertFileExists($this->sentinel(), 'a wedged lock holder must not block an enable: touching the sentinel races with nothing');
	}

	public function testNonArrayPfRulesReadIsDownWithoutThrowing(): void
	{
		$GLOBALS['pfb_test_pf_rules'] = FALSE;

		$s = pfb_metrics_collect();

		$this->assertFalse($s['source_up']['pf_rules']);
		$this->assertNull($s['ip_rule_packets']);
	}

	public function testNonSqliteResolverFileGivesNullAndSourceDown(): void
	{
		file_put_contents($this->resolver, str_repeat('not a sqlite database ', 64));

		$s = pfb_metrics_collect();

		$this->assertNull($s['resolver_queries']);
		$this->assertFalse($s['source_up']['resolver_db']);
		$this->assertTrue($s['source_up']['dnsbl_db'], 'the other database is independent');
	}

	public function testAggregateRulePacketsAreNeverExportedWhateverTheWidgetSettingIs(): void
	{
		config_set_path('filter/rule', [
			['descr' => 'pfB_Deny_Aggregated_v4 block', 'tracker' => 1001, 'type' => 'block', 'source' => ['address' => 'pfB_Deny_Aggregated_v4']],
			['descr' => 'pfB_DNSBL VIP pass', 'tracker' => 1002, 'type' => 'pass', 'destination' => ['address' => 'pfB_DNSBL_VIPs']],
		]);
		$GLOBALS['pfb_test_pf_rules'] = [
			['tracker' => 1001, 'packets' => 42],
			['tracker' => 1002, 'packets' => 7],
		];
		$this->assertSame([], pfb_metrics_collect()['ip_rule_packets'], 'before: aggregates are hidden while show_agg is off');

		config_set_path('installedpackages/pfblockerngglobal/widget-show_agg', 'on');
		$GLOBALS['pfb']['show_agg'] = TRUE;	// what the widget reads: a collector that passed it on would reveal the aggregate

		$this->assertSame([], pfb_metrics_collect()['ip_rule_packets'], 'the dashboard checkbox must not add series');
	}

	public function testSuccessfulWriteReplacesAnExistingPromFile(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);
		file_put_contents("{$dir}/pfblockerng.prom", 'previous publish');

		$this->assertTrue(pfb_metrics_write($dir));

		$this->assertSame(pfb_metrics_render(pfb_metrics_collect()), file_get_contents("{$dir}/pfblockerng.prom"));
	}

	/**
	 * Starts a second process that takes the metrics lock, announces it, runs $then (PHP; $lock and $argv[2..] are in scope)
	 * and releases. Returns once the lock is held, so the caller acts against a lock that is really taken.
	 *
	 * @return array{0: resource, 1: resource} process and its stdout pipe
	 */
	private function lockHolder(string $then, string ...$args): array
	{
		$code = '$lock = fopen($argv[1], "c"); flock($lock, LOCK_EX); echo "locked\n"; fflush(STDOUT); ' . $then . ' flock($lock, LOCK_UN);';
		$proc = proc_open([PHP_BINARY, '-r', $code, $GLOBALS['pfb']['metrics_lock'], ...$args], [1 => ['pipe', 'w']], $pipes);
		$this->assertIsResource($proc);
		$this->assertSame("locked\n", fgets($pipes[1]), 'the holder must hold the lock before the test acts');
		return [$proc, $pipes[1]];
	}

	/** @param array{0: resource, 1: resource} $holder */
	private function releaseHolder(array $holder): void
	{
		fclose($holder[1]);
		proc_close($holder[0]);
	}

	public function testAWriteWaitingForTheLockIsRefusedWhenTheExportIsDisabledMeanwhile(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);
		// The fake pfctl runs during collection, before the lock is wanted, so it tells the holder the write is under way.
		$started = "{$this->root}/write.started";
		file_put_contents($GLOBALS['pfb']['pfctl'], "#!/bin/sh\ntouch " . escapeshellarg($started) . "\nexit 0\n");
		$holder = $this->lockHolder(
			'for ($i = 0; $i < 500 && !file_exists($argv[2]); $i++) { usleep(10000); } usleep(300000); unlink($argv[3]);',
			$started,
			$this->sentinel()
		);

		try {
			$published = pfb_metrics_write($dir);
		} finally {
			$this->releaseHolder($holder);
		}

		$this->assertFalse($published, 'the enabled check must be made once the lock is held, not before waiting for it');
		$this->assertFileDoesNotExist("{$dir}/pfblockerng.prom");
		$this->assertSame([], glob("{$dir}/.pfbmetrics_*"));
	}

	public function testADisableWaitsForAPublishInFlightWhateverBudgetItIsGivenAndRemovesWhatItWrote(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);
		// A publisher that already passed its sentinel check: it holds the lock for a second and then renames its file into place.
		$holder = $this->lockHolder('usleep(1000000); file_put_contents($argv[2], "late");', "{$dir}/pfblockerng.prom");

		$began = microtime(TRUE);
		try {
			pfb_metrics_configure_export(FALSE, $dir, 0.05);
		} finally {
			$this->releaseHolder($holder);
		}
		$waited = microtime(TRUE) - $began;

		$this->assertGreaterThan(0.5, $waited, 'a disable waits for the lock instead of giving up after the enable budget');
		$this->assertFileDoesNotExist("{$dir}/pfblockerng.prom", 'a disable must wait out a publish in flight, or the file outlives it');
		$this->assertFileDoesNotExist($this->sentinel());
	}

	public function testSyncLedgerWhoseReadLockTimesOutIsDownWithNoRows(): void
	{
		$path = "{$GLOBALS['pfb']['dbdir']}/pfb_sync_status.json";
		file_put_contents($path, json_encode([
			'ip' => ['ipv4:Alias_v4' => ['download' => ['message' => 'x', 'first_seen' => 1, 'last_seen' => 2]]],
		]));
		$writer = fopen($path, 'r');
		$this->assertNotFalse($writer);
		$this->assertTrue(flock($writer, LOCK_EX));

		try {
			$s = pfb_metrics_collect();	// waits out the collector's 5 s read budget
		} finally {
			flock($writer, LOCK_UN);
			fclose($writer);
		}

		$this->assertFalse($s['source_up']['sync_status'], 'a ledger that could not be read is down, not an empty ledger');
		$this->assertSame([], $s['feed_failing']);
	}

	public function testSyncLedgerRowsAreTakenFromTheSnapshotThatSetTheHealth(): void
	{
		$ledger = static fn (string $alias): string => (string) json_encode([
			'ip' => ["ipv4:{$alias}" => ['download' => ['message' => 'x', 'first_seen' => 1, 'last_seen' => 2]]],
		]);
		// Each open of the ledger hands out the next body: a second read would show the second one.
		MetricsLedgerStream::$bodies = [$ledger('First_v4'), $ledger('Second_v4')];
		MetricsLedgerStream::$opens = 0;
		$this->assertTrue(stream_wrapper_register('pfbledger', MetricsLedgerStream::class));
		$GLOBALS['pfb']['dbdir'] = 'pfbledger://db';
		$GLOBALS['pfb']['outpostdir'] = 'pfbledger://db';

		try {
			$s = pfb_metrics_collect();
		} finally {
			stream_wrapper_unregister('pfbledger');
		}

		$this->assertSame(1, MetricsLedgerStream::$opens, 'the ledger must be read once');
		$this->assertTrue($s['source_up']['sync_status']);
		$this->assertSame([['facility' => 'ip', 'feed' => 'ipv4:First_v4', 'stage' => 'download']], $s['feed_failing']);
	}

	public function testTheStateFilesDefaultToUsrLocalEtcWhichSurvivesARamDiskVar(): void
	{
		$keys = ['metrics_enabled', 'metrics_lock', 'metrics_dir_missing', 'metrics_sentinel_missing', 'pass_status'];

		// setUp saved the values the package defined at load, before it pointed them at the sandbox.
		$this->assertSame([
			'metrics_enabled'          => '/usr/local/etc/pfb_metrics_enabled',
			'metrics_lock'             => '/usr/local/etc/pfb_metrics.lock',
			'metrics_dir_missing'      => '/usr/local/etc/pfb_metrics_dir_missing',
			'metrics_sentinel_missing' => '/usr/local/etc/pfb_metrics_sentinel_missing',
			'pass_status'              => '/usr/local/etc/pfb_pass_status.json',
		], array_intersect_key($this->priorPfb, array_flip($keys)));
	}

	public function testAnEnabledExportKeepsPublishingWhenTheRamDiskVarIsWipedAtBoot(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);
		file_put_contents(pfb_pass_status_path(), json_encode(['last_start' => 1700000000, 'last_end' => 0]));
		// use_mfs_tmpvar: /var starts empty at every boot, while config.xml still has the cron entry.
		rmdir_recursive($GLOBALS['pfb']['dbdir']);
		mkdir($GLOBALS['pfb']['dbdir']);

		$this->assertTrue(pfb_metrics_write($dir), 'the sentinel must outlive a wipe of /var, or the export stops silently');
		$this->assertStringContainsString(
			'pfblockerng_update_last_start_timestamp_seconds 1700000000',
			(string) file_get_contents("{$dir}/pfblockerng.prom"),
			'the pass times must outlive it too'
		);
	}

	private function wantExport(PfbToggle $enable, string $option): void
	{
		$GLOBALS['pfb']['enable'] = $enable;
		config_set_path('installedpackages/pfblockerng/config/0/pfb_metrics_export', $option);
	}

	public function testAMissingSentinelWithTheExportWantedIsLoggedOncePerOutageAndNothingIsPublished(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->wantExport(PfbToggle::On, 'on');

		$this->assertFalse(pfb_metrics_write($dir));
		$this->assertFalse(pfb_metrics_write($dir));

		$this->assertSame(1, $this->logCount(self::NO_SENTINEL), 'the cron runs every minute: one line per outage, not per run');
		$this->assertSame(1, $this->logCount("use 'Run Now' on 'Update' to restore it"), 'an Update restores it; an unchanged General save starts none (issue #4800)');
		$this->assertFileDoesNotExist($this->sentinel(), 'recreating it here would undo a disable');
		$this->assertFileDoesNotExist("{$dir}/pfblockerng.prom");

		$this->enableExport($dir);
		$this->assertTrue(pfb_metrics_write($dir));
		unlink($this->sentinel());

		$this->assertFalse(pfb_metrics_write($dir));
		$this->assertSame(2, $this->logCount(self::NO_SENTINEL), 'a successful publish re-arms the log');
	}

	/** @return array<string,array{0:PfbToggle,1:string}> */
	public static function exportNotWantedProvider(): array
	{
		return [
			'master switch off' => [PfbToggle::Off, 'on'],
			'option off'        => [PfbToggle::On, ''],
		];
	}

	#[DataProvider('exportNotWantedProvider')]
	public function testAMissingSentinelIsNotLoggedWhileTheExportIsNotWanted(PfbToggle $enable, string $option): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->wantExport($enable, $option);

		$this->assertFalse(pfb_metrics_write($dir));

		$this->assertSame(0, $this->logCount(self::NO_SENTINEL));
	}

	public function testDisableClearsTheSentinelMissingMarker(): void
	{
		$marker = $GLOBALS['pfb']['metrics_sentinel_missing'];
		file_put_contents($marker, '');

		pfb_metrics_configure_export(FALSE, "{$this->root}/export");

		$this->assertFileDoesNotExist($marker, 're-enabling must log the next outage, not inherit this one');
	}

	#[DataProvider('exportNotWantedProvider')]
	public function testAStaleSentinelDoesNotAuthorizeAPublishWhileTheSettingsTurnTheExportOff(PfbToggle $enable, string $option): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);	// the sentinel a sync left
		$this->wantExport($enable, $option);	// then the settings turned the export off, but that sync returned before reconciling the cron

		$this->assertFalse(pfb_metrics_write($dir));
		$this->assertFalse(pfb_metrics_write($dir));

		$this->assertFileDoesNotExist("{$dir}/pfblockerng.prom", 'a stale sentinel must not outvote the stored disable');
		$this->assertSame([], glob("{$dir}/.pfbmetrics_*"));
		$this->assertFileDoesNotExist($this->sentinel(), 'the stale sentinel is removed');
		$this->assertSame(1, $this->logCount(self::STALE_SENTINEL), 'one line, not one per cron run');
	}

	public function testASymlinkedTextfileDirIsRefusedAndLoggedOncePerOutage(): void
	{
		$target = "{$this->root}/elsewhere";
		mkdir($target);
		$dir = "{$this->root}/node_exporter";
		symlink($target, $dir);
		$this->enableExport($dir);

		$this->assertFalse(pfb_metrics_write($dir));
		$this->assertFalse(pfb_metrics_write($dir));

		$this->assertSame([], array_values(array_diff(scandir($target), ['.', '..'])), 'nothing may be created through the link');
		$this->assertSame(1, $this->logCount(self::SYMLINK));
	}

	public function testDisableDoesNotUnlinkThroughASymlinkedTextfileDir(): void
	{
		$target = "{$this->root}/elsewhere";
		mkdir($target);
		file_put_contents("{$target}/pfblockerng.prom", 'not ours');
		$dir = "{$this->root}/node_exporter";
		symlink($target, $dir);

		pfb_metrics_configure_export(FALSE, $dir);

		$this->assertSame('not ours', file_get_contents("{$target}/pfblockerng.prom"));
	}

	public function testPublishRemovesStaleTempFilesAndKeepsFreshOnes(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);
		touch("{$dir}/.pfbmetrics_stale", time() - 400);	// a run killed between tempnam() and rename()
		touch("{$dir}/.pfbmetrics_fresh", time() - 30);
		touch("{$dir}/other.prom", time() - 400);

		$this->assertTrue(pfb_metrics_publish('body', $dir));

		$this->assertSame(
			['.pfbmetrics_fresh', 'other.prom', 'pfblockerng.prom'],
			array_values(array_diff(scandir($dir), ['.', '..'])),
			'only an old temp file goes: not a fresh one, and not another collector\'s file'
		);
	}

	// The textfile directory can change to a link between pfb_metrics_write()'s check and the publish; the publish acts only
	// inside the real directory at that path, so nothing is created, replaced or removed through the link.
	public function testPublishThroughATextfileDirSwappedForALinkCreatesNothingThere(): void
	{
		$target = "{$this->root}/elsewhere";
		mkdir($target);
		$dir = "{$this->root}/node_exporter";
		symlink($target, $dir);
		$this->enableExport($dir);

		$this->assertFalse(pfb_metrics_publish('body', $dir));

		$this->assertSame([], array_values(array_diff(scandir($target), ['.', '..'])), 'nothing may be created through the link');
	}

	public function testRefusedClientPolicyDoesNotRemoveAFileThroughASwappedTextfileDir(): void
	{
		$target = "{$this->root}/elsewhere";
		mkdir($target);
		file_put_contents("{$target}/pfblockerng.prom", 'not ours');
		$dir = "{$this->root}/node_exporter";
		symlink($target, $dir);
		$this->enableExport($dir);

		// A client-labelled body with no policy epochs is refused, and the refusal clears the published file.
		$this->assertFalse(pfb_metrics_publish('counter{client_ip="198.51.100.1"} 5', $dir));

		$this->assertSame('not ours', file_get_contents("{$target}/pfblockerng.prom"));
	}

	// The temp file is created with its final mode, so a restrictive umask in the calling process cannot hide the export.
	public function testPublishedFileIsWorldReadableUnderARestrictiveUmask(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);
		$umask = umask(0027);
		try {
			$this->assertTrue(pfb_metrics_publish('body', $dir));
			$this->assertSame(0027, umask(), "the publish did not give the caller's umask back");
		} finally {
			umask($umask);
		}

		$this->assertSame(0644, fileperms("{$dir}/pfblockerng.prom") & 0777);
		$this->assertSame('body', file_get_contents("{$dir}/pfblockerng.prom"));
		$this->assertSame([], glob("{$dir}/.pfbmetrics_*"), 'no temp file may survive a publish');
	}

	/** The source text of pfb_metrics_publish() from its try block on: the policy read, the directory guard and the write. */
	private function publishSourceFromTry(): string
	{
		$fn = new ReflectionFunction('pfb_metrics_publish');
		$lines = array_slice(file((string) $fn->getFileName()) ?: [], $fn->getStartLine() - 1, $fn->getEndLine() - $fn->getStartLine() + 1);
		$source = implode('', $lines);
		$start = strpos($source, "\ttry {\n");
		$this->assertIsInt($start, 'the publish no longer has a try block');
		return substr($source, $start);
	}

	// The temp file must be created exclusively, written through that one handle and renamed into place: a reopen by name,
	// a chmod by name or a tempnam() would follow a link at the name. A swap landing after the guard cannot be
	// interleaved deterministically, so these calls are pinned in the source of the publish itself.
	public function testPublishCreatesItsTempFileExclusivelyAndNeverReopensOrChmodsByName(): void
	{
		$source = $this->publishSourceFromTry();

		$this->assertSame(1, preg_match_all('/\bfopen\(/', $source), 'the publish must open exactly one file');
		$this->assertStringContainsString("fopen(\$tmp, 'x')", $source, 'the temp file must be an exclusive create');
		$this->assertSame(
			0,
			preg_match('/\b(file_put_contents|tempnam|tmpfile|chmod|chown|chgrp|touch|copy|symlink|link)\s*\(/', $source, $call),
			'the publish must not open, create or change a file by name: ' . ($call[0] ?? '')
		);
		$this->assertStringContainsString('umask(0022)', $source, 'the temp file gets its final mode at creation');
		$this->assertMatchesRegularExpression('/\$written\s*!==\s*strlen\(\$body\)/', $source, 'a short write must fail the publish');
		$this->assertMatchesRegularExpression('/rename\(\$tmp, \'pfblockerng\.prom\'\)/', $source, 'the temp file must be renamed by relative names');
	}

	// After the guard has changed into the textfile directory every name is relative to it. A directory given as a relative
	// path makes any name still built from it miss, with no swap needed.
	public function testPublishWorksByRelativeNamesInsideTheCheckedDirectory(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);
		touch("{$dir}/.pfbmetrics_stale", time() - 400);
		$cwd = getcwd();
		chdir($this->root);
		try {
			$published = pfb_metrics_publish('body', 'export');
			$refused = pfb_metrics_publish('counter{client_ip="198.51.100.1"} 5', 'export');
		} finally {
			chdir($cwd);
		}

		$this->assertTrue($published, 'the publish must rename inside the directory it changed into');
		$this->assertFalse($refused);
		$this->assertFileDoesNotExist("{$dir}/.pfbmetrics_stale", 'the stale sweep must look inside the checked directory');
		$this->assertFileDoesNotExist("{$dir}/pfblockerng.prom", 'a refused client policy must remove the file inside the checked directory');
		$this->assertSame([], glob("{$dir}/.pfbmetrics_*"));
	}

	// pfSense's include path starts with the working directory: anything but the publish's own file operations that runs
	// with it inside the textfile directory could load a file the directory's owner put there.
	public function testPublishReadsTheConfigOutsideTheTextfileDirectory(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);
		$cwd = getcwd();
		$seen = [];
		$GLOBALS['pfb_test_config_read_hook'] = static function () use (&$seen): void {
			$seen[] = getcwd();
		};
		try {
			pfb_metrics_publish('counter{client_ip="198.51.100.1"} 5', $dir);
		} finally {
			unset($GLOBALS['pfb_test_config_read_hook']);
		}

		$this->assertNotSame([], $seen, 'the client policy was not read from the configuration');
		$this->assertSame([$cwd], array_unique($seen), 'the configuration was read from inside the textfile directory');
	}

	// The enabled marker and the logs are absolute paths in production; here they are relative to a directory the test moves into, so a
	// step that runs from inside the textfile directory looks for them there and misses.
	private function relativeStatePaths(): void
	{
		$pfb = &$GLOBALS['pfb'];
		mkdir("{$this->root}/state");
		$pfb['metrics_enabled'] = 'state/pfb_metrics_enabled';
		$pfb['metrics_sentinel_missing'] = 'state/pfb_metrics_sentinel_missing';
		$pfb['errlog'] = 'state/error.log';
	}

	public function testPublishChecksTheSentinelOutsideTheTextfileDirectory(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->enableExport($dir);
		$this->relativeStatePaths();
		touch("{$this->root}/state/pfb_metrics_enabled");
		$cwd = getcwd();
		chdir($this->root);
		try {
			$published = pfb_metrics_publish('body', $dir);
		} finally {
			chdir($cwd);
		}

		$this->assertTrue($published, 'the enabled marker was looked for from inside the textfile directory');
		$this->assertFileExists("{$dir}/pfblockerng.prom");
	}

	public function testPublishLogsAMissingSentinelAndRemovesAStaleOneOutsideTheTextfileDirectory(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$this->wantExport(PfbToggle::On, 'on');
		$this->relativeStatePaths();
		$cwd = getcwd();
		chdir($this->root);
		try {
			$this->assertFalse(pfb_metrics_publish('body', $dir));
			$this->assertFileExists("{$this->root}/state/pfb_metrics_sentinel_missing", 'the outage marker was written from inside the textfile directory');
			$this->assertStringContainsString(self::NO_SENTINEL, (string) file_get_contents("{$this->root}/state/error.log"));

			touch("{$this->root}/state/pfb_metrics_enabled");
			$this->wantExport(PfbToggle::On, '');
			$this->assertFalse(pfb_metrics_publish('body', $dir));
			$this->assertFileDoesNotExist("{$this->root}/state/pfb_metrics_enabled", 'the stale marker was removed from inside the textfile directory');
			$this->assertStringContainsString(self::STALE_SENTINEL, (string) file_get_contents("{$this->root}/state/error.log"));
		} finally {
			chdir($cwd);
		}

		$this->assertSame([], glob("{$dir}/*"), 'nothing but the publish\'s own files may be created in the textfile directory');
		$this->assertDirectoryDoesNotExist("{$dir}/state");
	}

	public function testPublishLeavesTheWorkingDirectoryWhereItFoundIt(): void
	{
		$dir = "{$this->root}/export";
		mkdir($dir);
		$link = "{$this->root}/node_exporter";
		symlink($dir, $link);
		$this->enableExport($dir);
		$cwd = getcwd();

		$this->assertTrue(pfb_metrics_publish('body', $dir));
		$this->assertSame($cwd, getcwd(), 'a successful publish moved the working directory');
		$this->assertFalse(pfb_metrics_publish('counter{client_ip="198.51.100.1"} 5', $dir));
		$this->assertSame($cwd, getcwd(), 'a refused client policy moved the working directory');
		$this->assertFalse(pfb_metrics_publish('body', $link));
		$this->assertSame($cwd, getcwd(), 'a swapped directory moved the working directory');
	}
}

/**
 * Serves pfb_sync_status.json from memory under pfbledger://, one queued body per open, and counts the opens.
 * Everything else under the scheme does not exist.
 */
final class MetricsLedgerStream
{
	/** @var list<string> */
	public static array $bodies = [];
	public static int $opens = 0;
	/** @var resource|null set by PHP */
	public $context;
	private string $body = '';
	private int $pos = 0;

	private static function isLedger(string $path): bool
	{
		return str_ends_with($path, '/pfb_sync_status.json');
	}

	public function stream_open(string $path, string $mode, int $options, ?string &$opened_path): bool
	{
		if (!self::isLedger($path)) {
			return FALSE;
		}
		$this->body = self::$bodies[min(self::$opens, count(self::$bodies) - 1)];
		self::$opens++;
		return TRUE;
	}

	public function stream_read(int $count): string
	{
		$chunk = substr($this->body, $this->pos, $count);
		$this->pos += strlen($chunk);
		return $chunk;
	}

	public function stream_eof(): bool
	{
		return $this->pos >= strlen($this->body);
	}

	public function stream_lock(int $operation): bool
	{
		return TRUE;
	}

	public function stream_close(): void
	{
	}

	/** @return array<string,int> */
	public function stream_stat(): array
	{
		return ['mode' => 0100644, 'size' => strlen($this->body)];
	}

	/** @return array<string,int>|false */
	public function url_stat(string $path, int $flags): array|false
	{
		return self::isLedger($path) ? ['mode' => 0100644, 'size' => 0] : FALSE;
	}
}
