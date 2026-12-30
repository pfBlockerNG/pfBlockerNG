<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4449: PHP saves the DNSBL statistics and the client-IP setting's database half only through Core's API
 * (SaveDNSBLStats, MetricsClientReconcile). PHP keeps the order of the setting's save around the config.xml write, the
 * metrics lock and the textfile unlink; Core's acknowledgement decides each step. go/pfb_core/dns_stats_write_test.go pins
 * what Core does to the databases.
 */
#[CoversFunction('pfb_metrics_client_save')]
#[CoversFunction('pfb_metrics_client_reconcile')]
#[CoversFunction('pfb_metrics_client_collecting')]
#[CoversFunction('pfb_metrics_client_apply')]
#[CoversFunction('dnsbl_save_stats')]
#[CoversFunction('pfb_outpost_dnsbl_stats')]
final class CoreStatisticsWritesTest extends TestCase
{
	private const EPOCH = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

	private string $root;
	private array $priorPfb;
	private array $priorConfig;
	/** @var list<array{0: string, 1: array}> every call to Core, its requestId left out */
	private array $calls = [];
	/** @var list<string> what happened, in order: each config.xml write and each call to Core */
	private array $events = [];
	/** @var array<string, array|callable> Core's answer per method; a method not listed is not answered */
	private array $answers = [];

	protected function setUp(): void
	{
		$this->priorPfb = $GLOBALS['pfb'];
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [];
		$this->root = sys_get_temp_dir() . '/pfb_core_stats_writes_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir("{$this->root}/node", 0700, TRUE) && mkdir("{$this->root}/pfb", 0700));
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], [
			'dbdir' => $this->root, 'outpostdir' => $this->root,
			'dnsbl_file' => "{$this->root}/dnsbl", 'dnsbldir' => $this->root,
			'pending_marker' => "{$this->root}/pending",
			'log' => "{$this->root}/pfblockerng.log",
			'errlog' => "{$this->root}/error.log",
			'metrics_lock' => "{$this->root}/metrics.lock",
			'dnsbl' => PfbToggle::On,
			'dnsbl_idn' => PfbIdnMode::Off,
			'dnsbl_tld_allow' => PfbToggle::Off,
		]);
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params): array {
			unset($params['requestId']);
			$this->calls[] = [$method, $params];
			$this->events[] = $method . (isset($params['on']) ? ($params['on'] ? ' on' : ' off') : '');
			$answer = $this->answers[$method] ?? ['status' => 0, 'body' => NULL, 'error' => 'the Core API did not answer'];
			return is_callable($answer) ? $answer($params) : $answer;
		};
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->priorPfb;
		$GLOBALS['config'] = $this->priorConfig;
		unset($GLOBALS['pfb_test_core_call']);
		rmdir_recursive($this->root);
	}

	private static function ack(array $body = []): array
	{
		return ['status' => 200, 'body' => $body, 'error' => NULL];
	}

	private static function refusal(string $message): array
	{
		return ['status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => $message]], 'error' => NULL];
	}

	/** The config.xml write the save asks for: it stores $desired and answers $written. */
	private function persist(PfbToggle $desired, bool $written = TRUE): Closure
	{
		return function () use ($desired, $written): bool {
			$this->events[] = 'persist';
			if ($written) {
				PfbConfig::write('gen/pfb_metrics_client_ip', $desired);
			}
			return $written;
		};
	}

	/** @return list<bool> the `on` of each MetricsClientReconcile Core was asked for */
	private function reconciles(): array
	{
		return array_map(static fn (array $call): bool => $call[1]['on'], array_values(array_filter($this->calls,
			static fn (array $call): bool => $call[0] === 'MetricsClientReconcile')));
	}

	/**
	 * Scenario: Core is down while the owner turns client-IP reporting off.
	 * Given the setting stored on and a published textfile, when Save asks for off, then Save fails, config.xml still says on and
	 * the textfile stays: nothing purged the client addresses, so nothing may claim they are gone.
	 */
	public function testTurningClientIpOffWhileCoreIsDownFailsTheSaveAndKeepsItOn(): void
	{
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::On);
		file_put_contents("{$this->root}/node/pfblockerng.prom", 'body');

		$error = pfb_metrics_client_save(PfbToggle::Off, $this->persist(PfbToggle::Off), "{$this->root}/node");

		$this->assertStringContainsString('still enabled', (string) $error);
		$this->assertStringContainsString('the Core API did not answer', (string) $error);
		$this->assertSame(['MetricsClientReconcile off'], $this->events, 'no config.xml write without the purge');
		$this->assertSame(PfbToggle::On, PfbConfig::read('gen/pfb_metrics_client_ip'));
		$this->assertFileExists("{$this->root}/node/pfblockerng.prom");
	}

	/**
	 * Scenario: the purge is acknowledged but pfSense refuses the config.xml write.
	 * Then Core is asked to grant again (the compensation), the textfile is gone, and Save reports the setting still on.
	 */
	public function testARefusedConfigWriteOnTheWayOffIsCompensatedThroughCore(): void
	{
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::On);
		file_put_contents("{$this->root}/node/pfblockerng.prom", 'body');
		$this->answers['MetricsClientReconcile'] = self::ack();

		$error = pfb_metrics_client_save(PfbToggle::Off, $this->persist(PfbToggle::Off, FALSE), "{$this->root}/node");

		$this->assertSame(['MetricsClientReconcile off', 'persist', 'MetricsClientReconcile on'], $this->events);
		$this->assertStringContainsString('refused the configuration write', (string) $error);
		$this->assertStringContainsString('still enabled', (string) $error);
		$this->assertSame(PfbToggle::On, PfbConfig::read('gen/pfb_metrics_client_ip'));
		$this->assertFileDoesNotExist("{$this->root}/node/pfblockerng.prom", 'the purge removed what was published');
	}

	/**
	 * Scenario: the write is refused and Core refuses the compensation too.
	 * Then the message says what Core reports collecting, not that the setting is still on.
	 */
	public function testARefusedCompensationSaysWhatCoreReportsCollecting(): void
	{
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::On);
		$this->answers['MetricsClientReconcile'] = static fn (array $params): array => $params['on']
			? self::refusal('the Resolver statistics: database is locked') : self::ack();
		$this->answers['GetDNSBLStats'] = self::ack(['groups' => [], 'totals' => [], 'owners' => [], 'detail' => [], 'clientEpoch' => self::EPOCH]);
		$this->answers['GetResolverStats'] = self::ack(['resolver' => [], 'detail' => [], 'lastClear' => ['ip' => '', 'dnsbl' => ''], 'clientEpoch' => '']);

		$error = (string) pfb_metrics_client_save(PfbToggle::Off, $this->persist(PfbToggle::Off, FALSE), "{$this->root}/node");

		$this->assertSame([FALSE, TRUE], $this->reconciles());
		$this->assertStringContainsString('the Resolver statistics: database is locked', $error);
		$this->assertStringContainsString('client-IP collection is permitted in: the DNSBL statistics', $error);
		$this->assertStringContainsString('next Update', $error);
		$this->assertStringNotContainsString('still enabled', $error);
	}

	/** When the read-back cannot reach Core either, collection is not ruled out anywhere: never reported as off. */
	public function testACollectionStateCoreCannotReportIsUnknown(): void
	{
		$this->assertSame('client-IP collection could not be ruled out in: the DNSBL statistics, the Resolver statistics (policy unreadable)',
			pfb_metrics_client_collecting());
	}

	/** Turning client IPs on: config.xml says so before Core grants anything, so a refused write grants nothing. */
	public function testTurningClientIpOnWritesTheConfigurationBeforeCoreGrants(): void
	{
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::Off);
		$this->answers['MetricsClientReconcile'] = self::ack();

		$this->assertNull(pfb_metrics_client_save(PfbToggle::On, $this->persist(PfbToggle::On), "{$this->root}/node"));
		$this->assertSame(['persist', 'MetricsClientReconcile on'], $this->events);

		$this->events = [];
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::Off);
		$this->assertStringContainsString('refused the configuration write',
			(string) pfb_metrics_client_save(PfbToggle::On, $this->persist(PfbToggle::On, FALSE), "{$this->root}/node"));
		$this->assertSame(['persist'], $this->events, 'a refused write asks Core for nothing');
	}

	/** On is saved but Core cannot grant yet: the save stands, and the log says what Core reports and that the Update applies it. */
	public function testTurningClientIpOnWhileCoreRefusesSavesAndLogsWhatCollects(): void
	{
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::Off);
		$this->answers['MetricsClientReconcile'] = self::refusal('the DNSBL statistics: database is locked');

		$this->assertNull(pfb_metrics_client_save(PfbToggle::On, $this->persist(PfbToggle::On), "{$this->root}/node"));

		$this->assertSame(PfbToggle::On, PfbConfig::read('gen/pfb_metrics_client_ip'));
		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('saved as enabled, but unavailable: the DNSBL statistics: database is locked', $log);
		$this->assertStringContainsString('next Update', $log);
	}

	/** Issue #6360: the refused save is shown on the General page, in the language of the UI; what is logged is English. */
	public function testOnlyThePageGetsTheReasonInTheLanguageOfTheUi(): void
	{
		$this->answers['MetricsClientReconcile'] = ['status' => 0, 'body' => NULL, 'error' => 'no answer',
			'say' => static fn(): string => isset($GLOBALS['pfb_text_english']) ? 'no answer' : 'keine Antwort'];
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::On);
		$this->assertStringContainsString('changed: keine Antwort.', (string) pfb_metrics_client_save(PfbToggle::Off, $this->persist(PfbToggle::Off), "{$this->root}/node"));

		pfb_metrics_client_apply();
		$this->assertStringContainsString('could not be applied: no answer', (string) file_get_contents($GLOBALS['pfb']['log']));

		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::Off);
		$this->assertNull(pfb_metrics_client_save(PfbToggle::On, $this->persist(PfbToggle::On), "{$this->root}/node"));
		$this->assertStringContainsString('saved as enabled, but no answer: ', (string) file_get_contents($GLOBALS['pfb']['log']));
	}

	/** The apply grants through Core. */
	public function testTheApplyGrantsThroughCore(): void
	{
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::On);
		$this->answers['MetricsClientReconcile'] = self::ack();
		unset($GLOBALS['pfb_test_config_read_calls']);

		pfb_metrics_client_apply();

		$this->assertSame([TRUE], $this->reconciles());
		$this->assertSame([[FALSE, FALSE]], $GLOBALS['pfb_test_config_read_calls'], 'the permission is the one config.xml holds, never an older cache');
	}

	/** The DNSBL statistics are Core's to write: PHP hands it the groups, the active ones and the configured ones. */
	public function testSavingTheDnsblStatisticsHandsTheGroupsToCore(): void
	{
		$GLOBALS['pfb']['dnsbl_info_stats'] = [['groupname' => 'DNSBL_A', 'timestamp' => '2026-01-01 00:00:00', 'entries' => 5, 'counter' => 0],
			['groupname' => 'DNSBL_B', 'timestamp' => '2026-01-01 00:00:00', 'entries' => 'disabled', 'counter' => 0]];
		$GLOBALS['pfb']['alias_dnsbl_all'] = ['DNSBL_A'];
		$GLOBALS['pfb']['alias_dnsbl_configured'] = ['DNSBL_A', 'DNSBL_B'];
		$this->answers['SaveDNSBLStats'] = self::ack();

		$this->assertTrue(dnsbl_save_stats());
		$GLOBALS['pfb']['alias_dnsbl_configured'] = NULL;
		$this->assertTrue(dnsbl_save_stats());

		$groups = [['name' => 'DNSBL_A', 'timestamp' => '2026-01-01 00:00:00', 'entries' => '5'],
			['name' => 'DNSBL_B', 'timestamp' => '2026-01-01 00:00:00', 'entries' => 'disabled']];
		$this->assertSame([
			['SaveDNSBLStats', ['groups' => $groups, 'active' => ['DNSBL_A'], 'configured' => ['DNSBL_A', 'DNSBL_B']]],
			['SaveDNSBLStats', ['groups' => $groups, 'active' => ['DNSBL_A'], 'configured' => NULL]],
		], $this->calls, 'an unknown configuration is sent as null, so Core deletes nothing');
	}

	/**
	 * Scenario: an accounting failure before a Resolver reload.
	 * When Core refuses the DNSBL statistics, the apply's accounting fails: the retry is recorded, and no change is marked pending:
	 * the apply fails, and Core owes it (issue #4598).
	 */
	public function testCoreRefusingTheStatisticsIsAnAccountingFailure(): void
	{
		$this->answers['SaveDNSBLStats'] = self::refusal('the DNSBL statistics cannot be saved: database is locked');
		$this->assertFileDoesNotExist("{$this->root}/pfb/pfb_dnsbl.reload", 'before: no retry is recorded');

		$this->assertFalse(pfb_outpost_dnsbl_stats([['name' => 'A', 'entries' => 5, 'changed' => FALSE]]));

		$this->assertContains('SaveDNSBLStats', array_column($this->calls, 0));
		$this->assertTrue($GLOBALS['pfb']['dnsbl_accounting_failed']);
		$this->assertSame('accounting', @file_get_contents("{$this->root}/pfb/pfb_dnsbl.reload"));
		$this->assertFalse(pfb_pending_changes(), 'Core owes the failed apply: nothing is marked pending');
		$this->assertStringContainsString('Saving DNSBL statistics failed: unavailable: the DNSBL statistics cannot be saved',
			(string) @file_get_contents($GLOBALS['pfb']['errlog']));
	}
}
