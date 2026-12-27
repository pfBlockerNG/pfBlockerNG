<?php

declare(strict_types=1);

require_once __DIR__ . '/support/ProcessRunner.php';
require_once __DIR__ . '/PageStatementLoader.php';
require_once __DIR__ . '/ConfigXmlDiskTrait.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Issues #3913, #3924: every page that writes a `settings/dns` field asks Core's dry run (ValidateSettings) after its own checks and
 * its in-memory writes and before write_config(), and tells Core (SettingsChanged: it reads config.xml through its settings adapter)
 * after a successful write_config() only. A Core refusal is shown as input errors and nothing is written; a Core that does not
 * answer never blocks the save and leaves the failure for DNS General to show. The writers: DNS > General (`dnsbl/pfb_py_reply`),
 * DNS > DNSBL (the other DNSBL fields) and General (`gen/pfb_metrics_client_ip`).
 *
 * The saves of DNS > General and DNS > DNSBL are the pages' real POST code (support/DnsSaveWorker.php, DnsblSaveWorker.php) and
 * General's is the page's own save region run in-process (pfb_test_general_save()); each talks to a Core stand-in (support/CoreSettingsStandIn.php) that
 * answers from a script and records every request it gets.
 */
final class CoreSettingsPageSavesTest extends TestCase
{
	use ConfigXmlDiskTrait;

	private const DNS_PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_dns_general.php';
	private const DNS_SAVE = '[pfBlockerNG] save DNS settings';
	/** issue #4798: what the 'plain' post leaves of the settings the Update builds from, so that a save of the others starts no Update */
	private const UPDATE_INPUTS_KEPT = ['dns/pfb_dns' => 'on', 'dns/pfb_dns_interface' => 'lo0'];
	private const DNSBL_SAVE = '[pfBlockerNG] save DNSBL settings';
	private const GENERAL_SAVE = '[pfBlockerNG] save General settings';

	private string $dir;
	/** @var ?array{0: resource, 1: array<int, resource>, 2: string} the running stand-in */
	private ?array $standIn = NULL;
	private array $priorConfig;
	private array $priorPfb;
	private array $priorPost;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->priorPost = $_POST;
		$this->dir = sys_get_temp_dir() . '/pfb_core_pages_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['core_socket'] = "{$this->dir}/api.sock";
		$GLOBALS['pfb']['core_settings_failed'] = "{$this->dir}/core_settings_failed";
		$GLOBALS['pfb']['metrics_lock'] = "{$this->dir}/metrics.lock";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog'] = '';
	}

	protected function tearDown(): void
	{
		if ($this->standIn !== NULL) {
			[$process, $pipes] = $this->standIn;
			proc_terminate($process);
			fclose($pipes[1]);
			fclose($pipes[2]);
			proc_close($process);
		}
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		$_POST = $this->priorPost;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_write_config_result'], $GLOBALS['pfb_test_info_boxes'],
			$GLOBALS['pfb_test_write_config_hook'], $GLOBALS['pfb_test_config_read_hook'], $GLOBALS['pfb_test_config_read_calls']);
		rmdir_recursive($this->dir);
	}

	/**
	 * Start the Core stand-in on the sandbox's socket with $script; returns once it listens.
	 *
	 * @param array<string, array{0: int, 1: array}> $script method => [status, reply object]
	 */
	private function core(array $script): string
	{
		$socket = "{$this->dir}/api.sock";
		$this->standIn = pfb_test_start_process([PHP_BINARY, __DIR__ . '/support/CoreSettingsStandIn.php', $socket, "{$this->dir}/requests", json_encode($script, JSON_THROW_ON_ERROR)]);
		$deadline = hrtime(TRUE) + 10_000_000_000;
		$out = '';
		while (!str_contains($out, 'ready')) {
			$out .= (string) stream_get_contents($this->standIn[1][1]);
			if (hrtime(TRUE) > $deadline) {
				throw new RuntimeException('STUCK/ENVIRONMENT: the stand-in never listened');
			}
			usleep(1000);
		}
		return $socket;
	}

	/** @return list<array{method: string, body: array}> every request the stand-in got, in order */
	private function requests(): array
	{
		$lines = @file("{$this->dir}/requests", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
		return array_map(static fn (string $line): array => json_decode($line, TRUE, 512, JSON_THROW_ON_ERROR), $lines);
	}

	/** @return list<string> */
	private function methods(): array
	{
		return array_column($this->requests(), 'method');
	}

	/** @return array{0: int, 1: array} Core refuses `settings/dns` for one field */
	private static function refusal(string $field): array
	{
		return [400, ['error' => ['code' => 'invalid_argument', 'message' => 'the settings are invalid',
			'fieldErrors' => [['field' => "changes.dns.{$field}", 'message' => 'refused by the stand-in']]]]];
	}

	/**
	 * A Core that accepts the dry run, takes the notice that config.xml changed and reconciles client IPs as the General page's
	 * client-IP change asks (issue #4449).
	 *
	 * @return array<string, array{0: int, 1: array}>
	 */
	private static function accepting(): array
	{
		return [
			'ValidateSettings' => [200, []],
			'GetSettings'      => [200, ['initialized' => TRUE, 'revision' => 3, 'projections' => []]],
			'SettingsChanged'  => [200, ['initialized' => TRUE, 'revision' => 4, 'projections' => []]],
			'StartUpdate'      => [200, []],
			'MetricsClientReconcile' => [200, []],
		];
	}

	/**
	 * One real save of a page's POST handler in a child process.
	 *
	 * @param array<string, mixed> $case the worker's case
	 * @return array<string, mixed> the worker's result
	 */
	private function save(string $worker, string $scenario, array $case): array
	{
		$resultFile = "{$this->dir}/result.json";
		$run = pfb_test_run_process([PHP_BINARY, __DIR__ . "/support/{$worker}.php", $scenario, $resultFile, json_encode($case, JSON_THROW_ON_ERROR)], 60.0);
		$this->assertFileExists($resultFile, "worker did not report (exit {$run['exit']}): {$run['stderr']}{$run['stdout']}");
		return json_decode((string) file_get_contents($resultFile), TRUE, 512, JSON_THROW_ON_ERROR);
	}

	private static function refusedMessage(string $field): string
	{
		return "DNS settings: {$field}: refused by the stand-in";
	}

	// ----- W1: DNS > General -----

	public function testACoreRefusalBlocksTheDnsGeneralSaveAndShowsTheError(): void
	{
		$socket = $this->core(['ValidateSettings' => self::refusal('replyLogging')]);

		$result = $this->save('DnsSaveWorker', 'plain', ['core' => ['socket' => $socket]]);

		$this->assertSame([self::refusedMessage('replyLogging')], $result['inputErrors']);
		$this->assertSame([], $result['writes'], 'nothing is written');
		$this->assertSame($result['before'], $result['disk'], 'config.xml is as it was');
		$this->assertTrue($result['returned'], 'the page renders the errors, rather than exiting through its redirect');
		$this->assertFalse($result['pendingMarked']);
		$this->assertSame(['ValidateSettings'], $this->methods(), 'a refused save tells Core nothing');
	}

	/** @return array<string, array{0: string, 1: ?string, 2: bool}> posted value, stored value, the replyLogging the dry run judges */
	public static function replyLoggingSaves(): array
	{
		return ['unticked over a stored on' => [NULL, 'on', FALSE], 'ticked over a stored off' => ['on', '', TRUE]];
	}

	#[DataProvider('replyLoggingSaves')]
	public function testAnAcceptedDnsGeneralSaveValidatesTheSavedValuesThenTellsCoreAfterTheWrite(?string $posted, string $stored, bool $expected): void
	{
		$socket = $this->core(self::accepting());

		$result = $this->save('DnsSaveWorker', 'plain', ['core' => ['socket' => $socket], 'stored' => ['dnsbl/pfb_py_reply' => $stored] + self::UPDATE_INPUTS_KEPT, 'post' => ['pfb_py_reply' => $posted]]);

		$this->assertSame($stored, $result['before']['installedpackages']['pfblockerngdnsblsettings']['config'][0]['pfb_py_reply'], 'before the save config.xml holds the other value');
		$this->assertSame([], $result['inputErrors']);
		$this->assertSame([self::DNS_SAVE], $result['writes']);
		$this->assertFalse($result['returned'], 'the save ends in its redirect');
		$requests = $this->requests();
		$this->assertSame(['ValidateSettings', 'SettingsChanged'], array_column($requests, 'method'));
		$this->assertSame($expected, $requests[0]['body']['changes']['dns']['replyLogging'], 'the dry run judges the values this save leaves, in memory');
		$this->assertSame([], $requests[1]['body'], 'Core reads the saved values itself: the notice carries none');
		$this->assertNull($result['settingsFailed']);
	}

	public function testTheDnsGeneralNoticeIsForcedSoCoreIsToldWithoutAskingItsRevision(): void
	{
		$socket = $this->core(self::accepting());

		$this->save('DnsSaveWorker', 'plain', ['core' => ['socket' => $socket], 'stored' => self::UPDATE_INPUTS_KEPT]);

		$this->assertSame(['ValidateSettings', 'SettingsChanged'], $this->methods(), 'an unforced notice would call GetSettings first');
	}

	/** @return array<string, array{string}> pfSense returns FALSE for a refusal, -1 for a file-write failure */
	public static function failedWrites(): array
	{
		return ['write refused' => ['write_refused'], 'file write failed' => ['write_failed']];
	}

	#[DataProvider('failedWrites')]
	public function testAFailedDnsGeneralWriteIsNotNotifiedToCore(string $scenario): void
	{
		$socket = $this->core(self::accepting());

		$result = $this->save('DnsSaveWorker', $scenario, ['core' => ['socket' => $socket]]);

		$this->assertNotSame([], $result['inputErrors'], 'a refused write is a save error');
		$this->assertSame(['ValidateSettings'], $this->methods(), 'the dry run ran before the write; Core was not told after it');
	}

	public function testACoreThatDoesNotAnswerNeverBlocksTheDnsGeneralSaveAndLeavesTheFailure(): void
	{
		$result = $this->save('DnsSaveWorker', 'plain', ['stored' => self::UPDATE_INPUTS_KEPT]);

		$this->assertSame([self::DNS_SAVE], $result['writes']);
		$this->assertSame([], $result['inputErrors']);
		$this->assertFalse($result['returned'], 'the save ends in its redirect');
		$this->assertIsString($result['settingsFailed']);
		$this->assertStringContainsString('did not answer', $result['settingsFailed']);
	}

	/** @return list<array{method: string, body: array}> the StartUpdate requests the stand-in got */
	private function updateStarts(): array
	{
		return array_values(array_filter($this->requests(), static fn (array $request): bool => $request['method'] === 'StartUpdate'));
	}

	public function testADnsGeneralSaveTakesEffectWhenSavedWithCoresRcScriptRewrittenAndNothingLeftToTheUpdate(): void
	{
		// Given a Core that accepts the settings, and pfB-DNS stored On (issue #4798: pfB-DNS is a service, apart from the Update)
		$socket = $this->core(self::accepting());

		// When DNS > General is saved with pfB-DNS left On and other settings changed
		$result = $this->save('DnsSaveWorker', 'plain', ['core' => ['socket' => $socket], 'stored' => ['dns/pfb_dns' => 'on', 'dns/pfb_dns_interface' => 'lo0']]);

		// Then the save rewrote Core's rc script itself, told Core, and started no Update nor left one pending
		$this->assertSame([self::DNS_SAVE], $result['writes'], 'before: the save was written');
		$this->assertContains('pfb_core.sh', $result['rcfiles'], 'the rc script (and the certificate file with it) follows the save');
		$this->assertContains('SettingsChanged', $this->methods(), 'Core is told');
		$this->assertSame([], $this->updateStarts(), 'a save that changes only what pfB-DNS serves starts no Update');
		$this->assertFalse($result['pendingMarked'], 'a save that changes only what pfB-DNS serves leaves no Update pending');
		$this->assertFalse($result['returned'], 'the save ends in its redirect');
	}

	/**
	 * Settings of DNS > General that only Core's pfB-DNS serves, each changed alone with pfB-DNS left On.
	 *
	 * @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>}> [stored, posted]
	 */
	public static function servedOnlyChanges(): array
	{
		return [
			'DNS Reply Logging'  => [['dnsbl/pfb_py_reply' => 'on'], ['pfb_py_reply' => NULL]],
			'cache maximum TTL'  => [[], ['pfb_dns_cache_max' => '7200']],
			'DoT port'           => [[], ['pfb_dns_dot_port' => '8853']],
			'concurrency limit'  => [[], ['pfb_dns_max_udp_queries' => '1024']],
			'forwarding transport' => [[], ['pfb_dns_transport' => 'dot']],
		];
	}

	#[DataProvider('servedOnlyChanges')]
	public function testADnsGeneralSaveOfASettingOnlyPfbDnsServesStartsNoUpdate(array $stored, array $posted): void
	{
		// Given pfB-DNS stored On (its plain DNS interface the posted one), and the form as stored but for one setting only pfB-DNS serves
		$socket = $this->core(self::accepting());
		$case = ['core' => ['socket' => $socket], 'stored' => $stored + ['dns/pfb_dns' => 'on', 'dns/pfb_dns_interface' => 'lo0', 'dnsbl/pfb_py_reply' => ''], 'post' => $posted];

		// When DNS > General is saved
		$result = $this->save('DnsSaveWorker', 'plain', $case);

		// Then Core is told, and no Update is started or left pending
		$this->assertSame([self::DNS_SAVE], $result['writes'], 'before: the save was written: ' . json_encode($result['inputErrors']));
		$this->assertContains('SettingsChanged', $this->methods(), 'Core is told');
		$this->assertSame([], $this->updateStarts());
		$this->assertFalse($result['pendingMarked']);
		$this->assertFalse($result['returned'], 'the save ends in its redirect');
	}

	// The plain DNS interfaces are seeded from the Resolver in its order, and the form posts them in option order: the same set is no change.
	public function testADnsGeneralSaveOfThePlainDnsInterfacesInAnotherOrderStartsNoUpdate(): void
	{
		$socket = $this->core(self::accepting());
		$case = ['core' => ['socket' => $socket], 'interfaceOptions' => ['lan' => 'LAN', 'lo0' => 'Localhost'],
			'stored' => ['dns/pfb_dns' => 'on', 'dns/pfb_dns_interface' => 'lo0,lan', 'dnsbl/pfb_py_reply' => ''],
			'post' => ['pfb_dns_interface' => ['lan', 'lo0']]];

		$result = $this->save('DnsSaveWorker', 'plain', $case);

		$this->assertSame([self::DNS_SAVE], $result['writes'], 'before: the save was written: ' . json_encode($result['inputErrors']));
		$this->assertSame('lan,lo0', $result['disk']['installedpackages']['pfblockerngdns']['config'][0]['pfb_dns_interface'], 'before: stored in the posted order');
		$this->assertSame([], $this->updateStarts());
		$this->assertFalse($result['pendingMarked']);
	}

	/**
	 * Settings of DNS > General that wait for an Update, each changed alone (issues #4798, #6100): Mode, DNS Interfaces, Protected
	 * interfaces, and the Resolver VIPs, which the redirect rules' IPv6 target is chosen from (pfb_dns_redirect_target6()). Only the
	 * pfB-DNS switch starts that Update.
	 *
	 * @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>, 2?: bool}> [stored, posted, whether the Update starts]
	 */
	public static function updateInputChanges(): array
	{
		return [
			'pfB-DNS turned On'          => [['dns/pfb_dns' => ''], [], TRUE],
			'pfB-DNS turned Off'         => [[], ['pfb_dns' => NULL], TRUE],
			'pfB-DNS turned Off with another change' => [['dns/pfb_dns_mode' => 'standalone'], ['pfb_dns' => NULL], TRUE],
			'mode'                       => [['dns/pfb_dns_mode' => 'standalone'], []],
			'plain DNS interfaces'       => [['dns/pfb_dns_interface' => 'lan'], []],
			'Protected interfaces'       => [['dns/pfb_zta_interfaces' => 'lan'], []],
			'Resolver addresses'         => [[], ['pfb_dns_listen_vip' => 'on', 'pfb_dns_listen_vip4' => 'auto']],
			'Resolver IPv6 address'      => [['gen/pfb_dns_listen_vip' => 'on'], ['pfb_dns_listen_vip' => 'on', 'pfb_dns_listen_vip6' => 'auto']],
			'VIP-only mode'              => [['gen/pfb_dns_listen_vip' => 'on', 'gen/pfb_dns_listen_vip4' => 'auto'],
			    ['pfb_dns_listen_vip' => 'on', 'pfb_dns_listen_vip4' => 'auto', 'pfb_dns_listen_vip_only' => 'on']],
		];
	}

	#[DataProvider('updateInputChanges')]
	public function testADnsGeneralSaveOfASettingThatWaitsStartsTheUpdateOnlyForTheSwitch(array $stored, array $posted, bool $starts = FALSE): void
	{
		// Given pfB-DNS stored On unless the case says otherwise, and the form as stored but for one setting the Update reads
		$socket = $this->core(self::accepting());
		$case = ['core' => ['socket' => $socket], 'stored' => $stored + ['dns/pfb_dns' => 'on', 'dns/pfb_dns_interface' => 'lo0', 'dnsbl/pfb_py_reply' => ''], 'post' => $posted];

		// When DNS > General is saved
		$result = $this->save('DnsSaveWorker', 'plain', $case);

		// Then Core is told, the change is pending, and only the switch starts the apply Update
		$this->assertSame([self::DNS_SAVE], array_values(array_filter($result['writes'], static fn (string $write): bool => $write === self::DNS_SAVE)),
		    'before: the save was written: ' . json_encode($result['inputErrors']));
		$methods = $this->methods();
		$this->assertContains('SettingsChanged', $methods, 'Core is told');
		$this->assertSame($starts ? ['apply'] : [], array_column(array_column($this->updateStarts(), 'body'), 'trigger'), json_encode($methods));
		if ($starts) {
			$this->assertGreaterThan(array_search('SettingsChanged', $methods, TRUE), array_search('StartUpdate', $methods, TRUE), 'served before the Update starts');
		}
		$this->assertTrue($result['pendingMarked'], 'the change waits for an Update');
		$this->assertNull($result['savemsg']);
		$this->assertFalse($result['returned'], 'the save ends in its redirect');
	}

	/**
	 * Mode and DNS Interfaces wait (issue #6100): until an Update applies them, pfB-DNS serves with the ones it has.
	 *
	 * @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>, 2: ?array<string, mixed>, 3: ?array<string, string>}>
	 *   [stored, posted, what an earlier save left waiting, what still waits after this one: the values served]
	 */
	public static function heldChanges(): array
	{
		$old = ['pfb_dns_mode' => 'unbound', 'pfb_dns_interface' => 'lo0'];
		return [
			'the mode'                             => [[], ['pfb_dns_mode' => 'standalone'], NULL, $old],
			'the interfaces'                       => [[], ['pfb_dns_interface' => ['lan']], NULL, $old],
			'a second change keeps what is served' => [['dns/pfb_dns_mode' => 'standalone'], ['pfb_dns_mode' => 'standalone', 'pfb_dns_interface' => ['lan']], $old, $old],
			'changed back'                         => [['dns/pfb_dns_mode' => 'standalone'], [], $old, NULL],
			'the same interfaces in another order' => [['dns/pfb_dns_interface' => 'lo0,lan'], ['pfb_dns_interface' => ['lan', 'lo0']], NULL, NULL],
			'neither changed'                      => [[], ['pfb_dns_cache_max' => '7200'], NULL, NULL],
			'pfB-DNS turned on'                    => [['dns/pfb_dns' => ''], ['pfb_dns_mode' => 'standalone'], NULL, NULL],
			'pfB-DNS turned off'                   => [[], ['pfb_dns_mode' => 'standalone', 'pfb_dns' => NULL], $old, NULL],
		];
	}

	#[DataProvider('heldChanges')]
	public function testAChangedModeOrInterfaceListIsHeldUntilAnUpdate(array $stored, array $posted, ?array $held, ?array $serves): void
	{
		$result = $this->save('DnsSaveWorker', 'plain', ['core' => ['socket' => $this->core(self::accepting())], 'held' => $held,
			'interfaceOptions' => ['lan' => 'LAN', 'lo0' => 'Localhost'], 'config' => ['unbound/enable' => ''],
			'stored' => $stored + ['gen/enable_cb' => 'on', 'dns/pfb_dns' => 'on', 'dns/pfb_dns_mode' => 'unbound', 'dns/pfb_dns_interface' => 'lo0', 'dns/pfb_dns_servers' => 'custom'],
			'post' => $posted + ['pfb_dns_servers' => 'custom', 'pfb_dns_server_transport-0' => 'normal', 'pfb_dns_server_address-0' => '192.0.2.53']]);

		$this->assertContains(self::DNS_SAVE, $result['writes'], 'before: the save was written: ' . json_encode($result['inputErrors']));
		$this->assertSame($serves, $result['held']);
		$disk = $result['disk']['installedpackages']['pfblockerngdns']['config'][0];
		$this->assertSame($serves ?? ['pfb_dns_mode' => $disk['pfb_dns_mode'], 'pfb_dns_interface' => $disk['pfb_dns_interface']], $result['served'], 'what Core is told to serve');
		if ($serves !== NULL) {
			$this->assertSame($serves, $result['servedAtWrite'], 'Core may read the settings as soon as config.xml has the new ones');
		}
	}

	/** Issue #6100: GIVEN no change waits, or one of an earlier save does WHEN a save's write is refused THEN pfB-DNS serves as before the save. */
	#[TestWith(['unbound', NULL])]
	#[TestWith(['standalone', ['pfb_dns_mode' => 'unbound', 'pfb_dns_interface' => 'lo0']])]
	public function testARefusedWriteLeavesWhatIsHeldAsItWas(string $stored, ?array $held): void
	{
		$result = $this->save('DnsSaveWorker', 'write_refused', ['core' => ['socket' => $this->core(self::accepting())], 'held' => $held,
			'interfaceOptions' => ['lan' => 'LAN', 'lo0' => 'Localhost'], 'config' => ['unbound/enable' => ''],
			'stored' => ['gen/enable_cb' => 'on', 'dns/pfb_dns' => 'on', 'dns/pfb_dns_mode' => $stored, 'dns/pfb_dns_interface' => 'lo0', 'dns/pfb_dns_servers' => 'custom'],
			'post' => ['pfb_dns_mode' => 'standalone', 'pfb_dns_interface' => ['lan'], 'pfb_dns_servers' => 'custom', 'pfb_dns_server_transport-0' => 'normal', 'pfb_dns_server_address-0' => '192.0.2.53']]);

		$this->assertNotSame([], $result['inputErrors'], 'before: the write was refused');
		$this->assertSame($held, $result['held']);
	}

	/**
	 * GIVEN pfB-DNS On, the form as stored, and an HA sync the apply sends under a stored scope, or does not send (issue #4798) WHEN a
	 * DNS > General save changes one field no Update input is built from THEN it waits for an Update only when the apply sends that field.
	 *
	 * @param array<string, string> $sync the stored Sync section
	 * @param array<string, string|null> $posted
	 */
	#[DataProvider('dnsHaSyncSaves')]
	public function testADnsGeneralSaveOfASettingSentToThePeersWaitsOnlyWhenTheApplySendsIt(array $sync, array $posted, bool $waits): void
	{
		$socket = $this->core(self::accepting());
		// the settings as the worker's form posts them, so $posted is the only change
		$stored = ['dns/pfb_dns' => 'on', 'dns/pfb_dns_interface' => 'lo0', 'dnsbl/pfb_py_reply' => '', 'gen/pfb_dns_listen_vip' => 'on',
			'dns_shared/pfb_dns_dot' => 'on', 'dns_shared/pfb_dns_doh' => 'on', 'dns_shared/pfb_dns_doh_port' => '4443', 'dns_shared/pfb_dns_doq_port' => '8853',
			'dns_shared/pfb_dns_ddr' => 'on'];
		$case = ['core' => ['socket' => $socket], 'stored' => $stored, 'post' => $posted + ['pfb_dns_listen_vip' => 'on'],
			'config' => ['installedpackages/pfblockerngsync/config/0' => $sync]];

		$result = $this->save('DnsSaveWorker', 'plain', $case);

		$this->assertContains(self::DNS_SAVE, $result['writes'], 'the save was written: ' . json_encode($result['inputErrors']));
		$this->assertContains('SettingsChanged', $this->methods(), 'Core is told');
		$this->assertSame([], $this->updateStarts(), 'only the switch starts an Update');
		$this->assertSame($waits, $result['pendingMarked']);
		$this->assertFalse($result['returned'], 'the save ends in its redirect');
	}

	/** @return array<string, array{array<string, string>, array<string, string|null>, bool}> the Sync section, the POST, whether the change waits for an Update */
	public static function dnsHaSyncSaves(): array
	{
		$policy = ['varsynconchanges' => 'manual', 'syncscope' => PFB_SYNC_POLICY];
		$all = ['syncscope' => 'all'] + $policy;
		$vip4 = ['pfb_dns_listen_vip4' => 'auto'];	// synced policy
		$cache = ['pfb_dns_cache_max' => '7200'];	// node-local
		return [
			'manual, scope policy, the IPv4 Resolver VIP changed'   => [$policy, $vip4, TRUE],
			'manual, scope policy, only the DoT port changed'       => [$policy, ['pfb_dns_dot_port' => '8853'], FALSE],
			'manual, scope policy, only a node-local field changed' => [$policy, $cache, FALSE],
			'manual, scope all, the IPv4 Resolver VIP changed'      => [$all, $vip4, TRUE],
			'manual, scope all, the DoT port changed'               => [$all, ['pfb_dns_dot_port' => '8853'], TRUE],
			'manual, scope all, DoH turned off'                     => [$all, ['pfb_dns_doh' => NULL], TRUE],
			'manual, scope all, DoQ turned on'                      => [$all, ['pfb_dns_doq' => 'on'], TRUE],
			'manual, scope all, DDR turned off'                     => [$all, ['pfb_dns_ddr' => NULL], TRUE],
			'manual, scope all, only a node-local field changed'    => [$all, ['pfb_py_reply' => 'on'], FALSE],	// sent by scope all, node-local
			'manual, scope all, nothing changed'                    => [$all, [], FALSE],
			'manual, scope lists, the IPv4 Resolver VIP changed'    => [['syncscope' => 'lists'] + $policy, $vip4, FALSE],
			'manual, scope lists, the DoT port changed'             => [['syncscope' => 'lists'] + $policy, ['pfb_dns_dot_port' => '8853'], FALSE],
			'auto, the IPv4 Resolver VIP changed'                   => [['varsynconchanges' => 'auto'] + $all, $vip4, FALSE],
			'auto, the DoT port changed'                            => [['varsynconchanges' => 'auto'] + $all, ['pfb_dns_dot_port' => '8853'], FALSE],
			'sync disabled, the IPv4 Resolver VIP changed'          => [['varsynconchanges' => 'disabled'] + $all, $vip4, FALSE],
			'sync never set up, the IPv4 Resolver VIP changed'      => [['syncscope' => PFB_SYNC_POLICY], $vip4, FALSE],
		];
	}

	// As the General page (#3977): an Update already running keeps the change pending, and the page says so instead of redirecting.
	public function testADnsGeneralSaveOfThePfbDnsSwitchDuringAnUpdateRendersWhyItWaits(): void
	{
		$script = self::accepting();
		$script['StartUpdate'] = [409, ['error' => ['code' => 'conflict', 'message' => 'an Update is running']]];
		$socket = $this->core($script);

		$result = $this->save('DnsSaveWorker', 'plain', ['core' => ['socket' => $socket]]);

		$this->assertSame('', $result['before']['installedpackages']['pfblockerngdns']['config'][0]['pfb_dns'], 'before: pfB-DNS was Off');
		$this->assertSame([self::DNS_SAVE], $result['writes'], 'the save was written');
		$this->assertContains('StartUpdate', $this->methods());
		$this->assertTrue($result['pendingMarked'], 'the change stays pending for the quarter-hour check');
		$this->assertTrue($result['returned'], 'the page renders, rather than exiting through its redirect');
		$this->assertSame([], $result['headers']);
		$this->assertStringContainsString('An Update is already running', (string) $result['savemsg']);
		$this->assertStringNotContainsString('15 minutes', (string) $result['savemsg'], 'the Update that runs can hold the change for longer');
	}

	public function testADnsGeneralSaveThatTurnsPfbDnsOnJudgesWhatCoreServesAfterTellingIt(): void
	{
		// Given pfB-DNS stored Off with pfBlockerNG and the Resolver on, a running Core that serves the gateway once told
		$socket = $this->core(self::accepting() + ['GetDNSStatus' => [200, ['instance' => str_repeat('a', 32), 'generation' => 1,
			'outcome' => ['state' => 'serving', 'generation' => 1], 'status' => ['ready' => TRUE], 'dnsbl' => []]]]);
		$case = ['core' => ['socket' => $socket], 'coreRuns' => TRUE,
			'config' => ['unbound/enable' => '', 'installedpackages/pfblockerng/config/0/enable_cb' => 'on']];

		// When DNS > General is saved with pfB-DNS ticked
		$result = $this->save('DnsSaveWorker', 'plain', $case);

		// Then the save tells Core, then reads what it serves (the startup notice's check), judging by the saved toggle
		$this->assertSame('', $result['before']['installedpackages']['pfblockerngdns']['config'][0]['pfb_dns'], 'before: pfB-DNS was Off');
		$this->assertSame([self::DNS_SAVE], $result['writes']);
		$methods = $this->methods();
		$told = array_search('SettingsChanged', $methods, TRUE);
		$this->assertNotFalse($told, 'Core is told: ' . json_encode($methods));
		$this->assertNotSame([], array_filter(array_keys($methods, 'GetDNSStatus', TRUE), static fn (int $at): bool => $at > $told),
		    'what Core serves is read after Core was told: ' . json_encode($methods));
	}

	// The save reads whether pfBlockerNG is on from the configuration it writes: off here, so nothing waits for pfB-DNS to serve.
	public function testADnsGeneralSaveJudgesWhetherPfbDnsServesByTheConfigurationItWrote(): void
	{
		$socket = $this->core(self::accepting() + ['GetDNSStatus' => [200, ['instance' => str_repeat('a', 32), 'generation' => 1,
			'outcome' => ['state' => 'serving', 'generation' => 1], 'status' => ['ready' => TRUE], 'dnsbl' => []]]]);
		$case = ['core' => ['socket' => $socket], 'coreRuns' => TRUE, 'stored' => ['dns/pfb_dns' => 'on', 'dns/pfb_dns_interface' => 'lo0'],
			'config' => ['unbound/enable' => '', 'installedpackages/pfblockerng/config/0/enable_cb' => '']];

		$result = $this->save('DnsSaveWorker', 'plain', $case);

		$this->assertSame([self::DNS_SAVE], $result['writes'], 'before: the save was written: ' . json_encode($result['inputErrors']));
		$this->assertSame('', $result['disk']['installedpackages']['pfblockerng']['config'][0]['enable_cb'], 'before: the save kept pfBlockerNG off');
		$methods = $this->methods();
		$this->assertContains('SettingsChanged', $methods, 'Core is told');
		$this->assertNotContains('GetDNSStatus', $methods, 'pfB-DNS does not serve with pfBlockerNG off: nothing waits for it to: ' . json_encode($methods));
	}

	/** @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>, 2: string, 3: string}> [stored, posted, the hook before, after] */
	public static function resolverHooks(): array
	{
		return [
			'pfB-DNS turned On'                => [['dns/pfb_dns' => ''], [], '', 'pfb_core'],
			'pfB-DNS turned Off'               => [['dns/pfb_dns' => 'on'], ['pfb_dns' => NULL], 'pfb_core', ''],
			'Standalone back to Unbound mode'  => [['dns/pfb_dns' => 'on', 'dns/pfb_dns_mode' => 'standalone'], [], '', 'pfb_core'],
			'an administrator\'s script stays' => [['dns/pfb_dns' => ''], [], 'mine', 'mine'],
		];
	}

	#[DataProvider('resolverHooks')]
	public function testADnsGeneralSaveNamesTheResolverHookInItsOwnWriteBeforeCoreIsTold(array $stored, array $posted, string $before, string $after): void
	{
		// Given pfBlockerNG and the Resolver on, a running Core, and the Resolver's script slot as an earlier state left it
		$socket = $this->core(self::accepting() + ['GetDNSStatus' => [200, ['instance' => str_repeat('a', 32), 'generation' => 1,
			'outcome' => ['state' => 'serving', 'generation' => 1], 'status' => ['ready' => TRUE], 'dnsbl' => []]]]);
		$case = ['core' => ['socket' => $socket], 'coreRuns' => TRUE, 'stored' => $stored, 'post' => $posted,
			'config' => ['unbound/enable' => '', 'unbound/python_script' => $before, 'installedpackages/pfblockerng/config/0/enable_cb' => 'on']];

		// When DNS > General is saved
		$result = $this->save('DnsSaveWorker', 'plain', $case);

		// Then config.xml names the hook the Outpost moves the Resolver with (issue #4798: Core takes over at the notice, not at an
		// Update), in the save's one write, which the notice follows
		$this->assertSame($before, $result['before']['unbound']['python_script'], 'before the save');
		$this->assertSame([self::DNS_SAVE], $result['writes']);
		$this->assertContains('SettingsChanged', $this->methods(), 'Core is told');
		$this->assertSame($after, $result['disk']['unbound']['python_script']);
	}

	// ----- W2: DNS > DNSBL -----

	public function testACoreRefusalBlocksTheDnsblSaveAndShowsTheError(): void
	{
		$socket = $this->core(['ValidateSettings' => self::refusal('idnBlockMalicious')]);

		$result = $this->save('DnsblSaveWorker', 'plain', ['core' => ['socket' => $socket], 'post' => ['pfb_idn_block_malicious' => 'on']]);

		$this->assertSame([self::refusedMessage('idnBlockMalicious')], $result['inputErrors']);
		$this->assertSame([], $result['writes'], 'nothing is written');
		$this->assertSame($result['before'], $result['disk'], 'config.xml is as it was');
		$this->assertTrue($result['returned'], 'the page renders the errors, rather than exiting through its redirect');
		$this->assertSame('7777', $result['postedCacheMax'], 'the form re-displays what was submitted');
		$this->assertFalse($result['pendingMarked']);
		$this->assertSame(['ValidateSettings'], $this->methods(), 'a refused save tells Core nothing');
	}

	public function testAnAcceptedDnsblSaveValidatesTheSavedValuesThenTellsCoreAfterTheWrite(): void
	{
		$socket = $this->core(self::accepting());

		$result = $this->save('DnsblSaveWorker', 'plain', ['core' => ['socket' => $socket], 'post' => ['pfb_idn_block_malicious' => 'on']]);

		$this->assertSame([], $result['inputErrors']);
		$this->assertSame([self::DNSBL_SAVE], $result['writes']);
		$this->assertFalse($result['returned'], 'the save ends in its redirect');
		$requests = $this->requests();
		// issue #4706: the worker's form also turns on the Regex List and the TLD settings the DNSBL snapshot is built with; the next
		// Update applies them, so the save starts none
		$this->assertSame(['ValidateSettings', 'SettingsChanged'], array_column($requests, 'method'));
		$dns = $requests[0]['body']['changes']['dns'];
		$this->assertTrue($dns['idnBlockMalicious'], 'the dry run judges the posted IDN switch');
		$this->assertTrue($dns['tldWildcard'], 'the dry run judges the posted TLD wildcard');
		$this->assertSame('confusable', $dns['idnMode'], 'the dry run judges the posted IDN mode');
		$this->assertNull($result['settingsFailed']);
	}

	public function testADnsblSaveOfTheNoAaaaListReachesCoreThroughTheDryRunAndTheNotice(): void
	{
		// issue #4036: the DNSBL page saves the switch and the list; Core judges them as `settings/dns` fields, then reads them again
		$socket = $this->core(self::accepting());

		$result = $this->save('DnsblSaveWorker', 'plain', ['core' => ['socket' => $socket], 'post' => [
			'pfb_noaaaa' => 'on', 'pfb_noaaaa_list' => "example.com\n.ads.example.net # wildcard",
		]]);

		$this->assertSame([], $result['inputErrors']);
		$this->assertSame([self::DNSBL_SAVE], $result['writes']);
		$requests = $this->requests();
		$this->assertSame(['ValidateSettings', 'SettingsChanged'], array_column($requests, 'method'),
		    'judged before the write, told after it; the next Update applies it (#4706)');
		$dns = $requests[0]['body']['changes']['dns'];
		$this->assertTrue($dns['noAaaa'] ?? NULL, 'the dry run judges the posted noAAAA switch');
		$this->assertSame([['domain' => 'example.com'], ['domain' => '.ads.example.net']], $dns['noAaaaList'] ?? NULL, 'the dry run judges the posted noAAAA list');
	}

	/** Issue #1617: Core makes the old bypass list a Group Policy at the first Update. Until then it stays as it is, whatever the page posts. */
	public function testADnsblSaveLeavesTheOldBypassListAlone(): void
	{
		$section = 'installedpackages/pfblockerngdnsblsettings/config/0';
		$stored = ["{$section}/pfb_gp" => 'on', "{$section}/pfb_gp_bypass_list" => base64_encode("10.0.0.0/24\n192.0.2.7")];

		$result = $this->save('DnsblSaveWorker', 'plain', ['core' => ['socket' => $this->core(self::accepting())], 'seed' => ['config' => $stored],
			'post' => ['pfb_gp' => '', 'pfb_gp_bypass_list' => '192.0.2.9']]);

		$this->assertSame([], $result['inputErrors']);
		$this->assertSame([self::DNSBL_SAVE], $result['writes']);
		$saved = $result['disk']['installedpackages']['pfblockerngdnsblsettings']['config'][0];
		$this->assertSame(array_values($stored), [$saved['pfb_gp'], $saved['pfb_gp_bypass_list']]);
	}

	public function testTheDnsblNoticeIsForcedSoCoreIsToldWithoutAskingItsRevision(): void
	{
		$socket = $this->core(self::accepting());

		$this->save('DnsblSaveWorker', 'plain', ['core' => ['socket' => $socket], 'post' => ['pfb_idn_block_malicious' => 'on']]);

		// No GetRevision, and no StartUpdate: the next Update applies the save (#4706)
		$this->assertSame(['ValidateSettings', 'SettingsChanged'], $this->methods());
	}

	#[DataProvider('failedWrites')]
	public function testAFailedDnsblWriteIsNotNotifiedToCore(string $scenario): void
	{
		$socket = $this->core(self::accepting());

		$result = $this->save('DnsblSaveWorker', $scenario, ['core' => ['socket' => $socket], 'post' => ['pfb_idn_block_malicious' => 'on']]);

		$this->assertNotSame([], $result['inputErrors'], 'a refused write is a save error');
		$this->assertSame(['ValidateSettings'], $this->methods(), 'the dry run ran before the write; Core was not told after it');
	}

	public function testACoreThatDoesNotAnswerNeverBlocksTheDnsblSaveAndLeavesTheFailure(): void
	{
		$result = $this->save('DnsblSaveWorker', 'plain', []);

		$this->assertSame([self::DNSBL_SAVE], $result['writes']);
		$this->assertSame([], $result['inputErrors']);
		$this->assertFalse($result['returned'], 'the save ends in its redirect');
		$this->assertIsString($result['settingsFailed']);
		$this->assertStringContainsString('did not answer', $result['settingsFailed']);
	}

	// ----- W2: the DNSBL save leaves Core's TOP1M files alone (issues #3922, #4450) -----

	/** The TOP1M download's baseline files in Core's folder, as the worker seeds them. */
	private const BASELINE = ['.orig', '.xxhash128', '.md5', '.source', '.orig.etag', '.orig.lastmod'];
	/** The posts that once invalidated the baseline (a new TOP1M provider) and wrote a rebuild marker (a new count). */
	private const TRIGGERS = ['top1m_source' => 'majestic', 'top1m_count' => '2000'];

	/** @return array<string, array{string, bool, bool}> the worker scenario, whether Core refuses the dry run, and whether the page reports an input error */
	public static function unwrittenSaves(): array
	{
		return [
			'Core refuses the settings' => ['plain', TRUE, TRUE],
			'write refused'             => ['write_refused', FALSE, TRUE],
			'file write failed'         => ['write_failed', FALSE, TRUE],
		];
	}

	#[DataProvider('unwrittenSaves')]
	public function testASaveThatIsNotWrittenLeavesTheTop1mBaselineAndTheRebuildMarkerAlone(string $scenario, bool $coreRefuses, bool $inputError): void
	{
		// Given a Core that refuses the settings (or accepts them, with pfSense then failing the write), and a save that posts a new
		// TOP1M provider and a new TOP1M count
		$socket = $this->core($coreRefuses ? ['ValidateSettings' => self::refusal('idnBlockMalicious')] : self::accepting());

		$result = $this->save('DnsblSaveWorker', $scenario, ['core' => ['socket' => $socket], 'post' => self::TRIGGERS + ['pfb_idn_block_malicious' => 'on']]);

		// Then the save failed, and the baseline was in place with no marker before it
		$this->assertSame($inputError, $result['inputErrors'] !== [], 'the save was not written, and the page says so');
		['before' => $before, 'after' => $after] = $result['effects'];
		$this->assertSame(['baseline' => self::BASELINE, 'updateMarker' => FALSE], $before, 'before the save');
		$this->assertSame($before, $after, 'a save that was not written must leave the TOP1M baseline and the TOP1M rebuild marker as they were');
	}

	private const MIGRATION_SAVE = 'pfBlockerNG: migrated DNSBL global logging policy to Default/Override (issue #3288)';

	/**
	 * issue #4450: an accepted save leaves Core's folder alone. Core drops its TOP1M baseline itself when the provider changes
	 * (the stored source identity no longer matches), and rebuilds the whitelist before each DNSBL build, so the page neither
	 * removes the baseline nor flags a rebuild.
	 */
	public function testAnAcceptedDnsblSaveLeavesTheTop1mBaselineAndWritesNoRebuildMarker(): void
	{
		$socket = $this->core(self::accepting());

		$result = $this->save('DnsblSaveWorker', 'plain', ['core' => ['socket' => $socket], 'post' => self::TRIGGERS]);

		$this->assertSame([], $result['inputErrors']);
		$this->assertSame([self::DNSBL_SAVE], $result['writes'], 'the save was written');
		['before' => $before, 'after' => $after] = $result['effects'];
		$this->assertSame(['baseline' => self::BASELINE, 'updateMarker' => FALSE], $before, 'before the save');
		$this->assertSame($before, $after, 'after the save');
	}

	// ----- W3: General -----

	/**
	 * The General page's save over the doubles (its own region: pfb_test_general_save()). The setting is stored Off and posted On:
	 * the dry run sees the new value only if it runs after the section is written in memory.
	 *
	 * @return array<string, mixed> the region's variables afterwards
	 */
	private function generalSave(): array
	{
		$GLOBALS['pfb_test_write_config_calls'] = [];
		return pfb_test_general_save(['pfb_metrics_client_ip' => 'on']);
	}

	public function testACoreRefusalBlocksTheGeneralSaveAndIsReportedAsInputErrors(): void
	{
		$this->core(['ValidateSettings' => self::refusal('metricsClientIp')]);

		$scope = $this->generalSave();

		$this->assertSame([self::refusedMessage('metricsClientIp')], $scope['input_errors']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'nothing is written');
		$this->assertSame(['ValidateSettings'], $this->methods(), 'a refused save tells Core nothing');
	}

	public function testAnAcceptedGeneralSaveValidatesTheSavedValuesThenTellsCoreAfterTheWrite(): void
	{
		$this->core(self::accepting());

		$scope = $this->generalSave();

		$this->assertSame([], $scope['input_errors']);
		$this->assertSame([self::GENERAL_SAVE], $GLOBALS['pfb_test_write_config_calls']);
		$requests = $this->requests();
		$this->assertSame(['ValidateSettings', 'MetricsClientReconcile', 'SettingsChanged'], array_column($requests, 'method'),
			'forced: Core is told without asking its revision, after it granted client IPs as the saved setting says');
		$this->assertTrue($requests[1]['body']['on']);
		$this->assertTrue($requests[0]['body']['changes']['dns']['metricsClientIp'], 'the dry run judges the section as this save leaves it');
	}

	#[DataProvider('failedWriteResults')]
	public function testAFailedGeneralWriteIsNotNotifiedToCore(bool|int $result): void
	{
		$this->core(self::accepting());
		$GLOBALS['pfb_test_write_config_result'] = $result;

		$scope = $this->generalSave();

		$this->assertSame(['ValidateSettings'], $this->methods(), 'the dry run ran before the write; Core was not told after it');
		$this->assertSame(['Client IP metrics could not be changed: pfSense refused the configuration write. Client IP metrics remain disabled; retry Save. No General settings were saved.'], $scope['input_errors'], 'a refused write is reported, not shown as a save');
	}

	/** @return array<string, array{bool|int}> what pfSense's write_config() answers for a refusal and for a file-write failure */
	public static function failedWriteResults(): array
	{
		return ['write refused' => [FALSE], 'file write failed' => [-1]];
	}

	public function testACoreThatDoesNotAnswerNeverBlocksTheGeneralSaveAndLeavesTheFailure(): void
	{
		$scope = $this->generalSave();

		$this->assertSame([], $scope['input_errors']);
		$this->assertSame([self::GENERAL_SAVE], $GLOBALS['pfb_test_write_config_calls']);
		$this->assertStringContainsString('did not answer', (string) @file_get_contents($GLOBALS['pfb']['core_settings_failed']));
	}

	// ----- W3: General, past the verdict: the schedule-cache branch and its redirect -----

	public function testACoreRefusedGeneralSaveSkipsTheScheduleCacheBranchAndRendersTheErrors(): void
	{
		$socket = $this->core(['ValidateSettings' => self::refusal('metricsClientIp')]);

		$result = $this->save('GeneralSaveWorker', 'plain', ['core' => ['socket' => $socket]]);

		$this->assertSame([self::refusedMessage('metricsClientIp')], $result['inputErrors']);
		$this->assertTrue($result['returned'], 'the page renders the errors, rather than exiting through its redirect');
		$this->assertNotContains('StartUpdate', $this->methods(), 'a refused save applies nothing');
		$this->assertNull($result['redirect'], 'a refused save redirects nowhere');
		$this->assertSame([], $result['writes'], 'nothing is written');
	}

	public function testAnAcceptedGeneralSaveRunsTheScheduleCacheBranchSyncsAndRedirects(): void
	{
		$socket = $this->core(self::accepting());

		$result = $this->save('GeneralSaveWorker', 'plain', ['core' => ['socket' => $socket], 'stored' => self::APPLY_READ_STORED,
			'post' => ['enable_cb' => ''] + self::APPLY_READ_STORED]);

		$this->assertSame([], $result['inputErrors']);
		$this->assertSame([self::GENERAL_SAVE], $result['writes'], 'the save was written');
		$starts = array_values(array_filter($this->requests(), static fn (array $r): bool => $r['method'] === 'StartUpdate'));
		$this->assertCount(1, $starts, 'the saved settings are applied by one Update (#3977)');
		$this->assertSame('apply', $starts[0]['body']['trigger']);
		$this->assertFalse($result['returned'], 'the save ends in its redirect');
		$this->assertSame('Location: /pfblockerng/pfblockerng_general.php', $result['redirect'], 'the schedule cache was generated: the plain page, no failure flag');
	}

	/**
	 * issue #4139, #3977: the CrowdSec bouncer follows the master enable the save stored. The page loaded the master enable before
	 * the save, and the update pass's reload of the settings no longer runs, so the page reloads them before it applies the bouncer.
	 * Scenario: GIVEN the page loaded with pfBlockerNG on and the bouncer applied, WHEN the save turns pfBlockerNG off THEN the
	 * bouncer's rules mark is gone.
	 */
	public function testAGeneralSaveThatTurnsPfBlockerNGOffRemovesTheBouncer(): void
	{
		$socket = $this->core(self::accepting());

		$result = $this->save('GeneralSaveWorker', 'plain', ['core' => ['socket' => $socket], 'bouncer' => TRUE, 'post' => ['enable_cb' => '']]);

		$this->assertSame([self::GENERAL_SAVE], $result['writes'], 'before: the save was written');
		$this->assertSame('Location: /pfblockerng/pfblockerng_general.php', $result['redirect'], 'before: the save ran to its redirect');
		$this->assertFalse($result['bouncerApplied'], 'the bouncer follows the master enable the save stored: off');
	}

	// #3977: an Update already running keeps the change pending, and the page says so instead of redirecting.
	public function testAGeneralSaveDuringAnUpdateRendersWhyItWaits(): void
	{
		$script = self::accepting();
		$script['StartUpdate'] = [409, ['error' => ['code' => 'conflict', 'message' => 'an Update is running']]];
		$socket = $this->core($script);

		$result = $this->save('GeneralSaveWorker', 'plain', ['core' => ['socket' => $socket], 'stored' => self::APPLY_READ_STORED,
			'post' => ['enable_cb' => ''] + self::APPLY_READ_STORED]);

		$this->assertSame([self::GENERAL_SAVE], $result['writes'], 'the save was written');
		$this->assertTrue($result['returned'], 'the page renders, rather than exiting through its redirect');
		$this->assertNull($result['redirect']);
		$this->assertStringContainsString('An Update is already running', (string) $result['savemsg']);
	}

	/** Issue #4800: the General section before each save below; the fields the Update's Outpost apply reads, as stored. */
	private const APPLY_READ_STORED = ['enable_cb' => 'on', 'pfb_keep' => 'on', 'pfb_metrics_export' => ''];

	/**
	 * Issues #4800, #6100: a General save that changes a field the Update's Outpost apply reads (the master enable, Keep Settings, the
	 * metrics export) waits for an Update, and only the master enable starts it. Scenario: GIVEN those fields stored, WHEN the save
	 * changes one of them THEN the change is marked pending, and an apply Update starts for the master enable.
	 *
	 * @param array<string, string> $stored
	 * @param array<string, string> $post
	 */
	#[DataProvider('applyReadChanges')]
	public function testAGeneralSaveThatChangesAFieldTheApplyReadsWaitsAndOnlyTheSwitchStartsTheUpdate(array $stored, array $post, bool $starts = FALSE): void
	{
		$socket = $this->core(self::accepting());

		$result = $this->save('GeneralSaveWorker', 'plain', ['core' => ['socket' => $socket], 'stored' => $stored, 'post' => $post]);

		$this->assertSame([self::GENERAL_SAVE], $result['writes'], 'the save was written');
		$this->assertSame($starts ? ['apply'] : [], array_column(array_column($this->updateStarts(), 'body'), 'trigger'));
		$this->assertTrue($result['pending'], 'the change is pending until an Update applies it');
		$this->assertSame('Location: /pfblockerng/pfblockerng_general.php', $result['redirect']);
	}

	/** @return array<string, array{0: array<string, string>, 1: array<string, string>, 2?: bool}> the stored section, a POST that changes one field the apply reads, whether an Update starts */
	public static function applyReadChanges(): array
	{
		$asStored = self::APPLY_READ_STORED;
		return [
			'master enable turned off'  => [self::APPLY_READ_STORED, ['enable_cb' => ''] + $asStored, TRUE],
			'Keep Settings turned off'  => [self::APPLY_READ_STORED, ['pfb_keep' => ''] + $asStored],
			'metrics export turned off' => [['pfb_metrics_export' => 'on'] + self::APPLY_READ_STORED, $asStored],
		];
	}

	/**
	 * Issue #4800: every other General field takes effect without an Update: Core reads it through the settings notice the save sends,
	 * a schedule or maintenance run reads it when it runs, or only the page uses it. Scenario: GIVEN the fields the apply reads stored,
	 * WHEN a save leaves them as they are and changes others THEN Core is told and no Update is started or left pending.
	 */
	public function testAGeneralSaveThatChangesOnlyFieldsTheApplyDoesNotReadStartsNoUpdate(): void
	{
		$socket = $this->core(self::accepting());
		$post = self::APPLY_READ_STORED + ['log_syslog' => 'on', 'pfb_syntax_highlight' => '', 'skipfeed' => '2', 'log_max_log' => '1000',
			'log_max_days_log' => '7', 'pfb_reentry_timeout' => '600', 'pfb_metrics_client_ip' => 'on'];

		$result = $this->save('GeneralSaveWorker', 'plain', ['core' => ['socket' => $socket], 'stored' => self::APPLY_READ_STORED, 'post' => $post]);

		$this->assertSame([self::GENERAL_SAVE], $result['writes'], 'the save was written');
		$this->assertContains('SettingsChanged', $this->methods(), 'Core is told of the saved settings');
		$this->assertNotContains('StartUpdate', $this->methods(), 'no Update is started');
		$this->assertFalse($result['pending'], 'nothing is left for an Update to apply');
		$this->assertSame('Location: /pfblockerng/pfblockerng_general.php', $result['redirect']);
	}

	/**
	 * Issue #4800 (owner, 2026-12-17): a save that changes a policy-synced field starts the apply Update too when that apply sends the
	 * General settings to the HA peers: manual mode, scope policy or all. In auto mode pfSense's own sync carries them without an Update,
	 * and scope lists leaves them out. Scenario: GIVEN the Sync section stored and the fields the apply reads left as they are, WHEN the
	 * save changes one other field THEN an Update starts only when the apply would send that field.
	 *
	 * @param array<string, string> $sync the stored Sync section
	 * @param array<string, string> $post
	 */
	#[DataProvider('haSyncSaves')]
	public function testAGeneralSaveOfASyncedFieldWaitsOnlyWhenTheApplySendsItToThePeers(array $sync, array $post, bool $waits): void
	{
		$socket = $this->core(self::accepting());
		// the rest of the section as the worker's blank POST stores it, so $post is the only change
		$stored = self::APPLY_READ_STORED + ['skipfeed' => '0', 'pfb_feed_internal_filter' => '', 'pfb_require_converter_scripts' => '',
			'pfb_scheduled_feed_updates' => ''];

		$result = $this->save('GeneralSaveWorker', 'plain', ['core' => ['socket' => $socket], 'stored' => $stored, 'sync' => $sync,
			'post' => $post + self::APPLY_READ_STORED]);

		$this->assertSame([self::GENERAL_SAVE], $result['writes'], 'the save was written');
		$this->assertSame([], $this->updateStarts(), 'only the switch starts an Update');
		$this->assertSame($waits, $result['pending']);
		$this->assertSame('Location: /pfblockerng/pfblockerng_general.php', $result['redirect']);
	}

	/** @return array<string, array{array<string, string>, array<string, string>, bool}> the Sync section, the POST, whether the change waits for an Update */
	public static function haSyncSaves(): array
	{
		$policy = ['varsynconchanges' => 'manual', 'syncscope' => PFB_SYNC_POLICY];
		$skipfeed = ['skipfeed' => '2'];
		$margin = ['pfb_log_trim_margin_pct' => '37'];
		return [
			'manual, scope policy, a synced field changed'          => [$policy, $skipfeed, TRUE],
			'manual, scope policy, only a node-local field changed' => [$policy, $margin, FALSE],
			'manual, scope policy, nothing changed'                 => [$policy, [], FALSE],
			'manual, scope all, a synced field changed'             => [['syncscope' => 'all'] + $policy, $skipfeed, TRUE],
			'manual, scope all, only a node-local field changed'    => [['syncscope' => 'all'] + $policy, $margin, FALSE],
			'manual, scope lists, a synced field changed'           => [['syncscope' => 'lists'] + $policy, $skipfeed, FALSE],
			'auto, a synced field changed'                          => [['varsynconchanges' => 'auto'] + $policy, $skipfeed, FALSE],
			'sync disabled, a synced field changed'                 => [['varsynconchanges' => 'disabled'] + $policy, $skipfeed, FALSE],
			'sync never set up, a synced field changed'             => [['syncscope' => PFB_SYNC_POLICY], $skipfeed, FALSE],
		];
	}

	public function testAGeneralSaveWritesUnderTheMetricsLock(): void
	{
		$this->core(self::accepting());
		$held = [];
		$GLOBALS['pfb_test_write_config_hook'] = static function () use (&$held): void {
			$metrics = pfb_metrics_lock(0.0);
			if ($metrics !== FALSE) {
				fclose($metrics);
			}
			$held = ['metrics' => $metrics === FALSE];
		};

		$this->generalSave();

		$this->assertSame(['metrics' => TRUE], $held, 'write_config() runs under the metrics lock');
		$this->assertSame(['ValidateSettings', 'MetricsClientReconcile', 'SettingsChanged'], $this->methods());
	}

	// ----- DNS General: the notice that Core has not read the saved settings -----

	/** @return list<array{0: string, 1: string}> the info boxes DNS General's notice about Core not having read the settings prints (its own region of the page) */
	private function dnsGeneralBoxes(): array
	{
		$GLOBALS['pfb_test_info_boxes'] = [];
		pfb_test_page_eval(pfb_test_page_region(self::DNS_PAGE, "if (is_file(\$pfb['core_settings_failed'])) {", 'pfb_print_pending_changes_box();'), ['pfb' => $GLOBALS['pfb']]);
		return $GLOBALS['pfb_test_info_boxes'];
	}

	public function testDnsGeneralShowsTheEscapedFailureInAWarningBox(): void
	{
		file_put_contents($GLOBALS['pfb']['core_settings_failed'], 'the Core API did not answer: <b>"refused"</b> & more');

		$boxes = array_values(array_filter($this->dnsGeneralBoxes(), static fn (array $box): bool => str_contains($box[0], 'saved settings are not in use yet')));

		$this->assertSame([[
			'The saved settings are not in use yet: the Core API did not answer: &lt;b&gt;&quot;refused&quot;&lt;/b&gt; &amp; more. '
			. 'pfBlockerNG tries again within 15 minutes. If this message stays, check <strong>pfb_core</strong> in <strong>Status &gt; Services</strong>.',
			'warning',
		]], $boxes);
	}

	public function testDnsGeneralShowsWhyTheApplyUpdateWaitsEscapedInAWarningBox(): void
	{
		$GLOBALS['pfb_test_info_boxes'] = [];
		pfb_test_page_eval(pfb_test_page_region(self::DNS_PAGE, "if (is_file(\$pfb['core_settings_failed'])) {", 'pfb_print_pending_changes_box();'),
		    ['pfb' => $GLOBALS['pfb'], 'savemsg' => 'An Update is running: <b>"wait"</b> & see']);

		$this->assertContains(['An Update is running: &lt;b&gt;&quot;wait&quot;&lt;/b&gt; &amp; see', 'warning'], $GLOBALS['pfb_test_info_boxes']);
	}

	public function testDnsGeneralShowsNoNoticeWhenThereIsNoFailure(): void
	{
		$boxes = array_filter($this->dnsGeneralBoxes(), static fn (array $box): bool => str_contains($box[0], 'saved settings are not in use yet'));

		$this->assertSame([], array_values($boxes));
	}
}
