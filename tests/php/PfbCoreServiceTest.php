<?php

declare(strict_types=1);

require_once __DIR__ . '/CoreRcSandboxTrait.php';
require_once __DIR__ . '/DnsProxyCertificateFixtures.php';
require_once __DIR__ . '/support/PkgUpgradeAncestorRows.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\DataProviderExternal;
use PHPUnit\Framework\TestCase;

/**
 * issue #3841 -- pfb-core, the Core API daemon (go/pfb_core), runs as the supervised rc service pfb_core.
 *
 * Function under test: pfb_core_service() -- writes /usr/local/etc/rc.d/pfb_core.sh. Intent pinned here:
 *   - start runs the package's pfb-outpost (bin/pfb-outpost under its core directory: one package per architecture, #4322) under
 *     daemon(8): restarted when it exits, its output in the package log, its socket the one PHP calls, stdio detached; the
 *     Outpost runs bin/pfb-core as its child with every Core flag and writes Core's pid to the pidfile pfB-DNS reads (#4303);
 *   - a package that ships no executable pfb-outpost or pfb-core starts nothing and is not a failure;
 *   - a start over a Core that serves keeps it, also a supervisor that has not set its process title yet; a restart stops first;
 *   - starts are serialized by a lock (a start that cannot get it in 20 s launches nothing) and return once the supervisor is confirmed;
 *     a daemon(8) that fails is a failed start;
 *   - stop signals only the processes its own pidfiles name while their command line is pfb-core's, TERM first, KILL at 5 s (Core only KILL: the Outpost stops it); a Core
 *     still running 7 s after TERM fails the stop (pidfiles kept), and a start or restart over it launches nothing;
 *   - issue #3924: Core reads and writes its settings through the adapter script the daemon line names (--settings-backend-cmd),
 *     the start pushes nothing, and generating the service retires the settings store and push records of the earlier model.
 *
 * The script runs in Core's rc sandbox (CoreRcSandboxTrait), which also holds the lock, stop, survivor and start-confirmation rows
 * this service shares with the CrowdSec bouncer's.
 */
#[CoversFunction('pfb_core_service')]
final class PfbCoreServiceTest extends TestCase
{
	use CoreRcSandboxTrait;

	/** Issue #3975, #4454: the folders a file:// feed may sit directly in, as the Outpost's --feed-local-dir flags, without the trailing slash. */
	// issue #4450: an admin's file at the top of root's folder, and Core's lists in its subfolder
	private const LOCAL_DIRS = ['/var/db/pfblockerng', '/var/db/pfblockerng/core', '/var/db/pfblockerng/core/deny', '/var/db/pfblockerng/core/permit',
		'/var/db/pfblockerng/core/match', '/var/db/pfblockerng/core/match/generated', '/var/db/pfblockerng/core/native', '/var/db/pfblockerng/core/original', '/var/db/pfblockerng/core/dnsbl',
		'/var/db/pfblockerng/core/dnsblorig', '/var/db/pfblockerng/core/ET', '/var/db/pfblockerng/core/ut1', '/var/db/pfblockerng/core/shallalist',
		'/usr/local/www', '/usr/local/share/pfb_core/geoip', '/usr/local/share/pfb_core/geoip/cc'];
	private const RSYNC = '/usr/local/bin/rsync';
	/** The cURL user agent the package sends, with the unique id of the doubled pfSense. */
	private const USER_AGENT = 'pfSense/pfBlockerNG cURL download agent-phpunit-0000000000000000';

	/** config.xml before a test moved the Resolver aside (arrangeServingPfbDns()) */
	private ?array $savedConfig = NULL;

	protected function setUp(): void
	{
		$this->sandboxUp(['daemon', 'logger', 'lockf', 'pgrep', 'pkill', 'sleep', 'id', 'ps', 'timeout', 'sockstat', 'php', 'pw', 'pfctl'],
			['log', 'core/bin'], [
				'core_socket'         => 'run/pfb_core/api.sock',
				'core_state'          => 'db/pfb_core',
				'dbdir'               => 'dbdir',
				'pkgdbdir'            => 'pkgdbdir',
				'logdir'              => 'log',
				'corelogdir'          => 'log/core',
				'coreshare'           => 'share/pfb_core',
				'schedule_state_dir'  => 'etc',
				'core_log'            => 'log/core.log',
				'core_pidfile'        => 'run/pfb_core.pid',
				'core_crash_file'     => 'run/pfb_core.crashes',
				'core_outpost_pidfile' => 'run/pfb_outpost.pid',
				'core_daemon_pidfile' => 'run/pfb_core_daemon.pid',
				'core_lockfile'       => 'run/pfb_core.lock',
				'aliasarchive'        => 'run/aliastables.tar',
				'php'                 => 'bin/php',
				'pfctl'               => 'bin/pfctl',
			]);
		// what the script holds follows config.xml (pfB-DNS on adds the upgrade check): every case starts from none
		$this->savedConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		if ($this->savedConfig !== NULL) {
			$GLOBALS['config'] = $this->savedConfig;
		}
		unset($GLOBALS['pfb_test_interface_ip'], $GLOBALS['pfb_test_interface_info'], $GLOBALS['pfb_test_dynamic_nameservers']);
		$this->sandboxDown();
	}

	private static function rcService(): array
	{
		return ['tag' => 'pfb_core', 'pidfile' => 'core_outpost_pidfile', 'daemon_pidfile' => 'core_daemon_pidfile', 'lockfile' => 'core_lockfile',
			'lock_var' => 'PFB_CORE_START_LOCKED', 'started' => 'Core API started', 'lock_held' => 'held the start lock'];
	}

	private function childArgs(string $binary): string
	{
		return "{$binary} --socket {$GLOBALS['pfb']['core_socket']}";
	}

	/** The program daemon(8) runs: the Outpost, which runs Core (#4303). */
	private function binary(): string
	{
		return "{$this->dir}/core/bin/pfb-outpost";
	}

	private function coreBinary(): string
	{
		return "{$this->dir}/core/bin/pfb-core";
	}

	private function preLaunchEvents(): array
	{
		return [];
	}

	private function arrangeInstalled(bool $running = FALSE, array $scenario = [], ?string $child = NULL): void
	{
		$this->install();
		$this->arrange(running: $running, scenario: $scenario, child: $child);
	}

	/** The installed pfb-outpost and pfb-core: an executable file each is all the start looks at. */
	private function install(int $mode = 0755, int $coreMode = 0755): string
	{
		foreach ([$this->binary() => $mode, $this->coreBinary() => $coreMode] as $binary => $m) {
			file_put_contents($binary, "not run by the test\n");
			chmod($binary, $m);
		}
		return $this->binary();
	}

	/**
	 * Generate the script, point its commands at the doubles, and seed the scenario.
	 *
	 * @param array<string, string> $scenario overrides of the double's variables (sandboxArrange())
	 */
	private function arrange(bool $running = FALSE, array $scenario = [], ?string $child = NULL): void
	{
		pfb_core_service("{$this->dir}/core");
		$text = @file_get_contents("{$this->dir}/rc/pfb_core.sh");
		$this->assertIsString($text, 'pfb_core_service() wrote no rc script');
		// The settings adapter and update scripts, which Core runs, the host's zone file, which it reads, and the feed phase's folders,
		// scripts and rsync (issue #3975), which it is told, are the host paths an argument may name
		$named = ['/usr/local/pkg/pfblockerng/pfb_core_settings.sh', '/usr/local/pkg/pfblockerng/pfb_core_update.sh', '/usr/local/pkg/pfblockerng/pfb_core_maintenance.sh', '/usr/local/pkg/pfblockerng/pfb_core_metrics.sh', '/usr/local/pkg/pfblockerng/pfb_core_counters.sh', '--zoneinfo /etc/localtime', self::RSYNC,
			...self::LOCAL_DIRS,
			// issue #4303: pfB-DNS's files, which Core is told; and the stop's Standalone check, which reads config.xml through pfSense's tool
			'/var/unbound/unbound.conf', '/var/unbound', PFB_DNS_PROXY_MAXMIND_DB, $GLOBALS['pfb']['dns_proxy_cert'],
			// issue #4725: pfSense's filter log, which the Outpost reads
			'--filter-log /var/log/filter.log',
			// issue #4450: the shared folder Core moves its GeoIP from, and Core's ASN table, which Core is told
			'/usr/local/share/GeoIP', '/usr/local/share/pfb_core/pfblockerng_asn.txt',
			// issue #5107: the folder Core reads the Starlark update hooks in
			PFB_HOOK_SCRIPT_DIR,
			'/usr/local/sbin/read_xml_tag.sh', "{$GLOBALS['pfb']['php']} -f /usr/local/pkg/pfblockerng/pfblockerng.inc dns_unbound",
			"{$GLOBALS['pfb']['php']} -f /usr/local/pkg/pfblockerng/pfblockerng.inc aliastables"];
		$this->sandboxArrange($text, $named, $scenario + ['TERM_AFTER' => '2'], $running, $child);
	}

	public function testStartRunsThePackagesBinaryUnderDaemonWithTheSocketStateLogAndSettingsAdapter(): void
	{
		// Given the package's pfb-core is installed (the sandbox has no uname(1) double: the start never asks for the machine)
		$this->install();
		$this->arrange();

		// When the service starts
		[$status, $out] = $this->rc('start');

		// Then daemon(8) supervises the package's binary, restarting it, with the package log, the API socket, Core's state directory, the settings adapter, the update program and the host's zone (issue #3941: the scheduler reads local time)
		$this->assertSame(0, $status, $out);
		$this->assertSame([
			'-r', '-R', '5', '-t', 'pfb_core',
			'-P', $GLOBALS['pfb']['core_daemon_pidfile'], '-p', $GLOBALS['pfb']['core_outpost_pidfile'], '-o', $GLOBALS['pfb']['core_log'],
			$this->binary(), '--socket', $GLOBALS['pfb']['core_socket'],
			'--core', $this->coreBinary(), '--core-pidfile', $GLOBALS['pfb']['core_pidfile'],
			// issue #4303: the Outpost reads pfB-DNS's certificate as root and hands it to Core, which never reads the root-only key
			'--tls-pem', $GLOBALS['pfb']['dns_proxy_cert'],
			// issue #4451: Core's exits are counted in the Outpost's crash file, which an Outpost restart keeps
			'--crash-file', $GLOBALS['pfb']['core_crash_file'],
			// issue #4448: the Outpost walks the Resolver's ACL and sends it to Core in the platform document; Core reads no unbound.conf
			'--unbound-conf', '/var/unbound/unbound.conf',
			// issue #4725: the Outpost reads pfSense's filter log and sends Core our rules' events
			'--filter-log', '/var/log/filter.log',
			// issue #4229: Core runs as its own account, which the Outpost hands Core's folders to: its state, database, log and share folders
			'--core-user', '_pfblockerng', '--core-state', $GLOBALS['pfb']['core_state'], '--core-folder', $GLOBALS['pfb']['dbdir'],
			'--core-folder', $GLOBALS['pfb']['corelogdir'], '--core-folder', $GLOBALS['pfb']['coreshare'],
			// issue #4454: the driver, not Core, holds the folders a local feed may sit in; its localfeed job serves Core the bytes
			...$this->localDirFlags(), '--',
			'--state-dir', $GLOBALS['pfb']['core_state'],
			// issue #4303: each program is the Outpost's job of that name, never a path Core is given
			'--settings-backend-cmd', 'outpost:settings',
			'--update-cmd', 'outpost:apply',
			'--maintenance-cmd', 'outpost:maintenance',
			'--metrics-cmd', 'outpost:metrics',
			'--counters-cmd', 'outpost:counters',
			'--zoneinfo', '/etc/localtime',
			...$this->loopFlags(),
			...$this->feedFlags(),
			...$this->dnsFlags(),
		], $this->lines('daemon.argv'));
		$this->assertSame(['0 1 2 '], $this->lines('fds'), 'the daemon inherited a descriptor of the caller (stdio must be /dev/null)');
	}

	private const ACCOUNT_GROUP = "_pfblockerng:*:753:\n";
	private const ACCOUNT_USER = "_pfblockerng:*:753:753::0:0:pfBlockerNG Core:/nonexistent:/usr/sbin/nologin\n";
	private const MAKE_USER = '-c pfBlockerNG Core -d /nonexistent -s /usr/sbin/nologin -h -';

	/** @return iterable<string, array{0: array<string, string>, 1: list<string>}> the pw(8) scenario, and the adds the start makes */
	public static function missingAccounts(): iterable
	{
		yield 'uid and gid 753 are free: 753' => [['PW_GROUPS' => '', 'PW_USERS' => ''],
			['pw groupadd -n _pfblockerng -g 753', 'pw useradd -n _pfblockerng -u 753 -g _pfblockerng ' . self::MAKE_USER]];
		yield 'uid 753 is another user\'s: ids pw picks' => [['PW_GROUPS' => '', 'PW_USERS' => "someone:*:753:753::0:0::/home/someone:/bin/sh\n"],
			['pw groupadd -n _pfblockerng', 'pw useradd -n _pfblockerng -g _pfblockerng ' . self::MAKE_USER]];
		yield 'gid 753 is another group\'s: ids pw picks' => [['PW_GROUPS' => "staff2:*:753:\n", 'PW_USERS' => ''],
			['pw groupadd -n _pfblockerng', 'pw useradd -n _pfblockerng -g _pfblockerng ' . self::MAKE_USER]];
		yield 'its group is there, gid 753: the user gets 753' => [['PW_GROUPS' => self::ACCOUNT_GROUP, 'PW_USERS' => ''],
			['pw useradd -n _pfblockerng -u 753 -g _pfblockerng ' . self::MAKE_USER]];
		yield 'its group is there with another gid: a uid pw picks' => [['PW_GROUPS' => "_pfblockerng:*:1600:\n", 'PW_USERS' => ''],
			['pw useradd -n _pfblockerng -g _pfblockerng ' . self::MAKE_USER]];
	}

	/**
	 * Issue #4229 (owner, 2026-12-11): Core runs as its own account, _pfblockerng. Every start makes it when it is missing (a base
	 * upgrade may drop it), before Core is launched: uid and gid 753 when both are free, else ids pw picks; the user logs in nowhere.
	 */
	#[DataProvider('missingAccounts')]
	public function testStartMakesCoresAccountWhenItIsMissingBeforeLaunchingCore(array $scenario, array $adds): void
	{
		$this->arrangeInstalled(scenario: $scenario);

		[$status, $out] = $this->rc('start');

		$this->assertSame(0, $status, $out);
		$this->assertSame([...$adds, 'launch'], $this->lines('events'));
	}

	/**
	 * daemon(8) opens Core's log before the Outpost runs, and the Outpost makes only Core's own folders (issue #4229): the folder the
	 * log is in is the start's to make, as on a RAM-disk /var at boot.
	 */
	public function testStartMakesTheFolderDaemonWritesCoresLogInBeforeLaunchingCore(): void
	{
		$this->arrangeInstalled();
		$folder = dirname($GLOBALS['pfb']['core_log']);
		exec('/bin/rm -rf ' . escapeshellarg($folder));
		$this->assertDirectoryDoesNotExist($folder);

		[$status, $out] = $this->rc('start');

		$this->assertSame(0, $status, $out);
		$this->assertDirectoryExists($folder, "the rc script did not make the folder Core's log is in");
	}

	/** @return iterable<string, array{0: array<string, string>}> */
	public static function accountsOfOurs(): iterable
	{
		yield 'uid and gid 753' => [['PW_GROUPS' => self::ACCOUNT_GROUP, 'PW_USERS' => self::ACCOUNT_USER]];
		yield 'ids pw picked' => [['PW_GROUPS' => "_pfblockerng:*:1500:\n",
			'PW_USERS' => "_pfblockerng:*:1500:1500::0:0:pfBlockerNG Core:/nonexistent:/usr/sbin/nologin\n"]];
	}

	/** Issue #4229: the account is Core's by its name and its shape, whatever its ids. */
	#[DataProvider('accountsOfOurs')]
	public function testStartKeepsCoresAccountWhenItIsThere(array $scenario): void
	{
		$this->arrangeInstalled(scenario: $scenario);

		[$status, $out] = $this->rc('start');

		$this->assertSame(0, $status, $out);
		$this->assertSame(['launch'], $this->lines('events'));
	}

	/** @return iterable<string, array{0: array<string, string>, 1: string}> the pw(8) scenario, and what the refusal names */
	public static function accountsCoreCannotUse(): iterable
	{
		yield 'a login shell' => [['PW_GROUPS' => self::ACCOUNT_GROUP,
			'PW_USERS' => "_pfblockerng:*:753:753::0:0:pfBlockerNG Core:/nonexistent:/bin/sh\n"], ':/bin/sh'];
		yield 'a home' => [['PW_GROUPS' => self::ACCOUNT_GROUP,
			'PW_USERS' => "_pfblockerng:*:753:753::0:0:pfBlockerNG Core:/home/x:/usr/sbin/nologin\n"], ':/home/x:'];
		yield 'another comment' => [['PW_GROUPS' => self::ACCOUNT_GROUP,
			'PW_USERS' => "_pfblockerng:*:753:753::0:0:Someone:/nonexistent:/usr/sbin/nologin\n"], ':Someone:'];
		yield 'no group of its name' => [['PW_GROUPS' => '', 'PW_USERS' => self::ACCOUNT_USER], ':pfBlockerNG Core:'];
		yield 'another primary group' => [['PW_GROUPS' => self::ACCOUNT_GROUP,
			'PW_USERS' => "_pfblockerng:*:753:0::0:0:pfBlockerNG Core:/nonexistent:/usr/sbin/nologin\n"], ':753:0:'];
	}

	/** Issue #4229: an account named _pfblockerng that is not Core's shape is never taken over, and Core is not started as it. */
	#[DataProvider('accountsCoreCannotUse')]
	public function testStartRefusesAnAccountCoreCannotUseAndLaunchesNothing(array $scenario, string $named): void
	{
		$this->arrangeInstalled(scenario: $scenario);

		[$status, $out] = $this->rc('start');

		$this->assertSame(1, $status, $out);
		$this->assertSame([], $this->lines('events'), 'an account was added, or Core launched');
		$log = implode("\n", $this->lines('logger'));
		$this->assertStringContainsString("Core's account _pfblockerng is not pfBlockerNG's", $log);
		$this->assertStringContainsString($named, $log);
	}

	public function testStartReportsAnAccountItCouldNotMakeAndLaunchesNothing(): void
	{
		$this->arrangeInstalled(scenario: ['PW_GROUPS' => '', 'PW_USERS' => '', 'PW_ADD_EXIT' => '1']);

		[$status, $out] = $this->rc('start');

		$this->assertSame(1, $status, $out);
		$this->assertSame(['pw groupadd -n _pfblockerng -g 753'], $this->lines('events'));
		$this->assertStringContainsString("Core's account _pfblockerng could not be made", implode("\n", $this->lines('logger')));
	}

	/** Issue #4229: the refusal names the record, never its password hash (pw usershow prints it to root). */
	public function testStartRefusalLogsNoPasswordHash(): void
	{
		$this->arrangeInstalled(scenario: ['PW_GROUPS' => "_pfblockerng:\$6\$grouphash:753:\n",
			'PW_USERS' => "_pfblockerng:\$6\$userhash:753:753::0:0:Someone:/home/someone:/bin/sh\n"]);

		[$status, $out] = $this->rc('start');

		$this->assertSame(1, $status, $out);
		$log = implode("\n", $this->lines('logger'));
		$this->assertStringContainsString('/home/someone', $log);
		$this->assertStringNotContainsString('hash', $log);
	}

	/** @return iterable<string, array{0: string, 1: string, 2: list<string>}> */
	public static function spoaListenerSettings(): iterable
	{
		yield 'off with CrowdSec on'  => ['', 'on', []];
		yield 'on'                    => ['on', '', []];
		yield 'on with CrowdSec on'   => ['on', 'on', []];
	}

	/**
	 * #4454: whether Core's one SPOA listener answers from the lists, and from which aliases, is its `spoa` settings projection's
	 * (CoreSettingsSpoaProjectionParityTest), so a change applies without a restart; the listener itself is the Outpost's to bind
	 * (CoreSettingsListenersOpTest). Neither is a flag.
	 */
	#[DataProvider('spoaListenerSettings')]
	public function testCoresCommandLineNamesNoSpoaSetting(string $ipSpoa, string $crowdsec, array $expected): void
	{
		$GLOBALS['config']['installedpackages']['pfblockerngipsettings']['config'][0] = ['spoa_enable' => $ipSpoa, 'spoa_listen' => '127.0.0.1:10095', 'spoa_aliases' => 'pfB_PRI1_v4'];
		$GLOBALS['config']['installedpackages']['pfblockerngcrowdsec']['config'][0] = ['enable' => $crowdsec];
		$this->arrangeInstalled();

		[$status, $out] = $this->rc('start');

		$this->assertSame(0, $status, $out);
		$argv = $this->lines('daemon.argv');
		$feed = $this->feedFlags();
		$at = array_search($feed[array_key_last($feed)], $argv, TRUE) + 1;
		$this->assertSame($expected, array_slice($argv, $at, count($argv) - $at - count($this->dnsFlags())), implode(' ', $argv));
	}

	public function testMaintenanceProducerPreservesQuotedRuntimePathsAndSupervisorIdentity(): void
	{
		$GLOBALS['pfb']['core_socket'] = "{$this->dir}/run/api space's.sock";
		$GLOBALS['pfb']['core_state'] = "{$this->dir}/state space's";
		$GLOBALS['pfb']['core_log'] = "{$this->dir}/log/core space's.log";
		$this->arrangeInstalled();
		[$status, $out] = $this->rc('start');
		$this->assertSame(0, $status, $out);
		$args = $this->lines('daemon.argv');
		$this->assertSame(['-r', '-R', '5', '-t', 'pfb_core'], array_slice($args, 0, 5));
		foreach (['--socket' => 'core_socket', '--state-dir' => 'core_state', '-o' => 'core_log'] as $flag => $key) {
			$idx = array_search($flag, $args, TRUE);
			$this->assertNotFalse($idx, $flag);
			$this->assertSame($GLOBALS['pfb'][$key], $args[$idx + 1], $flag . ' must remain one argument');
		}
		$idx = array_search('--maintenance-cmd', $args, TRUE);
		$this->assertNotFalse($idx, 'the real producer must name the maintenance job');
		$this->assertSame('outpost:maintenance', $args[$idx + 1]);
		foreach (['--metrics-cmd' => 'metrics', '--counters-cmd' => 'counters'] as $flag => $job) {
			$idx = array_search($flag, $args, TRUE);
			$this->assertNotFalse($idx, "the real producer must name {$flag}");
			$this->assertSame("outpost:{$job}", $args[$idx + 1]);
		}
	}

	public function testTheServiceFileNamesTheMaintenanceMetricsAndCountersJobs(): void
	{
		$this->install();

		pfb_core_service("{$this->dir}/core");

		$text = (string) file_get_contents("{$this->dir}/rc/pfb_core.sh");
		$this->assertStringContainsString("--maintenance-cmd 'outpost:maintenance' --metrics-cmd 'outpost:metrics' --counters-cmd 'outpost:counters' --zoneinfo", $text);
	}

	/**
	 * Issue #4038 (9k): the Core Updater loop's path flags; #3977: with the switch on (--update-loop), so a real Update is the
	 * Core Updater's loop, which runs the update program once as the Outpost apply, and its lines also go to the package log.
	 *
	 * @return list<string>
	 */
	private function loopFlags(): array
	{
		$pfb = $GLOBALS['pfb'];
		return ['--resource-dir', "{$pfb['dbdir']}/store",
			// issue #4450: Core's GeoIP in its own share, and moves there what an earlier install kept in the shared one
			// issue #4450: Core's database folder is its subfolder of root's, and Core moves there what 4.0 kept at the top
			'--db-dir', $pfb['dbdir'], '--db-from', $pfb['pkgdbdir'], '--geoip-dir', '/usr/local/share/pfb_core/geoip', '--cc-dir', '/usr/local/share/pfb_core/geoip/cc',
			'--geoip-from', '/usr/local/share/GeoIP',
			// issue #4450: Core logs in its own folder, its main log included, and takes over the logs an earlier install kept in the package's
			'--log-dir', "{$pfb['logdir']}/core", '--log-from', $pfb['logdir'],
			// issue #4450: Core's ASN table is its own, started from the one the package ships
			'--asn-table', '/usr/local/share/pfb_core/pfblockerng_asn.txt',
			'--asn-table-seed', '/usr/local/www/pfblockerng/pfblockerng_asn.txt',
			// issue #5107: Core runs the Starlark update hooks of an Update itself
			'--hook-dir', PFB_HOOK_SCRIPT_DIR,
			'--update-loop', '--main-log', "{$pfb['logdir']}/core/pfblockerng.log"];
	}

	/** @param list<string> $dirs @return list<string> the Outpost's flags for the folders a local feed may sit in (issue #4454) */
	private function localDirFlags(array $dirs = self::LOCAL_DIRS): array
	{
		$flags = [];
		foreach ($dirs as $dir) {
			array_push($flags, '--feed-local-dir', $dir);
		}
		return $flags;
	}

	/**
	 * issue #4303, #4448: Core hosts pfB-DNS, with its files, the last of Core's flags; what it serves comes from the settings and the platform.
	 * Issue #4449: the DNS statistics are Core's, in --db-dir; Core moves the ones a 4.0 install kept in /var/unbound. @return list<string>
	 */
	private function dnsFlags(): array
	{
		return ['--dns-host', '--firewall-events', '--dns-stats-from', '/var/unbound', '--dns-maxmind-db', '/usr/local/share/pfb_core/geoip/cc/.country.mmdb'];
	}

	/** @return list<string> the flags of the feed phase (issue #3975) Core is started with */
	private function feedFlags(string $userAgent = self::USER_AGENT): array
	{
		// issue #4454: Core keeps the list scripts, so no flag names a folder of them
		return ['--rsync-bin', self::RSYNC, '--user-agent', $userAgent];
	}

	public function testStartTellsTheOutpostTheFoldersOfAFileFeedWithTheDbdirByItsRealPathAndCoreRsyncAndTheUserAgentButNoScriptFolder(): void
	{
		// Given the package's database folder is a link to the real folder (the rc script must name what realpath() resolves, as the Outpost's localfeed job compares)
		$this->assertTrue(mkdir("{$this->dir}/real_db", 0700));
		$this->assertTrue(symlink("{$this->dir}/real_db", "{$this->dir}/dbdir"));
		$this->arrangeInstalled();

		// When the service starts
		[$status, $out] = $this->rc('start');

		// Then the Outpost is told the fixed folders, then the real database folder, last before Core's arguments; Core is told no
		// such folder (issue #4454), nor a list-script folder, only rsync and the user agent
		$this->assertSame(0, $status, $out);
		$argv = $this->lines('daemon.argv');
		$split = array_search('--', $argv, TRUE);
		$this->assertIsInt($split, 'the daemon was given no -- before Core\'s arguments: ' . implode(' ', $argv));
		[$outpost, $core] = [array_slice($argv, 0, $split), array_slice($argv, $split + 1)];
		$first = array_search('--feed-local-dir', $outpost, TRUE);
		$this->assertIsInt($first, 'the Outpost was given no --feed-local-dir: ' . implode(' ', $argv));
		$this->assertSame($this->localDirFlags([...self::LOCAL_DIRS, (string) realpath("{$this->dir}/real_db")]), array_slice($outpost, $first),
			'the folder flags: every value its own argument');
		$this->assertNotContains('--feed-local-dir', $core, 'Core was told a folder a local feed may sit in: ' . implode(' ', $core));
		$this->assertNotContains('--script-dir', $core, 'Core was told a list-script folder: ' . implode(' ', $core));
		$first = array_search('--rsync-bin', $core, TRUE);
		$this->assertIsInt($first, 'Core was given no --rsync-bin: ' . implode(' ', $core));
		$this->assertSame([...$this->feedFlags(), ...$this->dnsFlags()], array_slice($core, $first), 'the feed flags: every value its own argument');
	}

	public function testTheUserAgentCoreIsToldHasNoLineBreak(): void
	{
		// Given a unique id the platform wrote with a trailing newline (Core refuses a user agent with a line break, so Core would not start)
		$GLOBALS['pfb']['curl_defaults'][CURLOPT_USERAGENT] = self::USER_AGENT . "\n";
		$this->arrangeInstalled();

		// When the service starts
		[$status, $out] = $this->rc('start');

		// Then the user agent is the package's, whole, on one line: the daemon double writes each argument and a newline, so one that held a
		// line break would leave a blank line that lines() skips; the raw file must end with the flag and the agent alone
		$this->assertSame(0, $status, $out);
		$raw = (string) file_get_contents("{$this->dir}/state/daemon.argv");
		$this->assertStringContainsString("\n--user-agent\n" . self::USER_AGENT . "\n--dns-host\n", $raw, 'the user agent argument holds a line break');
	}

	/** @return iterable<string, array{0: int, 1: int}> */
	public static function unusableBinaries(): iterable
	{
		yield 'pfb-outpost not executable' => [0644, 0755];
		yield 'pfb-core not executable'    => [0755, 0644];
	}

	#[DataProvider('unusableBinaries')]
	public function testStartWithNoBinaryForThisMachineStartsNothingAndSaysSo(int $outpostMode, int $coreMode): void
	{
		// Given the Outpost or Core is not executable
		$this->install($outpostMode, $coreMode);
		$this->arrange();

		[$status, $out] = $this->rc('start');

		$this->assertSame(0, $status, "a package without a usable pfb-core is not a failed start: {$out}");
		$this->assertSame([], $this->lines('events'), 'something was launched or signalled');
		$this->assertStringContainsString('not installed', implode("\n", $this->lines('logger')));
	}

	public function testStopNeverSignalsAnIndependentUpdateWorkerNamedByAStaleChildPidfile(): void
	{
		$this->arrangeInstalled(running: TRUE);
		$worker = "{$this->coreBinary()} --update-worker {$this->dir}/db/pfb_core/update.log";
		file_put_contents("{$this->dir}/state/procs", "1001|/usr/sbin/cron|\n1002|{$worker}|\n");

		[$status, $out] = $this->rc('stop');

		$this->assertSame(0, $status, $out);
		$this->assertSame([], $this->lines('events'), 'a stale controller pidfile signalled the independent worker');
		$this->assertSame(['1001', '1002'], $this->livePids());
	}

	/** A running pair whose Core (pid 1003, which the Outpost's pidfile for Core names) outlives the Outpost: it gets no TERM, as the Outpost stops it. */
	private function arrangeCoreOutlivingTheOutpost(string $killIgnored = ''): void
	{
		$this->arrangeInstalled(running: TRUE, scenario: ['KILL_IGNORED' => $killIgnored]);
		file_put_contents($GLOBALS['pfb']['core_pidfile'], "1003\n");
		file_put_contents("{$this->dir}/state/procs", "1003|{$this->coreBinary()} --link-fd 3 --state-dir {$this->dir}/db/pfb_core|\n", FILE_APPEND);
	}

	public function testStopKillsACoreThatOutlivesTheOutpostAtFiveSeconds(): void
	{
		$this->arrangeCoreOutlivingTheOutpost();

		[$status, $out] = $this->rc('stop');

		$this->assertSame(0, $status, $out);
		$this->assertSame(['TERM 1001 @0', 'TERM 1002 @0', 'KILL 1003 @5'], $this->lines('signal.ticks'));
		$this->assertSame([], $this->livePids());
		$this->assertFileDoesNotExist($GLOBALS['pfb']['core_pidfile']);
	}

	public function testStopOfACoreThatSurvivesKillFailsAndKeepsItsPidfile(): void
	{
		$this->arrangeCoreOutlivingTheOutpost(killIgnored: '1003');

		[$status, $out] = $this->rc('stop');

		$this->assertSame(1, $status, $out);
		$this->assertSame(['1003'], $this->livePids());
		$this->assertFileExists($GLOBALS['pfb']['core_pidfile']);
	}

	public function testStartPushesNothingToCoreAndNamesNoPhpVerb(): void
	{
		// Given a Core whose socket exists, as soon as the service starts
		$this->arrangeInstalled();
		$this->assertTrue(mkdir(dirname($GLOBALS['pfb']['core_socket']), 0700, TRUE));
		$server = stream_socket_server('unix://' . $GLOBALS['pfb']['core_socket'], $errno, $errstr);
		$this->assertNotFalse($server, "socket: {$errstr}");
		$text = (string) file_get_contents("{$this->dir}/rc/pfb_core.sh");

		try {
			// When the service starts
			[$status, $out] = $this->rc('start');
		} finally {
			fclose($server);
		}

		// Then it launched the daemon and nothing else: Core reads the settings itself, through the adapter
		$this->assertSame(0, $status, $out);
		$this->assertSame(['launch'], $this->lines('events'));
		$this->assertStringNotContainsString('core_push', $text);
		$start = substr($text, 0, (int) strpos($text, 'rc_stop()'));
		$this->assertStringNotContainsString('pfblockerng.inc', str_replace('pfblockerng.inc dns_cert', '', $start), 'the rc start runs no PHP verb');
	}

	public function testTheServiceIsRegisteredWithPfSense(): void
	{
		$xml = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng.xml');
		$this->assertMatchesRegularExpression(
			'~<service>\s*<name>pfb_core</name>\s*<rcfile>pfb_core\.sh</rcfile>\s*'
			. '<custom_php_service_status_command>isvalidpid\(\'/var/run/pfb_core\.pid\'\)</custom_php_service_status_command>\s*'
			. '<description>[^<]+</description>\s*</service>~',
			$xml
		);
	}

	/** @return array<string,array{PfbToggle,bool,bool}> pfB-DNS toggle, a server to forward to => is the selected certificate written, and does the start write a missing one */
	public static function certificateRows(): array
	{
		return [
			'pfB-DNS serves DoT in Standalone mode: written, and the start writes a missing one' => [PfbToggle::On, TRUE, TRUE],
			'pfB-DNS on in Standalone mode, its learned server gone for now: still written' => [PfbToggle::On, FALSE, TRUE],
			'pfB-DNS off: removed, and the start writes none' => [PfbToggle::Off, TRUE, FALSE],
		];
	}

	/**
	 * Issue #4622: the apply and the quarter-hour maintenance want the certificate file in the same states (pfb_dns_proxy_certificate_wanted()),
	 * so neither removes what the other has just written: the file follows pfB-DNS being on with an encrypted transport, and a server to
	 * forward to that is gone for a while (a learned one between leases) neither removes it nor leaves the start unable to write it.
	 */
	#[DataProvider('certificateRows')]
	public function testTheCertificateFileFollowsPfbDnsBeingOnWithAnEncryptedTransport(PfbToggle $pfbDns, bool $server, bool $kept): void
	{
		// Given DoT on, a selected certificate and a stale file, Standalone mode with or without its learned System server, and pfB-DNS on or off
		$GLOBALS['pfb']['dns_proxy_cert'] = $cert = "{$this->dir}/run/tls.pem";
		$GLOBALS['pfb']['dns_proxy_cert_legacy'] = "{$this->dir}/run/legacy.pem";
		file_put_contents($cert, 'stale');
		$leaf = DnsProxyCertificateFixtures::issue('localhost');
		$GLOBALS['config']['cert'] = [DnsProxyCertificateFixtures::certEntry('cert1', $leaf)];
		PfbConfig::write('dns/pfb_dns_interface', 'lan');	// pfB-DNS's own settings, not seeded from the Resolver
		PfbConfig::write('dns/pfb_dns_sslcertref', 'cert1');
		$GLOBALS['pfb']['enable'] = PfbToggle::On;
		$GLOBALS['pfb']['pfb_dns'] = $pfbDns;
		PfbConfig::write('dns/pfb_dns', $pfbDns === PfbToggle::On ? 'on' : '');
		PfbConfig::write('dns/pfb_dns_mode', 'standalone');
		PfbConfig::write('dns/pfb_dns_servers', 'system');
		PfbConfig::write('dns/pfb_dns_transport', 'normal');
		config_set_path('system/dnsallowoverride', '');
		$GLOBALS['pfb_test_dynamic_nameservers'] = $server ? ['192.0.2.53'] : [];	// the System server is a learned one (DHCP)
		config_set_path('installedpackages/pfblockerngdnssettings/config/0/pfb_dns_dot', 'on');
		$this->assertTrue(pfb_dns_proxy_tls_wanted(), 'before: DoT is on');
		$this->assertSame($pfbDns === PfbToggle::On && $server, pfb_dns_proxy_standalone_serves(), 'before: does pfB-DNS serve now');

		// When the apply writes Core's service
		pfb_core_service("{$this->dir}/core");

		// Then the file holds the selected certificate, or is gone, and the start writes a missing one exactly while it is wanted
		if ($kept) {
			$this->assertStringContainsString(trim($leaf['cert']), (string) @file_get_contents($cert), 'the apply writes the selected certificate');
		} else {
			$this->assertFileDoesNotExist($cert, 'pfB-DNS is off: no key stays on disk');
		}
		$this->assertSame($kept, str_contains((string) file_get_contents("{$this->dir}/rc/pfb_core.sh"), 'pfblockerng.inc dns_cert'), 'does the start write a missing certificate');
	}

	// ---- package upgrade: pfSense's own stop leaves a Core that serves pfB-DNS running (#4303) ---------------------------------

	/** The script of a Core that serves pfB-DNS: the Resolver is moved aside for it, the gateway's files are the sandbox's. */
	private function arrangeServingPfbDns(): void
	{
		$keys = [];
		foreach (['active_interface' => 'lan', 'enablessl' => NULL, 'custom_options' => NULL] as $key => $value) {
			$keys[$key] = ['present' => $value !== NULL, 'value' => $value];
		}
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_saved', base64_encode((string) json_encode($keys)));
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1'];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
		foreach (['dns_proxy_backend_blocked' => 'run/blocked', 'dns_proxy_cert' => 'run/tls.pem', 'php' => 'bin/php'] as $key => $path) {
			$GLOBALS['pfb'][$key] = "{$this->dir}/{$path}";
		}
		pfb_core_service("{$this->dir}/core");
		$text = (string) file_get_contents("{$this->dir}/rc/pfb_core.sh");
		$this->assertStringContainsString(' --dns-host ', $text, 'test bootstrap: Core hosts pfB-DNS');
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns', 'on');
		pfb_core_service("{$this->dir}/core");
		$text = (string) file_get_contents("{$this->dir}/rc/pfb_core.sh");
		$named = ['/usr/local/pkg/pfblockerng/pfb_core_settings.sh', '/usr/local/pkg/pfblockerng/pfb_core_update.sh', '/usr/local/pkg/pfblockerng/pfb_core_maintenance.sh',
			'/usr/local/pkg/pfblockerng/pfb_core_metrics.sh', '/usr/local/pkg/pfblockerng/pfb_core_counters.sh', '--zoneinfo /etc/localtime', '--filter-log /var/log/filter.log', self::RSYNC,
			...self::LOCAL_DIRS, '/usr/local/sbin/read_xml_tag.sh', '/usr/local/pkg/pfblockerng/pfblockerng.inc',
			'/var/unbound/unbound.conf', '/var/unbound', PFB_DNS_PROXY_MAXMIND_DB, '/etc/rc.packages',
			'/usr/local/share/GeoIP', '/usr/local/share/pfb_core/pfblockerng_asn.txt', PFB_HOOK_SCRIPT_DIR];
		$this->sandboxArrange($text, $named, ['TERM_AFTER' => '2'], TRUE);
	}

	/** @param list<string> $ancestors the stop's ancestors above its own `sh -c`, nearest first */
	private function ancestry(array $ancestors): void
	{
		$argvs = array_merge(['/bin/sh /usr/local/etc/rc.d/pfb_core.sh stop', 'sh -c /usr/local/etc/rc.d/pfb_core.sh stop'], $ancestors);
		$rows = '';
		foreach ($argvs as $i => $args) {
			$pid = $i === 0 ? 'SELF' : (string) (500 + $i);
			$ppid = $i === count($argvs) - 1 ? '1' : (string) (501 + $i);
			$rows .= "{$pid}|{$ppid}|{$args}\n";
		}
		file_put_contents("{$this->dir}/state/ancestry", $rows);
	}

	/** @param list<string> $ancestors */
	#[DataProviderExternal(PkgUpgradeAncestorRows::class, 'upgradeRows')]
	public function testAStopUnderAPackageUpgradeLeavesACoreThatServesPfbDnsRunningAndSaysSo(array $ancestors): void
	{
		$this->arrangeServingPfbDns();
		$this->ancestry($ancestors);

		[$status, $out] = $this->rc('stop');

		$this->assertSame(0, $status, $out);
		$this->assertSame([], $this->lines('events'), 'nothing signalled');
		$this->assertSame(['1001', '1002'], $this->livePids(), 'Core runs on, same pids, and DNS with it');
		$this->assertFileExists($GLOBALS['pfb']['core_outpost_pidfile']);
		$this->assertStringContainsString('left running across the package upgrade', implode("\n", $this->lines('logger')));
	}

	/** @param list<string> $ancestors */
	#[DataProviderExternal(PkgUpgradeAncestorRows::class, 'teardownRows')]
	public function testAStopThatIsNoPackageUpgradeStopsACoreThatServesPfbDns(array $ancestors): void
	{
		$this->arrangeServingPfbDns();
		$this->ancestry($ancestors);

		[$status, $out] = $this->rc('stop');

		$this->assertSame(0, $status, $out);
		$this->assertSame([], $this->livePids(), 'an uninstall stops it');
	}

	public function testAStopUnderAPackageUpgradeStopsACoreThatServesNoPfbDns(): void
	{
		$this->arrangeInstalled(running: TRUE);
		$this->ancestry(['/usr/local/bin/php -f /etc/rc.packages pfSense-pkg-pfBlockerNG DEINSTALL', '/bin/sh /tmp/x', 'pkg upgrade -y x']);

		[$status, $out] = $this->rc('stop');

		$this->assertSame(0, $status, $out);
		$this->assertSame([], $this->livePids(), 'only a Core that serves DNS is kept: the upgrade restarts this one on the new binary');
	}

	/**
	 * Scenario (issues #4303, #4672): after Core's stop the rc script asks once for Unbound's return, for an Outpost that died first. The
	 * admin's own stop (Status > Services, the command line) says so, for the notice that port 53 is not answered; the stop inside a start
	 * or a restart does not, as Core comes back.
	 */
	public function testOnlyTheAdminsStopSaysThatTheServiceWasStopped(): void
	{
		foreach (['stop' => 'dns_unbound stopped', 'restart' => 'dns_unbound'] as $verb => $asked) {
			$this->arrangeInstalled(running: TRUE);

			[$status, $out] = $this->rc($verb);

			$this->assertSame(0, $status, $out);
			$asks = array_values(array_filter($this->lines('php.args'), static fn (string $line): bool => str_contains($line, 'dns_unbound')));
			$this->assertNotSame([], $asks, "{$verb} asks for Unbound's return");
			$this->assertStringEndsWith($asked, $asks[0], $verb);
			$this->assertSame($verb === 'stop' ? 1 : 0, count(preg_grep('/ stopped$/', $asks)), $verb);
			@unlink("{$this->dir}/state/php.args");
		}
	}

	/**
	 * Scenario (issue #5744): once Core and the Outpost are gone, also an Outpost that died first, nothing opens a pinhole, so the stop
	 * has pfB-ZTA's Enforce reject nothing. A pfctl that fails is asked again, and one that keeps failing is logged and fails no stop.
	 */
	public function testTheStopSuspendsEnforceOnceNothingRuns(): void
	{
		$flush = '-q -a userrules/pfb_zta_enforce -f /dev/null'; // -F fails on an anchor that is not there, in newer versions of pfctl
		foreach ([[TRUE, 0, 1], [FALSE, 0, 1], [TRUE, 2, 3], [TRUE, 9, 3]] as [$running, $fails, $runs]) {
			$this->arrangeInstalled(running: $running, scenario: ['PFCTL_FAILS' => (string) $fails]);

			[$status, $out] = $this->rc('stop');

			$this->assertSame(0, $status, $out);
			$this->assertSame([], $this->livePids());
			$this->assertSame(array_fill(0, $runs, $flush), $this->lines('pfctl.args'), "{$fails} failures");
			$this->assertSame($fails === 9 ? 1 : 0, count(preg_grep('/the mode Reject could not be suspended/', $this->lines('logger'))), "{$fails} failures");
			if ($running) {
				$this->assertNotSame([], preg_grep('/^TERM /', $this->lines('pfctl.events')));
				$this->assertSame($this->lines('events'), $this->lines('pfctl.events'), 'it is flushed after the last signal');
			}
			array_map('unlink', glob("{$this->dir}/state/{pfctl.args,logger,events}", GLOB_BRACE) ?: []);
		}
	}

	/**
	 * Scenario (issue #4672): the step that asks for Unbound's return may start Unbound, which must outlive it. timeout(1)'s default mode
	 * waits for every descendant and kills them all at the limit, Unbound too, so this call waits for the command alone.
	 */
	public function testTheUnboundTheStopStartsOutlivesTheStepThatStartsIt(): void
	{
		$this->arrangeInstalled(running: TRUE);

		[$status, $out] = $this->rc('stop');

		$this->assertSame(0, $status, $out);
		$calls = array_values(preg_grep('/ dns_unbound stopped$/', $this->lines('timeout.args')));
		$this->assertCount(1, $calls, 'one bounded call asks for Unbound\'s return');
		$this->assertStringStartsWith('--foreground -s TERM -k 5 60 ', $calls[0]);
	}
}
