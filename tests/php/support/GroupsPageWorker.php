<?php

declare(strict_types=1);

/**
 * Child process for GroupsPageSaveTest (issue #3945) and DnsblGroupInPolicyTest (issue #1621): runs the group list page's real POST/GET code over
 * the PHPUnit doubles. The page cannot be included whole: it ends in exit(). The code is cut out of the shipped source, from `pfb_global();` to the
 * render: its empty-row cleanup and the del/update actions.
 *
 * argv: scenario, result file, case (JSON, optional): `type` the group type (`dnsbl` | `ipv4` | `geoip`), `post`/`get` the request, `emptyFirstRow`
 * the stored list starts with an empty `<config></config>`, `bravoName` the stored name of the second group when it is not Bravo, `bravo` more of its
 * cells, `africa` more of the settings of the continent Africa, `ledger` TRUE (an open download entry for DNSBL_Bravo) or a list of group names with one in the sync-status ledger, `core.socket` the Core API
 * socket the notice talks to (default: none listens), `timeline` a file every read/write event is appended to as {"event": ...} (a Core stand-in given
 * the same file as its record puts the notice on the same line of events), `config` values the request's config.xml holds besides, by path.
 *
 * Scenarios: `plain` (nothing else wrote), `first_deleted_before` (Alpha was already gone when this request read config.xml: the row at its index is
 * Bravo), `write_refused` (write_config answers FALSE), `write_failed` (answers -1).
 * The result holds the disk config after and before the request, read/write events, the write_config() descriptions, `$savemsg`, what the page printed,
 * whether control returned to render instead of exiting, the pending-changes marker, the ledger's open entries before and after, and the record of a
 * failed notice to Core.
 */

$workerArgv = $argv;
$scenario = (string) $workerArgv[1];
$resultFile = (string) $workerArgv[2];
$case = json_decode((string) ($workerArgv[3] ?? '{}'), TRUE, 512, JSON_THROW_ON_ERROR);
$repo = dirname(__DIR__, 3);
$disk = NULL;
$before = NULL;
$ledgerBefore = [];
$returned = FALSE;

register_shutdown_function(static function () use ($resultFile, &$disk, &$before, &$ledgerBefore, &$returned): void {
	$timeline = $GLOBALS['pfb_test_config_events'] ?? [];
	$pfb = $GLOBALS['pfb'] ?? [];
	file_put_contents($resultFile, json_encode([
		'disk'          => $disk,
		'before'        => $before,
		'events'        => $timeline instanceof ArrayObject ? $timeline->getArrayCopy() : $timeline,
		'writes'        => $GLOBALS['pfb_test_write_config_calls'] ?? [],
		'savemsg'       => $GLOBALS['savemsg'] ?? NULL,
		'deleted'       => $GLOBALS['pfb_deleted'] ?? NULL,
		'output'        => ob_get_level() > 0 ? (string) ob_get_contents() : '',
		'returned'      => $returned,
		'pendingMarked' => is_file($pfb['pending_marker'] ?? ''),
		'ledgerBefore'  => $ledgerBefore,
		'ledger'        => array_map(static fn (array $entry): string => "{$entry['item']}/{$entry['stage']}", pfb_sync_status_list_open($pfb['outpostdir'] ?? '')),
		'settingsFailed' => ($failed = @file_get_contents($pfb['core_settings_failed'] ?? '')) === FALSE ? NULL : $failed,
	], JSON_THROW_ON_ERROR));
});

require_once $repo . '/tests/php/bootstrap.php';
require_once $repo . '/tests/php/SyncPrereqSeedTrait.php';

final class GroupsWorkerSeeder
{
	use SyncPrereqSeedTrait;

	public function seed(): void
	{
		$this->seedSyncPrereqs();
	}
}

/** Every read and write event, in order; appended to the case's timeline file as it happens, so a Core stand-in's record interleaves with them. */
final class GroupsWorkerTimeline extends ArrayObject
{
	public function __construct(private readonly ?string $file)
	{
		parent::__construct();
	}

	public function offsetSet(mixed $key, mixed $value): void
	{
		parent::offsetSet($key, $value);
		if ($this->file !== NULL) {
			file_put_contents($this->file, json_encode(['event' => $value[0]]) . "\n", FILE_APPEND | LOCK_EX);
		}
	}
}

/** The shipped page's source between two anchors (start exclusive, end exclusive; the end may be NULL for the end of the file). */
function groups_worker_between(string $source, string $start, string $end): string
{
	$from = strpos($source, $start);
	$to = strpos($source, $end, $from === FALSE ? 0 : $from);
	if ($from === FALSE || $to === FALSE) {
		throw new RuntimeException("worker: the page no longer has its anchors {$start} .. {$end}");
	}
	return substr($source, $from + strlen($start), $to - $from - strlen($start));
}

$type = (string) ($case['type'] ?? 'dnsbl');
$conf = ['dnsbl' => 'pfblockernggroupsdnsbl', 'ipv4' => 'pfblockernggroupsv4'][$type] ?? '';
$section = "installedpackages/{$conf}/config";

/** One group as the two sections store it. */
$group = static fn (string $name, array $more = []): array => $more + [
	'aliasname'   => $name,
	'description' => "{$name} group",
	'action'      => $type === 'dnsbl' ? 'unbound' : 'Deny_Inbound',
	'item'        => [['kind' => 'feed', 'state' => 'Enabled', 'feed' => 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa']],
];

$GLOBALS['config'] = [];
(new GroupsWorkerSeeder())->seed();
global $pfb;
pfb_global();
config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/global_log_mode', 'default');	// a migrated policy: the upgrade facade writes nothing
foreach ($case['config'] ?? [] as $path => $value) {
	config_set_path($path, $value);
}
$tmp = $GLOBALS['pfb_test_tmp'];
$pfb['pending_marker'] = "{$tmp}/pending";
$pfb['dbdir'] = $tmp;
$pfb['outpostdir'] = $tmp;
$pfb['schedule_state_dir'] = $tmp;
$pfb['core_socket'] = $case['core']['socket'] ?? "{$tmp}/core.sock";
$pfb['core_settings_failed'] = "{$tmp}/core_settings_failed";
$pfb['log'] = "{$tmp}/pfblockerng.log";
$pfb['errlog'] = "{$tmp}/error.log";
$pfb['runlog'] = '';

config_set_path('aliases/alias', [['name' => 'Ports', 'type' => 'port', 'address' => '443'], ['name' => 'Hosts', 'type' => 'host', 'address' => '192.0.2.1']]);
if ($type === 'geoip') {
	// GeoIP groups are the continents' own sections: Top Spammers is row 0, Africa row 1, Europe row 4
	$continents = ['topspammers', 'africa', 'europe'];
	foreach ($continents as $continent) {
		config_set_path("installedpackages/pfblockerng{$continent}/config", [($continent === 'africa' ? $case['africa'] ?? [] : []) + ['action' => 'Disabled', 'cron' => 'Never', 'aliaslog' => 'enabled', 'countries4' => 'DZ']]);
	}
	$before = $GLOBALS['config'];
} else {
	$groups = [$group('Alpha'), $group($case['bravoName'] ?? 'Bravo', $case['bravo'] ?? [])];
	if ($scenario === 'first_deleted_before') {
		array_shift($groups);
	}
	if (!empty($case['emptyFirstRow'])) {
		array_unshift($groups, []);
	}
	config_set_path($section, $groups);
	$before = $GLOBALS['config'];
}
foreach (($case['ledger'] ?? NULL) === TRUE ? ['Bravo'] : (array) ($case['ledger'] ?? []) as $ledgerName) {
	pfb_sync_status_open('dnsbl', "DNSBL_{$ledgerName}", 'download', 'seeded', $tmp);
}
$ledgerBefore = array_map(static fn (array $entry): string => "{$entry['item']}/{$entry['stage']}", pfb_sync_status_list_open($tmp));

$disk = $before;
$GLOBALS['pfb_test_config_events'] = new GroupsWorkerTimeline($case['timeline'] ?? NULL);
$GLOBALS['pfb_test_config_read_hook'] = static function () use (&$disk): void {
	$GLOBALS['pfb_test_config_events'][] = ['read'];
	$GLOBALS['config'] = $disk;
};
if ($scenario === 'write_refused') {
	$GLOBALS['pfb_test_write_config_result'] = FALSE;
} elseif ($scenario === 'write_failed') {
	$GLOBALS['pfb_test_write_config_result'] = -1;
}
$GLOBALS['pfb_test_write_config_hook'] = static function (string $description) use (&$disk, $scenario): void {
	$GLOBALS['pfb_test_config_events'][] = ['write'];
	if (!in_array($scenario, ['write_refused', 'write_failed'], TRUE)) {
		$disk = $GLOBALS['config'];
	}
};

ini_set('open_basedir', "{$tmp}:" . dirname($resultFile) . ":{$repo}:/usr/share/php:/dev/null:/dev/urandom");
ob_start();

$_GET = $case['get'] ?? [];
$_POST = $case['post'] ?? [];
eval(groups_worker_between((string) file_get_contents($repo . '/src/usr/local/www/pfblockerng/pfblockerng_category.php'), "pfb_global();\n", "\$pg_url = '/pfblockerng/pfblockerng_ip.php';"));
$returned = TRUE;
