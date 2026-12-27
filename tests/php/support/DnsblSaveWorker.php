<?php

declare(strict_types=1);

/**
 * Child process for DnsblSettingsSaveTest and the other DNSBL page save tests: executes the DNSBL page's real POST save (the code that
 * follows the page's validation, extracted from the shipped pfblockerng_dnsbl.php by its tokens) over the PHPUnit doubles. The page cannot be included whole:
 * its validation reads files under /usr/local/www on the appliance. argv: scenario name, result file, case (JSON, optional): `post`
 * maps a field to the value posted over the worker's defaults, `core.socket` is the Core API socket the page's validation and notice
 * talk to (default: none listens, so Core is down).
 *
 * Scenarios: `write_refused` (write_config answers FALSE), `write_failed` (file write fails: -1), `pfb_dns_off` (issue #3770: pfB-DNS is
 * stored Off, which the save leaves as it is); any other name saves plainly.
 * The result holds disk config, the config before the save, input errors, pending marker presence, whether control
 * returned to render instead of exiting through the redirect, the submitted decision cache cap rendered after a failure, the write_config()
 * descriptions ("writes") and the record of a failed notice to Core the save left ("settingsFailed": the reason, or NULL).
 * "effects" holds the save's file side effects before and after it ran, in the sandbox: the TOP1M baseline files present
 * ("baseline") and the TOP1M rebuild marker ("updateMarker"). The case's `seed.migrated` (default true) is whether the stored DNSBL
 * policy is already migrated: when false the page's upgrade facade writes config.xml itself, mid-save.
 */

$workerArgv = $argv;
$scenario = (string) $workerArgv[1];
$resultFile = (string) $workerArgv[2];
$repo = dirname(__DIR__, 3);
$case = json_decode((string) ($workerArgv[3] ?? '{}'), TRUE, 512, JSON_THROW_ON_ERROR);
$page = $repo . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php';
$disk = NULL;
$before = NULL;
$input_errors = [];
$returned = FALSE;
$pconfig = [];

$effectsBefore = NULL;

/** @return array{baseline: list<string>, updateMarker: bool} the save's file side effects, as they stand */
function dnsbl_save_worker_effects(): array
{
	global $pfb;
	$sidecars = ['.orig', '.xxhash128', '.md5', '.source', '.orig.etag', '.orig.lastmod'];
	return [
		'baseline'     => array_values(array_filter($sidecars, static fn (string $suffix): bool => file_exists("{$pfb['dbdir']}/top-1m.csv.zip{$suffix}"))),
		'updateMarker' => file_exists("{$pfb['dbdir']}/top-1m.update"),
	];
}

register_shutdown_function(static function () use ($resultFile, &$disk, &$before, &$input_errors, &$returned, &$pconfig, &$effectsBefore): void {
	file_put_contents($resultFile, json_encode([
		'disk'        => $disk,
		'before'      => $before,
		'copy'        => $GLOBALS['config'],	// what the rest of the page reads
		'inputErrors' => $input_errors,
		'pendingMarked' => is_file($GLOBALS['pfb']['pending_marker'] ?? ''),
		'returned'      => $returned,
		'postedCacheMax' => $pconfig['pfb_py_cache_max'] ?? NULL,
		'writes'        => $GLOBALS['pfb_test_write_config_calls'] ?? [],
		'settingsFailed' => ($failed = @file_get_contents($GLOBALS['pfb']['core_settings_failed'] ?? '')) === FALSE ? NULL : $failed,
		'effects'       => ['before' => $effectsBefore, 'after' => dnsbl_save_worker_effects()],
	], JSON_THROW_ON_ERROR));
});

require_once $repo . '/tests/php/bootstrap.php';
require_once $repo . '/tests/php/SyncPrereqSeedTrait.php';
require_once $repo . '/tests/php/PageStatementLoader.php';

final class DnsblSaveWorkerSeeder
{
	use SyncPrereqSeedTrait;

	public function seed(): void
	{
		$this->seedSyncPrereqs();
	}
}

/** The page's POST save: from the validation's last statement to the end of `if (isset($_POST['save']))`. */
function dnsbl_save_worker_block(string $source): string
{
	$anchor = '$input_errors = array_merge($input_errors, $dot_block_errors);';
	$from = strpos($source, $anchor);
	if ($from === FALSE) {
		throw new RuntimeException('worker: the DNSBL page no longer has its validation anchor');
	}
	$tokens = token_get_all('<?php ' . substr($source, $from + strlen($anchor)));
	$code = '';
	$depth = 0;
	foreach ($tokens as $token) {
		$text = is_array($token) ? $token[1] : $token;
		if ($text === '{' || (is_array($token) && in_array($token[0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], TRUE))) {
			$depth++;
		} elseif ($text === '}') {
			if (--$depth < 0) {
				return substr($code, strlen('<?php '));
			}
		}
		$code .= $text;
	}
	throw new RuntimeException('worker: the DNSBL page save block has no end');
}

$block = dnsbl_save_worker_block((string) file_get_contents($page));

$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';
$dns = 'installedpackages/pfblockerngdns/config/0';
$GLOBALS['config'] = [];
(new DnsblSaveWorkerSeeder())->seed();
config_set_path("{$dnsbl}/pfb_py_reply", 'on');
config_set_path("{$dnsbl}/pfb_py_cache_max", '10000');
config_set_path('unbound/active_interface', 'lan');
config_set_path('unbound/custom_options', base64_encode('do-ip6: no'));
foreach ($case['seed']['config'] ?? [] as $path => $value) {
	config_set_path($path, $value);
}
if ($case['seed']['migrated'] ?? TRUE) {
	config_set_path("{$dnsbl}/global_log_mode", 'default');	// a migrated policy: the upgrade facade writes nothing
}

global $pfb;
pfb_global();
$tmp = $GLOBALS['pfb_test_tmp'];
$pfb['pending_marker'] = "{$tmp}/pending";
$pfb['dconfig'] = PfbConfig::readSection($dnsbl);	// the page's first statement: this request's copy
// Core: the case's socket, else one nothing listens on (Core down); the failure record stays in the sandbox either way
$pfb['core_socket'] = $case['core']['socket'] ?? "{$tmp}/core.sock";
$pfb['core_settings_failed'] = "{$tmp}/core_settings_failed";
// The save's file side effects land in the sandbox: the TOP1M baseline (six files beside the download)
$pfb['dbdir'] = "{$tmp}/db/pfblockerng";
is_dir($pfb['dbdir']) || mkdir($pfb['dbdir'], 0700, TRUE);
foreach (['.orig', '.xxhash128', '.md5', '.source', '.orig.etag', '.orig.lastmod'] as $workerSuffix) {
	file_put_contents("{$pfb['dbdir']}/top-1m.csv.zip{$workerSuffix}", 'baseline');
}
$effectsBefore = dnsbl_save_worker_effects();

// The page's validation, as it leaves them for the save.
$pfb_top1m_token_post = '';
$redir_ifaces_raw = [];
$redir_alias_raw = '';
$dot_block_ifaces_raw = [];
$dot_block_alias_raw = '';
$dot_block_action_raw = 'reject';
$local_tld = 'local';
$default_tlds = ['arpa', 'local', 'com', 'net', 'org', 'edu', 'ca', 'co', 'io'];
$_POST = ['save' => 'Save'];
preg_match_all("~\\\$_POST\\['([a-z0-9_]+)'\\]~", $block, $posted);
foreach (array_unique($posted[1]) as $key) {
	$_POST[$key] = '';
}
$_POST['pfb_dnsbl'] = 'on';
// The eight DNSBL policy fields, each different from the seeded section so a save that drops one shows on disk.
$_POST['global_log'] = 'nxdomain';
$_POST['global_log_mode'] = 'override';
$_POST['pfb_regex'] = 'on';
$_POST['pfb_regex_list'] = 'a.*';
$_POST['pfb_idn'] = 'confusable';
$_POST['tld_allow'] = 'on';
$_POST['tld_wildcard'] = 'on';
$_POST['tld_wildcard_blacklist'] = 'zip';
$_POST['pfb_py_cache_max'] = '7777';	// the unrelated field this save changes
$_POST['top1m_count'] = '1000';
$_POST['pfb_zta_mode'] = 'off';
foreach ($case['post'] ?? [] as $field => $value) {
	$_POST[$field] = $value;
}
$pfb_posted_policy = pfb_dnsbl_policy_from_post($_POST, $local_tld, $default_tlds);	// the page's validation computes it once; the save reuses it
// The page's own top-level init (no multi-select refused): its save block reads it on every input-error path.
eval(pfb_test_page_statement('src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php', '/^\$refused_select\s*=/m'));
// the aliases on offer for Zero Trust, by the page's own code
eval(pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php', "\$pconfig['pfb_zta_exempt']", '// [ ADR-37 ] DoT/DoQ Block: rule action'));

if ($scenario === 'pfb_dns_off') {
	config_set_path("{$dns}/pfb_dns", '');
}
$disk = $before = $GLOBALS['config'];
$GLOBALS['pfb_test_config_read_hook'] = static function () use (&$disk): void {
	$GLOBALS['config'] = $disk;
};
if ($scenario === 'write_refused') {
	$GLOBALS['pfb_test_write_config_result'] = FALSE;
} elseif ($scenario === 'write_failed') {
	$GLOBALS['pfb_test_write_config_result'] = -1;
}
$GLOBALS['pfb_test_write_config_hook'] = static function (string $description) use (&$disk, $scenario): void {
	if (!in_array($scenario, ['write_refused', 'write_failed'], TRUE)) {
		$disk = $GLOBALS['config'];
	}
};

$input_errors = [];
ini_set('open_basedir', "{$tmp}:" . dirname($resultFile) . ":{$repo}:/usr/share/php:/dev/null:/dev/urandom");
eval($block);
$returned = TRUE;
