<?php

declare(strict_types=1);

/**
 * Child process for the tests of the General page's save (SectionSaveRefusalPagesTest): runs the page's real save -- from its metrics
 * export gate to the end of `if (isset($_POST['save']))` -- over the PHPUnit doubles, which a test cannot do in its own process (the
 * success path exits). The page cannot be included whole (top-level rendering); the region is cut from the shipped page. header() is
 * swapped for pfb_test_header(), which records the redirect (the CLI keeps no headers); the swap fails loudly unless found exactly once.
 *
 * argv: scenario (unused: there is one save), result file, case (JSON, optional): `post` maps a field to the value posted over the
 * worker's defaults, after the page's validation (so a value the validation would flatten reaches the save as posted).
 * The result holds the input errors, whether control returned to render instead of exiting through the redirect, the redirect target
 * ("redirect", NULL for none) and the write_config() descriptions ("writes").
 */

$workerArgv = $argv;
$resultFile = (string) $workerArgv[2];
$repo = dirname(__DIR__, 3);
$page = $repo . '/src/usr/local/www/pfblockerng/pfblockerng_general.php';
$case = json_decode((string) ($workerArgv[3] ?? '{}'), TRUE, 512, JSON_THROW_ON_ERROR);
$input_errors = [];
$returned = FALSE;
$redirect = NULL;

register_shutdown_function(static function () use ($resultFile, &$input_errors, &$returned, &$redirect): void {
	file_put_contents($resultFile, json_encode([
		'inputErrors' => $input_errors,
		'returned'    => $returned,
		'redirect'    => $redirect,
		'writes'      => $GLOBALS['pfb_test_write_config_calls'] ?? [],
	], JSON_THROW_ON_ERROR));
});

require_once $repo . '/tests/php/bootstrap.php';

function pfb_test_header(string $header): void
{
	$GLOBALS['redirect'] = $header;
}

/** The page's save past its validation: from the metrics export gate to the end of `if (isset($_POST['save']))`. */
function general_save_worker_block(string $source): string
{
	$anchor = '$metrics_export_posted = pfb_filter(';
	$from = strpos($source, $anchor);
	if ($from === FALSE) {
		throw new RuntimeException('worker: the General page no longer has its metrics export gate');
	}
	$code = '';
	$depth = 0;
	foreach (token_get_all('<?php ' . substr($source, $from)) as $token) {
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
	throw new RuntimeException('worker: the General page save block has no end');
}

$code = general_save_worker_block((string) file_get_contents($page));
$code = str_replace('header(', 'pfb_test_header(', $code, $replaced);
if ($replaced !== 1) {
	throw new RuntimeException("worker: expected one header( call in the General save, found {$replaced}");
}

$GLOBALS['config'] = [];
global $pfb;
pfb_global();
$tmp = $GLOBALS['pfb_test_tmp'];
$pfb['metrics_lock'] = "{$tmp}/metrics.lock";
$pfb['pending_marker'] = "{$tmp}/pending";
$pfb['schedule_state_dir'] = "{$tmp}/schedule";
$pfb['schedule_timezone'] = 'UTC';
$pfb['gconfig'] = PfbConfig::readSection('installedpackages/pfblockerng/config/0');	// the page's first statement

// The page's variables as its validation leaves them for the save.
$log_suffixes = ['log', 'errlog', 'extraslog', 'ip_blocklog', 'ip_permitlog', 'ip_matchlog', 'ip_parse_err', 'dnslog',
	'dnsbl_parse_err', 'dnsreplylog', 'unilog'];
$metrics_export_pkg = FALSE;
$metrics_export_stored_on = FALSE;
$schedule_values = ['pfb_scheduled_feed_updates' => '', 'pfb_schedule_weekday' => '', 'pfb_schedule_hour' => '',
	'pfb_schedule_minute' => '', 'pfb_quiet_hours' => ''];
$_POST = ['save' => 'Save'];
preg_match_all("~\\\$_POST\\['([a-z0-9_]+)'\\]~", $code, $posted);
foreach (array_unique($posted[1]) as $key) {
	$_POST[$key] = '';
}
$_POST['skipfeed'] = '0';
$_POST['pfb_log_trim_margin_pct'] = '0';
$_POST['pfb_reentry_timeout'] = '60';
foreach ($log_suffixes as $log_suffix) {
	$_POST['log_max_' . $log_suffix] = '20000';
	$_POST['log_max_days_' . $log_suffix] = '0';
}
foreach ($case['post'] ?? [] as $field => $value) {
	$_POST[$field] = $value;
}

$GLOBALS['pfb_test_write_config_calls'] = [];
ini_set('open_basedir', "{$tmp}:" . sys_get_temp_dir() . ':' . dirname($resultFile) . ":{$repo}:/usr/share/php:/dev/null:/dev/urandom");
eval($code);
$returned = TRUE;
