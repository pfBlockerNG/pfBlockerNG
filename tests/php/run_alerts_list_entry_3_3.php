<?php

declare(strict_types=1);

/*
 * issue #6759 harness: runs the PRODUCTION find_reported_header() and convert_ip_log() over real list
 * files with the real find, xargs and grep. release/3.3 ships no PHPUnit and no UI tier.
 *
 * stdin: JSON {files: {"<folder>/<list>": [row...]}, ip: <address>}                    -> {result}
 *        JSON {files: {...}, fields: [log column...], mode: "Unified"|"non_unified",
 *              clists: {<custom list>: ...}}                                         -> {html}
 * A thrown error is reported as {error}.
 */

$root = dirname(__DIR__, 2) . '/src/usr/local';
$sources = [
	(string) file_get_contents("{$root}/pkg/pfblockerng/pfblockerng.inc"),
	(string) file_get_contents("{$root}/www/pfblockerng/pfblockerng_alerts.php"),
];
$names = ['pfb_parse_query', 'find_reported_header', 'ip_explode', 'validate_ip', 'convert_ip_log', 'pfb_ip_entry_grep_args'];
foreach ($names as $name) {
	foreach ($sources as $source) {
		if (preg_match('/^function ' . $name . '\(.*?^\}/ms', $source, $match) === 1) {
			eval($match[0]);
		}
	}
}

// pfSense's own functions.
function is_ipaddr($ip): bool
{
	return is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false;
}

function is_subnet($subnet): bool
{
	[$ip, $bits] = explode('/', $subnet, 2) + [1 => ''];
	return is_ipaddr($ip) && ctype_digit($bits) && $bits <= (str_contains($ip, ':') ? 128 : 32);
}

function config_get_path($path, $default = null)
{
	return $default ?? '';
}

$input = json_decode((string) stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
$base = sys_get_temp_dir() . '/pfb_6759_' . getmypid();
mkdir($base);
register_shutdown_function(static function () use ($base): void {
	exec('rm -rf ' . escapeshellarg($base));
});

$pfb = ['grep' => trim((string) shell_exec('command -v grep')), 'supp' => 'on', 'asn_reporting' => 'disabled', 'filterlogentries' => false];
foreach (['ccdir', 'etdir', 'denydir', 'nativedir', 'permitdir', 'matchdir', 'aliasdir'] as $folder) {
	$pfb[$folder] = "{$base}/{$folder}";
	mkdir($pfb[$folder]);
}
foreach (['uniblock', 'uniblock2', 'unipermit', 'unipermit2', 'unimatch', 'unimatch2'] as $colour) {
	$pfb[$colour] = 'none';
}
foreach ($input['files'] as $file => $rows) {
	file_put_contents("{$base}/{$file}.txt", implode("\n", $rows) . "\n");
}

try {
	if (isset($input['ip'])) {
		$output = ['result' => find_reported_header($input['ip'], "{$pfb['denydir']}/*")];
	} else {
		$continents = $filterfieldsarray = $ip_unlock = $skipcount = [];
		$clists = $input['clists'] + ['ipwhitelist4' => ['Permit' => ['data' => []], 'options' => ['Permit']], 'ipwhitelist6' => []];
		$counter = ['Unified' => 0, 'Block' => 0];
		$dup = ['Block' => 0];
		$pfbentries = 10;
		$ipfilterlimit = false;
		$ipfilterlimitentries = 0;
		ob_start();
		convert_ip_log($input['mode'], $input['fields'], '', 'Block');
		$output = ['html' => ob_get_clean()];
	}
} catch (Throwable $error) {
	$output = ['error' => get_class($error) . ': ' . $error->getMessage()];
}
echo json_encode($output, JSON_THROW_ON_ERROR);
