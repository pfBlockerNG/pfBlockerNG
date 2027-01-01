<?php

declare(strict_types=1);

/*
 * issue #6797 harness: runs the PRODUCTION pfb_download() with the real curl and file(1).
 *
 * stdin: JSON {url, vtype: "" (DNSBL) | "_v4" | "_v6", type: "" (a feed) | "asn"} -> {result, list, files, log}
 * "list" is the feed's list file after the download. It holds "last good list" before it.
 * "files" are the extensions of the feed's files after the download.
 */

$inc = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');

// pfSense's own functions, and the logger.
$logged = '';
function pfb_logger($log, $logtype): void
{
	global $logged;
	$logged .= $log;
}
function is_ipaddr($ip): bool
{
	return filter_var($ip, FILTER_VALIDATE_IP) !== false;
}
function is_ipaddr_configured($ip): bool
{
	return false;	// The test server is not this firewall: fetch it with curl
}
function unlink_if_exists($path): void
{
	@unlink($path);
}

preg_match_all("/^define\('PFB_FILTER_.*$/m", $inc, $defines);
$code = implode("\n", $defines[0]);
preg_match('/^\$pfb\[\'mime_types\'\].*?;/ms', $inc, $mime_types);
$code .= "\n{$mime_types[0]}";
preg_match_all('/^function (?:pfb_redact_url_path|pfb_redact_url|pfb_filter|pfb_is_web_page|pfb_download)\(.*?^}/ms', $inc, $functions);
eval($code . "\n" . implode("\n", $functions[0]));

$pfb += ['log' => '/dev/null', 'script' => '/usr/bin/true', 'dbdir' => '/nonexistent', 'curl_defaults' => [CURLOPT_PROXY => ''], 'rfc7231' => [200 => '200 OK']];
$input = json_decode((string) stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
$feed = sys_get_temp_dir() . '/pfb_6797_' . getmypid();
register_shutdown_function(static fn() => array_map('unlink', glob("{$feed}.*") ?: []));
file_put_contents("{$feed}.orig", 'last good list');

$result = pfb_download($input['url'], $feed, false, "{$feed}.target", 'auto', 1, $input['vtype'], 300, $input['type']);
echo json_encode([
	'result' => $result,
	'list' => file_get_contents("{$feed}.orig"),
	'files' => array_map(static fn($file) => pathinfo($file, PATHINFO_EXTENSION), glob("{$feed}.*")),
	'log' => $logged,
], JSON_THROW_ON_ERROR);
