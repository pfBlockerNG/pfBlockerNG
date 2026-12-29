<?php

declare(strict_types=1);

/*
 * No log line may hold the parts of a feed URL that can carry a credential (#4216): abuse.ch
 * puts the Auth-Key in the URL path, others use the query or 'user:pass@'.
 *
 * The shipped functions run here with doubles for the pfSense helpers. curl is replaced, so the
 * three attempts of pfb_download() fail at once and without a network.
 */

$root = dirname(__DIR__, 2);
$inc = (string) file_get_contents("{$root}/src/usr/local/pkg/pfblockerng/pfblockerng.inc");
$php = (string) file_get_contents("{$root}/src/usr/local/www/pfblockerng/pfblockerng.php");

$failures = 0;
function check(bool $cond, string $label): void
{
	global $failures;
	echo($cond ? 'PASS' : 'FAIL') . " {$label}\n";
	$failures += $cond ? 0 : 1;
}

$logged = '';
function pfb_logger($log, $logtype): void
{
	global $logged;
	$logged .= $log;
}
function resolve_host_addresses($host): array
{
	return str_starts_with($host, 'unresolved.') ? [] : [['type' => 'A', 'data' => '192.0.2.1']];
}
function is_ipaddr($ip): bool
{
	return filter_var($ip, FILTER_VALIDATE_IP) !== FALSE;
}
function is_ipaddr_configured($ip): bool
{
	return $ip === '127.0.0.1';
}
function unlink_if_exists($path): void
{
	@unlink($path);
}
function pfb_failures(...$args): void
{
}
function test_curl_exec($ch): bool
{
	return FALSE;
}
function test_curl_errno($ch): int
{
	return 18;
}
function test_curl_error($ch): string
{
	return 'transfer closed with outstanding read data remaining';
}
function test_sleep(int $seconds): void
{
}

/* The source of the named function, or '' when the file does not have it. */
function function_source(string $source, string $name): string
{
	return preg_match('/^function ' . $name . '\(.*?^}/ms', $source, $m) === 1 ? $m[0] : '';
}

preg_match_all("/^define\('PFB_FILTER_.*$/m", $inc, $defines);
$code = implode("\n", $defines[0]);
foreach (['pfb_redact_url_path', 'pfb_redact_url', 'pfb_filter', 'pfb_download', 'pfb_download_failure'] as $name) {
	$code .= "\n" . function_source($inc, $name);
}
$code .= "\n" . function_source($php, 'pfb_update_check');
eval(preg_replace('/\b(curl_exec|curl_errno|curl_error|sleep)\(/', 'test_$1(', $code));

/* 1. What is kept of a URL. */
if (function_exists('pfb_redact_url')) {
	$e = "\u{2026}";
	foreach ([
		'https://threatfox-api.abuse.ch/v2/files/exports/K3Y/hostfile.txt' => "https://threatfox-api.abuse.ch/{$e}/hostfile.txt",
		'https://feed.example:8443/list.txt'            => 'https://feed.example:8443/list.txt',
		'https://feed.example/list.txt?token=K3Y'       => 'https://feed.example/list.txt?[redacted]',
		'https://feed.example/list.txt#K3Y'             => 'https://feed.example/list.txt?[redacted]',
		'https://user:K3Y@feed.example/list.txt'        => 'https://feed.example/list.txt',
		'https://user:12345/K3Y@feed.example/list.txt'  => "https://{$e}",
		'https://user:K3Y/x@feed.example/list.txt'      => "https://{$e}",
		'user:K3Y@feed.example::module/K3Y/list.txt'    => "feed.example::module/{$e}/list.txt",
		'/var/db/pfblockerng/list.txt'                  => "/{$e}/list.txt",
		''                                              => '',
	] as $url => $want) {
		$got = pfb_redact_url($url);
		check($got === $want, "'{$url}' is logged as '{$want}' (got '{$got}')");
	}
} else {
	check(FALSE, 'pfb_redact_url() exists');
}

/* 2. The lines the shipped functions log. Each must name the feed's host, and hold no secret. */
$pfb = ['log' => '/dev/null', 'script' => '/usr/bin/true', 'curl_defaults' => [], 'rfc7231' => [], 'skipfeed' => 0];
$folder = sys_get_temp_dir() . '/pfb_redact_' . getmypid();
mkdir($folder);
$path = '/exports/K3Y/hostfile.txt?token=K3Y';

$lines = [
	'the third download attempt' => ['| Retry [3]', 'feed.example', fn() =>
		pfb_download("https://feed.example{$path}", "{$folder}/feed", FALSE, 'ThreatFox', '', 2)],
	'cannot resolve' => ['Invalid URL (cannot resolve)', 'unresolved.example', fn() =>
		pfb_filter("https://unresolved.example{$path}", PFB_FILTER_URL)],
	'scheme' => ['Invalid URL Scheme', 'feed.example', fn() =>
		pfb_filter("gopher://feed.example{$path}", PFB_FILTER_URL)],
	'alerts tab' => ['Invalid URL (alerts tab)', 'feed.example', fn() =>
		pfb_filter("https://feed.example{$path}", PFB_FILTER_URL, 'alerts refresh', '', TRUE)],
	'not allowed' => ['Invalid URL (not allowed)', '127.0.0.1', fn() =>
		pfb_filter("https://127.0.0.1{$path}", PFB_FILTER_URL)],
	'not allowed2' => ['Invalid URL (not allowed2)', 'hostfile.txt', fn() =>
		pfb_filter('/exports/K3Y/hostfile.txt', PFB_FILTER_URL)],
	'a failed download' => ['Invalid URL. Terminating Download!', 'unresolved.example', fn() =>
		pfb_download_failure('Alias', 'ThreatFox', $folder, "https://unresolved.example{$path}", '', '')],
	'the update check' => ['Invalid URL. Terminating Download!', 'unresolved.example', fn() =>
		pfb_update_check('ThreatFox', "https://unresolved.example{$path}", '', '', FALSE, '', '')],
];
foreach ($lines as $label => [$text, $host, $run]) {
	$logged = '';
	$run();
	check(str_contains($logged, $text) && str_contains($logged, $host), "{$label}: the line is logged and names {$host}");
	check(!str_contains($logged, 'K3Y'), "{$label}: the secret is not logged");
}
array_map('unlink', glob("{$folder}/*") ?: []);
rmdir($folder);

/* 3. The lines above are all of them: none of the rest logs a URL as it is. */
preg_match_all(
	'/^.*(?:pfb_logger\(|\$log\s*=).*(?:\{\$(?:list_url|list_download|row\[\'url\'\])\}|Invalid URL.*htmlspecialchars\(\$input\)).*$/m',
	$inc . $php,
	$raw
);
check($raw[0] === [], 'no log line holds a feed URL as it is' . implode("\n  ", ['', ...array_map('trim', $raw[0])]));

if ($failures > 0) {
	echo "{$failures} FAILURE(S)\n";
	exit(1);
}

echo "ALL PASS\n";
