<?php

declare(strict_types=1);

/*
 * No log line may hold the parts of a feed URL that can carry a credential (#4216): abuse.ch
 * puts the Auth-Key in the URL path, others use the query or 'user:pass@'.
 *
 * The shipped functions run here with doubles for the pfSense helpers. curl, rsync and the read of
 * a feed on the firewall itself are replaced, so each fails at once and without a network.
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
$command = '';
function test_exec(string $cmd): string
{
	global $command;
	$command = $cmd;
	return 'failed';
}
function test_file_get_contents(string $url): bool
{
	global $read_error;
	$read_error = "file_get_contents({$url}): Failed to open stream: Connection refused";	// as PHP 8.3 words it
	return FALSE;
}
function test_error_get_last(): array
{
	global $read_error;
	return ['message' => $read_error];
}

/* The source of the named function, or '' when the file does not have it. */
function function_source(string $source, string $name): string
{
	return preg_match('/^function ' . $name . '\(.*?^}/ms', $source, $m) === 1 ? $m[0] : '';
}

preg_match_all("/^define\('PFB_FILTER_.*$/m", $inc, $defines);
$code = implode("\n", $defines[0]);
foreach (['pfb_redact_url_path', 'pfb_redact_url', 'pfb_validate_domain_labels', 'pfb_filter', 'pfb_download', 'pfb_download_failure'] as $name) {
	$code .= "\n" . function_source($inc, $name);
}
$code .= "\n" . function_source($php, 'pfb_update_check');
eval(preg_replace('/\b(curl_exec|curl_errno|curl_error|sleep|exec|file_get_contents|error_get_last)\(/', 'test_$1(', $code));

/* 1. What is kept of a URL. */
if (function_exists('pfb_redact_url')) {
	$e = '...';	// ASCII: the log views cut at any byte and do not decode UTF-8
	foreach ([
		'https://threatfox-api.abuse.ch/v2/files/exports/K3Y/hostfile.txt' => "https://threatfox-api.abuse.ch/{$e}/hostfile.txt",
		'https://feed.example:8443/list.txt'            => 'https://feed.example:8443/list.txt',
		'https://feed.example/list.txt?token=K3Y'       => 'https://feed.example/list.txt?[redacted]',
		'https://feed.example/list.txt#K3Y'             => 'https://feed.example/list.txt?[redacted]',
		'https://user:K3Y@feed.example/list.txt'        => 'https://feed.example/list.txt',
		'https://user:12345/K3Y@feed.example/list.txt'  => "https://{$e}",
		'https://user:K3Y/x@feed.example/list.txt'      => "https://{$e}",
		'user:K3Y@feed.example::module/K3Y/list.txt'    => "feed.example::module/{$e}/list.txt",
		'user:p@K3Y@feed.example::module/K3Y/list.txt'  => "feed.example::module/{$e}/list.txt",
		'feed.example/K3Y/list.txt?token=K3Y'           => "feed.example/{$e}/list.txt?[redacted]",
		'https://feed.example:99999/K3Y/list.txt'       => "https://{$e}",
		'/var/db/pfblockerng/list.txt'                  => "/{$e}/list.txt",
		''                                              => '',
	] as $url => $want) {
		$got = pfb_redact_url($url);
		check($got === $want, "'{$url}' is logged as '{$want}' (got '{$got}')");
	}
} else {
	check(FALSE, 'pfb_redact_url() exists');
}

/* 2. The lines the shipped functions log. Each must name the feed's host or file, and hold no secret. */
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
	'a tab in a URL' => ['Control characters found', 'feed.example', fn() =>
		pfb_filter("https://feed.example{$path}\t", PFB_FILTER_URL)],
	'a tab in an rsync source' => ['Control characters found', 'feed.example', fn() =>
		pfb_filter("user:K3Y@feed.example::module/list.txt\t", PFB_FILTER_URL)],
	'a feed on the firewall that fails' => ['Connection refused', '127.0.0.1', fn() =>
		pfb_download('https://127.0.0.1/hostfile.txt?token=K3Y', "{$folder}/feed", FALSE, 'Local', '', 2)],
	'a URL as a WHOIS source' => ['Failed validation', 'feed.example', fn() =>
		pfb_download_failure('Alias', 'ThreatFox', $folder, "https://feed.example{$path}", 'whois', '')],
	'a WHOIS source without a scheme' => ['Failed validation', 'feed.example', fn() =>
		pfb_filter("feed.example{$path}", PFB_FILTER_DOMAIN)],
	'an rsync login as a WHOIS source' => ['Failed validation', 'feed.example', fn() =>
		pfb_filter('user:K3Y@feed.example::module', PFB_FILTER_DOMAIN)],
	'a WHOIS source with only a query' => ['Failed validation', 'feed.example', fn() =>
		pfb_filter('feed.example?token=K3Y', PFB_FILTER_DOMAIN)],
	'a tab in a WHOIS source without a scheme' => ['Control characters found', 'feed.example', fn() =>
		pfb_filter("user:K3Y@feed.example\t", PFB_FILTER_DOMAIN)],
	'a value that is no URL' => ['Failed validation', '[ fe80::1 ]', fn() =>
		pfb_filter('fe80::1', PFB_FILTER_DOMAIN)],
	'a URL as an ASN source' => ['Invalid ASN. Terminating Download!', 'feed.example', fn() =>
		pfb_download_failure('Alias', 'ThreatFox', $folder, "https://feed.example{$path}", 'asn', '')],
	'the update check, WHOIS' => ['Invalid WHOIS. Terminating Download!', 'feed.example', fn() =>
		pfb_update_check('ThreatFox', "https://feed.example{$path}", '', '', FALSE, 'whois', '')],
	'the update check, GeoIP' => ['Invalid GEOIP. Terminating Download!', 'feed.example', fn() =>
		pfb_update_check('ThreatFox', "https://feed.example{$path}", '', '', FALSE, 'geoip', '')],
	'the update check' => ['Invalid URL. Terminating Download!', 'unresolved.example', fn() =>
		pfb_update_check('ThreatFox', "https://unresolved.example{$path}", '', '', FALSE, '', '')],
];
foreach ($lines as $label => [$text, $host, $run]) {
	$logged = '';
	$run();
	$named = array_filter(explode("\n", $logged), fn($line) => str_contains($line, $text) && str_contains($line, $host));
	check($named !== [], "{$label}: the line is logged and names {$host}");
	check(!str_contains($logged, 'K3Y'), "{$label}: the secret is not logged");
}
/* 3. Cron appends rsync's error text, which names the path, to the log: it is kept only for a URL that hides nothing. */
foreach (['feed.example::module/K3Y/list.txt' => TRUE, 'feed.example::module/list.txt' => FALSE] as $url => $hidden) {
	pfb_download($url, "{$folder}/feed", FALSE, 'Rsync', 'rsync', 2);
	check(str_contains($command, $url) && str_contains($command, '2>/dev/null') === $hidden,
		"rsync's error text for '{$url}' is " . ($hidden ? 'dropped' : 'kept'));
}

array_map('unlink', glob("{$folder}/*") ?: []);
rmdir($folder);

/* A refused credential is logged without its value (#6292). Each call that filters one runs as it is shipped. */
$pages = $inc;
foreach (['ip', 'blacklist'] as $page) {
	$pages .= file_get_contents("{$root}/src/usr/local/www/pfblockerng/pfblockerng_{$page}.php");
}
preg_match_all('/pfb_filter\((\$[^,]*(?:maxmind_key|asn_token|_password)\'\]), PFB_FILTER_\w+, \'[^\']*\'\)/', $pages, $calls, PREG_SET_ORDER);
check(count($calls) === 5, 'the five calls that filter a credential are found');
foreach ($calls as [$call, $argument]) {
	$values = ['a tab' => "K3Y\t", 'a euro sign' => "K3Y\u{20AC}"];
	if (!str_contains($call, 'PFB_FILTER_HTML')) {	// which accepts a space
		$values['a space'] = 'K3Y x';
	}
	foreach ($values as $what => $value) {
		$logged = '';
		eval(str_replace($argument, var_export($value, TRUE), $call) . ';');
		check(str_contains($logged, '[ [redacted] ]') && !str_contains($logged, 'K3Y'),
			"a credential with {$what} is refused in the log without its value by {$call}");
	}
}

/* 4. No other log line holds one of the variables of a feed URL outside pfb_redact_url(). */
preg_match_all('/^.*(?:pfb_logger\(|\$log\s*=).*$/m', $inc . $php, $log_lines);
$raw = preg_grep(
	'/\$(?:list_url|list_download)\b|\$row\[\'url\'\]|\$error\[\'message\'\]|Invalid URL.*\$input/',
	preg_replace('/pfb_redact_url\(\$\w+(?:\[\'url\'\])?\)/', '', $log_lines[0])
);
check($raw === [], 'no log line names a feed URL variable as it is' . implode("\n  ", ['', ...array_map('trim', $raw)]));

if ($failures > 0) {
	echo "{$failures} FAILURE(S)\n";
	exit(1);
}

echo "ALL PASS\n";
