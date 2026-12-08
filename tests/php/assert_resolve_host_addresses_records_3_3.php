<?php

declare(strict_types=1);

/*
 * Issue #4505: the resolve_host_addresses() fallback turns dns_get_record()'s
 * records into the ['type', 'data'] list core's version returns. The fallback is
 * read from extra.inc and run in a namespace whose dns_get_record() answers from
 * fixtures, so no DNS is needed. Where core still defines the function, extra.inc
 * must leave it alone.
 */

$failures = 0;
function check(bool $cond, string $label): void
{
	global $failures;
	if ($cond) {
		echo "PASS {$label}\n";
		return;
	}
	$failures++;
	echo "FAIL {$label}\n";
}

$extra = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc';
if (!preg_match('/^\tfunction resolve_host_addresses\(.*?^\t}$/ms', (string) file_get_contents($extra), $m)) {
	echo "FAIL the resolve_host_addresses() fallback is not in extra.inc\n";
	exit(1);
}
eval('namespace PfbResolveFallback;'
    . ' function dns_get_record($host, $type) { $GLOBALS["asked"][] = [$host, $type]; return $GLOBALS["records"][$type] ?? FALSE; }'
    . $m[0]);

$GLOBALS['records'] = [
	DNS_A     => [['type' => 'A', 'ip' => '192.0.2.1'], ['type' => 'A', 'ip' => '192.0.2.2']],
	DNS_AAAA  => [['type' => 'AAAA', 'ipv6' => '2001:db8::1']],
	DNS_CNAME => [['type' => 'CNAME', 'target' => 'feeds.example.net'], ['type' => 'MX', 'target' => 'mx.example.net']],
];
$GLOBALS['asked'] = [];
check(\PfbResolveFallback\resolve_host_addresses('feeds.example.com.') === [
	['type' => 'A', 'data' => '192.0.2.1'],
	['type' => 'A', 'data' => '192.0.2.2'],
	['type' => 'AAAA', 'data' => '2001:db8::1'],
	['type' => 'CNAME', 'data' => 'feeds.example.net'],
], 'each record gives its type and address or target');
check($GLOBALS['asked'] === [['feeds.example.com.', DNS_A], ['feeds.example.com.', DNS_AAAA], ['feeds.example.com.', DNS_CNAME]],
    'A, AAAA and CNAME are looked up for the host');
check(\PfbResolveFallback\resolve_host_addresses('feeds.example.com.', [DNS_CNAME, DNS_A]) === [
	['type' => 'CNAME', 'data' => 'feeds.example.net'],
	['type' => 'A', 'data' => '192.0.2.1'],
	['type' => 'A', 'data' => '192.0.2.2'],
], 'only the asked types are looked up, in their order');
check(\PfbResolveFallback\resolve_host_addresses('feeds.example.com.', [DNS_A, DNS_AAAA, DNS_CNAME], FALSE)
    === ['192.0.2.1', '192.0.2.2', '2001:db8::1', 'feeds.example.net'], 'without index only the data is returned');
$GLOBALS['records'][DNS_A] = FALSE;
check(\PfbResolveFallback\resolve_host_addresses('feeds.example.com.') === [
	['type' => 'AAAA', 'data' => '2001:db8::1'],
	['type' => 'CNAME', 'data' => 'feeds.example.net'],
], 'a failed lookup of one type keeps the others');

// Core's own function, defined first as on pfSense before 26.10, keeps answering.
$out = [];
exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg('function resolve_host_addresses($host) { return "core"; }'
    . ' require ' . var_export($extra, TRUE) . '; echo resolve_host_addresses("x.");') . ' 2>&1', $out, $rc);
check($rc === 0 && $out === ['core'], 'extra.inc leaves core\'s resolve_host_addresses() in place');

if ($failures === 0) {
	echo "ALL PASS\n";
	exit(0);
}
exit(1);
