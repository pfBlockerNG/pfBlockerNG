<?php

declare(strict_types=1);

/*
 * Issue #4505: pfSense 26.10 no longer defines resolve_host_addresses(), which
 * pfb_filter() calls for every feed URL that names a host, so updates died on
 * "Call to undefined function resolve_host_addresses()". extra.inc must supply
 * a guarded fallback. This process has no pfSense functions, as on 26.10.
 */

require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc';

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

check(function_exists('resolve_host_addresses'), 'resolve_host_addresses() defined by extra.inc');
if (function_exists('resolve_host_addresses')) {
	// A .invalid name never resolves (RFC 6761), with or without network access.
	check(resolve_host_addresses('pfb-4505.invalid.') === [], 'a name that does not resolve yields no records');
}

if ($failures === 0) {
	echo "ALL PASS\n";
	exit(0);
}
exit(1);
