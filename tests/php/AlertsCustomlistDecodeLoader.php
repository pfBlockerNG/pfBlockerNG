<?php

declare(strict_types=1);

/**
 * Issue #1782: eval the REAL "decode a Custom_List/Suppression/Exclusion textarea
 * into the Alerts page's domain-keyed lookup map" statements straight out of
 * pfblockerng_alerts.php -- not a hand-copied stand-in -- so a red run against the
 * file BEFORE the $idn fix genuinely exercises the buggy call, and the SAME test
 * goes green once the call site is fixed, with zero test edits. (AlertsPageLoader.php's docblock explains why this file cannot
 * reuse its function-block eval: this code is top-level script, not inside a
 * function). No production file is modified to make it testable.
 */

/** What the page makes of the stored TLD Exclusion list $base64: its statements, evaluated verbatim. */
function pfb_test_alerts_decode_exclusion_list(string $base64): array
{
	$prior = $GLOBALS['config'] ?? [];
	$GLOBALS['config'] = [];
	config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/tld_wildcard_exclusion', $base64);
	$clists = [];
	eval(pfb_test_alerts_extract_block("\t\$clists['tld_wildcard_exclusion'] = array('data' => array());"));
	$GLOBALS['config'] = $prior;
	return $clists['tld_wildcard_exclusion']['data'];
}

/** Depth-match the enclosing brace block starting at $marker's position (same technique as RegexIniTransportTest::functionBody()). */
function pfb_test_alerts_extract_block(string $marker): string
{
	$src = file_get_contents(
		dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php'
	);
	if ($src === false) {
		throw new RuntimeException('failed to read pfblockerng_alerts.php');
	}
	$start = strpos($src, $marker);
	if ($start === false) {
		throw new RuntimeException("could not locate marker in pfblockerng_alerts.php: {$marker}");
	}
	$open = strpos($src, '{', $start);
	if ($open === false) {
		throw new RuntimeException('no opening brace found after marker');
	}
	$depth = 0;
	for ($i = $open, $len = strlen($src); $i < $len; $i++) {
		if ($src[$i] === '{') {
			$depth++;
		} elseif ($src[$i] === '}') {
			$depth--;
			if ($depth === 0) {
				return substr($src, $start, $i - $start + 1);
			}
		}
	}
	throw new RuntimeException('closing brace missing for the extracted block');
}
