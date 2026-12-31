<?php

declare(strict_types=1);

/*
 * Issue #4232: BBcan177, the provider of MS_1 and MS_2, asked to discontinue both feeds.
 *
 * Standalone runner (release/3.3 ships no PHPUnit): runs the PRODUCTION convert_feeds_json(), which
 * the Feeds page and the group editor take their feeds from, over the shipped catalog.
 */

$root = dirname(__DIR__, 2);
$source = (string) file_get_contents("{$root}/src/usr/local/pkg/pfblockerng/pfblockerng.inc");
if (preg_match('/^function convert_feeds_json\(.*?^\}/ms', $source, $match) !== 1) {
	fwrite(STDERR, "missing function convert_feeds_json\n");
	exit(1);
}
eval($match[0]);

/** No alias is renamed on this box. */
function config_get_path($path, $default = null)
{
	return $default;
}

$pfb = ['feeds' => "{$root}/src/usr/local/www/pfblockerng/pfblockerng_feeds.json"];
$catalog = json_decode((string) file_get_contents($pfb['feeds']), true);
$offered = convert_feeds_json();

$failures = 0;
function check(string $label, mixed $expected, mixed $actual): void
{
	global $failures;
	if ($actual === $expected) {
		echo "PASS {$label}\n";
		return;
	}
	$failures++;
	echo "FAIL {$label}: expected " . json_encode($expected) . ', got ' . json_encode($actual) . "\n";
}

// Another feed of the same type must be offered, or an empty catalog would pass.
foreach ([['ipv4', 'PRI5', 'MS_1', 'DoH_IP'], ['dnsbl', 'BBcan177', 'MS_2', 'EasyList']] as [$type, $group, $header, $other]) {
	check("{$type}: the group {$other} is offered", true, !empty($offered[$type][$other]['feeds']));
	check("{$header} is not offered", [], array_column($offered[$type][$group]['feeds'], 'header'));
	$entry = array_column($catalog[$type][$group]['feeds'], null, 'header')[$header] ?? [];
	check("{$header} stays in the catalog, with the reason", 'Discontinued at the request of its provider.', $entry['info'] ?? null);
}

if ($failures === 0) {
	echo "ALL PASS\n";
	exit(0);
}
exit(1);
