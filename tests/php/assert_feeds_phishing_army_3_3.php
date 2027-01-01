<?php

declare(strict_types=1);

/*
 * Issue #6799: Phishing Army is offered once, at the address that serves the list. Its Extended list is the same list.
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

$failures = 0;
function check(string $label, mixed $expected, mixed $actual): void
{
	global $failures;
	if ($actual === $expected) {
		echo "PASS {$label}\n";
		return;
	}
	$failures++;
	echo "FAIL {$label}: expected " . json_encode($expected, JSON_UNESCAPED_SLASHES)
	    . ', got ' . json_encode($actual, JSON_UNESCAPED_SLASHES) . "\n";
}

$offered = [];
foreach (convert_feeds_json()['dnsbl'] as $group => $data) {
	foreach ($data['feeds'] as $feed) {
		foreach ([$feed, ...($feed['alternate'] ?? [])] as $choice) {
			if (str_contains($choice['url'], 'phishing.army/')) {
				$offered["{$group}/{$choice['header']}"] = $choice['url'];
			}
		}
	}
}
check('Phishing Army is offered once', [
	'Compilation/PhishingArmy' => 'https://phishing.army/download/phishing-army-domains.txt',
], $offered);

$extended = array_column($catalog['dnsbl']['Firebog_Malicious']['feeds'], null, 'header')['Phishing_Army'] ?? [];
check('the Extended list stays in the catalog, discontinued', 'discontinued', $extended['status'] ?? null);
check('its note names the feed that stays', 'Discontinued. The same list as Phishing Army.', $extended['info'] ?? null);

if ($failures === 0) {
	echo "ALL PASS\n";
	exit(0);
}
exit(1);
