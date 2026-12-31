<?php

declare(strict_types=1);

/*
 * Issue #6741: pfSense 26.10 no longer has the PEAR class Net_IPv6. Looking up which list holds
 * an IPv6 address ended with 'Class "Net_IPv6" not found', and an Update stopped there.
 *
 * Standalone runner (release/3.3 ships no PHPUnit): runs the PRODUCTION find_reported_header()
 * over real list files with the real grep. This process has no Net_IPv6, as on 26.10.
 */

$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');
foreach (['pfb_parse_query', 'find_reported_header'] as $name) {
	if (preg_match('/^function ' . $name . '\(.*?^\}/ms', $source, $match) !== 1) {
		fwrite(STDERR, "missing function {$name}\n");
		exit(1);
	}
	eval($match[0]);
}

/** pfSense 26.10's contract: the start address of the network, '' for an invalid address or length. */
function gen_subnetv6($ipaddr, $bits)
{
	$address = filter_var($ipaddr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false ? false : inet_pton($ipaddr);
	if ($address === false || !ctype_digit((string) $bits) || $bits > 128) {
		return '';
	}
	$start = '';
	foreach (str_split($address) as $i => $byte) {
		$keep = max(0, min(8, (int) $bits - 8 * $i));
		$start .= chr(ord($byte) & (0xff00 >> $keep) & 0xff);
	}
	return (string) inet_ntop($start);
}

$failures = 0;
$folder = sys_get_temp_dir() . '/pfb_6741_' . getmypid();
mkdir($folder);
register_shutdown_function(static function () use ($folder): void {
	array_map('unlink', glob("{$folder}/*") ?: []);
	rmdir($folder);
});
$pfb = ['grep' => trim((string) shell_exec('command -v grep'))];

/** Look $ip up in List_A (rows $a) and List_B (rows $b); a PHP diagnostic fails the row too. */
function lookup(string $label, string $ip, array $a, array $b, array $expected): void
{
	global $failures, $folder;
	file_put_contents("{$folder}/List_A.txt", implode("\n", $a) . "\n");
	file_put_contents("{$folder}/List_B.txt", implode("\n", $b) . "\n");
	$diagnostics = [];
	set_error_handler(static function (int $errno, string $message) use (&$diagnostics): bool {
		if (error_reporting() & $errno) {
			$diagnostics[] = $message;
		}
		return true;
	});
	try {
		$actual = find_reported_header($ip, "{$folder}/*");
	} catch (Throwable $error) {
		$actual = get_class($error) . ': ' . $error->getMessage();
	} finally {
		restore_error_handler();
	}
	if ($actual === $expected && $diagnostics === []) {
		echo "PASS {$label}\n";
		return;
	}
	$failures++;
	echo "FAIL {$label}: expected " . json_encode($expected) . ', got ' . json_encode($actual)
	    . ($diagnostics === [] ? '' : ' with ' . json_encode($diagnostics)) . "\n";
}

function found(string $label, string $ip, string $row): void
{
	lookup($label, $ip, [], [$row], ['List_B', $row]);
}

function not_found(string $label, string $ip, string $row): void
{
	lookup($label, $ip, [], [$row], ['Unknown', 'Unknown']);
}

if (class_exists('Net_IPv6')) {
	fwrite(STDERR, "Net_IPv6 is loaded: this run would prove nothing\n");
	exit(1);
}

// Inside and outside.
found('an address inside an IPv6 network is found', '2001:db8::1', '2001:db8::/32');
not_found('an address outside the IPv6 network is not found', '2001:db9::1', '2001:db8::/32');
lookup(
	'the list whose network holds the address is reported, not one that only starts the same',
	'2001:db8:2::1',
	['2001:db8:1::/48', '2001:db8:3::/48'],
	['2001:db8:4::/48', '2001:db8:2::/48'],
	['List_B', '2001:db8:2::/48']
);

// Prefix lengths: off a byte boundary, and both ends.
found('the last address of a /33 is inside', '2001:db8:7fff:ffff:ffff:ffff:ffff:ffff', '2001:db8::/33');
not_found('the first address after a /33 is outside', '2001:db8:8000::', '2001:db8::/33');
found('a /0 holds every address', '2001:db8::1', '2001:ffff::/0');
found('a /128 holds its own address', '2001:db8::1', '2001:db8:0::1/128');
not_found('a /128 holds no other address', '2001:db8::2', '2001:db8:0::1/128');

// Spelling of the row and of the address.
found('a network with host bits set holds its addresses', '2001:db8::1', '2001:db8::5/64');
found('a zone suffix does not hide a link-local address', 'fe80::1%em0', 'fe80::/64');
not_found('a zone suffix does not widen a network', 'fe80::1%em0', 'fe80:0:0:1::/64');
found('a dotted IPv4 tail is inside its /96', '::ffff:192.0.2.1', '::ffff:0:0/96');
found('a dotted IPv4 tail is inside a dotted network', '::ffff:192.0.2.1', '::ffff:192.0.2.0/120');
not_found('a dotted IPv4 tail is outside another dotted network', '::ffff:192.0.2.1', '::ffff:192.0.3.0/120');
not_found('a dotted IPv4 tail is not read as hexadecimal', '::ffff:1.2.3.4', '::ffff:1234:0/112');

// A malformed row matches nothing, raises nothing, and does not hide the good row after it.
$malformed = [
	'2001:db8::/129', '2001:db8::/', '2001:db8::/abc', '2001:db8::/-1', '2001:db8::/32 # note', '2001:db8::/32/64',
	'2001:db8::/99999999999999999999', '2001:::/16', '2001:db8::1::/16', '2001:zzzz::/16', '2001:db8/16',
	'2001:1:2:3:4:5:6:7:8::/16',
];
foreach ($malformed as $row) {
	not_found("malformed row {$row}", '2001:db8::9', $row);
}
foreach ([':/8', ':bad/8', '::1:x/8'] as $row) {
	not_found("malformed row {$row} is not the zero network", '::7', $row);
}
lookup(
	'a good row after the malformed ones is found',
	'2001:db8::9',
	$malformed,
	['2001:db8::/32'],
	['List_B', '2001:db8::/32']
);

// The IPv4 half of the lookup.
found('an address inside an IPv4 network is found', '192.0.2.1', '192.0.2.0/24');
not_found('an address outside the IPv4 network is not found', '192.0.3.1', '192.0.2.0/24');

if ($failures === 0) {
	echo "ALL PASS\n";
	exit(0);
}
exit(1);
