<?php

declare(strict_types=1);

/**
 * Child process for DnsblUnlockStorePathTest: runs pfb_unlock() against the store path it is given, the way the Alerts page
 * does, so a call that blocks is ended by the parent's deadline instead of hanging the suite.
 * argv: store path, then `read` (prints the store read, as JSON) or `unlock <domain> <type>` (reads, then unlocks the domain;
 * prints the store read after it, as JSON).
 */

$args = $argv;

require_once dirname(__DIR__) . '/bootstrap.php';

$GLOBALS['pfb']['dnsbl_unlock'] = $args[1];
$GLOBALS['pfb']['log'] = "{$args[1]}.log";
$GLOBALS['pfb']['errlog'] = "{$args[1]}.errlog";

$store = pfb_unlock('read', 'dnsbl', '', '', '');
if (($args[2] ?? '') === 'unlock') {
	pfb_unlock('unlock', 'dnsbl', $store, $args[3], $args[4]);
	$store = pfb_unlock('read', 'dnsbl', '', '', '');
}
echo json_encode($store, JSON_THROW_ON_ERROR | JSON_FORCE_OBJECT), "\n";
