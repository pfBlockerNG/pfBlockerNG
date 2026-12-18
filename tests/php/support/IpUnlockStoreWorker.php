<?php

declare(strict_types=1);

/**
 * Child process for IpUnlockStorePathTest: runs pfb_unlock() against the store path it is given, the way the Alerts page
 * does, so a call that blocks is ended by the parent's deadline instead of hanging the suite.
 * argv: store path, then `read` (prints the store read, as JSON) or `unlock <ip> <table>` (reads, then unlocks the IP;
 * prints the store read after it, as JSON).
 */

$args = $argv;

require_once dirname(__DIR__) . '/bootstrap.php';

$GLOBALS['pfb']['ip_unlock'] = $args[1];
$GLOBALS['pfb']['log'] = "{$args[1]}.log";
$GLOBALS['pfb']['errlog'] = "{$args[1]}.errlog";

$store = pfb_unlock('read', 'ip', '', '', '');
if (($args[2] ?? '') === 'unlock') {
	pfb_unlock('unlock', 'ip', $store, $args[3], $args[4]);
	$store = pfb_unlock('read', 'ip', '', '', '');
}
echo json_encode($store, JSON_THROW_ON_ERROR | JSON_FORCE_OBJECT), "\n";
