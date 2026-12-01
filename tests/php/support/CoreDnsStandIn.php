<?php

declare(strict_types=1);

/**
 * Core's API as the unit tests' pfB-DNS lifecycle asks it (#4303): GetDNS, whether Core's gateway serves (pfb_dns_proxy_running()).
 * The bootstrap starts one for the whole run on $pfb['core_socket']; each answer is the JSON object in the reply file, which
 * pfb_test_core_serves_dns() writes, or {"serving": false, "args": []} without one. Every other method gets no answer (no Core,
 * as the tests had it before #4303). It exits when
 * the PHPUnit process that started it is gone, or after an hour.
 *
 *   php CoreDnsStandIn.php <socket> <reply file>
 */
[, $socket, $replyFile] = $argv;
$parent = posix_getppid();
$server = stream_socket_server("unix://{$socket}", $errno, $errstr);
if ($server === FALSE) {
	fwrite(STDERR, "listen: {$errstr}\n");
	exit(2);
}
fwrite(STDOUT, "ready\n");
for ($deadline = time() + 3600; time() < $deadline && posix_getppid() === $parent;) {
	$conn = @stream_socket_accept($server, 1);
	if ($conn === FALSE) {
		continue;
	}
	stream_set_timeout($conn, 5);
	$head = '';
	while (!str_contains($head, "\r\n\r\n") && ($chunk = fread($conn, 8192)) !== FALSE && $chunk !== '') {
		$head .= $chunk;
	}
	$method = preg_match('~^POST /v1/([A-Za-z]+) HTTP/~', $head, $m) === 1 ? $m[1] : '';
	if ($method !== 'GetDNS') {
		fclose($conn);	// any other method meets no Core, as the tests had it before #4303
		continue;
	}
	[$status, $payload] = [200, (string) (@file_get_contents($replyFile) ?: '{"serving":false,"args":[]}')];
	fwrite($conn, "HTTP/1.1 {$status} Stand-in\r\nContent-Type: application/json\r\nContent-Length: " . strlen($payload) .
	    "\r\nConnection: close\r\n\r\n{$payload}");
	fclose($conn);
}
@unlink($socket);
