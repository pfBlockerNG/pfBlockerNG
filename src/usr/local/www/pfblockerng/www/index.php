<?php
/*
 * index.php
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2015-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2015-2024 BBcan177@gmail.com
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// ::ffff:a.b.c.d is that IPv4 client. Any other IPv6 form is a different client,
// and a value that is not an address matches nothing.
function pfb_block_page_ip(string $address): ?string {
	if (filter_var($address, FILTER_VALIDATE_IP) === FALSE) {
		return NULL;
	}
	$packed = inet_pton($address);
	if ($packed === FALSE) {
		return NULL;
	}
	if (strlen($packed) === 16 && str_starts_with($packed, "\0\0\0\0\0\0\0\0\0\0\xff\xff")) {
		return substr($packed, 12);
	}
	return $packed;
}

/** @return array{string, string, string, string}|null Type, group, evaluated domain, feed. */
function pfb_block_page_row(string $name, string $client, string $today, string $previous_minute): ?array {
	$client_ip = pfb_block_page_ip($client);
	if ($client_ip === NULL || $name === '') {
		return NULL;
	}
	$handle = @fopen('/var/log/pfblockerng/dnsbl.log', 'rb');
	if ($handle === FALSE) {
		return NULL;
	}
	$stat = fstat($handle);
	if (!is_array($stat)) {
		fclose($handle);
		return NULL;
	}
	$bytes = (int)$stat['size'];
	$tail = 64 * 1024;
	$cut = $bytes > $tail;
	if ($cut && fseek($handle, $bytes - $tail) !== 0) {
		fclose($handle);
		return NULL;
	}
	// Cap the read: the file can grow after fstat().
	$chunk = stream_get_contents($handle, $tail);
	fclose($handle);
	if ($chunk === FALSE || $chunk === '') {
		return NULL;
	}
	if ($cut) {
		// The window can open in the middle of a row.
		$split = strpos($chunk, "\n");
		if ($split === FALSE) {
			return NULL;
		}
		$chunk = substr($chunk, $split + 1);
	}

	$found = NULL;
	foreach (explode("\n", $chunk) as $line) {
		if ($line === '' || stripos($line, $name) === FALSE) {
			continue;
		}
		$fields = str_getcsv($line, ',', '"', '');
		if (count($fields) < 9 || strtolower((string)$fields[2]) !== $name) {
			continue;
		}
		$when = (string)$fields[1];
		// The whole of today, plus the previous minute so a row written just
		// before midnight still belongs to a request just after it.
		if (!str_starts_with($when, $today) && !str_starts_with($when, $previous_minute)) {
			continue;
		}
		$logged = pfb_block_page_ip((string)$fields[3]);
		if ($logged === NULL || $logged !== $client_ip) {
			continue;
		}
		$found = array((string)$fields[5], (string)$fields[6], (string)$fields[7], (string)$fields[8]);
	}
	return $found;
}

if (strpos($_SERVER['HTTP_HOST'], ':') !== FALSE) {
	$_SERVER['HTTP_HOST'] = strstr($_SERVER['HTTP_HOST'], ':', TRUE);
}
if (filter_var($_SERVER['HTTP_HOST'], FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === FALSE) {
	exit;
}

if (strlen($_SERVER['REQUEST_TIME']) != 10 || !preg_match("/^[0-9]+$/", $_SERVER['REQUEST_TIME'])) {
	exit;
}

$ptype = array();
$ptype['REQUEST_URI'] = htmlspecialchars(str_replace('|', '--', $_SERVER['REQUEST_URI']));
foreach (array('HTTP_HOST', 'HTTP_REFERER', 'HTTP_USER_AGENT', 'REMOTE_ADDR') as $server_type) {
	// issue #1792: exact-'' compare, not ?: -- a literal `Host: 0` header is
	// data, not an absence (this page is standalone under the sinkhole
	// lighttpd; no pfblockerng.inc helpers here).
	$ptype[$server_type] = ($server_value = htmlspecialchars($_SERVER[$server_type] ?? '')) === '' ? 'Unknown' : $server_value;
}

$ptype['type'] = $ptype['group'] = $ptype['evald'] = $ptype['feed'] = '-';
$request_time = (int)$_SERVER['REQUEST_TIME'];
$ts = date('Y-m-d H:i', $request_time);

if (pathinfo($ptype['REQUEST_URI'], PATHINFO_EXTENSION) == 'js') {
	$type = 'DNSBL-JS';
	?>
	<script type="text/javascript">
		// JS-context-correct encoding of the host: json_encode() emits a
		// properly-escaped JS string literal, so a host value cannot break out
		// of the string into script context regardless of its contents.
		var dnsbl = <?=json_encode('DNSBL : ' . $ptype['HTTP_HOST'] . ' (JS)');?>;
	</script>
	<?php
}
else {
	header("Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0");
	header("Cache-Control: post-check=0, pre-check=0", FALSE);
	header("Pragma: no-cache");
	header("Expires: Sat, 26 Jul 2014 05:00:00 GMT");

	if ($ptype['REQUEST_URI'] !== '/') {
		$type = 'DNSBL-1x1';
		header("Content-Type: image/gif");
		echo base64_decode('R0lGODlhAQABAJAAAP8AAAAAACH5BAUQAAAALAAAAAABAAEAAAICBAEAOw==');
		exit;
	}
	else {
		$type = 'DNSBL-Full';
	}
}

// Send blocked domain message for root domain requests only
if ($type == 'DNSBL-Full' && file_exists('/usr/local/www/pfblockerng/www/dnsbl_active.php')) {
	$host = (string)$_SERVER['HTTP_HOST'];
	if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== FALSE) {
		$ptype['type'] = htmlspecialchars('DNSBL VIP: ' . $host);
	}
	else {
		if (str_ends_with($host, '.')) {
			$host = substr($host, 0, -1);
		}
		$name = strtolower($host);
		$today = substr($ts, 0, 10);
		$previous_minute = date('Y-m-d H:i', $request_time - ($request_time % 60) - 60);
		// python_nolog = on: the web server appends its row after this answer,
		// so waiting cannot see it and the template has to load the page again.
		clearstatcache(TRUE, '/var/unbound/pfb_unbound.ini');
		$ini_stat = @lstat('/var/unbound/pfb_unbound.ini');
		$ini = FALSE;
		if ($ini_stat !== FALSE && ($ini_stat['mode'] & 0170000) === 0100000
		    && $ini_stat['uid'] === posix_geteuid() && $ini_stat['nlink'] === 1) {
			$ini = @file_get_contents('/var/unbound/pfb_unbound.ini');
		}
		// One assignment line. A leading ';' is a comment and does not count.
		$web_logs = is_string($ini) && preg_match('/^[ \t]*python_nolog[ \t]*=[ \t]*on[ \t]*\r?$/m', $ini) === 1;
		// One look when the web server logs; otherwise four 50 ms waits.
		$attempts = $web_logs ? 1 : 5;
		$row = NULL;
		for ($try = 0; $try < $attempts; $try++) {
			if ($try > 0) {
				usleep(50000);
			}
			$row = pfb_block_page_row($name, (string)($_SERVER['REMOTE_ADDR'] ?? ''), $today, $previous_minute);
			if ($row !== NULL) {
				break;
			}
		}
		if ($row !== NULL) {
			$ptype['type']  = htmlspecialchars($row[0]);
			$ptype['group'] = htmlspecialchars($row[1]);
			$ptype['evald'] = htmlspecialchars($row[2]);
			$ptype['feed']  = htmlspecialchars($row[3]);
		}
		elseif (!$web_logs) {
			// No later row is coming, so the template must not reload.
			$ptype['type'] = 'Unknown';
		}
	}
	include('/usr/local/www/pfblockerng/www/dnsbl_active.php');
}
?>
