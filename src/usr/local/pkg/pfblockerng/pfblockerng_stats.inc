<?php
/*
 * Shared Alerts Stats presentation.
 *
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

/** #3773: the shared Stats range: a requested key of $options, else the saved default, else 24 hours. */
function pfb_stats_range(?string $requested, string $saved, array $options): string {
	foreach ([$requested, $saved] as $range) {
		if ($range !== NULL && array_key_exists($range, $options)) {
			return $range;
		}
	}
	return '24';
}

/** Local-time lower bound of a range in the log timestamp format; NULL ('max') means no bound. */
function pfb_stats_since(string $range, ?int $now = NULL): ?string {
	return $range === 'max' ? NULL : date('Y-m-d H:i:s', ($now ?? time()) - (int) $range * 3600);
}

/** Read past the rest of the current log line in 4 KiB pieces, never holding it, and stop at byte $limit at the latest. */
function pfb_log_skip_line($handle, int $limit): void {
	do {
		$rest = fgets($handle, 4096);
	} while ($rest !== FALSE && !str_ends_with($rest, "\n") && ftell($handle) < $limit);
}

/** One log line as at most its first 4095 bytes (a date field sits at its start); the rest of a longer line is skipped. */
function pfb_log_read_line($handle, int $limit): string|false {
	$line = fgets($handle, 4096);
	if ($line !== FALSE && !str_ends_with($line, "\n")) {
		pfb_log_skip_line($handle, $limit);
	}
	return $line;
}

/**
 * Byte offset of the first line a window starting at $since can need: a line start with no line dated at or after
 * $since before it. Logs grow in time order with under an hour of skew, so this binary-searches for the first line dated
 * at or after $since - 1 h (wall-clock arithmetic: a log's stamps are local time, so a DST fall-back repeats a wall-clock
 * hour); lines without an ISO date in field $date_index never decide a probe. Reads are bounded: a line is never held
 * beyond 4 KiB, so a newline-free run costs time, not memory. 0 if unreadable.
 */
function pfb_log_window_offset(string $path, int $date_index, string $since): int {
	$cutoff = strtotime("{$since} UTC");
	$handle = $cutoff === FALSE ? FALSE : @fopen($path, 'rb');
	$stat = $handle === FALSE ? FALSE : fstat($handle);
	if ($handle === FALSE || $stat === FALSE) {
		return 0;
	}
	$threshold = gmdate('Y-m-d H:i:s', $cutoff - 3600);
	$lo = 0;
	$hi = $best = $stat['size'];
	// No line starting in [$hi, $best) has an ISO date; $best is the first known line at or after the threshold.
	while ($lo < $hi) {
		$mid = $lo + intdiv($hi - $lo, 2);
		fseek($handle, max(0, $mid - 1));
		if ($mid > 0) {
			pfb_log_skip_line($handle, $hi); // finish the line holding byte $mid - 1: the probe starts at a line start
		}
		$found = NULL;
		while (($start = ftell($handle)) < $hi && ($line = pfb_log_read_line($handle, $hi)) !== FALSE) {
			$date = explode(',', $line, $date_index + 2)[$date_index] ?? '';
			if (preg_match('/^[0-9]{4}-/', $date) === 1) {
				$found = [$start, ftell($handle), $date >= $threshold];
				break;
			}
		}
		if ($found === NULL) {
			$hi = $mid;
		} elseif ($found[2]) {
			$best = $hi = $found[0];
		} else {
			$lo = $found[1];
		}
	}
	fclose($handle);
	return $best;
}

/**
 * Size of an open log. A trim holds the log's lock while it writes the shorter log in place: wait up to 5 s for its end.
 * A log that is smaller after a read than before it was trimmed meanwhile, and the read has to start over (issue #5166).
 */
function pfb_log_untrimmed_size($handle): int {
	$busy = 0;
	for ($tries = 0; !@flock($handle, LOCK_SH | LOCK_NB, $busy) && $busy === 1 && $tries < 250; $tries++) {
		usleep(20000);
	}
	$stat = fstat($handle);
	@flock($handle, LOCK_UN);
	return $stat === FALSE ? 0 : $stat['size'];
}

/**
 * Copy the lines of a log whose first field is an ISO date at or after $since to a new private temp file and return
 * its path (the caller unlinks it; a shutdown function does too if the request dies first); NULL if the log cannot be
 * read or the copy fails. Lines are copied in 4 KiB pieces. A copy during which the log was trimmed is made once more.
 */
function pfb_stats_window_log(string $path, string $since, bool $again = TRUE): ?string {
	$source = @fopen($path, 'rb');
	if ($source === FALSE) {
		return NULL;
	}
	$size = pfb_log_untrimmed_size($source);
	fseek($source, pfb_log_window_offset($path, 0, $since));
	$target = tempnam(sys_get_temp_dir(), 'pfb-stats-');
	if ($target !== FALSE) {
		// Nothing after the copy loop runs if the request dies in it (fatal error, time limit, exit). A forked child
		// inherits this function: only the process that made the file may remove it, and only if it is still there.
		$owner = getmypid();
		register_shutdown_function(static function () use ($target, $owner): void {
			if (getmypid() === $owner && is_file($target)) {
				unlink($target);
			}
		});
	}
	$copy = $target === FALSE ? FALSE : @fopen($target, 'wb');
	if ($target === FALSE || $copy === FALSE) {
		fclose($source);
		if ($target !== FALSE) {
			unlink($target);
		}
		return NULL;
	}
	$complete = TRUE;
	while ($complete && ($line = fgets($source, 4096)) !== FALSE) {
		$date = explode(',', $line, 2)[0];
		$keep = preg_match('/^[0-9]{4}-/', $date) === 1 && $date >= $since;
		while ($complete) {
			$complete = !$keep || fwrite($copy, $line) === strlen($line);
			if (!$complete || str_ends_with($line, "\n") || ($line = fgets($source, 4096)) === FALSE) {
				break;
			}
		}
	}
	$trimmed = $again && (fstat($source)['size'] ?? $size) < $size;
	fclose($source);
	if (!fclose($copy) || !$complete || $trimmed) {
		unlink($target);
		return $trimmed ? pfb_stats_window_log($path, $since, FALSE) : NULL;
	}
	return $target;
}

/**
 * The first complete ISO date ('Y-m-d H:i:s') in field $date_index of a log, read from the start of the file in 4 KiB
 * pieces (a line that does not start with one is read past, never held); NULL if the log is unreadable or has none.
 */
function pfb_log_first_date(string $path, int $date_index): ?string {
	$handle = @fopen($path, 'rb');
	if ($handle === FALSE) {
		return NULL;
	}
	$stat = fstat($handle);
	$size = $stat === FALSE ? PHP_INT_MAX : $stat['size'];
	$first = NULL;
	while ($first === NULL && ($line = fgets($handle, 4096)) !== FALSE) {
		$date = explode(',', $line, $date_index + 2)[$date_index] ?? '';
		if (preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}/', $date, $match) === 1) {
			$first = $match[0];
		} elseif (!str_ends_with($line, "\n")) {
			pfb_log_skip_line($handle, $size);
		}
	}
	fclose($handle);
	return $first;
}

/**
 * The window a Stats page shows, as local 'Y-m-d H:i:s' [from, to]: it ends at $now and starts $range hours earlier, or
 * for 'max' (All time) at the first dated record of the log; NULL for 'max' on a log with none.
 *
 * @return array{string, string}|null
 */
function pfb_stats_window(string $range, int $now, string $log, int $date_index): ?array {
	$from = pfb_stats_since($range, $now) ?? pfb_log_first_date($log, $date_index);
	return $from === NULL ? NULL : [$from, date('Y-m-d H:i:s', $now)];
}

function pfb_stats_definitions(string $alert_view, string $range): array {
$window = $range === 'max' ? 'All time' : "Last {$range} hours";
if ($alert_view == 'dnsbl_stat') {
$stats = array( 'dnsblchart'	=> array("DNSBL Event Timeline&emsp;<small>({$window})</small>",'','', FALSE, ''),
		'dnsbldomain'	=> array('Top Blocked Domain',			'Found', 'Blocked Domain(s)',	TRUE, 'domain'),
		'dnsblevald'	=> array('Top Blocked Evaluated Domain (TLD)',	'Found', 'Blocked Domain(s)',	TRUE, 'domain'),
		'dnsblgptotal'	=> array('Top Group Count',			'Found', 'DNSBL Group(s)',	FALSE, ''),
		'dnsblgpblock'	=> array('Top Blocked Group',			'Found', 'DNSBL Group(s)',	FALSE, ''),
		'dnsblfeed'	=> array('Top Feed',				'Found', 'Feed(s)',		FALSE, ''),
		'dnsblip'	=> array('Top Source IP',			'Found', 'Source IP(s)',	FALSE, ''),
		'dnsblagent'	=> array('Blocking Type', 'Found',
					'Type(s)',		FALSE, ''),
		'dnsbltld'	=> array('Top TLD',				'Found', 'TLD(s)',		FALSE, ''),
		'dnsblwebtype'	=> array('Top Blocked Webpage Types',		'Found', 'Blocked Webpage Type(s)',	FALSE, ''),
		'dnsblmode'	=> array('Top DNSBL Modes',			'Found', 'Blocked DNSBL Mode(s)',	FALSE, ''),
		'dnsbldatehr'	=> array('Top Date/Hr',				'Found', 'Date/Hr segment(s)',		FALSE, ''),
		'dnsbldatehrmin'=> array('Top Date/Hr/Min',			'Found', 'Date/Hr/Min segment(s)',	FALSE, ''),
		'dnsbldate'	=> array('Top Date',				'Found', 'day(s) of logs',		FALSE, '') );
}
elseif ($alert_view == 'dnsbl_reply_stat') {
$stats = array( 'replychart'	=> array("Reply Event Timeline&emsp;<small>({$window})</small>",'','', FALSE, ''),
			'replydomain'	=> array('Top Reply Domain',			'Found', 'Reply Domain(s)',	FALSE, 'domain'),
			'replytld'	=> array('Top Reply TLD',			'Found', 'Reply TLD(s)',	FALSE, ''),
			'replytld2'	=> array('Top Reply TLD 2nd level',		'Found', 'Reply TLD(s)',	FALSE, ''),
			'replytld3'	=> array('Top Reply TLD 3rd level',		'Found', 'Reply TLD(s)',	FALSE, ''),
			'replysrcip'	=> array('Top Reply SRC IP',			'Found', 'SRC IP(s)',		FALSE, ''),
			'replydstip'	=> array('Top Reply DST IP',			'Found', 'IP(s)',		FALSE, 'host'),
			'replysrcipd'	=> array('Top Reply SRC IP/Domain',		'Found', 'Domain/IP(s)',	FALSE, 'domain'),
			'replytype'	=> array('Top Reply Type',			'Found', 'Reply Type(s)',	FALSE, ''),
			'replyorec'	=> array('Top Reply Orig Record',		'Found', 'Reply Record(s)',	FALSE, ''),
			'replyrec'	=> array('Top Reply Record',			'Found', 'Reply Record(s)',	FALSE, ''),
			'replyttl'	=> array('Top Reply TTL',			'Found', 'Reply TTL(s)',	FALSE, ''),
			'replygeoip'	=> array('Top Reply GeoIP',			'Found', 'Reply GeoIP(s)',	FALSE, ''),
			'replydate'	=> array('Top Date',				'Found', 'day(s) of logs',	FALSE, ''));
}
else {
	$stats = array(	'ipchart'	=> array("IP Event Timeline&emsp;<small>({$window})</small>",'','', FALSE, ''),
			'ipsrcipin'	=> array("Top SRC IP Inbound (by GeoIP)",	'Found', 'SRC IP(s)',		TRUE, 'host'),
			'ipsrcipout'	=> array("Top SRC IP Outbound (by GeoIP)",	'Found', 'SRC IP(s)',		TRUE, 'host'),
			'ipdstipin'	=> array("Top DST IP Inbound (by GeoIP)",	'Found', 'DST IP(s)',		TRUE, 'host'),
			'ipdstipout'	=> array("Top DST IP Outbound (by GeoIP)",	'Found', 'DST IP(s)',		TRUE, 'host'),
			'ipsrcport'	=> array("Top SRC Port (1-1024 only)",		'Found', 'SRC Port(s)',		FALSE, ''),
			'ipdstport'	=> array("Top DST Port",			'Found', 'DST Port(s)',		FALSE, ''),
			'ipgeoip'	=> array("Top GeoIP",				'Found', 'GeoIP(s)',		FALSE, ''),
			'ipasn'		=> array("Top ASN",				'Found', 'ASN(s)',		FALSE, ''),
			'ipaliasname'	=> array("Top Aliasname",			'Found', 'Aliasname(s)',	FALSE, ''),
			'ipfeed'	=> array("Top Feed",				'Found', 'Feed(s)',		FALSE, ''),
			'ipinterface'	=> array("Top Interface",			'Found', 'Interface(s)',	FALSE, ''),
			'ipprotocol'	=> array("Top Protocol",			'Found', 'Protocol(s)',		FALSE, ''),
			'ipdirection'	=> array("Top Direction",			'Found', 'Direction(s)',	FALSE, ''),
			'ipdate'	=> array("Top Date",				'Found', 'day(s) of logs',	FALSE, ''));
}
	return $stats;
}

function pfb_stats_pie(array $summary, int $topcount, string $stat_type): ?array {
	if (!$summary) {
		return NULL;
	}
	$colors = ['#2484c1', '#65a620', '#7b6888', '#a05d56', '#961a1a', '#d8d23a', '#e98125', '#d0743c', '#635222', '#6ada6a'];
	$summary = array_slice($summary, 0, 10, TRUE);
	uasort($summary, fn($a, $b) => $b <=> $a);
	$keys = array_keys($summary);
	$content = [];
	for ($i = 0; $i < 9; $i++) {
		if ($keys[$i] ?? NULL) {
			$content[] = ['label' => (string) $keys[$i], 'value' => $summary[$keys[$i]] == 0 ? 0.1 : (float) $summary[$keys[$i]], 'color' => $colors[$i]];
		}
	}
	$balance = $topcount - count($content);
	if ($balance > 0) {
		$content[] = ['label' => 'Other', 'value' => $balance, 'color' => $colors[9]];
	}
	return ['id' => 'pieChart_' . $stat_type, 'content' => $content];
}

// The filter a Stats button posts for $value, a value of the row as the log holds it (issue #5651): it selects the rows that
// hold that value, whatever characters it holds. The page reads every filter as a regular expression
// (pfb_match_filter_field()) after pfb_filter() has HTML-encoded and trimmed it (twice for a button) and refused it for a
// control character, so the value is written as a pattern that matches it as it is and that those steps leave alone:
// - every operator but '.' gets a backslash. A '.' also matches any other character, as in a typed filter, and never
//   leaves out the row; left as it is, the filter box shows a name as it reads;
// - '&', '<', '>', '"' and "'", the control, format and line/paragraph separator characters (a bidi control, the soft
//   hyphen, U+0085, ...), and a blank at either end become \xhh, one for each byte (the page matches bytes);
// - every '!' gets a backslash: one that starts the value, or a field of a paired value once the page splits it at
//   its comma, would turn that filter into "does not match".
// The DNSBL report matches its rows as pfb_hsc() writes them (convert_dnsbl_log()), so for a DNSBL Stats type the value
// is encoded the same way first.
function pfb_stats_filter_literal(string $value, string $stat_type): string {
	if (str_starts_with($stat_type, 'dnsbl')) {
		$value = pfb_hsc($value);
	}
	$value = preg_replace('/[\\\\^$|?*+()\[\]{}\/!]/', '\\\\$0', $value);
	$hex = static function (array $m): string {
		return implode('', array_map(static fn(string $byte): string => sprintf('\\x%02x', ord($byte)), str_split($m[0])));
	};
	// Not valid UTF-8 (an older row): every byte from 0x7F up is escaped, so the value still reaches the page as it is.
	$escaped = preg_replace_callback('/[&<>"\'\p{Cc}\p{Cf}\p{Zl}\p{Zp}]|^ +| +$/u', $hex, $value)
		?? preg_replace_callback('/[&<>"\'\x00-\x1f\x7f-\xff]|^ +| +$/', $hex, $value);
	return $escaped;
}

// $distinct: how many distinct values a table cut to fewer rows held (pfb_dns_stats() 'distinct'); NULL when whole.
function pfb_stats_panel(string $stat_type, array $stype, array $summary, $pfbmaxtable, array $local_hosts, ?int $distinct = NULL): array {
	$kept = count($summary);
	$topcount = max($kept, $distinct ?? 0);
	$height = $topcount > 0 ? 390 : 30;
	$pie = pfb_stats_pie($summary, $topcount, $stat_type);
	ob_start();
?>
			<div class="pfb-stats-row">
			<div class="pfb-stats-col" style="height: <?=$height;?>px; overflow-y: scroll;">
			<table class="table table-responsive table-bordered table-striped table-hover table-compact sortable-theme-bootstrap" data-sortable>

				<thead>
					<tr>
						<th style="width: 10%;"><!--  Action buttons --></th>
						<th style="width: 10%; text-align: center;"><?=gettext("Count")?></th>

						<?php if ($stype[3]): ?>
						<th style="width: 2%; text-align: center;">
							<?php
							$column_title = 'GeoIP';
							if ($stat_type == 'dnsbldomain' || $stat_type == 'dnsblevald') {
								$column_title = 'Type';
							} elseif ($stat_type == 'replysrcipd') {
								$column_title = 'SRC IP';
							}
							?>
							<?=gettext($column_title);?></th>
						<?php endif; ?>

						<th><small><?=$stype[1] . "&emsp;[ {$topcount} ]&emsp;" . $stype[2]?></th>
					</tr>
				</thead>
				<tbody>
					<?php
					// issue #1495: default FALSE -- when the first non-chart stat category
					// has no data (routine on a fresh install), the block below never runs,
					// and $max_table_entries must still be defined for the tfoot check.
					$max_table_entries = FALSE;
					if (!empty($summary)) {

						$table_entries = 0;
						foreach ($summary as $data => $data_count) {

							if ($pfbmaxtable != 'max') {
								if ($table_entries > $pfbmaxtable) {
									$max_table_entries = TRUE;
									break;
								}
								$table_entries++;
							}

							$alert_event = $btnsubmit = $query_port = $hostname = '';
							$subdata = array();
							// issue #1069: NULL until a trusted-literal branch below opts the
							// final <td> out of escaping; otherwise it defaults to pfb_hsc($data).
							$data_disp = NULL;

							$filter_value = pfb_stats_filter_literal($data, $stat_type);
							if ($stat_type == 'dnsbltld') {
								// issue #5390: the row counts by the queried name, which the report may show with its
								// Unicode form after it ("name [form]") or as "Domain: name<br />CNAME: target". The
								// filter escapes brackets and parentheses and stores '<' and '>' encoded: hence one branch
								// per shape, and '.br ' for the '<br ' of '<br />' (a name holds no blank).
								$tld = pfb_stats_filter_literal($data, $stat_type);
								$filter_value = "^\\S*\\.{$tld}$|^\\S*\\.{$tld} \\[|^Domain: \\S*\\.{$tld}.br |^Domain: \\S*\\.{$tld} \\[";
							}
							elseif ($stat_type == 'replytld') {
								$filter_value = "\\." . pfb_stats_filter_literal($data, $stat_type) . '$';
							}
							elseif ($stat_type == 'replytld2' || $stat_type == 'replytld3') {
								// issue #5801: the 2nd and 3rd level count a reply for the name itself too (the 1st level
								// counts no one-label name). No group: the page's filter takes '(' as a character.
								$tld = pfb_stats_filter_literal($data, $stat_type);
								$filter_value = "^{$tld}$|\\.{$tld}$";
							}
							elseif ($stat_type == 'ipsrcport' || $stat_type == 'ipdstport' ||
								$stat_type == 'replyorec' || $stat_type == 'replyrec' ||
								$stat_type == 'replyttl') {
								// issue #5801: a TTL row counts one exact TTL, however many digits it has.
								$filter_value = '^' . pfb_stats_filter_literal($data, $stat_type) . '$';
							}
							elseif ($stat_type == 'ipasn') {
								if ($data == 'null') {
									continue;
								} elseif ($data != 'Unknown' && !ctype_digit($data)) { 
									if (strpos($data, '| ') !== FALSE) {
										$ex		= explode('| ', $data, 3);
										$filter_value	= pfb_stats_filter_literal($ex[1], $stat_type);
										$data		= "{$ex[1]} | {$ex[2]}";
									} else {
										$ex		= explode(' ', $data, 2);
										$filter_value	= pfb_stats_filter_literal($ex[0], $stat_type);
										$data		= "{$ex[0]} | {$ex[1]}";
									}
								}
							}
							elseif ($stat_type == 'dnsbldomain') {
								$split = strrpos($data, ',');
								$subdata = [substr($data, 0, $split), substr($data, $split + 1)];
								$filter_value = pfb_stats_filter_literal($subdata[0], $stat_type);
							}
							elseif ($stat_type == 'dnsblevald') {
								$subdata = explode(',', $data, 2);
								$filter_value = pfb_stats_filter_literal($subdata[1], $stat_type);
							}

							// issue #5801: the report shows the rows of the Blocking Type "Unknown" without an agent, so no
							// filter on their type field can list them: that row gets no button.
							if ($stat_type != 'ipdirection' && !($stat_type == 'dnsblagent' && $data == 'Unknown')) {
								// issue #1069: filter_value/data are log-derived -- HTML-encode
								// both attribute values.
								$btnsubmit = '<button type="submit" class="fa-solid fa-filter button-icon"'
										. " name=\"filterlogentries_submit_{$stat_type}\""
										. " id=\"filterlogentries_submit_{$stat_type}\""
										. " value=\"" . pfb_hsc($filter_value) . "\" title=\"Filter Alerts for [ "
										. pfb_hsc($data) . " ]\"></button>";
							}

							// Collect GeoIP or DNSBL Type classification
							if ($stype[3]) {
								if (empty($subdata)) {
									$subdata = explode(',', $data);
								}
								if ($stat_type == 'dnsblevald') {
									$data		= $subdata[1];
									$subdata[1]	= $subdata[0];
								}
								else {
									$data = $subdata[0];
								}

								// issue #1069: $data rides a URL query segment -- rawurlencode,
								// not HTML-encode.
								$alert_event = '<a class="fa-solid fa-info icon-pointer"'
										. ' title="Click for Threat Lookup." target="_blank" rel="noopener noreferrer"'
										. ' href="/pfblockerng/pfblockerng_threats.php?' . $stype[4] . '=' . rawurlencode($data) . '"></a>';
							}

							if ($stat_type == 'dnsbldatehr' || $stat_type == 'dnsbldatehrmin') {
								// ISO bucket key is 2 space-tokens (date, hour[:min]), not the
								// old 3-token "Mon D HH" shape -- label as "date (hour[:min])".
								// issue #1057: a truncated/corrupt key has no 2nd token.
								$d = explode (' ', $data);
								// The tokens come from a dnsbl.log row the resolver process writes: encode each,
								// the separator and parentheses are the only markup.
								$data_disp = isset($d[1]) ? pfb_hsc($d[0]) . "&emsp;(" . pfb_hsc($d[1]) . ")" : pfb_hsc($d[0]);
							}

							if ($data !== '' && $data !== '0' && $data != 'Not available for HTTPS alerts') {

								// Report Local hostname if found
								if ($stat_type == 'ipsrcipout' || $stat_type == 'ipdstipin') {
									if (isset($local_hosts[$data])) {
										$hostname = "&emsp;<small>( " . pfb_hsc($local_hosts[$data]) . " )</small>";
									}
								}

								// Get external IP hostname and Resolved hostname
								elseif ($stat_type == 'ipsrcipin' || $stat_type == 'ipdstipout') {
									$hostname = pfb_stat_hostname_cell($subdata[2]);
								}
							}

							if ($stat_type == 'dnsblagent' && $data == 'Unknown') {
								$data = pfb_dnsbl_mechanism_labels()['enabled'];
								$data_disp = $data;	// literal, trusted
							}

							if ($stat_type == 'ipdstport') {
								// issue #1069: href segment rawurlencode'd; title HTML-encoded.
								$query_port = '&nbsp;<a class="fa-solid fa-search icon-pointer" target="_blank" rel="noopener noreferrer"'
										. ' href="/pfblockerng/pfblockerng_threats.php?port=' . rawurlencode($data)
										. '" title="Click for Threat Port Lookup [ ' . pfb_hsc($data) . ' ]"></a>';
							}

							elseif ($stat_type == 'ipdirection') {
								if ($data == 'in') {
									$data = 'Inbound packets';
								} else {
									$data = 'Outbound packets';
								}
								$data_disp = $data;	// literal, trusted
							}

							if (empty($data)) {
								$data = 'Unknown';
								$data_disp = $data;	// literal, trusted
							}

							$td_type = '';
							if ($stype[3]) {
								$td_type = "<td style=\"text-align: center;\">" . pfb_hsc($subdata[1]) . "</td>";
							}

							// issue #1069: everything NOT opted into a trusted literal above is
							// attacker-influenceable log/feed data -- HTML-encode it here.
							if ($data_disp === NULL) {
								$data_disp = pfb_hsc($data);
							}

							print ("<tr>
								<td style=\"text-align: center; white-space: nowrap;\">{$alert_event}{$query_port}{$btnsubmit}</td>
								<td style=\"text-align: right; padding-right: 15px;\">{$data_count}</td>
								{$td_type}
								<td style=\"white-space: nowrap;\">{$data_disp}{$hostname}</td></tr>");
						}
					}
					?>
				</tbody>
			</table>
			</div>

			<div class="pfb-stats-col" style="height: <?=$height;?>px;">
				<div id="pieChart_<?=$stat_type?>">

				</div>
			</div>
			</div><!-- /.pfb-stats-row -->

			<!-- Display max table extry limit, if found -->
			<?php if ($max_table_entries): ?>
			<div>
				&emsp;
				<span class="text-warning" style="font-size:12px; background-color: #424242;"
					title="Table limit reached! Change the limit in 'Alert Settings' on 'Reports'; a higher limit slows page refresh.">
					<small>Displaying [ <?= $pfbmaxtable; ?> ] entries.</small>
				</span>
			</div>
			<?php elseif ($kept < $topcount): ?>
			<div>
				&emsp;
				<span class="text-warning" style="font-size:12px; background-color: #424242;"
					title="This table keeps its most frequent values only, whatever the 'Max table entries' limit.">
					<small>Displaying the [ <?= $kept; ?> ] most frequent of [ <?= $topcount; ?> ] entries.</small>
				</span>
			</div>
			<?php endif; ?>
<?php
	return ['id' => $stat_type, 'html' => (string) ob_get_clean(), 'pie' => $pie];
}

function pfb_stats_panels(array $definitions, array $summaries, array $hidden, $pfbmaxtable, array $local_hosts, array $distinct = []): array {
	global $pfb;
	$panels = [];
	foreach ($definitions as $id => $definition) {
		if (isset($hidden[$id]) || ($id === 'ipasn' && ($pfb['asn_reporting'] ?? 'disabled') === 'disabled')) {
			continue;
		}
		if (in_array($id, ['dnsblchart', 'replychart', 'ipchart'], TRUE)) {
			$panels[] = ['id' => $id, 'html' => '<div id="chart" class="d3-chart" style="overflow: hidden;"></div>', 'pie' => NULL];
		} else {
			$panels[] = pfb_stats_panel($id, $definition, $summaries[$id] ?? [], $pfbmaxtable, $local_hosts, $distinct[$id] ?? NULL);
		}
	}
	return $panels;
}
