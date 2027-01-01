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

/** A new private temp file, FALSE when none can be made. It is removed when the request ends, also one that dies. */
function pfb_request_file(string $prefix): string|false {
	$file = tempnam(sys_get_temp_dir(), $prefix);
	if ($file !== FALSE) {
		// A forked child inherits this function: only the process that made the file may remove it, and only if it is still there.
		$owner = getmypid();
		register_shutdown_function(static function () use ($file, $owner): void {
			if (getmypid() === $owner && is_file($file)) {
				unlink($file);
			}
		});
	}
	return $file;
}

/**
 * A copy of one of Core's logs (issue #4725: root opens no file of Core's), made once for a page load. '' while Core has no such log,
 * and when it cannot be read: $error then says why, for the page to show.
 * ponytail: the whole log, also for its last 25 rows. A log without a line cap needs its size free in the temp folder; a tail of
 * ReadLog would do for a page without a filter, if that ever matters.
 */
function pfb_core_log(string $path, ?string &$error = NULL): string {
	static $copies = [];
	if (!isset($copies[$path])) {
		$file = pfb_request_file('pfb-log-');
		$to = $file === FALSE ? FALSE : @fopen($file, 'wb');
		$code = $to === FALSE ? pfb_text('reports.error.no_temporary_file') : pfb_core_send_body('ReadLog',
			['type' => 'corelogs', 'name' => basename($path), 'tail' => 0], static function (): void {}, to: $to);
		if ($code !== NULL && $file !== FALSE) {
			unlink($file);
		}
		$copies[$path] = $code === NULL ? [$file, NULL]
			: ['', $code === 'not_found' ? NULL : pfb_text('reports.error.log_read', ['reason' => $code])];
	}
	[$file, $error] = $copies[$path];
	return $file;
}

/**
 * Copy the lines of a log whose first field is an ISO date at or after $since to a new private temp file and return
 * its path (the caller unlinks it; a shutdown function does too if the request dies first); NULL if the log cannot be
 * read or the copy fails. Lines are copied in 4 KiB pieces.
 */
function pfb_stats_window_log(string $path, string $since): ?string {
	$source = @fopen($path, 'rb');
	if ($source === FALSE) {
		return NULL;
	}
	fseek($source, pfb_log_window_offset($path, 0, $since));
	$target = pfb_request_file('pfb-stats-');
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
	fclose($source);
	if (!fclose($copy) || !$complete) {
		unlink($target);
		return NULL;
	}
	return $target;
}

/**
 * The first complete ISO date ('Y-m-d H:i:s') in field $date_index of a log, read from the start of the file in 4 KiB
 * pieces (a line that does not start with one is read past, never held); NULL if the log is unreadable or has none.
 */
function pfb_log_first_date(string $path, int $date_index): ?string {
	$handle = $path === '' ? FALSE : @fopen($path, 'rb');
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

/**
 * The panels of a Stats page, by ID: the title, how many values were found ({count} is still in it), whether the table has a column
 * with the type or the GeoIP of a value, and what the Threats page looks a value up as.
 *
 * @return array<string, array{string, string, bool, string}>
 */
function pfb_stats_definitions(string $alert_view, string $range): array {
$n = '{count}';
$window = '&emsp;<small>(' . ($range === 'max' ? pfb_text_html('reports.range.all') : pfb_text_html('reports.range.last', ['count' => $range])) . ')</small>';
if ($alert_view == 'dnsbl_stat') {
$stats = array( 'dnsblchart'	=> array(pfb_text_html('reports.panel.dnsbl_timeline') . $window, '', FALSE, ''),
		'dnsbldomain'	=> array(pfb_text_html('reports.panel.blocked_domain'), pfb_text_html('reports.found.blocked_domains', ['count' => $n]), TRUE, 'domain'),
		'dnsblevald'	=> array(pfb_text_html('reports.panel.blocked_evaluated'), pfb_text_html('reports.found.blocked_domains', ['count' => $n]), TRUE, 'domain'),
		'dnsblgptotal'	=> array(pfb_text_html('reports.panel.group_count'), pfb_text_html('reports.found.dnsbl_groups', ['count' => $n]), FALSE, ''),
		'dnsblgpblock'	=> array(pfb_text_html('reports.panel.blocked_group'), pfb_text_html('reports.found.dnsbl_groups', ['count' => $n]), FALSE, ''),
		'dnsblfeed'	=> array(pfb_text_html('reports.panel.feed'), pfb_text_html('reports.found.feeds', ['count' => $n]), FALSE, ''),
		'dnsblip'	=> array(pfb_text_html('reports.panel.source_ip'), pfb_text_html('reports.found.source_ips', ['count' => $n]), FALSE, ''),
		'dnsblagent'	=> array(pfb_text_html('reports.panel.blocking_type'), pfb_text_html('reports.found.types', ['count' => $n]), FALSE, ''),
		'dnsbltld'	=> array(pfb_text_html('reports.panel.tld'), pfb_text_html('reports.found.tlds', ['count' => $n]), FALSE, ''),
		'dnsblwebtype'	=> array(pfb_text_html('reports.panel.webpage_types'), pfb_text_html('reports.found.blocked_webpage_types', ['count' => $n]), FALSE, ''),
		'dnsblmode'	=> array(pfb_text_html('reports.panel.dnsbl_modes'), pfb_text_html('reports.found.blocked_dnsbl_modes', ['count' => $n]), FALSE, ''),
		'dnsbldatehr'	=> array(pfb_text_html('reports.panel.date_hour'), pfb_text_html('reports.found.date_hr_segments', ['count' => $n]), FALSE, ''),
		'dnsbldatehrmin'=> array(pfb_text_html('reports.panel.date_hour_minute'), pfb_text_html('reports.found.date_hr_min_segments', ['count' => $n]), FALSE, ''),
		'dnsbldate'	=> array(pfb_text_html('reports.panel.date'), pfb_text_html('reports.found.days_of_logs', ['count' => $n]), FALSE, '') );
}
elseif ($alert_view == 'dnsbl_reply_stat') {
$stats = array( 'replychart'	=> array(pfb_text_html('reports.panel.reply_timeline') . $window, '', FALSE, ''),
			'replydomain'	=> array(pfb_text_html('reports.panel.reply_domain'), pfb_text_html('reports.found.reply_domains', ['count' => $n]), FALSE, 'domain'),
			'replytld'	=> array(pfb_text_html('reports.panel.reply_tld'), pfb_text_html('reports.found.reply_tlds', ['count' => $n]), FALSE, ''),
			'replytld2'	=> array(pfb_text_html('reports.panel.reply_tld_2'), pfb_text_html('reports.found.reply_tlds', ['count' => $n]), FALSE, ''),
			'replytld3'	=> array(pfb_text_html('reports.panel.reply_tld_3'), pfb_text_html('reports.found.reply_tlds', ['count' => $n]), FALSE, ''),
			'replysrcip'	=> array(pfb_text_html('reports.panel.reply_src_ip'), pfb_text_html('reports.found.src_ips', ['count' => $n]), FALSE, ''),
			'replydstip'	=> array(pfb_text_html('reports.panel.reply_dst_ip'), pfb_text_html('reports.found.ips', ['count' => $n]), FALSE, 'host'),
			'replysrcipd'	=> array(pfb_text_html('reports.panel.reply_src_ip_domain'), pfb_text_html('reports.found.domain_ips', ['count' => $n]), FALSE, 'domain'),
			'replytype'	=> array(pfb_text_html('reports.panel.reply_type'), pfb_text_html('reports.found.reply_types', ['count' => $n]), FALSE, ''),
			'replyorec'	=> array(pfb_text_html('reports.panel.reply_original_record'), pfb_text_html('reports.found.reply_records', ['count' => $n]), FALSE, ''),
			'replyrec'	=> array(pfb_text_html('reports.panel.reply_record'), pfb_text_html('reports.found.reply_records', ['count' => $n]), FALSE, ''),
			'replyttl'	=> array(pfb_text_html('reports.panel.reply_ttl'), pfb_text_html('reports.found.reply_ttls', ['count' => $n]), FALSE, ''),
			'replygeoip'	=> array(pfb_text_html('reports.panel.reply_geoip'), pfb_text_html('reports.found.reply_geoips', ['count' => $n]), FALSE, ''),
			'replydate'	=> array(pfb_text_html('reports.panel.date'), pfb_text_html('reports.found.days_of_logs', ['count' => $n]), FALSE, ''));
}
else {
	$stats = array(	'ipchart'	=> array(pfb_text_html('reports.panel.ip_timeline') . $window, '', FALSE, ''),
			'ipsrcipin'	=> array(pfb_text_html('reports.panel.src_ip_in'), pfb_text_html('reports.found.src_ips', ['count' => $n]), TRUE, 'host'),
			'ipsrcipout'	=> array(pfb_text_html('reports.panel.src_ip_out'), pfb_text_html('reports.found.src_ips', ['count' => $n]), TRUE, 'host'),
			'ipdstipin'	=> array(pfb_text_html('reports.panel.dst_ip_in'), pfb_text_html('reports.found.dst_ips', ['count' => $n]), TRUE, 'host'),
			'ipdstipout'	=> array(pfb_text_html('reports.panel.dst_ip_out'), pfb_text_html('reports.found.dst_ips', ['count' => $n]), TRUE, 'host'),
			'ipsrcport'	=> array(pfb_text_html('reports.panel.src_port'), pfb_text_html('reports.found.src_ports', ['count' => $n]), FALSE, ''),
			'ipdstport'	=> array(pfb_text_html('reports.panel.dst_port'), pfb_text_html('reports.found.dst_ports', ['count' => $n]), FALSE, ''),
			'ipgeoip'	=> array(pfb_text_html('reports.panel.geoip'), pfb_text_html('reports.found.geoips', ['count' => $n]), FALSE, ''),
			'ipasn'		=> array(pfb_text_html('reports.panel.asn'), pfb_text_html('reports.found.asns', ['count' => $n]), FALSE, ''),
			'ipaliasname'	=> array(pfb_text_html('reports.panel.aliasname'), pfb_text_html('reports.found.aliasnames', ['count' => $n]), FALSE, ''),
			'ipfeed'	=> array(pfb_text_html('reports.panel.feed'), pfb_text_html('reports.found.feeds', ['count' => $n]), FALSE, ''),
			'ipinterface'	=> array(pfb_text_html('reports.panel.interface'), pfb_text_html('reports.found.interfaces', ['count' => $n]), FALSE, ''),
			'ipprotocol'	=> array(pfb_text_html('reports.panel.protocol'), pfb_text_html('reports.found.protocols', ['count' => $n]), FALSE, ''),
			'ipdirection'	=> array(pfb_text_html('reports.panel.direction'), pfb_text_html('reports.found.directions', ['count' => $n]), FALSE, ''),
			'ipdate'	=> array(pfb_text_html('reports.panel.date'), pfb_text_html('reports.found.days_of_logs', ['count' => $n]), FALSE, ''));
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
		if (($keys[$i] ?? '') !== '') {
			$content[] = ['label' => (string) $keys[$i], 'value' => $summary[$keys[$i]] == 0 ? 0.1 : (float) $summary[$keys[$i]], 'color' => $colors[$i]];
		}
	}
	$balance = $topcount - count($content);
	if ($balance > 0) {
		$content[] = ['label' => pfb_text('reports.stats.other'), 'value' => $balance, 'color' => $colors[9]];
	}
	return ['id' => 'pieChart_' . $stat_type, 'content' => $content];
}

// The filter of the Reports page that the button of the Stats row $data posts: an expression that finds the events the row counts and no
// other (#6842), for a source or destination followed by ',' and that of its country or address. NULL when no filter can find them.
function pfb_stats_filter(string $stat_type, string $data): ?string {
	// The value as it is, whatever characters it has. A byte that is no printable ASCII is written as \xHH, as the page takes some of them out.
	$literal = static fn(string $value): string => preg_replace_callback('/[\x00-\x1f\x7f-\xff]/',
		static fn(array $byte): string => sprintf('\x%02x', ord($byte[0])), preg_replace('~[\\\\^$.|?*+()\[\]{}/]~', '\\\\$0', $value));
	$exact = static fn(string $value): string => $value === 'Unknown' ? '^Unknown$|^$' : "^{$literal($value)}$";	// the name of an empty value

	switch ($stat_type) {
		case 'ipdirection':
			return NULL;
		case 'ipdate':
		case 'dnsbldate':
		case 'dnsbldatehr':
		case 'dnsbldatehrmin':
		case 'replydate':
			return '^' . $literal($data);	// a day, hour or minute: the time goes on after it
		case 'ipsrcipin':
		case 'ipsrcipout':
		case 'ipdstipin':
		case 'ipdstipout':
			$parts = explode(',', $data);
			return $exact($parts[0]) . ',' . (($parts[1] ?? '') === '' ? '' : $exact($parts[1]));
		case 'replysrcipd':
			$split = (int) strrpos($data, ',');
			return $exact(substr($data, 0, $split)) . ',' . $exact(substr($data, $split + 1));
		// The domain of a DNSBL event is compared as 'name [Unicode form] CNAME target [Unicode form]', the forms and the target if there are any.
		// A filter has no groups, as '(' stands for itself, and the page trims it: hence \x20 for a blank at its end.
		case 'dnsbldomain':
			$name = $literal(substr($data, 0, (int) strrpos($data, ',')));
			return "^{$name}$|^{$name}\\x20";
		case 'dnsbltld':
			$name = $literal($data);
			return "^\\S*\\.{$name}$|^\\S*\\.{$name}\\x20";
		case 'dnsblevald':	// the name or the target that was found, or one above it
			$name = $literal(explode(',', $data, 2)[1] ?? '');
			return "^{$name}$|^{$name} | {$name}$| {$name} |\\.{$name}$|\\.{$name}\\x20";
		// The type of a DNSBL event is compared as 'type of page | agent | record type'.
		case 'dnsblwebtype':
			return "^{$literal($data)}$|^{$literal($data)}\\x20";
		case 'dnsblagent':
			return $data === 'Unknown' ? NULL : "\\| {$literal($data)}$|\\| {$literal($data)} \\|";	// the report shows no agent then
		case 'replytld':
			return "\\.{$literal($data)}$";
		case 'replytld2':
		case 'replytld3':
			return "^{$literal($data)}$|\\.{$literal($data)}$";	// these count the name itself too
	}
	return $exact($data);
}

// $distinct: how many distinct values a table cut to fewer rows held (pfb_dns_stats() 'distinct'); NULL when whole.
// $disabled: the DNSBL groups that are disabled, as keys; the panels of the groups say so beside the name.
function pfb_stats_panel(string $stat_type, array $stype, array $summary, $pfbmaxtable, array $local_hosts, ?int $distinct = NULL, array $disabled = []): array {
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
						<th style="width: 10%; text-align: center;"><?=pfb_text_html('reports.column.count')?></th>

						<?php if ($stype[2]): ?>
						<th style="width: 2%; text-align: center;">
							<?php
							$column_title = pfb_text_html('reports.column.geoip');
							if ($stat_type == 'dnsbldomain' || $stat_type == 'dnsblevald') {
								$column_title = pfb_text_html('reports.column.type');
							} elseif ($stat_type == 'replysrcipd') {
								$column_title = pfb_text_html('reports.column.src_ip');
							}
							?>
							<?=$column_title?></th>
						<?php endif; ?>

						<th><small><?=str_replace('{count}', (string) $topcount, $stype[1])?></th>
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

							if ($stat_type == 'ipasn' && $data == 'null') {
								continue;	// never listed, so it takes no row of the limit
							}

							if ($pfbmaxtable != 'max') {
								if ($table_entries >= $pfbmaxtable) {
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

							if ($stat_type == 'dnsbldomain') {
								$split = strrpos($data, ',');
								$subdata = [substr($data, 0, $split), substr($data, $split + 1)];
							}
							elseif ($stat_type == 'dnsblevald') {
								$subdata = explode(',', $data, 2);
							}

							$filter_value = pfb_stats_filter($stat_type, (string) $data);
							if ($filter_value !== NULL) {
								// issue #1069: filter_value/data are log-derived -- HTML-encode
								// both attribute values.
								$btnsubmit = '<button type="submit" class="fa-solid fa-filter button-icon"'
										. " name=\"filterlogentries_submit_{$stat_type}\""
										. " id=\"filterlogentries_submit_{$stat_type}\""
										. " value=\"" . pfb_hsc($filter_value) . "\" title=\""
										. pfb_text_html('reports.stats.filter', [], ['value' => pfb_hsc($data)]) . "\"></button>";
							}

							// Collect GeoIP or DNSBL Type classification
							if ($stype[2]) {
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
										. ' title="' . pfb_text_html('reports.icon.lookup_value') . '" target="_blank" rel="noopener noreferrer"'
										. ' href="/pfblockerng/pfblockerng_threats.php?' . $stype[3] . '=' . rawurlencode($data) . '"></a>';
							}

							if ($stat_type == 'dnsbldatehr' || $stat_type == 'dnsbldatehrmin') {
								// ISO bucket key is 2 space-tokens (date, hour[:min]), not the
								// old 3-token "Mon D HH" shape -- label as "date (hour[:min])".
								// issue #1057: a truncated/corrupt key has no 2nd token.
								$d = explode (' ', $data);
								$data = isset($d[1]) ? "{$d[0]}&emsp;({$d[1]})" : $d[0];
								$data_disp = $data;	// program-generated date/hour token, trusted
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

							if ($stat_type == 'ipdstport') {
								// issue #1069: href segment rawurlencode'd; title HTML-encoded.
								$query_port = '&nbsp;<a class="fa-solid fa-search icon-pointer" target="_blank" rel="noopener noreferrer"'
										. ' href="/pfblockerng/pfblockerng_threats.php?port=' . rawurlencode($data)
										. '" title="' . pfb_text_html('reports.icon.lookup_port', [], ['port' => pfb_hsc($data)]) . '"></a>';
							}

							elseif ($stat_type == 'ipdirection') {
								if ($data == 'in') {
									$data = pfb_text_html('reports.stats.inbound');
								} else {
									$data = pfb_text_html('reports.stats.outbound');
								}
								$data_disp = $data;	// literal, trusted
							}

							if (($stat_type == 'dnsblgptotal' || $stat_type == 'dnsblgpblock') && isset($disabled[$data])) {
								$hostname = '&emsp;(' . pfb_text_html('common.disabled') . ')';
							}

							if (pfb_is_empty($data) || $data === '0') {
								$data = 'Unknown';
								$data_disp = $data;	// literal, trusted
							}

							$td_type = '';
							if ($stype[2]) {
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
					title="<?=pfb_text_html('reports.stats.limit.title')?>">
					<small><?=pfb_text_html('reports.stats.limit', ['count' => (string) $pfbmaxtable])?></small>
				</span>
			</div>
			<?php elseif ($kept < $topcount): ?>
			<div>
				&emsp;
				<span class="text-warning" style="font-size:12px; background-color: #424242;"
					title="<?=pfb_text_html('reports.stats.kept.title')?>">
					<small><?=pfb_text_html('reports.stats.kept', ['kept' => (string) $kept, 'count' => (string) $topcount])?></small>
				</span>
			</div>
			<?php endif; ?>
<?php
	return ['id' => $stat_type, 'html' => (string) ob_get_clean(), 'pie' => $pie];
}

function pfb_stats_panels(array $definitions, array $summaries, array $hidden, $pfbmaxtable, array $local_hosts, array $distinct = [], array $disabled = []): array {
	global $pfb;
	$panels = [];
	foreach ($definitions as $id => $definition) {
		if (isset($hidden[$id]) || ($id === 'ipasn' && ($pfb['asn_reporting'] ?? 'disabled') === 'disabled')) {
			continue;
		}
		if (in_array($id, ['dnsblchart', 'replychart', 'ipchart'], TRUE)) {
			$panels[] = ['id' => $id, 'html' => '<div id="chart" class="d3-chart" style="overflow: hidden;"></div>', 'pie' => NULL];
		} else {
			$panels[] = pfb_stats_panel($id, $definition, $summaries[$id] ?? [], $pfbmaxtable, $local_hosts, $distinct[$id] ?? NULL, $disabled);
		}
	}
	return $panels;
}
