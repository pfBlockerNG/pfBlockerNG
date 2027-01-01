<?php
/*
 * pfblockerng_apply.inc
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

/** @return array{reuse:string,reuse_dnsbl:string,updatednsbl:bool,save:bool,clear_masterfiles:bool} */
function pfb_sync_run_plan(array $request, bool $no_updates, bool $cron_tick, string $configured_reuse): array {
	$plan = [
		'reuse'             => $configured_reuse,
		'reuse_dnsbl'       => '',
		'updatednsbl'       => FALSE,
		'save'              => $no_updates,
		'clear_masterfiles' => FALSE,
	];
	if ($no_updates) {
		return $plan;
	}

	$scope = $request['scope'] ?? '';
	$force = !empty($request['force']);
	if ($scope === 'both' && $force) {
		$plan['reuse']             = 'on';
		$plan['reuse_dnsbl']       = 'on';
		$plan['updatednsbl']       = TRUE;
		$plan['clear_masterfiles'] = TRUE;
	} elseif ($scope === 'ip' && $force) {
		$plan['reuse']             = 'on';
		$plan['clear_masterfiles'] = TRUE;
	} elseif ($scope === 'dnsbl' && $force) {
		$plan['reuse']       = '';
		$plan['reuse_dnsbl'] = 'on';
		$plan['updatednsbl'] = TRUE;
	} elseif ($cron_tick && $configured_reuse === 'on') {
		$plan['reuse_dnsbl']       = 'on';
		$plan['clear_masterfiles'] = TRUE;
	}

	return $plan;
}

/**
 * TOP1M's live CSV is usable only while its raw detector baseline is present too.
 */
function pfb_top1m_refresh_needed(string $dbdir): bool {
	return !file_exists("{$dbdir}/top-1m.csv") || !file_exists("{$dbdir}/top-1m.csv.zip.orig");
}

function pfb_download_ledger_failure(string $facility, string $alias, string $header, string $ledger_dir): void {
	$message = "[ {$alias} - {$header} ] Download FAIL";
	if ($facility === 'dnsbl') {
		pfb_dnsbl_download_ledger_update(FALSE, $alias, $message, $ledger_dir);
	} elseif ($facility === 'ip') {
		pfb_ip_download_ledger_update(FALSE, $alias, $message, $ledger_dir);
	}
}

function pfb_download_ledger_close_if_clean(string $facility, string $alias, bool $failed, string $ledger_dir): void {
	if ($failed) {
		return;
	}
	if ($facility === 'dnsbl') {
		pfb_dnsbl_download_ledger_update(TRUE, $alias, '', $ledger_dir);
	} elseif ($facility === 'ip') {
		pfb_ip_download_ledger_update(TRUE, $alias, '', $ledger_dir);
	}
}

/** @return array{range:string,ipv4:string,range6:string,ipv6:string} */
function pfb_ip_regex_config(): array {
	$quad = '(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)';
	// '/number' is no prefix length after the host of a URL, which follows '/' or '@' (then group 1 is set), nor when a URL
	// goes on after it: '8.8.8.1/1?x', or any '&' but the entity of a blank, quote or angle bracket (issue #5401).
	$host = '(?:(?<=([\/@])))?+';
	$html = '(?i:nbsp|quot|apos|lt|gt|#0*(?:34|39|60|62|160)|#x0*(?:22|27|3c|3e|a0))(?:;|(?=[<\s]|$))';
	$mask = static fn(string $bits): string => '(?(1)|(?:\/(?:' . $bits . ')(?![\w.\/%?~+@=$*!-]|&(?!' . $html . ')))?)';
	$v6   = '(?:(?:(?:[[:xdigit:]]{1,4}:){7}(?:[[:xdigit:]]{1,4}|:))|(?:(?:[[:xdigit:]]{1,4}:){6}(?::[[:xdigit:]]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})|:))|(?:(?:[[:xdigit:]]{1,4}:){5}(?:(?:(?::[[:xdigit:]]{1,4}){1,2})|:(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})|:))|(?:(?:[[:xdigit:]]{1,4}:){4}(?:(?:(?::[[:xdigit:]]{1,4}){1,3})|(?:(?::[[:xdigit:]]{1,4})?:(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|(?:(?:[[:xdigit:]]{1,4}:){3}(?:(?:(?::[[:xdigit:]]{1,4}){1,4})|(?:(?::[[:xdigit:]]{1,4}){0,2}:(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|(?:(?:[[:xdigit:]]{1,4}:){2}(?:(?:(?::[[:xdigit:]]{1,4}){1,5})|(?:(?::[[:xdigit:]]{1,4}){0,3}:(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|(?:(?:[[:xdigit:]]{1,4}:){1}(?:(?:(?::[[:xdigit:]]{1,4}){1,6})|(?:(?::[[:xdigit:]]{1,4}){0,4}:(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|(?::(?:(?:(?::[[:xdigit:]]{1,4}){1,7})|(?:(?::[[:xdigit:]]{1,4}){0,5}:(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:)))';
	return [
		// Blanks may stand round the hyphen, as in ipfilter.dat (issue #5506); a tab separates columns. A network is no end.
		'range' => '/(?<![\w.])(' . $quad . ') *- *(' . $quad . ')(?![\w.]|\/\d)/',
		'ipv4'  => '/(?<![\w.])' . $host . $quad . $mask('\d|[12]\d|3[0-2]') . '(?![\w.])/',
		// An IPv6 range in a column or an HTML tag of its own (issue #5579): the start of the row or a separator stands on each
		// side. A colon is none, so a range after a name ('Org:') is read as before. As for 'range', a tab separates columns.
		'range6' => '/(?<![^\s,;|>"\'(])(' . $v6 . ') *- *(' . $v6 . ')(?![^\s,;|<"\')])/',
		'ipv6'  => '/(?<![\w:.])' . $host . $v6 . '(?:%[^\s,;|"\'<>\[\]]+)?' . $mask('1(?:2[0-8]|[01]\d)|[1-9]?\d') . '(?![\w:.])/',
	];
}

// A URL in a row of a list, for an 'i' pattern (issue #5504). '&' is an ordinary URL byte; the group repeats only at the ';' of
// an escaped ampersand. A scheme right after a digit, '+', '.' or '-' is none.
const PFB_IP_URL = '(?<![a-z0-9+.\-])(?:https?+:|[a-z][a-z0-9+.\-]*+:\/\/)(?:[^\s,;|"\'<>]++|(?<=&amp|&#38|&#038|&#x26);)*+';

function pfb_ip_regex_matches(string $family, string $line, array $config, ?string $row = NULL): array {
	if ($family === 'v4') {
		if (substr_count($line, '.') < 3) {
			return [];
		}
		$pattern = $config['ipv4'];
	} elseif ($family === 'v6') {
		if (strpos($line, ':') === FALSE) {
			return [];
		}
		$pattern = $config['ipv6'];
	} else {
		return [];
	}
	$found = preg_match_all($pattern, $line, $matches) ? $matches[0] : [];
	// A '/N' is a prefix length only when that same match also stands outside every URL of the row. A failed
	// replace keeps no prefix length (issue #5504).
	$row ??= $line;
	if (str_contains(implode("\n", $found), '/')) {
		$bare = (string) preg_replace('/' . PFB_IP_URL . '/i', ' ', $row);
		if ($bare === $row) {
			return $found;
		}
		$outside = array_flip(preg_match_all($pattern, $bare, $matches) ? $matches[0] : []);
		// A column separator may be part of the URL. An IPv4 network wider than /8, or an IPv6 one wider than /16,
		// counts only outside the URL and the rest of that column, up to a blank or angle bracket (issue #5998, #6258).
		$wide = $family === 'v6' ? 16 : 8;
		$tail = (string) preg_replace('/' . PFB_IP_URL . '[^\s<>]*+/i', ' ', $row);
		$apart = array_flip(preg_match_all($pattern, $tail, $matches) ? $matches[0] : []);
		foreach ($found as $i => $match) {
			[$address, $bits] = explode('/', $match, 2) + [1 => NULL];
			if ($bits !== NULL && !array_key_exists($match, (int) $bits < $wide ? $apart : $outside)) {
				$found[$i] = $address;
			}
		}
	}
	return $found;
}

// #3121: $ip_data is appended in place, never returned -- a by-value copy handed back
// through the result made every append copy the whole buffer (O(n²) over the feed).
/** @return array{line_number:int,raw_line:string,line:string,ip_suppressed:bool,parse_fail:int,messages:list<string>,detailed_parse_fail:bool} */
function pfb_ip_parse_line_replay(string $raw_line, array $config, int $line_number,
    string &$ip_data, bool $ip_suppressed, int $parse_fail): array {
	$parsed = pfb_ip_parse_line($raw_line, $config);
	foreach ($parsed['entries'] as $entry) {
		// An IPv4-mapped entry on a v6 list never matches a packet: drop it and count it.
		if ($config['vtype'] == '_v6' && pfb_ipv4_from_mapped(explode('/', $entry, 2)[0]) !== NULL) {
			$parsed['parse_fail_delta']++;
			$parsed['detailed_parse_fail'] = TRUE;
			continue;
		}
		$ip_data .= $entry . "\n";
	}
	return [
		'line_number'       => $line_number + 1,
		'raw_line'          => $raw_line,
		'line'              => $parsed['line'],
		'ip_suppressed'     => $ip_suppressed || $parsed['suppressed'],
		'parse_fail'        => $parse_fail + $parsed['parse_fail_delta'],
		'messages'          => $parsed['messages'],
		'detailed_parse_fail' => $parsed['detailed_parse_fail'],
	];
}

/**
 * The IPv4 and IPv6 Suppression CIDR Limit in effect for one row of $list (issue #3413): the list's own numeric IPv4
 * limit, else the IP tab's global one; IPv6 is global only. A GeoIP or ASN row holds whole networks on purpose: it ignores
 * the global limits but keeps an explicit own IPv4 limit. Anything that is not numeric is 'Disabled'.
 *
 * @return array{0:string,1:string}
 */
function pfb_list_cidr_floors(array $list, string $format, string $global_v4, string $global_v6): array {
	$numeric = static fn(mixed $limit): string => is_numeric($limit) ? "{$limit}" : 'Disabled';
	$own_v4 = $numeric($list['suppression_cidr'] ?? NULL);
	if ($format === 'geoip' || $format === 'asn') {
		return [$own_v4, 'Disabled'];
	}
	return [$own_v4 !== 'Disabled' ? $own_v4 : $numeric($global_v4), $numeric($global_v6)];
}

function pfb_ip_recompute_order_scope(mixed $save, bool $enabled, bool $dup_on, bool $drep_on,
    bool $prep_on): bool {
	return !$save && $enabled && pfb_cross_list_scope($dup_on, $drep_on || $prep_on);
}

function pfb_ip_recompute_order_families(bool $dup_on): array {
	return $dup_on ? ['v4', 'v6'] : ['v4'];
}

function pfb_ip_recompute_mark_ran(string $family, callable $runner, bool &$ran_v4, bool &$ran_v6): void {
	$runner();
	if ($family === 'v4') {
		$ran_v4 = TRUE;
	} elseif ($family === 'v6') {
		$ran_v6 = TRUE;
	}
}

function pfb_dnsbl_alias_count_verbatim(string $path, int $current): int {
	return $current + (pfb_count_lines($path) ?? 0);
}

function pfb_dnsbl_alias_count_norm_skip(string $path, int $current): int {
	return $current + (pfb_count_lines($path) ?? 0);
}

function pfb_dnsbl_alias_count_script_failure(string $path, int $current): int {
	return $current + (pfb_count_lines($path) ?? 0);
}

function pfb_dnsbl_alias_count_rebuild(string $path, int $current): int {
	return $current + (pfb_count_lines($path) ?? 0);
}

/** @return array{header:string,custom:mixed,format:string,state:string,url:string} */
function pfb_dnsbl_custom_row(string $aliasname, mixed $custom): array {
	return [
		'header' => "{$aliasname}_custom",
		'custom' => $custom,
		'format' => 'regex',
		'state'  => 'Enabled',
		'url'    => 'custom',
	];
}

// issue #5317: a Deny group's Custom List with Enable Domain/AS holds the addresses its domains and AS numbers resolve
// to, not addresses the user typed, so Suppression's private/reserved filter and its list (issue #5431) apply to them
// as to a feed's. $deny is the loop's deny-table flag ($pfbarr['adv']): a Deny list with Advanced Invert is an
// exception set and keeps them.
function pfb_ip_custom_list_resolved(array $list, bool $custom, bool $deny): bool {
	return $deny && $custom && ($list['whois_convert'] ?? '') == 'on';
}

/**
 * Keep the rows of an IPv4 Deny Custom List as they are before Max for the Suppression step, which leaves typed rows in
 * the list (issue #5746). $rows is '' for a list of resolved addresses: nothing in it is typed, and without the file the
 * snapshot, which holds them, would count as typed.
 */
function pfb_ip_custom_list_keep_typed(string $header, string $rows, string $snapdir): void {
	$file = "{$snapdir}/{$header}.typed";
	if (@file_put_contents($file, $rows, LOCK_EX) !== strlen($rows)) {
		unlink_if_exists($file);
	}
}

/**
 * Take the Suppression list's addresses out of one member file of a Deny alias: a feed's, or a Custom List's.
 *
 * @param bool $suppression_body_active pfb_ip_suppress_body_for_vtype() for the alias.
 * @param bool $pfbrunonce              TRUE until the family's statistics header has been printed.
 * @param bool $typed                   An IPv4 Custom List of typed addresses: they stay in it, suppressed or not.
 */
function pfb_ip_suppress_member(string $header, string $vtype, string $pfbfolder, bool $suppression_body_active,
    bool &$pfbrunonce, bool $typed = FALSE): void {
	global $pfb;

	$elog = ">> {$pfb['log']} 2>&1";
	$header_esc = escapeshellarg($header);
	// Script to run suppression process (print header only)
	if ($pfbrunonce && $pfb['supp'] === PfbToggle::On && $vtype == '_v4' && $pfb['supp_update']
	    && pfb_ip_suppress_list_present($pfb['supptxt'])) {
		exec("{$pfb['script']} suppress suppressheader {$elog}");
		$pfbrunonce = FALSE;
	}
	// Script to run suppression process (body) — feed-changed aliases, OR any
	// alias recompute rewrote this pass (issue #1084 review: recompute rewrites
	// every family alias on any trigger, not just feed-changed ones).
	if ($suppression_body_active && $vtype == '_v4'
	    && pfb_ip_suppress_list_present($pfb['supptxt'])) {
		$typed_arg = $typed ? 'typed' : '';
		$supp_out = array();
		$supp_rc = 0;
		if ($pfb['dup'] === PfbToggle::On) {
			exec("{$pfb['script']} suppress {$header_esc} {$pfbfolder} on {$typed_arg} {$elog}", $supp_out, $supp_rc);
		} else {
			exec("{$pfb['script']} suppress {$header_esc} {$pfbfolder} off {$typed_arg} {$elog}", $supp_out, $supp_rc);
		}
		if ($supp_rc !== 0) {
			pfb_logger(" Suppression {$header}: suppression failed; keeping previous list", 2);
			if (!empty($pfb['supp_state_write'])) {
				$pfb['supp_apply_failed'] = TRUE;
			}
		}
	}

	// ADR-53: v6 sibling of the v4 suppression block above -- a direct
	// PHP call (pfb_suppress_file_v6()), no shell round-trip (ADR-53 §2.1 v6
	// wiring). No masterfile/dedup resync here: that bookkeeping is v4-only
	// (§1.2). $pfbrunonce is reset TRUE at the top of EVERY vtype pass (see
	// the "$pfbrunonce = TRUE;" above the caller's alias loop), so it is still
	// available -- untouched by the v4 branch above during a '_v6' pass --
	// to gate this print-once header the same way v4 gates its own.
	if ($pfbrunonce && $pfb['supp'] === PfbToggle::On && $vtype == '_v6' && $pfb['supp_update']) {
		$supp_v6_header = "\n===[ Suppression Stats (v6) ]===============================\n\n"
			. sprintf("%-20s %-10s %-10s\n", 'List', 'Pre', 'Suppress')
			. "-------------------------------------------------------------\n";
		@file_put_contents("{$pfb['log']}", $supp_v6_header, FILE_APPEND);
		$pfbrunonce = FALSE;
	}
	if ($suppression_body_active && $vtype == '_v6'
	    && pfb_ip_suppress_list_present($pfb['supptxt_v6'])) {
		$member_file = "{$pfbfolder}/{$header}.txt";
		$pre_count   = $post_count = 0;
		if (pfb_suppress_file_v6($member_file, "{$pfb['supptxt_v6']}", $pre_count, $post_count)) {
			@file_put_contents("{$pfb['log']}", sprintf("%-20s %-10s %-10s\n", $header, $pre_count, $post_count), FILE_APPEND);
		} else {
			pfb_logger(" Suppression {$header}: v6 suppression failed; keeping previous list", 2);
			// The record stays: the next Update carves this list again. An Alerts click does not hold that record.
			if (!empty($pfb['supp_state_write'])) {
				$pfb['supp_apply_failed'] = TRUE;
			}
		}
	}
}

/** @return array{count:int,loggable:bool} */
function pfb_dnsbl_ipv4_count_decision(string $path): array {
	$count = pfb_count_lines($path) ?? 0;
	return ['count' => $count, 'loggable' => $count > 0];
}

/** @return array{count:int,loggable:bool} */
function pfb_dnsbl_ipv6_count_decision(string $path): array {
	$count = pfb_count_lines($path) ?? 0;
	return ['count' => $count, 'loggable' => $count > 0];
}

function pfb_apply_trailing_newline_ok(string $path): bool {
	if (pfb_ensure_trailing_newline($path)) {
		return TRUE;
	}
	$handle = @fopen($path, 'rb');
	if ($handle === FALSE || @fseek($handle, -1, SEEK_END) !== 0) {
		if (is_resource($handle)) {
			fclose($handle);
		}
		return FALSE;
	}
	$last = @fread($handle, 1);
	fclose($handle);
	return $last === "\n";
}

function pfb_apply_geoip_orig_pipeline(string $source, string $orig, string $mirror,
    ?callable $consumer = NULL): bool {
	$renamed = @rename($source, $orig);
	$normalized = pfb_apply_trailing_newline_ok($orig);
	$mirrored = @copy($orig, $mirror);
	if ($consumer !== NULL) {
		$consumer($orig, $mirror);
	}
	return $renamed && $normalized && $mirrored;
}

function pfb_apply_gunzip_orig_pipeline(string $source, string $orig, ?callable $consumer = NULL): bool {
	// issue #5384: the full download is not kept, so the published list stays.
	if (!file_exists($source)) {
		return FALSE;
	}
	// issue #2115: stage beside the active file — a redirect onto $orig truncates
	// the last-good publication before gunzip's exit status can be read.
	$staged = "{$orig}.tmp";
	$output = array();
	// issue #2658: same expansion ceiling every pfb_download() extraction runs under.
	exec(pfb_extract_cmd('/usr/bin/gunzip -c ' . escapeshellarg($source) . ' > ' . escapeshellarg($staged)), $output, $retval);
	if ($retval !== 0 || !pfb_apply_trailing_newline_ok($staged) || !@rename($staged, $orig)) {
		@unlink($staged);
		return FALSE;
	}
	if ($consumer !== NULL) {
		$consumer($orig);
	}
	return TRUE;
}

/**
 * Attempt the TOP1M provider fetch when either live source file is absent.
 * The optional fetcher is a no-network test seam; production uses the CLI command.
 */
function pfb_top1m_fetch_if_needed(string $dbdir, ?callable $fetch = NULL): bool {
	if (!pfb_top1m_refresh_needed($dbdir)) {
		return FALSE;
	}
	if ($fetch !== NULL) {
		$fetch();
	} else {
		pfb_reentry_exec('al', ['scheduled']);
	}
	return TRUE;
}

/** Rebuild only from an active TOP1M source whose detector baseline is current. */
function pfb_top1m_reprocess_needed(string $dbdir): bool {
	if (pfb_top1m_refresh_needed($dbdir)) {
		return FALSE;
	}

	$whitelist = "{$dbdir}/pfbalexawhitelist.txt";
	if ((!file_exists($whitelist) && !is_link($whitelist)) || file_exists("{$dbdir}/top-1m.update")) {
		return TRUE;
	}
	if (is_link($whitelist) || !is_file($whitelist)) {
		return FALSE;
	}

	$handle = @fopen($whitelist, 'r');
	if ($handle === FALSE) {
		return FALSE;
	}
	$first_byte = @fread($handle, 1);
	@fclose($handle);

	return $first_byte === '.';
}

function pfb_top1m_apply_reprocess_if_ready(string $dbdir, callable $reprocess): bool {
	if (!pfb_top1m_reprocess_needed($dbdir)) {
		return FALSE;
	}
	$reprocess();
	return TRUE;
}

/** Record the manifest publication outcome without logging a false completion. */
function pfb_dnsbl_publish_result(bool $published, ?callable $logger = NULL): bool {
	global $pfb;
	$logger = $logger ?? 'pfb_logger';
	if (!$published) {
		$pfb['dnsbl_publish_failed'] = TRUE;
		$logger('... FAILED (publication error)', 2);
		return FALSE;
	}
	$logger('... completed', 1);
	return TRUE;
}

// Group => lines of the lists this publication put in use. A group of $feeds with no published file is 0.
function pfb_dnsbl_published_counts(array $manifest, array $feeds): array {
	global $pfb;

	$counts = array_fill_keys(array_column($feeds, 'group'), 0);
	$root = dirname($pfb['unbound_py_sources']);
	foreach ($manifest['feeds'] as $row) {
		$counts[$row['group']] += pfb_count_lines("{$root}/{$row['raw']}") ?? 0;
	}
	return $counts;
}

/**
 * The IP aliases an Update built a list or an alias file for and has not loaded into their tables yet. The names of an
 * Update that ended partway stay here, and the next Update takes those aliases for changed.
 *
 * @return list<string>
 */
function pfb_ip_unapplied(): array {
	global $pfb;
	return @file("{$pfb['dbdir']}/pfb_ip_unapplied", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
}

/** Name an alias in pfb_ip_unapplied(), before its list or its alias file is replaced. */
function pfb_ip_unapplied_mark(string $alias): void {
	$names = pfb_ip_unapplied();
	if (!in_array($alias, $names, TRUE)) {
		pfb_unapplied_write('pfb_ip_unapplied', implode("\n", [...$names, $alias]) . "\n");
	}
}

/**
 * Replace a record of what this Update has not applied yet, whole. One that cannot be written (a full disk) keeps what it held
 * and is logged once in the Update.
 */
function pfb_unapplied_write(string $name, string $data): void {
	global $pfb;
	$path = "{$pfb['dbdir']}/{$name}";
	if (@file_put_contents("{$path}.new", $data, LOCK_EX) === strlen($data) && @rename("{$path}.new", $path)) {
		return;
	}
	@unlink("{$path}.new");
	if (empty($pfb['unapplied_write_failed'])) {
		$pfb['unapplied_write_failed'] = TRUE;
		pfb_logger("\nCould not record what this Update has not applied yet [ {$path} ]: if it ends partway, the next one may miss a changed list\n", 2);
	}
}

/** {dbdir}/pfb_supp_applied — the Suppression setting and entries the last finished Update applied. */
function pfb_supp_applied_path(): string {
	global $pfb;
	return "{$pfb['dbdir']}/pfb_supp_applied";
}

/** @return list<string> Unique decoded lines, sorted. Blank lines are not entries. */
function pfb_supp_state_lines(string $text): array {
	$lines = array();
	foreach (explode("\n", $text) as $line) {
		if ($line !== '') {
			$lines[$line] = TRUE;
		}
	}
	$lines = array_keys($lines);
	sort($lines, SORT_STRING);
	return $lines;
}

/**
 * The live Suppression state: the setting, then the decoded IPv4 and IPv6 entries.
 *
 * @return array{setting:string,v4:list<string>,v6:list<string>}
 */
function pfb_supp_state_current(): array {
	global $pfb;
	return array(
		'setting' => $pfb['supp'] === PfbToggle::On ? 'on' : 'off',
		'v4'      => pfb_supp_state_lines((string) pfb_text_area_decode($pfb['ipconfig']['v4suppression'] ?? '', FALSE, TRUE)),
		'v6'      => pfb_supp_state_lines((string) pfb_text_area_decode($pfb['ipconfig']['v6suppression'] ?? '', FALSE, TRUE)),
	);
}

/** @param array{setting:string,v4:list<string>,v6:list<string>} $state */
function pfb_supp_state_format(array $state): string {
	$body = '';
	foreach ($state['v4'] as $entry) {
		$body .= "v4 {$entry}\n";
	}
	foreach ($state['v6'] as $entry) {
		$body .= "v6 {$entry}\n";
	}
	return "setting={$state['setting']}\n{$body}";
}

/**
 * @return array{setting:string,v4:list<string>,v6:list<string>}|null Null when the file is not that record.
 * Each entry line carries its family, so a line whose text is "--" is one entry.
 */
function pfb_supp_state_parse(string $data): ?array {
	if (!str_ends_with($data, "\n")) {
		return NULL;
	}
	$lines = explode("\n", substr($data, 0, -1));
	if ($lines[0] !== 'setting=on' && $lines[0] !== 'setting=off') {
		return NULL;
	}
	$v4 = array();
	$v6 = array();
	$n = count($lines);
	for ($i = 1; $i < $n; $i++) {
		$line = $lines[$i];
		if (str_starts_with($line, 'v4 ')) {
			$entry = substr($line, 3);
			$family = 'v4';
		} elseif (str_starts_with($line, 'v6 ')) {
			$entry = substr($line, 3);
			$family = 'v6';
		} else {
			return NULL;
		}
		if ($entry === '') {
			return NULL;
		}
		if ($family === 'v4') {
			$v4[] = $entry;
		} else {
			$v6[] = $entry;
		}
	}
	return array(
		'setting' => substr($lines[0], 8),
		'v4'      => pfb_supp_state_lines(implode("\n", $v4)),
		'v6'      => pfb_supp_state_lines(implode("\n", $v6)),
	);
}

/** @return array{setting:string,v4:list<string>,v6:list<string>}|null */
function pfb_supp_applied_read(): ?array {
	$data = @file_get_contents(pfb_supp_applied_path());
	if ($data === FALSE) {
		return NULL;
	}
	return pfb_supp_state_parse($data);
}

/**
 * @param array{setting:string,v4:list<string>,v6:list<string>}|null $a
 * @param array{setting:string,v4:list<string>,v6:list<string>}|null $b
 * @return array{setting:string,v4:list<string>,v6:list<string>}|null
 */
function pfb_supp_state_union(?array $a, ?array $b): ?array {
	if ($a === NULL) {
		return $b;
	}
	if ($b === NULL) {
		return $a;
	}
	return array(
		'setting' => ($a['setting'] === 'on' || $b['setting'] === 'on') ? 'on' : 'off',
		'v4'      => pfb_supp_state_lines(implode("\n", array_merge($a['v4'], $b['v4']))),
		'v6'      => pfb_supp_state_lines(implode("\n", array_merge($a['v6'], $b['v6']))),
	);
}

/**
 * How this pass applies a Suppression change. No record and no maybe-set suppresses the current Deny lists once
 * when the setting is on, and only records the state when it is off. Entries removed from the applied record or
 * from the maybe-set, or the setting switched off, build those lists again. The setting switched on, or entries
 * only added since the applied record, suppresses the lists as they are. A removal and an addition in one pass
 * do both. Nothing changed is not written.
 *
 * @param array{setting:string,v4:list<string>,v6:list<string>}|null $applied
 * @param array{setting:string,v4:list<string>,v6:list<string>}|null $maybe Entries carved before the record advanced.
 * @param array{setting:string,v4:list<string>,v6:list<string>} $now
 * @return array{add_v4:bool,add_v6:bool,restore_v4:bool,restore_v6:bool,write:bool}
 */
function pfb_supp_apply_plan(?array $applied, ?array $maybe, array $now): array {
	$plan = array('add_v4' => FALSE, 'add_v6' => FALSE, 'restore_v4' => FALSE, 'restore_v6' => FALSE, 'write' => FALSE);
	if ($applied === NULL && $maybe === NULL) {
		$plan['write'] = TRUE;
		if ($now['setting'] === 'on') {
			$plan['add_v4'] = TRUE;
			$plan['add_v6'] = TRUE;
		}
		return $plan;
	}
	$held = pfb_supp_state_union($applied, $maybe);
	$maybe_v4 = is_array($maybe) ? $maybe['v4'] : array();
	$maybe_v6 = is_array($maybe) ? $maybe['v6'] : array();
	$held_keeps = !pfb_supp_removed($held['v4'], $now['v4'], $maybe_v4) && !pfb_supp_removed($held['v6'], $now['v6'], $maybe_v6);
	if ($applied !== NULL && $applied === $now && $held_keeps) {
		return $plan;
	}
	$plan['write'] = TRUE;
	if ($now['setting'] === 'off') {
		if ($held['setting'] === 'on') {
			$plan['restore_v4'] = TRUE;
			$plan['restore_v6'] = TRUE;
		}
		return $plan;
	}
	if ($held['setting'] !== 'on') {
		$plan['add_v4'] = TRUE;
		$plan['add_v6'] = TRUE;
		return $plan;
	}
	if (pfb_supp_removed($held['v4'], $now['v4'], $maybe_v4)) {
		$plan['restore_v4'] = TRUE;
	}
	if (pfb_supp_removed($held['v6'], $now['v6'], $maybe_v6)) {
		$plan['restore_v6'] = TRUE;
	}
	$base = $applied ?? array('setting' => 'off', 'v4' => array(), 'v6' => array());
	if (array_diff($now['v4'], $base['v4']) !== array()) {
		$plan['add_v4'] = TRUE;
	}
	if (array_diff($now['v6'], $base['v6']) !== array()) {
		$plan['add_v6'] = TRUE;
	}
	return $plan;
}

/** TRUE when a held entry is gone from $now, other than a maybe-set host $now still covers. */
function pfb_supp_removed(array $held, array $now, array $maybe): bool {
	foreach ($held as $entry) {
		if (in_array($entry, $now, TRUE)) {
			continue;
		}
		if (in_array($entry, $maybe, TRUE) && pfb_supp_maybe_host_covered($entry, $now)) {
			continue;
		}
		return TRUE;
	}
	return FALSE;
}

/** A maybe-set /32 or /128 whose host $now still contains. A broader entry is compared as text. */
function pfb_supp_maybe_host_covered(string $entry, array $now): bool {
	$mask = str_contains($entry, ':') ? '/128' : '/32';
	if (!str_ends_with($entry, $mask)) {
		return FALSE;
	}
	$host = substr($entry, 0, -strlen($mask));
	if ($host === '' || str_contains($host, '/')) {
		return FALSE;
	}
	return pfb_ip_suppressed($host, $now);
}

/** Replace one Suppression record whole. FALSE leaves the previous file. */
function pfb_supp_record_replace(string $path, string $bytes): bool {
	if (@file_put_contents("{$path}.new", $bytes, LOCK_EX) === strlen($bytes) && @rename("{$path}.new", $path)) {
		return TRUE;
	}
	@unlink("{$path}.new");
	return FALSE;
}

/** Replace the applied-state record whole. A write that does not land leaves the previous record. */
function pfb_supp_applied_write(string $bytes): bool {
	$path = pfb_supp_applied_path();
	if (pfb_supp_record_replace($path, $bytes)) {
		return TRUE;
	}
	pfb_logger("\nCould not record the Suppression state this Update applied [ {$path} ]\n", 2);
	return FALSE;
}

/** {dbdir}/pfb_supp_maybe — Suppression carved into a list before the applied record advanced. */
function pfb_supp_maybe_path(): string {
	global $pfb;
	return "{$pfb['dbdir']}/pfb_supp_maybe";
}

/** @return array{setting:string,v4:list<string>,v6:list<string>}|null */
function pfb_supp_maybe_read(): ?array {
	$data = @file_get_contents(pfb_supp_maybe_path());
	if ($data === FALSE) {
		return NULL;
	}
	return pfb_supp_state_parse($data);
}

/** Remember $now until the applied record is written. A later note keeps every entry either copy held. */
function pfb_supp_maybe_note(array $now): bool {
	$prev = pfb_supp_maybe_read();
	$merged = pfb_supp_state_union($prev, $now);
	if ($merged === NULL || $merged === $prev) {
		return TRUE;
	}
	$path = pfb_supp_maybe_path();
	if (pfb_supp_record_replace($path, pfb_supp_state_format($merged))) {
		return TRUE;
	}
	pfb_logger("\nCould not record Suppression that may already be applied [ {$path} ]\n", 2);
	return FALSE;
}

function pfb_supp_maybe_clear(): void {
	$path = pfb_supp_maybe_path();
	unlink_if_exists($path);
	unlink_if_exists("{$path}.new");
}

/** @return string|null The maybe-set's bytes, or null when there is no file. */
function pfb_supp_maybe_snapshot(): ?string {
	$data = @file_get_contents(pfb_supp_maybe_path());
	return $data === FALSE ? NULL : $data;
}

/** Put the maybe-set back. Null removes it: the click changed no list. */
function pfb_supp_maybe_restore(?string $bytes): void {
	$path = pfb_supp_maybe_path();
	if ($bytes === NULL) {
		unlink_if_exists($path);
		unlink_if_exists("{$path}.new");
		return;
	}
	pfb_supp_record_replace($path, $bytes);
}

/**
 * Did an earlier Update end while it worked on this Deny list? Its alias waits (pfb_ip_unapplied()) and De-Duplication's copy of
 * the list is missing: it goes before the list is replaced, and is taken again after the list's own steps. Such a list is
 * built again from its last download ($orig). A header named for a Suppression removal, or Suppression switched off, is
 * built again the same way while that copy is still there (issue #5704).
 */
function pfb_ip_row_unfinished(string $alias, string $header, string $folder, string $orig): bool {
	global $pfb;
	if (!file_exists($orig)) {
		return FALSE;
	}
	// A Suppression removal names the header, including a Deny list Advanced Invert keeps in the native folder.
	if (!empty($pfb['supp_restore_headers'][$header])) {
		return TRUE;
	}
	if ($folder !== $pfb['denydir']) {
		return FALSE;
	}
	return in_array($alias, pfb_ip_unapplied(), TRUE)
	    && !file_exists(pfb_ip_recompute_snapshot_path($pfb['snapdir'], $header));
}

/** Replace a list file whole, or leave it as it is (a full disk): FALSE. $copy, made from the list before, goes just before. */
function pfb_list_stage(string $path, string $data, string $copy): bool {
	// Tests watch the list the moment before it is replaced.
	$observe = $GLOBALS['pfb_test_list_stage'] ?? NULL;
	if ($observe instanceof Closure) {
		$observe($path);
	}
	$staged = substr($path, 0, -strlen('.txt')) . '.bk';
	if (pfb_dnsbl_concat_write_ok(@file_put_contents($staged, $data, LOCK_EX), $data)) {
		unlink_if_exists($copy);
		if (@rename($staged, $path)) {
			return TRUE;
		}
	}
	@unlink($staged);
	return FALSE;
}

/** Keep the reload and ADR-12 post-hook change signal on one predicate. */
function pfb_dnsbl_reload_needed(bool $publish_failed, bool $data_changed, bool $update, bool $python,
    bool $safesearch_update, bool $unlock_forced): bool {
	return !$publish_failed && ($data_changed || $update || $python || $safesearch_update || $unlock_forced);
}

// The footer of a Cloudflare error page shows the firewall's own address, in 'cf-footer-item' or, when the footer spans
// several lines, alone in 'cf-footer-ip' (issue #5459). Outside a tag's class or id, the text is list data.
function pfb_ip_is_cloudflare_footer(string $line): bool {
	return str_contains($line, 'cf-footer-i') &&
		preg_match('/<[a-z][^<>]*\s(?:class|id)\s*=\s*(?:["\'][^<>"\']*|[^\s<>"\']*)cf-footer-i(?:tem|p)/i', $line) === 1;
}

// Whether a refused IPv6 entry would load with Suppression off. '::', a scoped address and text that is no address would not.
function pfb_ipv6_loads_unsuppressed(string $entry): bool {
	return pfb_sanitize_ipaddr_v6($entry, FALSE, 'Disabled', PfbToggle::Off)['address'] !== NULL;
}

/**
 * The host of 'host:port', and its reading as pfb_ipv4_numeric_host() gives it; an IPv4-mapped IPv6 host is its IPv4 address.
 *
 * @return array{0:string,1:array{ip:?string}|null}
 */
function pfb_ip_url_host(string $text): array {
	$host = preg_replace('/:[0-9]*+$/', '', $text);
	if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
		$mapped = pfb_ipv4_from_mapped(substr($host, 1, -1));
		return [$host, $mapped === NULL ? NULL : ['ip' => $mapped]];
	}
	// A number written with escapes or with Unicode digits or dots is not decoded (issue #3381): it is an invalid host. The
	// last label tells a number from a name. NUL, invisible characters and combining marks (slow to normalize) do not count.
	if (preg_match('/[%\x80-\xff]/', $host)) {
		$plain = preg_replace('/[\0\p{M}\p{Cf}\x{115F}\x{1160}\x{3164}\x{FFA0}]+/u', '', rawurldecode($host));
		if ($plain === NULL) {	// not UTF-8: a name
			return [$host, NULL];
		}
		$plain = str_replace("\u{3002}", '.', Normalizer::normalize($plain, Normalizer::FORM_KC));
		$plain = str_ends_with($plain, '.') ? substr($plain, 0, -1) : $plain;
		$last  = substr($plain, strrpos(".{$plain}", '.'));
		return [$host, pfb_ipv4_numeric_host($last) === NULL ? NULL : ['ip' => NULL]];
	}
	// A host longer than a DNS name (253) is an address only when leading zeros make it long, so it has at most four labels.
	if (str_contains($host, '-') || (strlen($host) > 253 && substr_count($host, '.') > (str_ends_with($host, '.') ? 4 : 3))) {
		return [$host, NULL];
	}
	$numeric = pfb_ipv4_numeric_host($host);
	// WHATWG: U+0000 is a forbidden host code point, so a NUL in the authority of an otherwise
	// numeric host makes the URL invalid: a detailed failure, like any invalid numeric host.
	if ($numeric === NULL && str_contains($host, "\0") &&
	    pfb_ipv4_numeric_host(str_replace("\0", '', $host)) !== NULL) {
		$numeric = ['ip' => NULL];
	}
	return [$host, $numeric];
}

// An IPv6 range end in eight hex groups, or NULL when inet_pton() cannot read it as an IPv6 address (inet_pton()
// throws on a NUL byte). pfSense's ip6_to_bin() reads a dotted IPv4 tail as one hex group and takes ends with a zone
// or junk that is_ipaddrv6() lets through, so ip_range_to_subnet_array() gets only ends written this way (issue #5632).
function pfb_ipv6_range_end(string $address): ?string {
	$packed = str_contains($address, "\0") ? FALSE : @inet_pton($address);
	return $packed === FALSE || strlen($packed) !== 16 ? NULL : implode(':', str_split(bin2hex($packed), 4));
}

// Whether two IPv6 range ends lie in the same /64 network: their first four groups of hex digits, as inet_pton() reads them.
function pfb_ipv6_same_64(string $start, string $end): bool {
	$start = pfb_ipv6_range_end($start);
	$end = pfb_ipv6_range_end($end);
	return $start !== NULL && $end !== NULL && strncmp($start, $end, 19) === 0;
}

// TRUE when the range at [$start, $start+$length) of the row is part of a URL, so it does not load (issues #5505, #5997).
// These load: a whole host, after '//' or '@' and in brackets or not; a range after a ':' that ends the row or stands before
// a blank, '#' or a column separator, as in a PeerGuardian 'name:range' row; and a range in the path, query or fragment that
// also stands outside every URL of the row, as in the text of a link. $pair is its two ends without leading zeros.
function pfb_ip_range_in_url(string $row, int $start, int $length, array $pair, array $config): bool {
	// (*SKIP)(*F) goes on after a URL that ends before the range, so the search stays linear. A failed search loads nothing.
	$held = preg_match('/' . PFB_IP_URL . '(?:\z|(*SKIP)(*F))/i', substr($row, 0, $start), $url);
	if ($held === FALSE) {
		return TRUE;
	}
	if ($held !== 1) {
		return FALSE;
	}
	$rest  = substr($row, $start + $length);
	$break = '\/\\\\?#\s,;|"\'()<>';
	if (str_ends_with($url[0], ':') && preg_match('/^(?:$|[\s#,;|"\'])/D', $rest) === 1) {
		return FALSE;
	}
	$auth = (string) preg_replace('/^(?:https?:[\/\\\\]*|[a-z][a-z0-9+.\-]*:\/\/)/i', '', $url[0]);
	if (preg_match('/^[^' . $break . ']*$/D', $auth) === 1) {
		return !(preg_match('/(?:^|@)\[?$/D', $auth) === 1 &&
		    preg_match('/^(?::\d*)?(?![\w.%:\-\x80-\xff])[^@' . $break . ']*+(?:$|[' . $break . '])/D', $rest) === 1);
	}
	$bare = preg_replace('/' . PFB_IP_URL . '/i', ',', $row);
	if (!is_string($bare) || !preg_match_all($config['range'], $bare, $found)) {
		return TRUE;
	}
	foreach ($found[1] as $i => $first) {
		if (preg_replace('/\b0+(?=\d)/', '', [$first, $found[2][$i]]) === $pair) {
			return FALSE;
		}
	}
	return TRUE;
}

// TRUE when this range stands only in the part of a URL column that follows the URL (issue #6258).
// A failed search says it does, so a wide range there is not loaded whole.
function pfb_ip_range_only_in_url_tail(string $row, array $pair, array $config): bool {
	$bare = preg_replace('/' . PFB_IP_URL . '[^\s<>]*+/i', ' ', $row);
	if (!is_string($bare) || $bare === $row) {
		return !is_string($bare);
	}
	// Every range that is still there is outside that column, so it keeps its networks.
	if (!preg_match_all($config['range'], $bare, $found)) {
		return TRUE;
	}
	foreach ($found[1] as $i => $first) {
		if (preg_replace('/\b0+(?=\d)/', '', [$first, $found[2][$i]]) === $pair) {
			return FALSE;
		}
	}
	return TRUE;
}

// The networks of an IPv4 range. One of more than 2^24 addresses that stands only right after a URL is its first address
// (issue #6258). As in ip_range_to_subnet_array(), the end may come before the start.
function pfb_ip_range_networks(string $row, array $pair, array $config): array {
	if (abs((int) ip2long($pair[1]) - (int) ip2long($pair[0])) >= (1 << 24) && pfb_ip_range_only_in_url_tail($row, $pair, $config)) {
		return [$pair[0]];
	}
	return ip_range_to_subnet_array($pair[0], $pair[1]);
}

/**
 * Parse one generic IP-feed line without touching run state or emitting output.
 * @param array{vtype:string,pftype:string,custom:bool,resolved?:bool,cidr_floor_v4:int|string,cidr_floor_v6:int|string,suppression:PfbToggle|string,range:string,ipv4:string,ipv6:string} $config
 * @return array{entries:list<string>,line:string,suppressed:bool,parse_fail_delta:int,detailed_parse_fail:bool,messages:list<string>}
 */
function pfb_ip_parse_line(string $raw_line, array $config): array {
	$line = trim($raw_line);
	$result = [
		'entries'             => [],
		'line'                => $line,
		'suppressed'          => FALSE,
		'parse_fail_delta'    => 0,
		'detailed_parse_fail' => FALSE,
		'messages'            => [],
	];
	if (pfb_is_blank_or_comment_line($line)) {
		return $result;
	}

	// On a v6 list a whitespace-separated token with text on both sides of a NUL is an address cut at
	// the NUL ('fe80::<NUL>a%eth0'): drop that token, keep the others. A NUL at an endpoint edge
	// ('addr<NUL>-addr') stays a boundary, as IpParseLineTest pins. NUL alone is not a counted failure.
	if ($config['vtype'] == '_v6' && str_contains($line, "\0")) {
		$pfb_drop_cut = static fn(string $text): string => preg_replace_callback('/\S+/',
		    static fn(array $m): string => preg_match('/[^\0-]\0+[^\0-]/', $m[0]) ? '' : $m[0], $text);
		$line     = trim($pfb_drop_cut($line));
		$raw_line = $pfb_drop_cut($raw_line);
		if ($line === '') {
			return $result;
		}
	}

	$vtype       = $config['vtype'];
	$pftype      = $config['pftype'];
	// 'resolved' (pfb_ip_custom_list_resolved()): the Custom List's addresses get Suppression's private/reserved
	// filter like a feed's, and keep the Custom List's exemption from the Suppression CIDR Limit. A dropped IPv4
	// address or range of such a list sets 'suppressed', as a dropped IPv6 entry does, so a list left empty is
	// replaced; it is not counted as a parse failure.
	$resolved    = !empty($config['resolved']);
	$custom      = $config['custom'] && !$resolved;
	$pfbcidr     = $resolved ? 'Disabled' : $config['cidr_floor_v4'];
	$pfbcidr_v6  = $resolved ? 'Disabled' : $config['cidr_floor_v6'];
	$suppression = pfb_cfg_toggle_read($config['suppression'] ?? '');
	$parse_error = FALSE;
	// pfSense's address and range functions refuse a zero-padded octet; it is decimal here, as in a single address.
	$pfb_padding = '/\b0+(?=\d)/';
	$pfb_name_cut = '';
	$pfb_auto_span = 0;
	$pfb_unblanked = NULL;	// the row before a host is blanked in $raw_line, which keeps its length

	if ($vtype == '_v4') {
		// iBlocklist/PeerGuardian ".p2p": "<Org Name>:<start-ip>-<end-ip>" (sample "JKS Media, LLC:4.53.2.12-4.53.2.15").
		// The name may hold colons and addresses (issue #1923), and end in a range itself: it ends at the first colon before a
		// range that no other ':<range>' follows. A row that starts with an address or a URL has no name.
		$pfb_ends = substr($config['range'], 1, -1);	// the pattern between its '/' delimiters; it has no flags
		if (preg_match('/^(?!(?:\d{1,3}\.){3}\d|[a-z][a-z0-9+.\-]*:\/\/).*?:(?=' . $pfb_ends . '(?!:' . $pfb_ends . '))/i', $line, $pfb_name)) {
			$pfb_name_cut = $pfb_name[0];
			$raw_line = substr($line, strlen($pfb_name_cut));
			if ($pftype == 'auto') {
				$line = $raw_line;
			}
		}
	}

	if ($vtype == '_v4' && $pftype == 'auto') {
		if (strpos($line, ' ') !== FALSE) {
			// A range that starts the row stays whole when blanks stand round its hyphen (issue #5506).
			if (str_contains($line, '-') && preg_match($config['range'], $line, $pfb_spaced, PREG_OFFSET_CAPTURE) &&
			    $pfb_spaced[0][1] === 0) {
				$pfb_auto_span = strlen($pfb_spaced[0][0]);
				$line = "{$pfb_spaced[1][0]}-{$pfb_spaced[2][0]}" . substr($line, strlen($pfb_spaced[0][0]));
			}
			if (strpos($line, ' ') !== FALSE) {
				$line = strstr($line, ' ', TRUE);
			}
		}
		if (strpos($line, '#') !== FALSE) {
			$line = str_replace('#', '', strstr($line, '#', TRUE));
		}
		$line = trim($line);
	}

	if ($vtype == '_v4') {
		$pfb_whole = $result['line'];	// the trimmed raw line ($line may already be cut at a space)
		if (str_contains($pfb_whole, '://') && preg_match('/^[a-z][a-z0-9+.\-]*:\/\//i', $pfb_whole, $pfb_scheme)) {
			// 'scheme://' + a non-canonical IPv4 host: decode it the way a client does (WHATWG);
			// the regex below then reads only the rest of the line, never the host or userinfo.
			// ponytail: a URL mid-line (regex/HTML feeds) is not decoded.
			$pfb_rest	= substr($pfb_whole, strlen($pfb_scheme[0]));
			$pfb_authority	= substr($pfb_rest, 0, strcspn($pfb_rest, "/\\?# \t\n\r\v\f"));
			// A column separator ends the host. A user name may hold one, so the host after the last '@' is read first; when that
			// is not numeric, the '@' may stand in a later column, and the last one of the first column counts.
			$pfb_column	= substr($pfb_authority, 0, strcspn($pfb_authority, ",;|\"'<>"));
			foreach (array_unique([strrpos("@{$pfb_authority}", '@'), strrpos("@{$pfb_column}", '@')]) as $pfb_start) {
				$pfb_length	= strcspn($pfb_authority, ",;|\"'<>", $pfb_start);
				[$pfb_host, $pfb_numeric] = pfb_ip_url_host(substr($pfb_authority, $pfb_start, $pfb_length));
				if ($pfb_numeric !== NULL) {
					$pfb_authority = substr($pfb_authority, 0, $pfb_start + $pfb_length);
					break;
				}
				// A name with escapes or other than ASCII characters holds no address: blank it, or a part of it would load (issue #5455).
				if (preg_match('/[%\x80-\xff]/', $pfb_host)) {
					$pfb_rest = substr_replace($pfb_rest, str_repeat(' ', $pfb_length), $pfb_start, $pfb_length);
					$raw_line = $pfb_scheme[0] . $pfb_rest;
					$pfb_unblanked = $pfb_whole;
				}
			}
			if ($pfb_numeric !== NULL && $pfb_numeric['ip'] !== $pfb_host) {
				if ($pfb_numeric['ip'] === NULL) {
					$result['parse_fail_delta']++;
					$result['detailed_parse_fail'] = TRUE;
				} else {
					$sanitized = pfb_sanitize_ipaddr($pfb_numeric['ip'], $custom, $pfbcidr, $suppression);
					$result['messages'] = array_merge($result['messages'], $sanitized['messages'],
					    ["\n  IP literal decoded: [ {$pfb_host} ] -> [ {$pfb_numeric['ip']} ]"]);
					if (!empty($sanitized['address']) && validate_ipv4($sanitized['address'])) {
						array_push($result['entries'], ...($sanitized['public'] ?? [$sanitized['address']]));
					}
				}
				// The host was the first entry of the row, so no range of the rest loads.
				$raw_line = preg_replace($config['range'], ',', substr($pfb_rest, strlen($pfb_authority)));
				$pfb_unblanked = NULL;
			}
		} elseif (($pfb_mapped = pfb_ipv4_from_mapped($pfb_whole)) !== NULL) {
			// A whole-line IPv4-mapped IPv6 address on a v4 list is its IPv4 address.
			$result['messages'][] = "\n  IP literal decoded: [ {$pfb_whole} ] -> [ {$pfb_mapped} ]";
			$line = $raw_line = $pfb_mapped;
		}
	}

	// issue #2604: DShield start<TAB>end<TAB>prefix rows declare their own
	// family; accept only one exact CIDR and leave opposite-family rows alone.
	if ($pftype == 'auto' && strpos($line, "\t") !== FALSE) {
		$pfb_tab = explode("\t", $line);
		$pfb_tab_family = NULL;
		if (count($pfb_tab) >= 3 && ctype_digit($pfb_tab[2]) &&
			!str_contains($pfb_tab[0], "\0") && !str_contains($pfb_tab[1], "\0")) {
			// Leading zeros in an IPv4 start or end are decimal (issue #5506).
			$pfb_unpadded = preg_replace($pfb_padding, '', [$pfb_tab[0], $pfb_tab[1]]);
			if (validate_ipv4($pfb_unpadded[0]) && validate_ipv4($pfb_unpadded[1])) {
				[$pfb_tab[0], $pfb_tab[1]] = $pfb_unpadded;
				$pfb_tab_family = '_v4';
			} elseif (validate_ipv6($pfb_tab[0]) && validate_ipv6($pfb_tab[1])) {
				$pfb_tab_family = '_v6';
			}
		}
		// An IPv6 start and end are read in eight hex groups; one inet_pton() cannot read is no range here (issue #5632):
		// on an IPv4 list the row is left alone as an IPv6 row, on an IPv6 list it is searched below.
		if ($pfb_tab_family === '_v6') {
			$pfb_start = pfb_ipv6_range_end($pfb_tab[0]);
			$pfb_end = pfb_ipv6_range_end($pfb_tab[1]);
			if ($pfb_start === NULL || $pfb_end === NULL) {
				if ($vtype == '_v4') {
					return $result;
				}
				$pfb_tab_family = NULL;
			} else {
				[$pfb_tab[0], $pfb_tab[1]] = [$pfb_start, $pfb_end];
			}
		}
		if ($pfb_tab_family !== NULL) {
			$a_cidr = ip_range_to_subnet_array($pfb_tab[0], $pfb_tab[1]);
			$pfb_tab_cidr = count($a_cidr) === 1 ? explode('/', $a_cidr[0], 2) : [];
			if (count($pfb_tab_cidr) === 2 && $pfb_tab_cidr[1] === $pfb_tab[2] &&
				inet_pton($pfb_tab_cidr[0]) === inet_pton($pfb_tab[0])) {
				$result['line'] = $line;
				if ($pfb_tab_family !== $vtype) {
					return $result;
				}
				$sanitized = $vtype == '_v4'
					? pfb_sanitize_ipaddr($a_cidr[0], $custom, $pfbcidr, $suppression)
					: pfb_sanitize_ipaddr_v6($a_cidr[0], $custom, $pfbcidr_v6, $suppression);
				$result['messages'] = array_merge($result['messages'], $sanitized['messages']);
				if (!pfb_is_empty($sanitized['address']) &&
					(($vtype == '_v4' && validate_ipv4($sanitized['address'])) ||
					($vtype == '_v6' && validate_ipv6($sanitized['address'])))) {
					array_push($result['entries'], ...($sanitized['public'] ?? [$sanitized['address']]));
				} elseif ($vtype == '_v6' && pfb_ipv6_loads_unsuppressed($a_cidr[0])) {
					$result['suppressed'] = TRUE;
				}
				return $result;
			}
		}
	}

	if ($vtype == '_v4' && $pftype == 'auto') {
		if (strpos($line, '-') !== FALSE) {
			$matches = preg_replace($pfb_padding, '', explode('-', $line));
			if (count($matches) == 2 && validate_ipv4($matches[0]) && validate_ipv4($matches[1])) {
				$pfb_len = $pfb_auto_span !== 0 ? $pfb_auto_span : strlen($line);
				if (pfb_ip_range_in_url($result['line'], strlen($pfb_name_cut), $pfb_len, $matches, $config)) {
					$a_cidr = ip_range_to_subnet_array($matches[0], $matches[1]);
					if (!empty($a_cidr)) {
						foreach ($a_cidr as $cidr) {
							$sanitized = pfb_sanitize_ipaddr($cidr, $custom, $pfbcidr, $suppression);
							if (!pfb_is_empty($sanitized['address']) && validate_ipv4($sanitized['address'])) {
								$result['parse_fail_delta']++;
								$result['detailed_parse_fail'] = TRUE;
								break;
							}
						}
					}
					$result['line'] = $line;
					return $result;
				}
				$a_cidr = pfb_ip_range_networks($result['line'], $matches, $config);
				if (!empty($a_cidr)) {
					foreach ($a_cidr as $cidr) {
						$sanitized = pfb_sanitize_ipaddr($cidr, $custom, $pfbcidr, $suppression);
						$result['messages'] = array_merge($result['messages'], $sanitized['messages']);
						if (!empty($sanitized['address'])) {
							if (validate_ipv4($sanitized['address'])) {
								array_push($result['entries'], ...($sanitized['public'] ?? [$sanitized['address']]));
							} else {
								$parse_error = TRUE;
							}
						}
					}
					if (!$parse_error) {
						$result['line'] = $line;
						return $result;
					}
				}
			} else {
				$parse_error = TRUE;
			}
		}

		if (!$parse_error) {
			// issue #5974: the #1933 bare-host reading of a later column's slash.
			$pfb_sep = strcspn($line, "\t,;|\"'");
			$pfb_token = substr($line, 0, $pfb_sep);
			if (str_contains($pfb_token, '/') && strpos($line, '/', $pfb_sep) !== FALSE) {
				$parse_error = TRUE;
			} else {
				$sanitized = pfb_sanitize_ipaddr($line, $custom, $pfbcidr, $suppression);
				$result['messages'] = array_merge($result['messages'], $sanitized['messages']);
				if (!empty($sanitized['address']) && validate_ipv4($sanitized['address'])) {
					array_push($result['entries'], ...($sanitized['public'] ?? [$sanitized['address']]));
					$result['line'] = $line;
					return $result;
				}
				$parse_error = TRUE;
			}
		}
	}

	if ($vtype == '_v4' && ($pftype == 'regex' || $parse_error)) {
		// The first entry decides (issue #5454): a range loads only when no address comes before it.
		$pfb_range = [];
		$pfb_dropped = FALSE;
		if (strpos($raw_line, '-') !== FALSE && strpos($raw_line, '.') !== FALSE &&
			preg_match($config['range'], $raw_line, $matches, PREG_OFFSET_CAPTURE)) {
			if (preg_match($config['ipv4'], $raw_line, $pfb_first, PREG_OFFSET_CAPTURE) && $pfb_first[0][1] === $matches[0][1]) {
				$pfb_pair = preg_replace($pfb_padding, '', [$matches[1][0], $matches[2][0]]);
				if (pfb_ip_range_in_url($pfb_unblanked ?? $pfb_name_cut . $raw_line, strlen($pfb_name_cut) + $matches[0][1],
				    strlen($matches[0][0]), $pfb_pair, $config)) {
					$a_cidr = ip_range_to_subnet_array($pfb_pair[0], $pfb_pair[1]);
					$pfb_loads = FALSE;
					if (!empty($a_cidr)) {
						foreach ($a_cidr as $cidr) {
							$sanitized = pfb_sanitize_ipaddr($cidr, $custom, $pfbcidr, $suppression);
							if (!pfb_is_empty($sanitized['address']) && validate_ipv4($sanitized['address'])) {
								$pfb_loads = TRUE;
							} elseif ($resolved) {
								$result['suppressed'] = TRUE;
							} else {
								$result['parse_fail_delta']++;
							}
						}
					}
					if ($pfb_loads) {
						$result['parse_fail_delta']++;
						$result['detailed_parse_fail'] = TRUE;
					}
					$pfb_dropped = TRUE;
				} else {
					$pfb_range = $pfb_pair;
				}
			}
			// The ends of a range are no single addresses, whether the range loads or not.
			$raw_line  = preg_replace($config['range'], ' ', $raw_line);
		}
		if (!empty($pfb_range)) {
			$a_cidr = pfb_ip_range_networks($result['line'], $pfb_range, $config);
			if (!empty($a_cidr)) {
				foreach ($a_cidr as $cidr) {
					$sanitized = pfb_sanitize_ipaddr($cidr, $custom, $pfbcidr, $suppression);
					$result['messages'] = array_merge($result['messages'], $sanitized['messages']);
					if (!empty($sanitized['address']) && validate_ipv4($sanitized['address'])) {
						array_push($result['entries'], ...($sanitized['public'] ?? [$sanitized['address']]));
					} elseif ($resolved) {
						$result['suppressed'] = TRUE;
					} else {
						$result['parse_fail_delta']++;
					}
				}
			}
		}

		$ipv4_matches = pfb_ip_regex_matches('v4', $raw_line, $config, $result['line']);
		if (!empty($ipv4_matches)) {
			$pfb_footer = pfb_ip_is_cloudflare_footer($raw_line);
			foreach (array_unique($ipv4_matches) as $match) {
				if (!$pfb_footer) {
					$sanitized = pfb_sanitize_ipaddr($match, $custom, $pfbcidr, $suppression);
					$result['messages'] = array_merge($result['messages'], $sanitized['messages']);
					if (!empty($sanitized['address']) && validate_ipv4($sanitized['address'])) {
						array_push($result['entries'], ...($sanitized['public'] ?? [$sanitized['address']]));
					} elseif ($resolved) {
						$result['suppressed'] = TRUE;
					}
				}
			}
			$result['entries'] = array_values(array_unique($result['entries']));
		}
		if (!empty($pfb_range) || $pfb_dropped || !empty($ipv4_matches)) {
			$result['line'] = $line;
			return $result;
		}
	}

	if ($vtype == '_v6') {
		if ($pftype == 'auto' && strpos($line, ':') !== FALSE) {
			if (strpos($line, '#') !== FALSE) {
				// pfSense's is_ipaddrv6() accepts '2620:fe::9 ': without the trim such a row would load nothing (issue #5631).
				$line = trim(str_replace('#', '', strstr($line, '#', TRUE)));
			}
			// is_ipaddrv6() takes all that follows the '%' of a link-local address as its zone: leave such a row to the pattern.
			if (!str_contains($line, '%') && validate_ipv6($line)) {
				$sanitized = pfb_sanitize_ipaddr_v6($line, $custom, $pfbcidr_v6, $suppression);
				$result['messages'] = array_merge($result['messages'], $sanitized['messages']);
				if (!empty($sanitized['address'])) {
					array_push($result['entries'], ...($sanitized['public'] ?? [$sanitized['address']]));
				} elseif (pfb_ipv6_loads_unsuppressed($line)) {
					$result['suppressed'] = TRUE;
				}
				$result['line'] = $line;
				return $result;
			}
		}

		if (strpos($line, '-') !== FALSE && strpos($line, ':') !== FALSE) {
			$matches = array_map(static fn(string $half): string => trim($half, ' '), explode('-', $line));
			// ip_range_to_subnet_array() takes an end with a zone and computes networks outside the range. A row whose two
			// halves are not both addresses or both networks is no range: it is searched below (issue #5449), as on an IPv4 list.
			// Two networks load as such. Only blanks stand round the hyphen of a range; a tab separates columns. The ends of a
			// range are passed in eight hex groups; an end inet_pton() cannot read is no range either (issue #5632).
			$pfb_networks = substr_count($line, '/');
			$pfb_start = $pfb_networks == 0 ? pfb_ipv6_range_end($matches[0]) : NULL;
			$pfb_end = $pfb_networks == 0 ? pfb_ipv6_range_end($matches[1]) : NULL;
			if (count($matches) == 2 && !str_contains($raw_line, "\0") && !str_contains($line, '%') &&
			    (($pfb_networks == 0 && $pfb_start !== NULL && $pfb_end !== NULL) ||
			    ($pfb_networks == 2 && str_contains($matches[0], '/') && str_contains($matches[1], '/'))) &&
			    validate_ipv6($matches[0]) && validate_ipv6($matches[1])) {
				$a_cidr = $pfb_start !== NULL && $pfb_end !== NULL ? ip_range_to_subnet_array($pfb_start, $pfb_end) : array_unique($matches);
				if (!empty($a_cidr)) {
					foreach ($a_cidr as $cidr) {
						if (!empty($cidr)) {
							if (validate_ipv6($cidr)) {
								$sanitized = pfb_sanitize_ipaddr_v6($cidr, $custom, $pfbcidr_v6, $suppression);
								$result['messages'] = array_merge($result['messages'], $sanitized['messages']);
								if (!empty($sanitized['address'])) {
									array_push($result['entries'], ...($sanitized['public'] ?? [$sanitized['address']]));
								} elseif (pfb_ipv6_loads_unsuppressed($cidr)) {
									$result['suppressed'] = TRUE;
								}
							} else {
								$parse_error = TRUE;
							}
						}
					}
				}
				if (!$parse_error) {
					$result['line'] = $line;
					return $result;
				}
			} else {
				$parse_error = TRUE;
			}
		}

		// The first entry decides (issue #5579), as on an IPv4 list: a range loads only when no address comes before it.
		static $pfb_range6_built = NULL;
		$pfb_range6 = $config['range6'] ?? ($pfb_range6_built ??= pfb_ip_regex_config()['range6']);
		$pfb_range = [];
		// Its ends reach ip_range_to_subnet_array() in eight hex groups; one inet_pton() cannot read makes it no range, and
		// the row is searched as one that holds no range is (issue #5632). So is a row whose ends lie in two /64 networks:
		// a name ending in hex digits ('List A:2607:f8b0::1-2607:f8b0::5') reads as part of the start, and then no range
		// may load wider than the row's own ends.
		// A range from or to '::' loads nothing, as alone on its row; its ends stay single addresses.
		$pfb_zero = implode(':', array_fill(0, 8, '0000'));
		if (str_contains($raw_line, '-') && preg_match($pfb_range6, $raw_line, $matches, PREG_OFFSET_CAPTURE) &&
		    pfb_ipv6_same_64($matches[1][0], $matches[2][0]) &&
		    !in_array($pfb_zero, [pfb_ipv6_range_end($matches[1][0]), pfb_ipv6_range_end($matches[2][0])], TRUE)) {
			// The range takes the place of its two ends. A range that does not load leaves its ends to the search below, so
			// the row loads what it loads without this rule.
			if (preg_match($config['ipv6'], $raw_line, $pfb_first, PREG_OFFSET_CAPTURE) && $pfb_first[0][1] === $matches[0][1]) {
				$pfb_range = [pfb_ipv6_range_end($matches[1][0]), pfb_ipv6_range_end($matches[2][0])];
				$raw_line  = substr_replace($raw_line, ' ', $matches[0][1], strlen($matches[0][0]));
			}
		}
		// A Cloudflare error page footer is no list data (issue #5459), also when it holds a range.
		if (!empty($pfb_range) && !pfb_ip_is_cloudflare_footer($raw_line)) {
			foreach (ip_range_to_subnet_array($pfb_range[0], $pfb_range[1]) ?: [] as $cidr) {
				$sanitized = pfb_sanitize_ipaddr_v6($cidr, $custom, $pfbcidr_v6, $suppression);
				$result['messages'] = array_merge($result['messages'], $sanitized['messages']);
				if (!pfb_is_empty($sanitized['address'])) {
					array_push($result['entries'], ...($sanitized['public'] ?? [$sanitized['address']]));
				} elseif (pfb_ipv6_loads_unsuppressed($cidr)) {
					$result['suppressed'] = TRUE;
				}
			}
		}

		$ipv6_matches = pfb_ip_regex_matches('v6', $raw_line, $config, $result['line']);
		if (!empty($pfb_range) || !empty($ipv6_matches)) {
			$pfb_footer = pfb_ip_is_cloudflare_footer($raw_line);
			foreach (array_unique($ipv6_matches) as $match) {
				if (strpos($match, '#') !== FALSE) {
					$match = str_replace('#', '', strstr($match, '#', TRUE));
				}
				if (!$pfb_footer && validate_ipv6($match)) {
					$sanitized = pfb_sanitize_ipaddr_v6($match, $custom, $pfbcidr_v6, $suppression);
					$result['messages'] = array_merge($result['messages'], $sanitized['messages']);
					if (!empty($sanitized['address'])) {
						array_push($result['entries'], ...($sanitized['public'] ?? [$sanitized['address']]));
					} elseif (pfb_ipv6_loads_unsuppressed($match)) {
						$result['suppressed'] = TRUE;
					}
				}
			}
			$result['entries'] = array_values(array_unique($result['entries']));
			$result['line'] = $line;
			return $result;
		}
	}

	// A bare hex/DWORD token ('0xC0A80164') is a parse failure despite its letters, but only when
	// every dot-label is a number: 'v1.2.3', 'foo.123' and 'version 1.2.3' are text.
	$pfb_bare_numeric = FALSE;
	if ($vtype == '_v4') {
		$pfb_tok = preg_replace('/\/[0-9]{1,2}$/', '', $line);
		$pfb_bare = strlen($pfb_tok) <= 253 && preg_match('/^(0x[0-9a-f]*|[0-9]+)(\.(0x[0-9a-f]*|[0-9]+))*\.?$/i', $pfb_tok) ?
		    pfb_ipv4_numeric_host($pfb_tok) : NULL;
		$pfb_bare_numeric = $pfb_bare !== NULL && $pfb_bare['ip'] !== $line;
	}
	if (!empty($line) && (!preg_match('/[a-zA-Z,;|\"\'?]/', $line) || $pfb_bare_numeric) &&
	    !pfb_ip_is_opposite_family($line, $vtype)) {
		$result['parse_fail_delta']++;
		$result['detailed_parse_fail'] = TRUE;
	}
	$result['line'] = $line;
	return $result;
}

/**
 * pfb_list_script_failure_record -- issue #1958/#2059: a per-feed pre- or
 * post-script that exits non-zero must not let the alias pass close as full
 * success. Opens a distinct ADR-61 stage='script' ledger entry -- separate
 * from stage='download', since the download itself genuinely succeeded and
 * only the script failed. ADR-61 symmetric ownership: the paired close is
 * pfb_list_script_failure_close() at the alias-pass end.
 *
 * $update_marker NULL writes no retry marker; the pre-script sites pass one
 * because a row that entered the update branch via a '.fail' marker alone had
 * that marker unlinked by the successful download, and without this write the
 * next pass takes the verbatim-reuse fast path and never retries the
 * transform. The write is best-effort (@-suppressed): ledger visibility must
 * never depend on it. Post-script callers pass NULL -- see
 * pfb_list_post_script_failure_record().
 */
function pfb_list_script_failure_record(string $facility, string $item, string $message,
    string $ledger_dir, ?string $update_marker, ?array &$state = NULL): void {
	if ($state !== NULL) {
		$state['failed'] = TRUE;
	}
	if ($update_marker !== NULL) {
		@touch($update_marker);
	}
	pfb_sync_status_open($facility, $item, 'script', $message, $ledger_dir);
}

/**
 * pfb_list_post_script_failure_record -- issue #2059: record a post-script's
 * exit status, no-op on 0. The status test lives here, not in an `if` at each
 * call site, so "a clean post-script records nothing" is testable: the
 * download loops cannot be driven off-appliance (#993).
 *
 * No retry marker: pfb_list_script_reuse_decision() re-runs a configured pre
 * OR post script every pass a local '.orig' baseline exists (#1278), so there
 * is nothing to arm -- and on the non-stale paths that reach here both loops
 * unlink '{header}.update' further down the same iteration anyway.
 */
function pfb_list_post_script_failure_record(int $exit_status, string $facility, string $item,
    string $message, string $ledger_dir, ?array &$state = NULL): void {
	if ($exit_status === 0) {
		return;
	}
	pfb_list_script_failure_record($facility, $item, $message, $ledger_dir, NULL, $state);
}

/** Stage a post-script copy, recording a script failure without a retry marker on failure. */
function pfb_list_post_script_stage(string $source, string $staged, string $facility, string $item,
    string $message, string $ledger_dir, array &$state): bool {
	if (@copy($source, $staged)) {
		return TRUE;
	}
	unlink_if_exists($staged);
	pfb_list_script_failure_record($facility, $item, $message, $ledger_dir, NULL, $state);
	return FALSE;
}

function pfb_list_script_failure_close(string $facility, string $item, string $ledger_dir, array $state): void {
	if (empty($state['failed'])) {
		pfb_sync_status_close($facility, $item, 'script', $ledger_dir);
	}
}

function pfb_ip_script_failure_close(string $item, string $ledger_dir, array $state): void {
	pfb_list_script_failure_close('ip', $item, $ledger_dir, $state);
}

function pfb_dnsbl_script_failure_close(string $item, string $ledger_dir, array $state): void {
	pfb_list_script_failure_close('dnsbl', $item, $ledger_dir, $state);
}

/** Record a failed pre-script and optionally retain its current staged manifest row. */
function pfb_list_script_failure_continue(string $facility, string $item, string $message,
    string $ledger_dir, string $update_marker, array &$state, bool $staging_current_generation,
    string $staged_txt, ?callable $manifest = NULL): bool {
	pfb_list_script_failure_record($facility, $item, $message, $ledger_dir, $update_marker, $state);
	if ($staging_current_generation && file_exists($staged_txt) && $manifest !== NULL) {
		$manifest();
	}
	return TRUE;
}

function pfb_ip_script_failure_continue(string $item, string $message, string $ledger_dir,
    string $update_marker, array &$state, bool $staging_current_generation, string $staged_txt,
    ?callable $manifest = NULL): bool {
	return pfb_list_script_failure_continue('ip', $item, $message, $ledger_dir, $update_marker,
	    $state, $staging_current_generation, $staged_txt, $manifest);
}

function pfb_dnsbl_script_failure_continue(string $item, string $message, string $ledger_dir,
    string $update_marker, array &$state, bool $staging_current_generation, string $staged_txt,
    ?callable $manifest = NULL): bool {
	return pfb_list_script_failure_continue('dnsbl', $item, $message, $ledger_dir, $update_marker,
	    $state, $staging_current_generation, $staged_txt, $manifest);
}

/** Remove the transient staged path and known cleanup path after a list-script pass. */
function pfb_list_script_cleanup_staged(string $parse_path, ?string $staged_path,
    ?string $known_path = NULL): void {
	if ($staged_path !== NULL && $parse_path === $staged_path) {
		unlink_if_exists($staged_path);
	}
	if ($known_path !== NULL) {
		unlink_if_exists($known_path);
	}
}

/** Consume a staged pre-script path, then remove transient and known copies. */
function pfb_list_script_consume_staged(string $parse_path, ?string $staged_path, callable $consumer,
    ?string $known_path = NULL): mixed {
	try {
		return $consumer($parse_path);
	} finally {
		pfb_list_script_cleanup_staged($parse_path, $staged_path, $known_path);
	}
}

function pfb_ip_script_consume_staged(string $parse_path, ?string $staged_path, callable $consumer,
    ?string $known_path = NULL): mixed {
	return pfb_list_script_consume_staged($parse_path, $staged_path, $consumer, $known_path);
}

function pfb_ip_script_probe_staged(bool $custom, string $parse_path, ?string $staged_path, callable $probe,
    ?string $known_path = NULL): mixed {
	return pfb_ip_script_consume_staged($parse_path, $staged_path,
	    static fn (string $path): mixed => $custom ? NULL : $probe($path), $known_path);
}

// Count lines of an IP feed that are not blank and not a '#', ';', '!' or '//' comment (leading whitespace/CR
// allowed). '0' marks a comment-only feed; the caller writes the placeholder only if the parser also found nothing.
function pfb_ip_feed_content_count(string $grep, string $path): string {
	return (string) exec("{$grep} -cv " . escapeshellarg('^[[:space:]]*\([#;!]\|//\)\|^[[:space:]]*$') . ' ' . escapeshellarg($path));
}

function pfb_dnsbl_script_consume_staged(string $parse_path, ?string $staged_path, callable $consumer,
    ?string $known_path = NULL): mixed {
	return pfb_list_script_consume_staged($parse_path, $staged_path, $consumer, $known_path);
}

/**
 * pfb_list_user_script_active -- issue #1960: a feed with a configured
 * pre/post script must never take an early verbatim-reuse fast path, because
 * the transform has to re-run every pass; this is the same has_user_script
 * term the IP and DNSBL loops' normalization-level reuse-skip gates (the
 * norm_reuse_skip pair, one per loop) already carry at the normalization
 * level. One helper for both loops keeps them in lock-step by construction.
 * $script_pre/$script_post stay untyped: pfb_list_script_path() returns
 * FALSE or a string, and both call sites hold that same union.
 */
function pfb_list_user_script_active($script_pre, $script_post): bool {
	return ($script_pre && is_file("{$script_pre}")) ||
	    ($script_post && is_file("{$script_post}"));
}

/**
 * pfb_list_script_reparse_active -- issue #1960 re-runs a configured script's
 * transform every pass, but issue #1278's Hold contract ("download once,
 * never again") is protected ONLY by the early verbatim-reuse fast path, so
 * the script term may push a row off that path SOLELY when a local '.orig'
 * baseline exists to reparse -- the row then routes to the existing
 * local-reuse branch (Reload/Rebuild) and never reaches the network. No
 * baseline -> stay on the fast path; there is no Hold-specific branch
 * anywhere. Sibling one-purpose `_active` predicates in this style:
 * pfb_ip_reuse_skip_active, pfb_dnsbl_verbatim_reuse_active,
 * pfb_supp_update_active. The shared reuse-decision seam calls this once per
 * row for both loops, keeping them in lock-step by construction.
 */
function pfb_list_script_reparse_active(bool $verbatim_reuse_ok, bool $has_user_script, bool $orig_exists): bool {
	return $verbatim_reuse_ok && $has_user_script && $orig_exists;
}

/** @return array{has_user_script:bool,orig_exists:bool,reparse:bool,verbatim:bool} */
function pfb_list_script_reuse_decision(bool $verbatim_reuse_ok, $script_pre, $script_post,
    string $orig_path): array {
	$has_user_script = pfb_list_user_script_active($script_pre, $script_post);
	$orig_exists = is_file($orig_path);
	$reparse = pfb_list_script_reparse_active($verbatim_reuse_ok, $has_user_script, $orig_exists);
	return [
		'has_user_script' => $has_user_script,
		'orig_exists'    => $orig_exists,
		'reparse'        => $reparse,
		'verbatim'       => $verbatim_reuse_ok && !$reparse,
	];
}

function pfb_ip_script_reuse_decision(bool $verbatim_reuse_ok, $script_pre, $script_post,
    string $orig_path): array {
	return pfb_list_script_reuse_decision($verbatim_reuse_ok, $script_pre, $script_post, $orig_path);
}

function pfb_dnsbl_script_reuse_decision(bool $verbatim_reuse_ok, $script_pre, $script_post,
    string $orig_path): array {
	return pfb_list_script_reuse_decision($verbatim_reuse_ok, $script_pre, $script_post, $orig_path);
}

/*
 * Detached fire-and-forget firewall-configuration reload (owner directive
 * 2026-09-05). pfSense's reload is not ours to bound or kill; the script loads
 * the ruleset synchronously under pfSense's filter lock, but the launch is
 * detached, so the rules can land after the pass returns. Output is discarded so
 * the child holds no capture pipe; the only owned failure is the launch itself.
 */
function pfb_filter_reload_exec(): int {
	global $pfb;

	$script = $pfb['filter_configure_sync'] ?? '/etc/rc.filter_configure_sync';
	if (!is_file($script) || !is_executable($script)) {
		pfb_logger("\nFirewall configuration reload script missing or not executable [ {$script} ]\n", 2);
		return -1;
	}

	$discard = array();
	$retval  = 0;
	if (exec(escapeshellarg($script) . ' > /dev/null 2>&1 < /dev/null &', $discard, $retval) === FALSE && $retval === 0) {
		// exec() itself failed to launch (fork/pipe).
		$retval = -1;
	}
	return ($retval === 0) ? 0 : -1;
}

// While an aggregated list is read the ceiling is four times the limit, at most 8 million rows, and never
// below the limit. The whole list is judged against the limit at the end.
const PFB_IP_AGGREGATE_READ_FACTOR = 4;
const PFB_IP_AGGREGATE_READ_MAX    = 8000000;

/**
 * TRUE when the rows of an IP list collected so far, one per line, are more networks than $limit, pfSense's Firewall Maximum
 * Table Entries (issue #6016); $ip_data is empty then. Repeated rows count once; with $aggregate the rows count as CIDR
 * Aggregation leaves them. While such a list is read the ceiling is four times the limit, at most 8 million rows and never
 * below the limit; at the end the bound is the limit. When aggregation cannot run, the rows count against the limit then too.
 * $checked is the length at the last look: the shortest row, '1::' and its line end, is 4 bytes, so a normal list costs one
 * comparison per row, and the buffer never grows past about twice the bound.
 */
function pfb_ip_list_over_limit(string &$ip_data, int &$checked, int $limit, bool $last, bool $aggregate): bool {
	if ($limit < 1) {
		return FALSE;
	}
	$ceiling = PFB_IP_AGGREGATE_READ_FACTOR * $limit;
	if ($ceiling > PFB_IP_AGGREGATE_READ_MAX) {
		$ceiling = max(PFB_IP_AGGREGATE_READ_MAX, $limit);
	}
	$bound = ($aggregate && !$last) ? $ceiling : $limit;
	if (!$last && strlen($ip_data) - $checked < $bound * 4) {
		return FALSE;
	}
	$lines = substr_count($ip_data, "\n");
	if ($lines > $bound) {
		$aggregated = $aggregate && pfb_ip_aggregated_rows($ip_data);
		if ($aggregated) {
			if (substr_count($ip_data, "\n") > $bound) {
				$ip_data = '';
				return TRUE;
			}
		} elseif ($aggregate && $ip_data === '') {
			// Freed onto the work file and not read back whole: not a list.
			return TRUE;
		} else {
			// About 500,000 of the rows in the buffer at a time, so the table of the rows seen stays small. The random seed
			// spreads any list evenly over the parts. Counted against the limit: a failed aggregation does not use the ceiling.
			$parts = intdiv($lines, 500000) + 1;
			$seed  = ['seed' => random_int(0, 0x7fffffff)];
			$rows  = '';
			for ($part = 0, $count = 0; $part < $parts && $count <= $limit; $part++, $count += count($seen)) {
				$seen = [];
				for ($start = 0; ($end = strpos($ip_data, "\n", $start)) !== FALSE; $start = $end + 1) {
					$row = substr($ip_data, $start, $end - $start);
					if (hexdec(substr(hash('xxh32', $row, FALSE, $seed), 0, 6)) % $parts === $part && !isset($seen[$row])) {
						$seen[$row] = TRUE;
						$rows .= "{$row}\n";
					}
				}
			}
			if (substr_count($rows, "\n") > $limit) {
				$ip_data = '';
				return TRUE;
			}
			$ip_data = $rows;
		}
	}
	$checked = strlen($ip_data);
	return FALSE;
}

/**
 * Put iprange's aggregation of these rows back into $rows. FALSE when iprange cannot: the rows are read back from the
 * work file, or left empty when that read is short — a short read is not a list. The output is a pipe, so a full disk
 * cuts it and iprange still exits 0.
 */
function pfb_ip_aggregated_rows(string &$rows): bool {
	global $pfb;
	$in     = (string) @tempnam($pfb['dbdir'], 'pfb_lim_');
	$length = strlen($rows);
	if ($in === '' || @file_put_contents($in, $rows) !== $length) {
		if ($in !== '') {
			@unlink($in);
		}
		return FALSE;
	}
	$rows = '';
	$pipe = popen(escapeshellarg($pfb['iprange'] ?? '/usr/local/bin/iprange') . ' ' . escapeshellarg($in) . ' 2>/dev/null', 'r');
	$made = '';
	$ok   = FALSE;
	if ($pipe !== FALSE) {
		$made = (string) stream_get_contents($pipe);
		$ok   = pclose($pipe) === 0 && str_ends_with($made, "\n");
	}
	if ($ok) {
		$rows = $made;
		@unlink($in);
		return TRUE;
	}
	$made = '';
	$back = @file_get_contents($in);
	@unlink($in);
	if (!is_string($back) || strlen($back) !== $length) {
		return FALSE;
	}
	$rows = $back;
	return FALSE;
}

// The sync status names the alias while any of its lists is over the limit. The '.limit' file of a refused list holds the limit it
// was read with and stays until the list is built again, so a pass that does not read the list keeps the entry.
function pfb_ip_limit_ledger(array $list, string $alias, string $origdir, string $ledger_dir): void {
	$over = [];
	$limit = 0;
	$vtype = (string) ($list['vtype'] ?? '');
	foreach ($list['row'] ?? [] as $row) {
		if (empty($row['url']) || ($row['state'] ?? '') == 'Disabled') {
			continue;
		}
		$header = ($row['header'] ?? '') . $vtype;
		if (is_file("{$origdir}/{$header}.limit")) {
			$over[] = $header;
			$limit = max($limit, (int) @file_get_contents("{$origdir}/{$header}.limit"));
		}
	}
	if ($over === []) {
		pfb_sync_status_close('ip', $alias, 'limit', $ledger_dir);
		return;
	}
	pfb_sync_status_open('ip', $alias, 'limit',
		"[ {$alias} - " . implode(', ', $over) . " ] more than {$limit} networks, the Firewall Maximum Table Entries",
		$ledger_dir);
}

/** @return array<string, int> the time each Custom List in the folders was flagged for a new parse, by the path of its flag */
function pfb_custom_flag_times(string ...$folders): array {
	clearstatcache();
	$times = [];
	foreach ($folders as $folder) {
		foreach (glob("{$folder}/*_custom*.update") ?: [] as $flag) {
			$times[$flag] = (int) @filemtime($flag);
		}
	}
	return $times;
}

// Main pfBlockerNG function
function sync_package_pfblockerng($cron='', ?string &$deferred_by = NULL): bool {
	global $g, $pfb, $pfbarr;
	$deferred_by = NULL;
	$pfb_pending_seen = pfb_pending_changes_token();	// a mark taken after this survives the pass; config is reloaded later, in pfb_global()
	$pfb_scheduled_seen = pfb_scheduled_changes_token();
	// A received policy's apply record moved after this point is left for the next pass.
	// shortcut: second resolution, a receive whose record opens in the pass's first second has it settled here, while its surviving pending mark re-applies it next pass.
	$pfb_pass_started = time();
	// The flags of the Custom Lists before the configuration is read: one set later is for a change this pass does not have.
	$pfb_custom_flags = pfb_custom_flag_times($pfb['dnsdir'], $pfb['denydir'], $pfb['permitdir'], $pfb['matchdir'], $pfb['nativedir']);
	pfb_global();
	pfb_sweep_legacy_debug_copies();
	// A no-demand generation hold skips VIP management; it must not report a conflict from an earlier pass.
	$pfb['dnsbl_vip_conflict'] = array();

	// Preserve the internal bool contract: an unattended trigger=cron force=false
	// deferral is benign and retains TRUE with its durable retry state intact.
	// Operator-triggered requests retain FALSE. CLI callers independently map the
	// by-reference lock identity to PFB_EXIT_LOCKED.
	//
	// Only the two lock guards below set $deferred_by. Stage/publish recovery and
	// GeoIP-swap failures keep FALSE with a NULL reason.
	$pfb_deferral_benign = is_array($cron)
		&& ($cron['trigger'] ?? '') === 'cron'
		&& empty($cron['force']);

	// The update owns scheduler state from before feed selection through final publication.
	// Nested calls made by a scheduled tick reuse its existing dispatcher hold.
	$pfb_dispatch_owner = !isset($GLOBALS['pfb_schedule_dispatch_lock'])
		|| !is_resource($GLOBALS['pfb_schedule_dispatch_lock']);
	$pfb_dispatch_contended = FALSE;
	if (!pfb_schedule_dispatch_begin(0.1, $pfb_dispatch_contended)) {
		if (!$pfb_dispatch_contended) {
			pfb_mark_pending_changes();
			pfb_due_ledger_set_pending('cron', $pfb['dbdir']);
			return FALSE;
		}
		$deferred_by = 'dispatcher-lock';
		// issue #2496: pfblockerng.php exits 1 on a FALSE from this function with no
		// other output, so every guard must name itself or the failure is undiagnosable.
		pfb_logger("\n sync aborted: dispatcher lock unavailable; pending changes retained.\n", 1);
		// issue #2505: feed-pass parity (pfb_feed_pass_begin() raises LOG_NOTICE) --
		// a live wedged lock holder must be visible outside /var/log/pfblockerng.
		logger(LOG_NOTICE, localize_text('Feed pass [ sync ] deferred - the scheduler dispatcher lock is unavailable.'),
			LOG_PREFIX_PKG_PFBLOCKERNG);
		pfb_mark_pending_changes();
		return $pfb_deferral_benign;
	}

	// issue #1175: serialize feed passes. Capture ownership BEFORE acquiring -- only the
	// invocation that transitions the lock releases it (a nested reentrant call no-ops).
	$pfb_feed_pass_owner = !isset($GLOBALS['pfb_feed_pass_lock']);
	$pfb_feed_pass_contended = FALSE;
	if (!pfb_feed_pass_begin('sync', $pfb_feed_pass_contended)) {
		if (!$pfb_feed_pass_contended) {
			pfb_mark_pending_changes();
			pfb_due_ledger_set_pending('cron', $pfb['dbdir']);
			if ($pfb_dispatch_owner) {
				pfb_schedule_dispatch_release();
			}
			return FALSE;
		}
		$deferred_by = 'feed-pass-lock';
		// issue #1277: a lost race must not silently drop the GUI Save/Force --
		// mirror pfblockerng_tick()'s 'cron' deferral so the next tick retries.
		pfb_mark_pending_changes();
		pfb_due_ledger_set_pending('cron', $pfb['dbdir']);
		if ($pfb_dispatch_owner) {
			pfb_schedule_dispatch_release();
		}
		return $pfb_deferral_benign;
	}
	if (!pfb_stage_publish_dir_recover($pfb['dbdir'])) {
		pfb_logger("\n sync aborted: stage/publish recovery failed in {$pfb['dbdir']}; pending changes retained.\n", 1);
		pfb_mark_pending_changes();
		if ($pfb_feed_pass_owner) {
			pfb_feed_pass_release();
		}
		if ($pfb_dispatch_owner) {
			pfb_schedule_dispatch_release();
		}
		return FALSE;
	}
	// A removal reads no GeoIP list, and the Update it ended can have left the swap unfinished (issue #6747)
	if (($pfb['hook_lifecycle'] ?? '') !== 'uninstall' && !pfb_geoip_generation_ready()) {
		pfb_logger("\n sync aborted: GeoIP generation swap in progress; pending changes retained.\n", 1);
		pfb_mark_pending_changes();
		if ($pfb_feed_pass_owner) {
			pfb_feed_pass_release();
		}
		if ($pfb_dispatch_owner) {
			pfb_schedule_dispatch_release();
		}
		return FALSE;
	}

	// issue #3674: a pass that starts suppressed applies a received policy; its own writes into synced sections stay unsent.
	$pfb_sync_absorb = pfb_sync_receive_suppressed();

	if (PfbConfig::read('gen/pfb_dns_listen_vip') === PfbToggle::On
	    || PfbConfig::read('gen/pfb_dns_listen_added') !== ''
	    || PfbConfig::read('gen/pfb_dns_listen_auto4') !== ''
	    || PfbConfig::read('gen/pfb_dns_listen_auto6') !== '') {
		$pfb_listen_lock = pfb_dns_config_lock();
		if ($pfb_listen_lock === NULL) {
			pfb_logger("\n sync aborted: DNS configuration lock unavailable; pending changes retained.\n", 1);
			pfb_mark_pending_changes();
			if ($pfb_feed_pass_owner) {
				pfb_feed_pass_release();
			}
			if ($pfb_dispatch_owner) {
				pfb_schedule_dispatch_release();
			}
			return FALSE;
		}
		try {
			if (!pfb_dns_listen_vips_apply()) {
				pfb_mark_pending_changes();
				pfb_logger("\n DNS listener advertisements could not be written.\n", 2);
			}
		} finally {
			unlock($pfb_listen_lock);
		}
	}

	// issue #3288: opportunistically bring a legacy/still-fresh DNSBL policy
	// state up to date under the held feed-pass lock, before this pass
	// resolves any group's effective mechanism -- refresh pfb_global() only
	// when something actually changed, so its cached policy fields never lag
	// behind config.xml.
	if (pfb_dnsbl_policy_upgrade()) {
		pfb_global();
	}

	// issue #4102: one row per update pass. issue #331: a force-disable is also one GUI notice.
	$pfb_vip_finding = (string) ($pfb['dnsbl_vip_finding'] ?? '');
	if ($pfb_vip_finding !== '') {
		pfb_logger("\n{$pfb_vip_finding}", 1);
		if (!empty($pfb['dnsbl_vip_disabled'])) {
			file_notice('pfBlockerNG DNSBL', $pfb_vip_finding, 'pfBlockerNG', '/pfblockerng/pfblockerng_dnsbl.php', 2);
		}
	}

	// Open the per-run log window for the live viewer (no-op if pfblockerng_sync_cron() already
	// opened it for a Force Check / cron pass -- see pfb_runlog_begin).
	pfb_runlog_begin();

	$pfb['filter_configure']	= FALSE;	// Flag to call filter_configure once

	// ADR-12: TWO pass-scoped accumulators of the names UPDATED this pass,
	// split by side because DNSBL groups are NOT firewall aliases. They feed the
	// 'post' hook's PFB_CHANGED_IP_ALIASES and PFB_CHANGED_DNSBL_GROUPS. Both are
	// initialised empty here so they are always defined at the hook (even on a pass
	// that processes nothing); each is the SINGLE source its post key reads, and each
	// collects names the pass ALREADY decided were updated -- no new tracking
	// machinery. Fed from two existing signals:
	//   * changed_ip_aliases <- the IP-side updated set ($pfb_alias_lists, pfB_*_v4/_v6)
	//     copied in at the tail below.
	//   * changed_dnsbl_groups <- the DNSBL-side per-group feed loop appends the
	//     DNSBL_<group> name only when $pfb['aliasupdate'] is TRUE (a feed in that
	//     group was actually (re)downloaded+parsed -- stays FALSE on file-reuse).
	//     The always-rebuilt specials (DNSBL_IDN/DNSBL_TLD_Allow/DNSBL_Regex) are
	//     added OUTSIDE that loop and are deliberately NOT recorded here.
	// Each is de-duped when emitted. Semantic = "updated this pass" (feeds re-processed
	// / list rebuilt / removed), Reputation-mode-INDEPENDENT (it is NOT $final_alias,
	// which rep mode inflates to all active aliases).
	$pfb['changed_ip_aliases']	= array();
	$pfb['changed_dnsbl_groups']	= array();

	// ADR-38 Amendment 1: ensure the dedicated syslog routing is materialized.
	// pfSense core turns a package's installedpackages/package/<n>/logging block into
	// the syslog.d drop-in (!pfblockerng -> /var/log/pfblockerng_syslog.log), the
	// newsyslog rotation entry, and the Status->System Logs->Packages subtab. But the
	// `pkg add` install path does NOT copy the package XML's <logging> block into that
	// section (only a GUI install does), so register it here, keyed on the
	// configurationfile (channel-independent: pfBlockerNG vs pfBlockerNG-devel).
	$pfb_pkg_logged = FALSE;
	$pfb_log_want = pfb_syslog_logging_want();
	foreach (config_get_path('installedpackages/package', array()) as $pfb_idx => $pfb_pkg) {
		if (($pfb_pkg['configurationfile'] ?? '') !== 'pfblockerng.xml') {
			continue;
		}
		// Write the canonical block when it is missing OR carries STALE values — not only
		// when empty. An upgrade from an older config can leave a row with a wrong
		// facility/filename, a missing 'logtab' (the pre-241302e block, which makes the
		// Packages subtab read "pfBlockerNG-devel"), or a leftover <logsocket> (which would
		// make core regenerate the now-removed in-chroot socket). Replacing the whole block
		// on any mismatch fixes the label and drops the stale logsocket; an already-canonical
		// row is left untouched.
		if (pfb_syslog_logging_needs_update($pfb_pkg['logging'] ?? array(), $pfb_log_want)) {
			config_set_path("installedpackages/package/{$pfb_idx}/logging", $pfb_log_want);
			write_config('[pfBlockerNG] register syslog routing');
		}
		$pfb_pkg_logged = TRUE;
		break;
	}

	// Materialize/refresh the routing when the drop-in is missing — covers a fresh
	// registration AND the #484 lifecycle gap (core runs system_syslogd_start only at
	// install/resync, so a CLI reload / uninstall->redeploy could lose the drop-in).
	// Graceful HUP, not a restart. Emission stays gated live by the log_syslog toggle.
	if ($pfb_pkg_logged && !file_exists('/var/etc/syslog.d/pfblockerng_syslog.log.conf')) {
		require_once('syslog.inc');
		system_syslogd_start(TRUE);
	}

	// A package install, or a boot that has not finished. A normal boot and an upgrade are ordinary
	// passes: pfSense has finished booting before packages start, and an upgrade unsets the install
	// flag before the resync. Both use the same hold.
	if (is_platform_booting() || $g['pfblockerng_install']) {
		if ($pfb['enable'] === PfbToggle::On && $pfb['dnsbl'] === PfbToggle::On && $pfb['unbound_state'] === PfbToggle::On) {
			if (!pfb_dnsbl_web_hold()) {
				pfb_create_dnsbl('enabled');
			}
		}
		else {
			// Package, DNSBL or resolver off: nothing may serve, so strip what an older version left (conf, certificate, NAT, auto-VIP).
			pfb_create_dnsbl('disabled');
		}
		if ($pfb_sync_absorb) {
			pfb_sync_receive_legacy_absorb($pfb['dbdir']);
		}
		$log = 'Sync terminated during boot process.';
		pfb_logger("\n{$log}\nUPDATE PROCESS ENDED\n", 1);
		logger(LOG_INFO, localize_text($log), LOG_PREFIX_PKG_PFBLOCKERNG);
		if ($pfb_feed_pass_owner) {
			pfb_feed_pass_release();
		}
		if ($pfb_dispatch_owner) {
			pfb_schedule_dispatch_release();
		}
		return TRUE;
	}

	$pfb['pass_entered'] = TRUE;	// no guard above skipped this pass: what a package removal reads (issue #6747)

	// ADR-43: normalize the trigger input.
	// Array = new API (explicit request, no deprecation log).
	// String = back-compat (routes through pfb_trigger_request(); deprecated verbs log once).
	if (is_array($cron)) {
		$pfb_req       = $cron;
		$pfb_hook_val  = pfb_req_to_hook_trigger($pfb_req['trigger']);
		$pfb_is_noups  = FALSE;
		$pfb_cron_tick = ($pfb_req['trigger'] === 'cron' && !$pfb_req['force']);
	} else {
		$pfb_cron_str  = (string) $cron;
		$pfb_dep_warn  = pfb_verb_deprecation_warning($pfb_cron_str);
		if ($pfb_dep_warn !== '') {
			pfb_logger("{$pfb_dep_warn}\n", 1);
		}
		$pfb_req       = pfb_trigger_request($pfb_cron_str);
		$pfb_hook_val  = pfb_hook_trigger($pfb_cron_str);
		$pfb_is_noups  = ($pfb_cron_str === 'noupdates');
		// 'update' is the deprecated CLI verb that historically called sync_package_pfblockerng('cron'),
		// so it got $pfb_cron_tick=TRUE and the reuse_dnsbl propagation below fired.
		// Now it reaches here as 'update' → trigger='manual' → cron_tick FALSE.
		// Restore back-compat for this DEPRECATED STRING path only: treat 'update' like 'cron'
		// for the reuse_dnsbl elseif guard. The new ARRAY path stays unaffected (trigger='manual'
		// from pfb_trigger_request('update') keeps cron_tick FALSE there, as intended).
		$pfb_cron_tick = ($pfb_cron_str === 'cron' || $pfb_cron_str === 'update');
	}

	// ADR-12: pre-update hooks. Fire at the TOP of the pass (after the boot/install
	// early-return above, before any feed processing). 'pre' cannot know what changed
	// yet -- nothing is downloaded -- so its context is just the trigger. No enabled
	// 'pre' hook => pfb_run_hooks() returns immediately (byte-identical pass).
	pfb_run_hooks('pre', array('TRIGGER' => $pfb_hook_val));

	$pfb_run_plan = pfb_sync_run_plan(
		$pfb_req,
		$pfb_is_noups,
		$pfb_cron_tick,
		(string) $pfb['config']['pfb_reuse']
	);
	$pfb['reuse']       = $pfb_run_plan['reuse'];
	$pfb['reuse_dnsbl'] = $pfb_run_plan['reuse_dnsbl'];
	if ($pfb_run_plan['save']) {
		$pfb['save'] = TRUE;
	}
	if ($pfb_run_plan['updatednsbl']) {
		$pfb['updatednsbl'] = TRUE;
	}
	if ($pfb_run_plan['clear_masterfiles']) {
		unlink_if_exists("{$pfb['dbdir']}/masterfile");
		unlink_if_exists("{$pfb['dbdir']}/mastercat");
	}

	// $pfb['save'] is final only here (the run plan above can set it), so the start is recorded now, after every early return.
	// Advisory: a failed write never fails the pass; last_start without last_end reads as unfinished.
	pfb_pass_status_record('last_start', $pfb_pass_started, $pfb['save']);

	// Start of pfBlockerNG logging to 'pfblockerng.log'
	if ($pfb['enable'] === PfbToggle::On && !$pfb['save']) {
		$log = " UPDATE PROCESS START [ " . pfb_pkg_ver() . " ]\n";
		pfb_logger("{$log}", 1);
	} else {
		if (!$pfb_is_noups) {
			$log = "\n**Saving configuration**\n";
			pfb_logger("{$log}", 1);
		}
	}

	// Call function for Ramdisk processes.
	pfb_aliastables('conf');

	// #468: keep the DNSBL RAM-disk restore earlyshellcmd in sync with DNSBL state
	// (registered iff DNSBL enabled AND use_mfs_tmpvar; removed + archive deleted else).
	pfb_dnsbl_cache('conf');

	// If table limit not defined, set default to 2M
	if (empty(config_get_path('system/maximumtableentries'))) {
		config_set_path('system/maximumtableentries', '2000000');
		write_config('pfBlockerNG: save max Firewall table entries limit', FALSE);
	}
	$pfb['table_limit'] = config_get_path('system/maximumtableentries');

	// Collect local web gui configuration
	$pfb['weblocal'] = config_get_path('system/webgui/protocol', 'http');
	$pfb['port'] = config_get_path('system/webgui/port');
	if (empty($pfb['port'])) {
		if (config_get_path('system/webgui/protocol') == 'http') {
			$pfb['port'] = '80';
		} else {
			$pfb['port'] = '443';
		}
	}
	$pfb['weblocal'] .= "://127.0.0.1:{$pfb['port']}/pfblockerng/pfblockerng.php";

	// Define Inbound/Outbound action is not user selected.
	$pfb['deny_action_inbound']  = PfbConfig::read('ip/inbound_deny_action');
	$pfb['deny_action_outbound'] = PfbConfig::read('ip/outbound_deny_action');

	$pfb['float']		= PfbConfig::read('ip/enable_float');				// Enable/Disable floating autorules
	$pfb['fw_self']		= PfbConfig::read('ip/fw_self_outbound');			// Also apply outbound autorules to the firewall's own traffic
	$pfb['dup']		= PfbConfig::read('ip/enable_dup');				// Enable remove of duplicate IPs utilizing grepcidr
	$pfb['agg']		= PfbConfig::read('ip/enable_agg');				// Enable aggregation of CIDRs
	$pfb['order']		= PfbConfig::read('ip/pass_order');				// Order of the autorules (registry default order_0, matching the IP-settings UI; an empty value drops user pass-rules on a managed interface — issue #532)
	$pfb['global_log']	= PfbConfig::read('ip/enable_log');				// Enable Global IP logging
	$pfb['suffix']		= PfbConfig::read('ip/autorule_suffix');			// Suffix used for autorules
	$pfb['kstates'] 	= PfbConfig::read('ip/killstates');				// Firewall states removal

	$pfb['ip_ph']		= pfb_filter(PfbConfig::read('ip/ip_placeholder'), PFB_FILTER_IPV4, 'Placeholder IP Address', '127.1.7.7');	// Placeholder IP Address
	// issue #3140/#3144: pfblockerng.sh init prefers the PHP-exported values; its shell
	// config.xml fallbacks remain for boot and hand-run invocations.
	putenv("PFB_IP_PLACEHOLDER={$pfb['ip_ph']}"); putenv('PFB_REENTRY_TIMEOUT=' . pfb_reentry_budget(NULL));
	putenv('PFB_USE_MFS_TMPVAR=' . (config_path_enabled('system', 'use_mfs_tmpvar') ? '1' : '0'));

	// DNSBL settings
	$pfb['dnsbl_ip']	= pfb_dnsblip_action_value($pfb['dnsblconfig']['action'] ?? NULL);	// Enable/Disable IP blocking from DNSBL lists
	$pfb['dnsbl_rule']	= $pfb['dnsblconfig']['pfb_dnsbl_rule'] ?: 'Disabled';		// Auto create a Floating Pass Rule for other Lan subnets
	$pfb['dnsbl_top1m_cnt']	= $pfb['dnsblconfig']['top1m_count']	?: '1000';		// TOP1M whitelist domain setting
	$pfb['dnsbl_top1m_inc']	= $pfb['dnsblconfig']['top1m_inclusion']?: '';			// TOP1M TLDs inclusions for whitelisting
	pfb_dnsbl_ini_inputs();	// the module's ini inputs, derived by the same loader the removal's recovery uses

	// Validate pfB Script variable
	$pfb['dnsbl_top1m_inc'] = pfb_filter($pfb['dnsbl_top1m_inc'], PFB_FILTER_CSV, 'Validate pfB Script variable');

	// Reputation config variables
	$pfb['config_rep'] = config_get_path('installedpackages/pfblockerngreputation/config/0', []);

	// Validate pfB Script variables
	foreach (array(
			'et_update'		=> 'etupdate',					// Force an update of ET categories
			'ccwhite'		=> 'ccwhite',					// Action for whitelist Country category
			'ccblack'		=> 'ccblack',					// Action for blacklist Country category
			'etblock'		=> 'etblock',					// Emerging Threats IQRisk block categories
			'etmatch'		=> 'etmatch',					// Emerging Threats IQRisk match categories
			'p24_max_var'		=> 'max',					// 'Max' variable setting for Reputation
			'p24_dmax_var'		=> 'dmax',					// 'dMax' variable setting for Reputation
			'p24_pmax_var'		=> 'pmax',					// 'pMax' variable setting for Reputation
			'ccexclude'		=> 'ccexclude'					// List of Countries to whitelist
		) as $conf_value => $pfb_value) {

		$pfb_variable = $pfb['config_rep'][$conf_value] ?: 'x';
		if (empty(pfb_filter($pfb_variable, PFB_FILTER_CSV, 'Validate pfB Script variables'))) {
			$pfb[$pfb_value] = 'x';
		} else {
			$pfb[$pfb_value] = $pfb_variable;
		}
	}

	// issue #1896: registered toggle mirrors -- typed PfbToggle via the gateway, not the
	// loop's raw-string-or-'x' shape above (that placeholder exists for the numeric/CSV
	// fields' shell-arg positional integrity; a toggle already has a well-formed enum for
	// every input, so it never needs it).
	$pfb['rep']	= PfbConfig::read('rep/enable_rep');	// Enable/Disable 'Max' Reputation
	$pfb['prep']	= PfbConfig::read('rep/enable_pdup');	// Enable/Disable 'pRep' Reputation
	$pfb['drep']	= PfbConfig::read('rep/enable_dedup');	// Enable/Disable 'dRep' Reputation

	// Starting variable to skip Reputation functions, if no changes are required
	$pfb['repcheck'] = FALSE;
	// issue #1840: unconditional, like $pfb['repcheck'] just above -- the alias-configure
	// loop's suppression-body calls (pfb_ip_suppress_body_active(), v4 site further down,
	// v6 sibling right after it) read this on EVERY pass reachable via
	// `if (!empty($lists) && $pfb['enable'] === PfbToggle::On)`, which has no '!save' guard. A
	// POST-INSTALL/GUI resync (custom_php_resync_config_command sets $pfb['save'] = TRUE
	// before calling this function) still reaches that loop, so this must be seeded here
	// -- not only inside the `!$pfb['save']` download block below, which a save=TRUE pass
	// never enters -- or the key stays undefined (NULL) and TypeErrors the strictly-typed
	// bool parameter.
	$pfb['supp_update'] = FALSE;
	// issue #5704: read once, here. The same state is written where pfb_ip_unapplied is cleared, so a pass that stops keeps the old record.
	$pfb['supp_add_v4'] = FALSE;
	$pfb['supp_add_v6'] = FALSE;
	$pfb['supp_restore_v4'] = FALSE;
	$pfb['supp_restore_v6'] = FALSE;
	$pfb['supp_restore_headers'] = array();
	$pfb['supp_restore_keep_resolution'] = array();
	$pfb['supp_state_write'] = FALSE;
	$pfb['supp_state_now'] = NULL;
	$pfb['supp_apply_failed'] = FALSE;
	if (!$pfb['save'] && $pfb['enable'] === PfbToggle::On) {
		$pfb['supp_state_now'] = pfb_supp_state_current();
		$pfb_supp_plan = pfb_supp_apply_plan(pfb_supp_applied_read(), pfb_supp_maybe_read(), $pfb['supp_state_now']);
		$pfb['supp_add_v4'] = $pfb_supp_plan['add_v4'];
		$pfb['supp_add_v6'] = $pfb_supp_plan['add_v6'];
		$pfb['supp_restore_v4'] = $pfb_supp_plan['restore_v4'];
		$pfb['supp_restore_v6'] = $pfb_supp_plan['restore_v6'];
		$pfb['supp_state_write'] = $pfb_supp_plan['write'];
		if ($pfb['supp_add_v4'] || $pfb['supp_add_v6']) {
			// Before any list is carved, so a pass that stops still recorded what it may have applied.
			if (pfb_supp_maybe_note($pfb['supp_state_now'])) {
				$pfb['supp_update'] = TRUE;
			} else {
				$pfb['supp_add_v4'] = FALSE;
				$pfb['supp_add_v6'] = FALSE;
				$pfb['supp_apply_failed'] = TRUE;
			}
		}
	}
	// $pfb['save'] is used to determine if user pressed "save" button to avoid collision with CRON.

	// For 'script' calls using exec() (used to shorten length of line)
	$elog = ">> {$pfb['log']} 2>&1";


	#################################
	#	Configure ARRAYS	#
	#################################

	$new_aliases		= array();		// An array of aliases (full details)
	$new_aliases_list	= array();		// An array of alias names
	$pfb_alias_lists	= array();		// An array of aliases whose lists were updated during this pass. ('Reputation' disabled)
	$pfb_alias_lists_all	= array();		// An array of all active aliases. ('Reputation' enabled)
	$pfb_geoip_alias_lists	= array();		// GeoIP aliases of the "Changes found" branch, loaded this pass (issue #5211).
	$pfb_dedup_families	= array();		// Alias => family of every Deny alias De-Duplication covers, in configuration order (pfb_ip_dedup_family_walk()).
	$pfb_geoip_origs	= array();		// Non-inverted Deny continent => its saved Continent data (issue #5211, #5680).
	$pfb_alias_members_now	= array();		// IP alias => its member list this pass (recorded once the tables are applied).
	$pfb_alias_members_held	= array();		// IP aliases left as they are this pass: they keep their recorded member list.
	$pfb_ip_unwritten	= array();		// IP aliases whose alias file could not be written: they wait for the next pass.
	$pfb_ip_unapplied_before = pfb_ip_unapplied();	// The aliases that wait since an earlier pass; this one adds its own.
	$pfb_alias_member_files_now	= array();	// IP alias => its members that have a member file this pass.

	$ip_types		= array( 'pfblockernglistsv4' => '_v4', 'pfblockernglistsv6' => '_v6');
	$cont_types		= array( 'countries4' => '_v4', 'countries6' => '_v6');

	#################################
	#	Tracker IDs		#
	#################################

	$pfb['trackerids']	    = array();					// An array of pfBlockerNG Firewall rule Tracker IDs.
	$pfb['last_trackerid']	= 1700000009;				// Pre-defined 'starting' Tracker ID (Only used if duplicates found)
	$pfb['foreign_trackerids'] = pfb_collect_foreign_trackers();	// Tracker IDs already in use by non-pfB rules.


	#########################################
	#	Configure Rule Suffix		#
	#########################################

	// Discover if any rules are autorules (If no autorules found, $pfb['autorules'] is FALSE, skip rules re-order )
	// To configure auto rule suffix. pfBlockerNG must be disabled to change suffix and to avoid duplicate rules
	$pfb['autorules'] = FALSE;
	$action = array('Deny_Both', 'Deny_Inbound', 'Deny_Outbound', 'Match_Both', 'Match_Inbound',
			'Match_Outbound', 'Permit_Both', 'Permit_Inbound', 'Permit_Outbound');

	foreach ($pfb['continents'] as $continent => $pfb_alias) {
		$cont_key = 'pfblockerng' . strtolower(str_replace(' ', '', $continent));
		if (!empty(config_get_path("installedpackages/{$cont_key}/config"))) {
			$continent_config = config_get_path("installedpackages/{$cont_key}/config/0");
			if (!pfb_group_action_valid($continent_config['action'] ?? NULL, 'geoip')) {
				continue;
			}
			if ($continent_config['action'] != 'Disabled' && in_array($continent_config['action'], $action)) {
				$pfb['autorules'] = TRUE;
				break;
			}
		}
	}

	if (!$pfb['autorules']) {
		foreach ($ip_types as $ip_type => $vtype) {
			foreach(config_get_path("installedpackages/{$ip_type}/config", []) as $list) {
				if (!pfb_group_action_valid($list['action'] ?? NULL, 'ipv4')) {
					continue;
				}
				if ($list['action'] != 'Disabled' && in_array($list['action'], $action)) {
					$pfb['autorules'] = TRUE;
					break;
				}
			}
		}
	}

	// Check if the DNSBL auto permit rule or a DNSBL IP action that makes a rule (#5476) is defined. The page keeps both
	// settings when DNSBL, or the permit rule, is switched off: they make no rule then (issue #6233).
	if ($pfb['dnsbl'] === PfbToggle::On && (in_array($pfb['dnsbl_ip'], $action, TRUE)
	    || ($pfb['dnsbl_rule'] != 'Disabled' && !empty($pfb['dnsblconfig']['dnsbl_allow_int'])))) {
		$pfb['autorules'] = TRUE;
	}

	// Configure auto rule suffix.
	$pfb_filter_rules = config_get_path('filter/rule', []);

	// issue #6208: when no group or DNSBL setting makes a rule, the rules made before still have to go, and only those. A
	// Save leaves them to the next Update, which logs what it removes; with the package off every pfB rule goes.
	$pfb['autorules_none'] = !$pfb['autorules'] && $pfb['enable'] === PfbToggle::On;
	if ($pfb['autorules_none'] && !$pfb['save'] && array_filter($pfb_filter_rules, 'pfb_rule_is_pfb_made') !== []) {
		$pfb['autorules'] = TRUE;
	}

	// Collect any pre-existing suffix from an already-deployed pfB_ rule
	// (issue #713 — 'found' must reflect a real match, not stay permanently FALSE).
	$pfb_autorule_suffix = pfb_collect_autorule_suffix($pfb_filter_rules);
	$pfbfound = $pfb_autorule_suffix['found'];
	$pfb_suffix_match = $pfb_autorule_suffix['suffix'];

	// Change suffix only if no pfB rules found and autorules are enabled.
	if ($pfb['autorules'] && !$pfbfound) {
		switch ($pfb['suffix']) {
			case 'autorule':
				$pfb['suffix'] = ' auto rule';
				break;
			case 'standard':
				$pfb['suffix'] = '';
				break;
			case 'ar':
				$pfb['suffix'] = ' AR';
				break;
		}
	} else {
		$pfb['suffix'] = '';
		if ($pfb['autorules']) {
			$pfb['suffix'] = $pfb_suffix_match;	// Use existing suffix match
		}
	}


	#########################################################
	#	Configure INBOUND/OUTBOUND INTERFACES		#
	#########################################################

	// Collect pfSense interface order
	$ifaces = pfb_build_if_list(TRUE, FALSE);

	foreach (array('inbound', 'outbound') as $type) {
		$pfb["{$type}_interfaces"] = $pfb["{$type}_floating"] = array();

		$configured = PfbConfig::read("ip/{$type}_interface");
		if (!empty($configured)) {
			$interfaces = explode(',', $configured);

			// CSV string for 'pfB_' match rules
			$pfb["{$type}_floating"]		= ltrim(implode(',', $interfaces), ',');

			// Assign base rule/interfaces
			if ($pfb['float'] === PfbToggle::On) {
				$pfb['base_rule']		= $pfb['base_rule_float'];
				$pfb["{$type}_interfaces"]	= explode(' ', $pfb["{$type}_floating"]);
			} else {
				$pfb['base_rule']		= $pfb['base_rule_reg'];
				$pfb["{$type}_interfaces"]	= $interfaces;
			}
		}
	}

	#################################################
	#	Clear Removed Lists from Masterfiles	#
	#################################################

	$pfb['sync_master']	= TRUE;		// Process to keep IP Masterfiles in sync with valid Lists from config.conf file
	$pfb['remove']		= FALSE;	// Flag to execute pfctl and rules ordering or reload of DNSBL domains
	$pfb['summary']		= FALSE;	// Execute final summary as a list was removed

	// Don't execute this function when pfBlockerNG is disabled and 'keep blocklists' is enabled.
	if ($pfb['enable'] !== PfbToggle::On && $pfb['keep'] === PfbToggle::On) {
		$pfb['sync_master'] = FALSE;
	}

	$pfb['reserved_header_skips'] = [];	// #3453: this pass's facts; reset here, as pfb_global() also runs mid-pass

	// One process can run several passes: each pass takes its own inventory and builds its own rule templates.
	$pfb['existing'] = $pfb['actual'] = array_fill_keys(array('match', 'permit', 'deny', 'native', 'dnsbl'), array());
	$pfb['custom_deny'] = array();	// Deny Custom List headers, for the pMAX/dMAX passes and the closing report's duplication listings (pfblockerng.sh, pfbcustomlists)
	$pfb['deny_scope']  = array();	// Deny header => what it blocks (both, in, out, alias:<alias>)
	$pfb['alias_scope'] = array();	// Deny alias => the same scope, for the family load
	foreach (array('permit_inbound', 'permit_outbound', 'deny_inbound', 'deny_outbound', 'match_inbound',
	    'match_outbound', 'permit_self', 'deny_self', 'match_self') as $pfb_template) { $pfb[$pfb_template] = array(); }

	if ($pfb['sync_master']) {

		// Find all enabled Continents lists
		foreach ($pfb['continents'] as $continent => $pfb_alias) {
			$cont_key = 'pfblockerng' . strtolower(str_replace(' ', '', $continent));
			if (!empty(config_get_path("installedpackages/{$cont_key}/config")) && $pfb['enable'] === PfbToggle::On) {
				$continent_config = config_get_path("installedpackages/{$cont_key}/config/0");
				if (!pfb_group_action_valid($continent_config['action'] ?? NULL, 'geoip')) {
					continue;
				}
				if ($continent_config['action'] != 'Disabled') {
					foreach ($cont_types as $c_type => $vtype) {
						if (!empty($continent_config[$c_type])) {

							// Force 'Alias Native' setting to any Alias with 'Advanced Inbound/Outbound -Invert src/dst' settings.
							// This will bypass Deduplication and Reputation features.
							if (pfb_dnsbl_toggle_enabled($continent_config['autoaddrnot_in'] ?? '') ||
							    pfb_dnsbl_toggle_enabled($continent_config['autoaddrnot_out'] ?? '')) {
								$pfb['existing']['native'][]		= "{$pfb_alias}{$vtype}";
							}
							else {
								if (strpos($continent_config['action'], 'Match') !== FALSE) {
									$pfb['existing']['match'][]	= "{$pfb_alias}{$vtype}";
								}
								elseif (strpos($continent_config['action'], 'Permit') !== FALSE) {
									$pfb['existing']['permit'][]	= "{$pfb_alias}{$vtype}";
								}
								elseif (strpos($continent_config['action'], 'Deny') !== FALSE) {
									$pfb['existing']['deny'][]	= "{$pfb_alias}{$vtype}";
									$pfb_scope = pfb_ip_recompute_scope($continent_config['action'], "{$pfb_alias}{$vtype}");
									$pfb['deny_scope']["{$pfb_alias}{$vtype}"]  = $pfb_scope;
									$pfb['alias_scope']["{$pfb_alias}{$vtype}"] = $pfb_scope;
								}
								elseif ($continent_config['action'] == 'Alias_Native') {
									$pfb['existing']['native'][]	= "{$pfb_alias}{$vtype}";
								}
							}
						}
					}
				}
			}
		}

		// Find all enabled IPv4/IPv6 lists and DNSBL lists
		// Find all enabled IPv4 'Custom List' header names and check if 'Emerging Threats Update' and 'Custom List Update' needs force updating
		$list_types = array(	'pfblockernglistsv4'		=> '_v4',
					'pfblockernglistsv6'		=> '_v6',
					'pfblockerngdnsbl'		=> '_v4'
					);

		$pfb_invalid = FALSE;
		$pfb_reserved_skips = array();	// issue #1270: headers skipped as reserved (batched into one notice below)
		$pfb_left_out_groups = array();	// issue #4602: IP groups left out for their name (the same)
		$pfb_left_out_seen = array();	// #6313: the same groups and reasons file one notice
		foreach ($list_types as $ltype => $vtype) {
			$lists = array();
			$dnsblip_lists_key = NULL;	// issue #1270: exempts the package's OWN synthesized DNSBLIP row below

			$type_config = config_get_path("installedpackages/{$ltype}/config");
			if (!empty($type_config) && $pfb['enable'] === PfbToggle::On) {
				foreach ($type_config as $list) {
					if (!pfb_group_action_valid($list['action'] ?? NULL, $ltype === 'pfblockerngdnsbl' ? 'dnsbl' : 'ipv4')) {
						continue;
					}

					// If only the 'customlist' is defined. Remove the 'List row' data.
					if (isset($list['row']) && empty($list['row'][0]['url'])) {
						unset($list['row']);
					}

					if (!empty($list['custom'])) {
						$list['row'][] = pfb_dnsbl_custom_row($list['aliasname'], $list['custom']);
					}
					$lists[] = $list;
				}
			}

			// ADD DNSBL IP
			if (($ltype == 'pfblockernglistsv4' || $ltype == 'pfblockernglistsv6') && $pfb['enable'] === PfbToggle::On && $pfb['dnsbl'] === PfbToggle::On
			    && pfb_group_action_valid($pfb['dnsbl_ip'] ?? NULL, 'ipv4') && $pfb['dnsbl_ip'] != 'Disabled') {
				$list = array('aliasname' => 'DNSBLIP');
				$list['action'] = "{$pfb['dnsbl_ip']}";
				$list['autoaddrnot_in']  = $pfb['dnsblconfig']['autoaddrnot_in'] ?? '';	// inverted: Alias Native (issue #4091)
				$list['autoaddrnot_out'] = $pfb['dnsblconfig']['autoaddrnot_out'] ?? '';
				$list['row'][]	= array('format'	=> 'auto',
							'state'		=> 'Enabled',
							'url'		=> "{$pfb['dbdir']}/DNSBLIP{$vtype}.txt",
							'header'	=> 'DNSBLIP');
				$lists[] = $list;
				$dnsblip_lists_key = array_key_last($lists);
			}

			if (!empty($lists)) {
				foreach ($lists as $key => $list) {

					$pfb_left_out_reason = '';
					if ($ltype != 'pfblockerngdnsbl' && pfb_ip_group_left_out($list, $pfb_left_out_reason)) {
						if ($list['action'] != 'Disabled') {
							$pfb_left_out_shown = preg_replace('/[^\w .-]/', '?', $list['aliasname']) . " ({$ltype})";
							$pfb_left_out_groups[] = $pfb_left_out_shown;
							$pfb_left_out_seen[] = $pfb_left_out_shown . "\t" . $pfb_left_out_reason;
						}
						continue;
					}

					// Remove any spaces or special characters in existing Aliasnames
					if (preg_match("/\W/", $list['aliasname'])) {
						$pfb_invalid = TRUE;
						$list['aliasname'] = preg_replace("/\W/", '', $list['aliasname']);
						config_set_path("installedpackages/{$ltype}/config/{$key}/aliasname", $list['aliasname']);
					}

					if (isset($list['row']) && $list['action'] != 'Disabled') {

						// Force 'Alias Native' setting to any Alias with 'Advanced Inbound/Outbound -Invert src/dst' settings.
						// This will bypass Deduplication and Reputation features.
						if ($list['action'] != 'unbound' && (pfb_dnsbl_toggle_enabled($list['autoaddrnot_in'] ?? '') ||
						    pfb_dnsbl_toggle_enabled($list['autoaddrnot_out'] ?? ''))) {
							$list['action'] = 'Alias_Native';
						}

						foreach ($list['row'] as $hkey => $row) {

							// issue #1270: normalize (same \W-strip as before) + reject a header
							// colliding with a package-owned name; the DNSBLIP synthesized row is exempt.
							// Cast: a row missing 'header' (foreign config) is NULL, which TypeErrors below.
							$pfb_norm_hdr = pfb_normalize_row_header((string) ($row['header'] ?? ''));
							if ($pfb_norm_hdr['reserved_error'] !== '' && $key !== $dnsblip_lists_key) {
								$pfb_reserved_skips[] = "{$pfb_norm_hdr['header']} ({$ltype})";
								continue;
							}

							if ($pfb_norm_hdr['changed']) {
								$pfb_invalid	= TRUE;
								$row['header']	= $pfb_norm_hdr['header'];
								config_set_path("installedpackages/{$ltype}/config/{$key}/row/{$hkey}/header", $row['header']);
							}

							if ($ltype == 'pfblockerngdnsbl') {
								$header = "{$row['header']}";
							} else {
								$header = "{$row['header']}{$vtype}";
							}

							// Collect enabled lists
							if (!empty($row['url']) && $row['state'] != 'Disabled') {
								if (strpos($list['action'], 'Match') !== FALSE) {
									$pfb['existing']['match'][]	= "{$header}";
								}
								elseif (strpos($list['action'], 'Permit') !== FALSE) {
									$pfb['existing']['permit'][]	= "{$header}";
								}
								elseif (strpos($list['action'], 'Deny') !== FALSE) {
									$pfb['existing']['deny'][]	= "{$header}";
									$pfb_alias_name = "pfB_{$list['aliasname']}{$vtype}";
									$pfb_scope = pfb_ip_recompute_scope($list['action'], $pfb_alias_name);
									$pfb['deny_scope'][$header]           = $pfb_scope;
									$pfb['alias_scope'][$pfb_alias_name]  = $pfb_scope;
									if (isset($row['custom'])) {
										$pfb['custom_deny'][]	= $header . (pfb_ip_custom_list_resolved($list, TRUE, TRUE) ? ' resolved' : '');
									}
								}
								elseif ($list['action'] == 'Alias_Native') {
									$pfb['existing']['native'][]	= "{$header}";
								}
								elseif ($list['action'] == 'unbound') {
									$pfb['existing']['dnsbl'][]	= "{$header}";
								}
							}
						}
					}
				}
			}
		}

		// Save any existing Alias/Header names that have spaces or special characters
		if ($pfb_invalid) {
			write_config('pfBlockerNG: Remove spaces/special characters in Alias/Header names');
		}

		$pfb['reserved_header_skips'] = $pfb_reserved_skips;	// #3453: effective-policy facts

		// issue #1270: one batched notice for every header skipped as reserved this pass
		if (!empty($pfb_reserved_skips)) {
			$pfb_reserved_msg = 'pfBlockerNG: skipped reserved header(s) (collides with a package-owned name): ' . implode(', ', $pfb_reserved_skips);
			pfb_logger("\n\nURGENT:\n    {$pfb_reserved_msg}\n", 1);
			file_notice('pfBlockerNG Header', $pfb_reserved_msg, 'pfBlockerNG', '/pfblockerng/pfblockerng_category_edit.php', 2);
		}

		// The same groups and reasons file one notice (#6313), the way the system proxy
		// notice is filed only while it is not already standing. The record is under dbdir: a dismissed
		// notice stays dismissed, and a RAM disk drops it on reboot so the next Update files it again.
		sort($pfb_left_out_seen, SORT_STRING);
		$pfb_left_out_now = implode("\n", $pfb_left_out_seen);
		$pfb_left_out_record = "{$pfb['dbdir']}/ip_group_left_out";
		$pfb_left_out_was = is_file($pfb_left_out_record) ? (string) file_get_contents($pfb_left_out_record) : NULL;
		if (!empty($pfb_left_out_groups)) {
			$pfb_left_out_msg = 'pfBlockerNG: IP group(s) left out, the name is reserved by pfBlockerNG: ' . implode(', ', $pfb_left_out_groups) . '. Rename them to use them.';
			pfb_logger("\n\nURGENT:\n    {$pfb_left_out_msg}\n", 1);
			if ($pfb_left_out_now !== $pfb_left_out_was) {
				file_notice('pfBlockerNG IP Group', $pfb_left_out_msg, 'pfBlockerNG', '/pfblockerng/pfblockerng_category.php?type=ipv4', 2);
			}
		}
		if ($pfb_left_out_now === '') {
			if (is_file($pfb_left_out_record)) {
				@unlink($pfb_left_out_record);
			}
		} else {
			@file_put_contents($pfb_left_out_record, $pfb_left_out_now);
		}

		// If 'TLD' enabled and TLD Blacklists are defined, add to enabled DNSBL lists
		if ($pfb['dnsbl_tld_wildcard']) {
			$tld_wildcard_blacklist = pfb_text_area_decode($pfb['dnsblconfig']['tld_wildcard_blacklist'], TRUE, FALSE, TRUE);
			if (!empty($tld_wildcard_blacklist)) {
				$pfb['existing']['dnsbl'][] = 'DNSBL_TLD';
			}
		}

		// issue #1250: matchgendir artifacts (dMax outputs, ccwhite exempt, ET match) match no
		// config header, so the per-type sweep below can't reap them -- own keep-list/sweep,
		// logged like that sweep so orphan cleanup stays visible in pfblockerng.log.
		$pfb_matchgen_reaped = pfb_matchgen_reap($pfb['existing']['deny'], $pfb['ccwhite'] == 'match', $pfb['matchgendir']);
		if (!empty($pfb_matchgen_reaped)) {
			pfb_logger("\n[ Removing 'matchgen' \tArtifact(s) : " . implode(',', $pfb_matchgen_reaped) . ' ]', 1);
		}

		// Add enabled 'DNSBL Blacklist categories'
		if (isset($pfb['blconfig']) &&
		    $pfb['blconfig']['blacklist_enable'] != 'Disable' &&
		    !empty($pfb['blconfig']['blacklist_selected'])) {

			$selected = array_flip(explode(',', $pfb['blconfig']['blacklist_selected'])) ?: array();
			foreach ($pfb['blconfig']['item'] as $item) {

				if (isset($selected[$item['xml']]) && !empty($item['selected'])) {
					$categories = explode(',', $item['selected']) ?: array();
					foreach ($categories as $category) {
						if (!empty($category)) {
							$category = str_replace('-', '_', $category);
							$pfb['existing']['dnsbl'][] = "{$item['title']}_{$category}";
						}
					}
				}
			}
		}

		// Collect all .txt file names for each list type
		$list_types = array(	'match' => $pfb['matchdir'], 'permit' => $pfb['permitdir'], 'deny' => $pfb['denydir'],
					'native' => $pfb['nativedir'], 'dnsbl' => $pfb['dnsdir']);

		// Collect all previouly downloaded filename headers
		foreach ($list_types as $pftype => $pfbfolder) {

			$pfb_files = glob("{$pfbfolder}/*.txt");
			foreach ($pfb_files as $pfb_list) {
				$pfb['actual'][$pftype][] = basename($pfb_list, '.txt');
			}

			$results = array_diff($pfb['actual'][$pftype], $pfb['existing'][$pftype]);

			// Remove the DNSBL Orig files of feeds that are not configured. A configured feed keeps its last download, also when
			// its list is not staged (issue #6195).
			if ($pftype == 'dnsbl') {
				$orig_keep = array_flip($pfb['existing'][$pftype]);
				foreach (glob("{$pfb['dnsorigdir']}/*.orig") ?: array() as $pfb_orig) {
					$orig = basename($pfb_orig, '.orig');
					if (!isset($orig_keep[$orig])) {
						unlink_if_exists("{$pfb['dnsorigdir']}/{$orig}.*");
					}
				}
			}

			if (empty($results)) {
				continue;	// No changes required
			}

			$f_result = implode(',', $results);
			if (empty(pfb_filter($f_result, PFB_FILTER_CSV, 'Failed to complete sync of Feeds'))) {
				pfb_logger("\nFailed to complete sync of Feeds!", 1);
				continue;
			}

			$log = "\n[ Removing '{$pftype}' \tList(s) : {$f_result} ]";
			pfb_logger("{$log}", 1);

			// Process to remove lists from IP Masterfile/DB folder if they are not referenced any longer
			switch ($pftype) {
				case 'deny':
					// Script to Remove un-associated List(s)
					exec("{$pfb['script']} remove x x x {$f_result} {$elog}");
					// issue #1084: drop each removed header's recompute snapshot too, else it
					// outlives this removal and feeds the next recompute pass phantom content.
					// repcheck: a removal must trigger the recompute pass that drops the
					// header's masterfile rows (memberlist completeness).
					foreach ($results as $pfb_removed_header) {
						pfb_ip_recompute_forget_header($pfb_removed_header, $pfb['snapdir'], $pfb['origdir']);
						pfb_ip_recompute_request($pfb, TRUE);
					}
					$pfb['summary'] = $pfb['remove'] = TRUE;
					break;
				case 'match':
				case 'permit':
				case 'native':
					foreach ($results as $pfb_result) {
						if (!empty(pfb_filter($pfb_result, PFB_FILTER_WORD, "Remove un-associated List - {$pftype}"))) {
							unlink_if_exists("{$pfbfolder}/{$pfb_result}.txt");
							unlink_if_exists("{$pfb['origdir']}/{$pfb_result}.*");
							// A DNSBL IP list that changes its folder is read again: an older copy can be in the new one (issue #4091).
							if ($pfb['dnsbl'] === PfbToggle::On && in_array($pfb_result, array('DNSBLIP_v4', 'DNSBLIP_v6'), TRUE)) {
								pfb_dnsblip_mark_reprocess($pfb['dnsbl_ip'], substr($pfb_result, -3));
							}
						} else {
							pfb_logger("\nFailed to remove Native Feed [$pfb_result}]", 1);
						}
					}
					$pfb['summary'] = $pfb['remove'] = TRUE;
					break;
				case 'dnsbl':
					foreach ($results as $pfb_result) {
						if (!empty(pfb_filter($pfb_result, PFB_FILTER_WORD, "Remove un-associated List - {$pftype}"))) {
							unlink_if_exists("{$pfb['dnsorigdir']}/{$pfb_result}.*");
						} else {
							pfb_logger("\nFailed to remove DNSBL Feed [{$pfb_result}]", 1);
						}
					}

					// The lists are built again below; an update that waits for a configured feed keeps its marker (issue #4090).
					$pfb_waiting = array_intersect(
						array_map(static fn(string $mark): string => basename($mark, '.update'), glob("{$pfb['dnsdir']}/*.update") ?: array()),
						$pfb['existing']['dnsbl'] ?? array());
					$pfb_waiting_since = array_map(static fn(string $mark): int => @filemtime("{$pfb['dnsdir']}/{$mark}.update") ?: time(), $pfb_waiting);
					rmdir_recursive("{$pfb['dnsdir']}");
					safe_mkdir("{$pfb['dnsdir']}");
					foreach ($pfb_waiting as $pfb_key => $pfb_result) {
						touch("{$pfb['dnsdir']}/{$pfb_result}.update", $pfb_waiting_since[$pfb_key]);
					}

					pfb_logger("\n ** DNSBL Changes found, Reloading...\n", 1);
					$pfb['reuse_dnsbl'] = 'on';
					break;
			}

			// An alias that loses a removed list is rebuilt by the member-list check in the alias build below
			// (pfb_alias_members_changed()): a removed list's header no longer appears in its member list.
		}

		// Remove orphaned IP "original" feed files -- but ONLY for feeds no longer CONFIGURED,
		// never merely because a .txt is currently missing. The .orig is the cached download the
		// reparse/reuse path re-reads, and a configured feed can legitimately have no .txt this
		// pass (reuse/reparse, an empty or all-filtered result), so keying on .txt would delete a
		// live feed's source. origdir is shared by deny/permit/match/native, so reconcile it ONCE
		// against the union of those types' configured headers ($existing, built from config
		// above): a removed feed has no config entry, so its <header>.orig (+ change-detect probe
		// + sidecars) is deleted -- otherwise it lingers forever in the IPv4/6 "Last Updated List
		// Summary" (pfb_list_orig_by_mtime lists every *.orig). Sibling of the DNSBL dnsorigdir
		// prune above.
		$ip_orig_keep = array_flip(array_merge(
			$pfb['existing']['deny']   ?? [], $pfb['existing']['permit'] ?? [],
			$pfb['existing']['match']  ?? [], $pfb['existing']['native'] ?? []
		));
		foreach (glob("{$pfb['origdir']}/*.orig") ?: [] as $pfb_orig) {
			// {header}.orig (sync baseline) and {header}.md5.orig (change-detect probe) belong to
			// the same feed; strip the probe infix so a live feed's probe file is not mistaken for
			// an orphan (a removed feed's probe file is still swept by the {header}.* unlink).
			$header = basename($pfb_orig, '.orig');
			if (str_ends_with($header, '.md5')) {
				$header = substr($header, 0, -4);
			}
			if (!isset($ip_orig_keep[$header])) {
				unlink_if_exists("{$pfb['origdir']}/{$header}.*");
			}
		}
	}

	#########################################################
	#	Clear Match/Pass/ET/Original Files/Folders	#
	#########################################################

	// When pfBlockerNG is Disabled and 'Keep Blocklists' is Disabled.
	// Runtime toggles are enums; any state other than On disables this path.
	if ($pfb['enable'] !== PfbToggle::On && $pfb['keep'] !== PfbToggle::On && !$pfb['install']) {
		$log = "\n  Removing DB Files/Folders \n";
		pfb_logger("{$log}", 1);
		pfb_clear_contents();
	}

	#################################################
	#	Create IP Suppression Txt File		#
	#################################################

	if ($pfb['enable'] === PfbToggle::On && $pfb['supp'] === PfbToggle::On) {
		pfb_create_suppression_file();
	}

	#########################################
	#	DNSBL - Processes		#
	#########################################

	if (!$pfb['save']) {
		$log = "\n===[  DNSBL Process  ]================================================\n";
		pfb_logger("{$log}", 1);
	}

	// Define DNSBL arrays and variables
	$pfb['alias_dnsbl_all']		= array();	// Array of all DNSBL aliases
	$pfb['alias_dnsbl_configured']	= NULL;		// Only a complete source configuration can prove deletion.
	$dnsbl_tld_group_counts		= array();	// Deferred DNSBL group counts for TLD-mode statistics
	$pfb['domain_update']		= FALSE;	// Flag to signal update Unbound
	$pfb_reload_count_high		= FALSE;
	$pfb['dnsbl_publish_failed']	= FALSE;	// Fixed TOP1M/manifest publication failed; suppress reload
	$pfb['dnsbl_publish_refused']	= FALSE;	// The new lists do not fit in RAM alone: they wait, and if built in this pass so do whitelist and ini
	$pfb['dnsbl_accounting_failed']	= FALSE;
	$pfb['dnsbl_stats_unread']	= FALSE;
	$pfb['dnsbl_data_failed']	= FALSE;
	$pfb_accounting_reconciled	= FALSE;
	$pfb_dnsbl_published		= FALSE;	// issue #3539: this pass published a new DNSBL manifest
	// Lists an earlier Update built and did not publish, or published and did not load into the resolver: it ended partway,
	// or the publication failed. They are published and loaded in this pass.
	$pfb_dnsbl_unapplied		= file_exists("{$pfb['dbdir']}/pfb_dnsbl_unapplied");
	$pfb_dnsbl_held		= file_exists("{$pfb['dbdir']}/pfb_dnsbl_held");	// tried again each Update; an unchanged set does not reload
	$pfb_dnsblip_permit		= NULL;		// Header => TRUE when only Permit rows use it; NULL: this pass reads no DNSBL row
	$pfb['unapplied_write_failed']	= FALSE;	// pfb_unapplied_write() has logged in this pass
	$pfb_py_feeds			= array();	// ADR-06: per-feed manifest rows [header,group,log] for pfb_unbound_python_sources()
	$pfb_dnsbl_rows			= 0;		// configured feeds, those this pass has no list of included
	$safesearch_update		= FALSE;	// Flag: SafeSearch CSV changed -> force an Unbound restart (issue #149)
	$pfb_fp_old			= null;		// Fingerprint of loaded input files BEFORE this pass (null => DNSBL not active this pass)

	$dnsbl_error = FALSE;
	if ($pfb['enable'] === PfbToggle::On && $pfb['dnsbl'] === PfbToggle::On && !$pfb['save']) {

		// Terminate if DNSBL VIP is empty (issue #3539: the ports matter only while a block answers with the VIP)
		if (!empty($pfb['dnsbl_vip_demand']) && (empty($pfb['dnsbl_port']) || empty($pfb['dnsbl_port_ssl']))) {
			$log = "\n\n===[  DNSBL Ports are not defined. Exiting  ]======\n";
			pfb_logger("{$log}", 1);
			$dnsbl_error = TRUE;
		}
	}

	if ($pfb['enable'] === PfbToggle::On && $pfb['dnsbl'] === PfbToggle::On && !$pfb['save'] && !$dnsbl_error) {
		$pfb_dnsblip_permit = array();
		$configured = array();
		$config_complete = TRUE;
		$source_groups = config_get_path('installedpackages/pfblockerngdnsbl/config', array());
		if (!is_array($source_groups)) {
			$config_complete = FALSE;
		} else {
			foreach ($source_groups as $source_group) {
				if (!is_array($source_group) || empty($source_group['aliasname'])
				    || !pfb_group_action_valid($source_group['action'] ?? NULL, 'dnsbl')) {
					$config_complete = FALSE;
					break;
				}
				$configured[] = 'DNSBL_' . $source_group['aliasname'];
			}
		}
		$blacklist = $pfb['blconfig'] ?? array();
		if (!is_array($blacklist)) {
			$config_complete = FALSE;
		} elseif (!empty($blacklist['blacklist_selected'])) {
			$selected = array_flip(explode(',', $blacklist['blacklist_selected']));
			if (!is_array($blacklist['item'] ?? NULL)) {
				$config_complete = FALSE;
			} else {
				foreach ($blacklist['item'] as $item) {
					if (!is_array($item) || empty($item['xml'])) {
						$config_complete = FALSE;
						break;
					}
					if (isset($selected[$item['xml']])) {
						unset($selected[$item['xml']]);
					} else {
						continue;
					}
					if (!empty($item['selected'])) {
						if (empty($item['title'])) {
							$config_complete = FALSE;
							break;
						}
						$configured[] = 'DNSBL_' . $item['title'];
					}
				}
				if ($selected !== array()) {
					$config_complete = FALSE;
				}
			}
		}
		if ($config_complete) {
			$pfb['alias_dnsbl_configured'] = array_values(array_unique($configured));
		}

		// A folder, pipe or link at these names is removed before they are read. A regular file stays.
		foreach (array($pfb['unbound_py_sources'] ?? '', $pfb['unbound_py_top1m'] ?? '', "{$pfb['dnsbldir']}/pfb_py_reload") as $pfb_data_name) {
			if ($pfb_data_name === '') {
				continue;
			}
			$pfb_data_stat = @lstat($pfb_data_name);
			if ($pfb_data_stat !== FALSE && ($pfb_data_stat['mode'] & 0170000) !== 0100000) {
				pfb_remove_nofollow($pfb_data_name);
			}
		}

		if ((config_get_path('installedpackages/pfblockerngdnsbl/config') != null) ||
		    (config_get_path('installedpackages/pfblockerngblacklist/blacklist_enable') == 'Enable')) {

			$dnsbl_missing = FALSE;

			// Collect existing DNSBL group statistics
			// SQLite3 Database format [ group name, updated timestamp, total domain count, total blocked count ]

			$pfb['dnsbl_info_stats'] = array();
			if (file_exists("{$pfb['dnsbl_info']}")) {
				pfb_logger("\n Loading DNSBL Statistics...", 1);

				$db_handle = pfb_open_sqlite(1, 'Reading DNSBL database');
				if ($db_handle) {
					$result = $db_handle->query("SELECT * FROM dnsbl;");
					if ($result) {
						while ($res = $result->fetchArray(SQLITE3_ASSOC)) {
							$pfb['dnsbl_info_stats'][] = $res;
						}
					}
				}
				else {
					pfb_logger(" FAILED", 1);
					// A plain file stays: it is busy, or a transaction in it was cut off.
					// Missing would rebuild from the last download and use up a due list's .update.
					if (!pfb_stats_db_is_plain($pfb['dnsbl_info'])) {
						pfb_stats_db_remove($pfb['dnsbl_info']);
						$dnsbl_missing = TRUE;
					} else {
						$pfb['dnsbl_stats_unread'] = TRUE;
					}
				}

				pfb_close_sqlite($db_handle);
				pfb_logger(" completed", 1);
			}
			else {
				$dnsbl_missing = TRUE;
			}


			// ADR-65: the health check reads the manifest boundary directly.
			if (pfb_dnsbl_manifest_missing($pfb)) {
				$dnsbl_missing = TRUE;
			}

			if ($dnsbl_missing) {
				$log = "\n Missing DNSBL stats and/or Unbound DNSBL files - Rebuilding\n";
				pfb_logger("{$log}", 1);
				$pfb['reuse_dnsbl'] = 'on';
				$pfb_reload_sentinel = "{$pfb['dnsbldir']}/pfb_py_reload";
				$pfb_sentinel_high = FALSE;
				$pfb_applied_high = FALSE;
				pfb_unbound_py_marker_generation($pfb_reload_sentinel, $pfb_sentinel_high);
				$pfb_reload_applied = pfb_unbound_py_marker_generation("{$pfb_reload_sentinel}.applied", $pfb_applied_high);
				// Either number past the limit, with the Resolver on, forces a restart. That restart
				// starts the count again. While the Resolver is off, the same restart would repeat
				// on every Update, and nothing rewrites the module's file.
				if (($pfb_sentinel_high || $pfb_applied_high) && $pfb['unbound_state'] === PfbToggle::On) {
					$pfb_reload_count_high = TRUE;
				} elseif (!pfb_own_file($pfb_reload_sentinel) && $pfb_reload_applied > 0) {
					pfb_unbound_py_replace($pfb_reload_sentinel, "{$pfb_reload_applied}\n");
				}
				pfb_dnsbl_reload_mark();
			}

			// SafeSearch
			pfb_logger("\n Loading DNSBL SafeSearch...", 1);
			$safesearch_hosts = array();
			$pfb['safesearch_tlds'] = array();
			$safesearch_types = array(	array( 'safesearch_enable',	'Enable',	'safesearch'),
							array( 'safesearch_youtube',	'Strict',	'youtube_restrict'),
							array( 'safesearch_youtube',	'Moderate',	'youtube_restrictmoderate'),
							array( 'safesearch_doh',	'Enable',	'doh')
							);

			$safesearch_update = $pfb_found = FALSE;
			$CNAME_LOG = '';

			// Remove deprecated firefox conf file
			if (file_exists("{$pfb['dnsbldir']}/pfb_dnsbl.firefoxdoh.conf")) {
				unlink_if_exists("{$pfb['dnsbldir']}/pfb_dnsbl.firefoxdoh.conf");
				$safesearch_update = TRUE;
			}

			foreach ($safesearch_types as $safe_type) {
				if ($pfb[$safe_type[0]] == $safe_type[1]) {
					$pfb_found = TRUE;

					// SafeSearch DoH validation (Add/remove comment '#' to DoH entries)
					if ($safe_type[0] == 'safesearch_doh') {
						$doh_file = file($pfb["dnsbl_{$safe_type[2]}"]);
						if (!empty($doh_file)) {
							$doh_file_final = '';
							foreach ($doh_file as $host) {
								if (strpos($host, '#') !== FALSE) {
									$host = ltrim(str_replace('#', '', $host));
								}

								$doh_found = FALSE;
								if (!empty($pfb['safesearch_doh_list'])) {
									foreach ($pfb['safesearch_doh_list'] as $doh) {
										if (strpos($host, $doh) !== FALSE) {
											$doh_found = TRUE;
											break;
										}
									}
								}
								if (!$doh_found) {
									$doh_file_final .= "# {$host}";
								} else {
									$doh_file_final .= "{$host}";
								}
							}
							if (!empty($doh_file_final)) {
								@file_put_contents($pfb["dnsbl_{$safe_type[2]}"], $doh_file_final, LOCK_EX);
							}
						}
					}


					// pfBlockerNG <= 3.2.x wrote the SafeSearch CNAMEs (duckduckgo /
					// pixabay) to a native Unbound-mode local-data conf and included it.
					// The CNAME redirect is now done in Python (issue #149), so drop any
					// leftover native conf on upgrade (its include line is stripped in
					// pfb_unbound_dnsbl()).
					unlink_if_exists("{$pfb['dnsbldir']}/pfb_dnsbl.{$safe_type[2]}.conf");

					$safesearch_file = file($pfb["dnsbl_{$safe_type[2]}"]);
					if (!empty($safesearch_file)) {
						foreach ($safesearch_file as $host) {

							if (str_starts_with($host, '#')) {
								continue;
							}

							$line = str_replace('"', '', strstr($host, '"', FALSE));
							$host_ip = trim(str_replace('A ', '', strstr($line, 'A ', FALSE)));
							$domain = strstr($line, ' ', TRUE);
							if (str_starts_with($domain, 'www.')) {
								$domain = substr($domain, 4);
							}

							if (strpos($line, ' A ') !== FALSE) {
								$safesearch_hosts[$domain]['A'] = $host_ip;
							} elseif (strpos($line, ' AAAA ') !== FALSE) {
								$safesearch_hosts[$domain]['AAAA'] = $host_ip;

							// CNAME SafeSearch (duckduckgo.com / pixabay.com): redirected in
							// Python via a cache-planted CNAME the iterator chases (issue
							// #149). Store a 'cname' entry; the CSV writer below bakes the
							// target's A/AAAA as the #2 fallback.
							} elseif (strpos($line, ' CNAME ') !== FALSE) {
								$cname = trim(str_replace('CNAME ', '', strstr($line, 'CNAME', FALSE)));
								$safesearch_hosts[$domain]['A'] = 'cname';
								$safesearch_hosts[$domain]['AAAA'] = $cname;
							} elseif (strpos($line, 'always_nxdomain') !== FALSE) {
								$safesearch_hosts[$domain]['nxdomain'] = '';
							}
						}
					}

				}
				elseif (file_exists("{$pfb['dnsbldir']}/pfb_dnsbl.{$safe_type[2]}.conf")) {
					unlink("{$pfb['dnsbldir']}/pfb_dnsbl.{$safe_type[2]}.conf");
					$safesearch_update = TRUE;
				}
			}

			// Python mode create a CSV list of SafeSearch hosts
			if (!empty($safesearch_hosts)) {
				$ss_rows = '';
				foreach ($safesearch_hosts as $host => $data) {
					$v4 = $v6 = '';
					// CNAME redirect: bake the target's current A/AAAA as the #2
					// fallback (issue #149); the freshness cron keeps them current.
					if (($data['A'] ?? '') === 'cname') {
						list($v4, $v6) = pfb_ss_resolve_target($data['AAAA'] ?? '');
					}
					$ss_rows .= pfb_ss_csv_rows($host, $data, $v4, $v6);
				}

				if ($ss_rows !== pfb_own_content($pfb['unbound_py_ss'])) {
					if (pfb_unbound_py_replace($pfb['unbound_py_ss'], $ss_rows)) {
						$safesearch_update = TRUE;
						pfb_dnsbl_reload_mark();
					} else {
						pfb_dnsbl_data_failed();
					}
				}
			}
			else {
				// SafeSearch off (no hosts): drop the CSV. If one existed, flag a
				// change so Unbound RESTARTS and the module clears its loaded
				// safeSearchDB (issue #149 -- init-only; the data swap won't clear it,
				// so without this a disabled SafeSearch keeps redirecting until restart).
				if (file_exists("{$pfb['unbound_py_ss']}")) {
					$safesearch_update = TRUE;
				}
				unlink_if_exists(dirname($pfb['unbound_py_ss']) . '/pfb_py_ss.*');
			}

			// Wildcard whitelist SafeSearch domains (Unbound mode only)
			$pfb_whitelist = '';


			$s_log = ' disabled';
			if ($pfb_found) {
				$s_log = ' enabled';
			}
			pfb_logger("{$s_log}{$CNAME_LOG}", 1);

			// Fingerprint the Python-loaded input files BEFORE this pass rewrites them.
			// issue #1255: pfb_dnsbl_reload_fingerprint() narrows the path set (excludes
			// data/zone) in TLD mode instead of nulling the whole comparison -- see its
			// docblock.
			$pfb_fp_old = pfb_dnsbl_reload_fingerprint($pfb);

			// Collect Whitelist, create string, and save to file (for grep -vF -f cmd)
			pfb_logger("\n Loading DNSBL Whitelist...", 1);
			$pfb_white = pfb_text_area_decode($pfb['dnsblconfig']['whitelist'], TRUE, FALSE, TRUE);
			if (!empty($pfb_white)) {
				foreach ($pfb_white as $line) {
					if (!empty($line)) {
						$wildcard = FALSE;
						if (str_starts_with($line, '.')) {
							$line = pfb_strip_wildcard_marker($line, 'DNSBL Whitelist');
							if (pfb_is_blank($line)) {
								continue;
							}
							$wildcard = TRUE;
						}

						// Remove 'www.' prefix
						if (str_starts_with($line, 'www.')) {
							$line = substr($line, 4);
						}

						if ($wildcard) {
							$pfb_whitelist .= ".{$line},,\n,{$line},,\n";
						} else {
							$pfb_whitelist .= ",{$line},,\n,www.{$line},,\n";
						}
					}
				}
			}

			//  Added due to SWC Feed
			$pfb_whitelist .= ",localhost.localdomain,,\n";

			@file_put_contents("{$pfb['dnsbl_supptxt']}", $pfb_whitelist, LOCK_EX);
			pfb_logger(" completed", 1);



			// Call TOP1M whitelist process
			if ($pfb['dnsbl_top1m'] === PfbToggle::On) {
				pfb_logger("\n Loading TOP1M Whitelist...", 1);

				// Check if TOP1M database and the detector's raw baseline exist.
				if (pfb_top1m_refresh_needed($pfb['dbdir'])) {
					// Check if TOP1M download already in progress
					exec('/bin/ps -wax', $result_cron);
					if (!preg_grep("/pfblockerng[.]php\s+al/", $result_cron)) {
						$log = "\n TOP1M Database downloading ( approx 21MB ) ... Please wait ...\n";
						pfb_logger("{$log}", 1);
						pfb_top1m_fetch_if_needed($pfb['dbdir']);

						// Download attempted above (blocking exec) -- top-1m.csv still
						// missing means the fetch failed (404/timeout/invalid). Warn
						// rather than silently keeping (or wiping) any prior whitelist
						// (issue #886); pfblockerng_top1m() below is not invoked when a
						// previous whitelist exists and no top-1m.update marker was set.
						// Not unit-tested: this exec()'s a real download attempt --
						// deep pfSense-runtime integration is the live-VM smoke's job
						// (tests/php/README.md "Out of scope"; ADR-04).
						if (!file_exists("{$pfb['dbdir']}/top-1m.csv")) {
							pfb_logger("\n  TOP1M: feed download failed -- keeping the previous TOP1M whitelist (if any).\n", 2);
						}
					}
					else {
						$log = "\n TOP1M download already in process...\n";
						pfb_logger("{$log}", 1);
					}
				}

				// Process TOP1M database
				if (pfb_top1m_apply_reprocess_if_ready($pfb['dbdir'], 'pfblockerng_top1m')) {
					$pfb['reuse_dnsbl'] = 'on';
					pfb_dnsbl_reload_mark();
					pfb_logger("\n DNSBL - TOP1M changes found - Rebuilding!\n", 1);
				}
				pfb_logger(" completed", 1);
			}
			pfb_logger("\n", 1);

			// List of invalid Domains to skip parsed failed logging function
			$dnsbl_skip = array_flip (array('broadcasthost',
							'local',
							'localhost',
							'<pre>',
							'Vault',
							'Site',
							'list',
							'::1',
							':',
							'ip6-localhost',
							'ip6-localnet',
							'ip6-mcastprefix',
							'ip6-allnodes',
							'ip6-allrouters',
							'ip6-allhosts'
							));

			// List of Alienvault OTX Indicator Types
			$alienvault_types = array_flip(array('domain', 'hostname', 'URL'));

			// Collect feeds and custom list configuration and format into one array ($lists).
			$lists = array();

			// Add DNSBL Category to '$lists array'
			if (isset($pfb['blconfig']) &&
			    $pfb['blconfig']['blacklist_enable'] != 'Disable' &&
			    !empty($pfb['blconfig']['blacklist_selected'])) {

				$bl_count = 0;
				$bl_validate = FALSE;

				$selected = array_flip(explode(',', $pfb['blconfig']['blacklist_selected'])) ?: array();
				foreach ($pfb['blconfig']['item'] as $item) {
					$type = "{$item['xml']}";

					if (isset($selected[$type]) && !empty($item['selected'])) {

						$bl_count++;
						$categories = explode(',', $item['selected']) ?: array();

						$list			= array();
						$list['aliasname']	= "{$item['title']}";
						$list['action']		= 'unbound';
						$list['logging']	= pfb_dnsbl_blacklist_logging($pfb['blconfig']);
						// issue #3648: the Category page has no "TOP1M Whitelist" box -- TOP1M
						// never filters a content category (popular sites are what it lists).
						$list['filter_top1m']	= '';

						$feedname	= strtolower($item['title']);
						$update_flag	= "{$pfb['dbdir']}/{$feedname}/{$feedname}.update";

						foreach ($categories as $category) {

							// Replace dash to underscore in Header name
							$category = str_replace('-', '_', $category);

							if (!empty($category)) {
								$pfb_dnsblip_permit["{$item['title']}_{$category}"] = FALSE;	// also when its download below fails
								$list['row'][] = array(	'format'	=> 'auto',
											'state'		=> 'Enabled',
											'url'		=> "{$pfb['dbdir']}/{$type}/{$type}_{$category}",
											'header'	=> "{$item['title']}_{$category}"
											);

								// If update available set Update flag for each selected Category
								if (file_exists("{$update_flag}")) {
									touch("{$pfb['dnsdir']}/{$item['title']}_{$category}.update");
								}
								// issue #4101: a category has no schedule of its own; its new database makes it due in a scheduled pass.
								if (file_exists("{$pfb['dnsdir']}/{$item['title']}_{$category}.update")) {
									$pfb['scheduled_selected_ids']["dnsbl:{$item['title']}_{$category}"] = TRUE;
								}
							}
						}
						unlink_if_exists("{$update_flag}");

						if (isset($list['row'])) {
							$lists[] = $list;
						}

						// Check if Blacklist database has not been previously downloaded
						if (!is_dir("{$pfb['dbdir']}/{$type}") ||
						    is_dir("{$pfb['dbdir']}/{$type}") && (count(scandir("{$pfb['dbdir']}/{$type}")) <= 2)) {
							if (!is_array($bl_validate)) {
								$bl_validate = array();
							}
							$bl_validate[$type] = $item['size'];
						}
					}
				}

				// Download Blacklist databases that are not previously downloaded
				if ($bl_validate) {

					// Create commandline arguments for download script
					$bl_string = $bl_sources = '';
					foreach ($bl_validate as $type => $size) {
						$bl_string	.= ",{$type}";
						$bl_sources	.= " {$type} (~{$size}MB) |";
					}

					if (!empty(pfb_filter($bl_string, PFB_FILTER_CSV, 'Blacklist database commandline arguments'))) {
						$bl_string	= ltrim($bl_string, ',');
						$bl_sources	= rtrim($bl_sources, ' |');

						// Check if Blacklist download already in progress
						exec('/bin/ps -wax', $result_cron);
						if (!preg_grep("/pfblockerng[.]php\s+?(bl|bls)/", $result_cron)) {

							$log = "\nDownloading Blacklist Database(s) [{$bl_sources} ] ... Please wait ...\n";
							pfb_logger("{$log}", 1);
							pfb_reentry_exec('bls', ['scheduled', $bl_string], NULL, $pfb_return);

							if (is_array($pfb_return)) {
								foreach ($pfb_return as $return_output) {
									pfb_logger("{$return_output}\n", 1);
								}

								// On download failure, remove the associated Blacklist category
								// by matching the feed NAME in the child's output line, not the
								// stdout-line index (the child skips already-downloaded/some feeds,
								// so the index does not map to $lists) — #711.
								$lists = pfb_prune_failed_bl_lists($lists, $pfb_return);
							}
						}
						else {
							$log = "\nBlacklist Database download already in process... Try again later...\n";
							pfb_logger("{$log}", 1);

							// Remove Blacklist Category updates until database download is completed
							while ($bl_count != 0) {
								array_pop($lists);
								$bl_count--;
							}
						}
					}
					else {
						pfb_logger("\n Invalid Blacklist arguments [{$bl_string}]", 1);
					}
				}
				else {
					pfb_logger(" Blacklist database(s) ... exists.\n", 1);
				}
			}

			foreach (config_get_path('installedpackages/pfblockerngdnsbl/config', []) as $list) {
				if (!pfb_group_action_valid($list['action'] ?? NULL, 'dnsbl')) {
					continue;
				}
				// If only the 'customlist' is defined. Remove the 'List row' data.
				if (isset($list['row']) && empty($list['row'][0]['url'])) {
					unset($list['row']);
				}

				if (!empty($list['custom'])) {
					$list['row'][] = pfb_dnsbl_custom_row($list['aliasname'], $list['custom']);
				}

				// Move DNSBL Group to primary position before the Blacklist settings
				if ($list['order'] == 'primary') {
					$list_primary = array();
					$list_primary[] = $list;
					$lists = array_merge($list_primary, $lists);
				} else {
					$lists[] = $list;
				}
			}

			// issue #1494: the empty-header skip message below reads $logtab before
			// its per-row assignment when the very first row hits that branch.
			$logtab = '';

			foreach ($lists as $list) {

				// Reset variables once per alias
				$pfb['aliasupdate']	= FALSE;		// Flag to signal changes to alias
				$pfb['domain_clear']	= FALSE;		// Flag to signal no Aliases defined or all Aliases disabled.
				$alias_cnt		= 0;
				// issue #1048: per-alias-pass failure flag -- a sibling feed's success must
				// never close a DIFFERENT feed's still-open download-failure ledger entry.
				$pfb_dl_failed		= FALSE;
				// issue #1958: per-alias-pass script state is independent for each alias.
				$pfb_script_state = ['failed' => FALSE];

				$alias = "DNSBL_{$list['aliasname']}";
				if (empty(pfb_filter($alias, PFB_FILTER_WORD, 'DNSBL - Processes'))) {
					pfb_logger("\n Invalid Aliasname:{$list['aliasname']}, *skipping*", 1);
					continue;
				}
				// issue #3648: the Group's "TOP1M Whitelist" box, carried into every feed's manifest row.
				$filter_top1m = $list['filter_top1m'] ?? NULL;

				if ($list['action'] != 'Disabled' && isset($list['row'])) {
					$pfb['alias_dnsbl_all'][]	= "{$alias}";

					// cURL Source Interface (sets CURLOPT_INTERFACE) — per-DNSBL-group
					// field, mirrors the IP loop. Previously $srcint was undefined here
					// (only assigned later in the IP loop), so the configured interface was
					// silently ignored on DNSBL ingest (#712). '?? '' keeps a legacy DNSBL
					// config with no srcint field warning-free.
					$srcint = $list['srcint'] ?? '' ?: FALSE;

					// DNSBL Advanced Tunable - (Pre/Post Script processing) — issue #1926:
					// pickers were saved but never executed; mirrors the IP loop.
					$pfb_dnsbl_script_pre  = pfb_list_script_path($list, 'dnsbl', 'pre');
					$pfb_dnsbl_script_post = pfb_list_script_path($list, 'dnsbl', 'post');
					foreach ($list['row'] as $key => $row) {
						$pfb_row_script_pre  = $pfb_dnsbl_script_pre;
						$pfb_row_script_post = $pfb_dnsbl_script_post;
						if (!empty($row['url']) && $row['state'] != 'Disabled') {

							// Empty header field validation check
							$header		= pfb_filter($row['header'], PFB_FILTER_WORD, 'DNSBL - Processes');
							if (empty($header)) {
								$log = "\n[ " . pfb_redact_url($row['url']) . " ]{$logtab} Header Field cannot be empty. *Skipping* \n";
								pfb_logger("{$log}", 2);
								continue;
							}
							$pfb_dnsbl_rows++;
							$header_esc	= escapeshellarg($header);

							// issue #5638: an ET IQRisk feed is an IP feed; its download is not read here. One saved before the
							// group page refused it (an older config, a sync) is skipped, and the group's other Sources load.
							if (!isset($row['custom']) && pfb_feed_url_is_et_iqrisk($row['url'])) {
								pfb_dnsbl_et_iqrisk_skip($header);
								continue;
							}

							$rev_format	= FALSE;	// Host style format is reversed
							$domain_data_ip	= array();	// Array of IPs found in feed
							$domain_data_ip6 = array();	// Array of IPv6 IPs found in feed
							$domain_data	= '';		// List of Domains found in feed

							// If row is a custom_list, set flag.
							if (isset($row['custom'])) {
								$custom = TRUE;
							} else {
								$custom = FALSE;
							}

							// ADR-31: per-row action → manifest mode.
							// 'action' is a dynamic per-row key (like 'custom') — read
							// directly; default/absent ⇒ 'Deny' (deny path, byte-identical).
							// Config storage freeze (ADR-28): only 'Permit'/'Deny' are stored;
							// absent is treated as 'Deny'.
							$mode = (($row['action'] ?? '') === 'Permit') ? 'permit' : 'deny';
							// issue #4109: the address files of a Permit row stay for a switch back to Deny; the deny table is made
							// without them, unless a Deny row has the same Header and so the same files.
							$pfb_dnsblip_permit[$header] = $mode === 'permit' && ($pfb_dnsblip_permit[$header] ?? TRUE);

							// issue #3288: resolve the group's effective mechanism ONCE --
							// Default/group-Default live-inherits the global mechanism,
							// Override always does, otherwise the group's own explicit
							// choice; $legacy live-projects a still-legacy box's historical
							// VIP markers so effective behaviour never depends on migration
							// timing (replaces the old unconditional-override precedence).
							$effective = pfb_dnsbl_effective_logging(
								$list['logging'] ?? NULL,
								$pfb['dnsbl_global_log'],
								$pfb['dnsbl_global_mode'],
								$pfb['dnsbl_policy_legacy']
							);

							// issue #3291: single mapping shared with the built-in manifest flag
							// (pfb_dnsbl_mechanism_flag) -- no second policy model.
							$logging_type	= pfb_dnsbl_mechanism_flag($effective);

							// Determine 'list' details (return array $pfbarr)
							pfb_determine_list_detail($list['action'], $header, 'pfblockerngdnsblsettings', '0');
							$pfbadv		= $pfbarr['adv'];
							$pfbfolder	= $pfbarr['folder'];
							$pfborig	= $pfbarr['orig'];
							$pfbreuse	= $pfbarr['reuse'];
							$logtab		= $pfbarr['logtab'];

							$txt_exists	= file_exists("{$pfbfolder}/{$header}.txt");
							// A row with nothing staged (RAM-disk boot, staging folder cleared) is rebuilt, never dropped. One that is
							// not due keeps its schedule: rebuilt from its previous download, or left for its schedule without one.
							$pfb_feed_due	= pfb_schedule_feed_selected('dnsbl', $header);
							$scheduled_selected = !$txt_exists || $pfb_feed_due;
							$pfb_unstaged_not_due = !$txt_exists && !$pfb_feed_due;
							$reuse_unset	= $pfbreuse == '';
							$staging_current_generation = pfb_dnsbl_rules_current(
								pfb_dnsbl_staging_first_line("{$pfbfolder}/{$header}.txt"),
								"{$pfborig}/{$header}.rules");
							if (!$scheduled_selected) {
								if ($reuse_unset) {	// a rebuild of all lists parses this row, so its scripts run (issue #6196)
									$pfb_row_script_pre = $pfb_row_script_post = FALSE;
								}
								$staging_current_generation = TRUE;
							}

							// issue #1960/#1278: a configured pre/post script re-runs its transform
							// every pass, but the Hold contract ("download once, never again") is
							// protected ONLY by this fast path -- so the script term may push a row
							// off it solely when a local '.orig' baseline exists to reparse (routes
							// to the existing local-reuse branch below, never the network). No
							// baseline -> stay on the fast path. A Hold row with nothing staged is routed below.
							// (the #1083 stale-generation re-call below is a DIFFERENT question
							// and stays deliberately ungated -- see the comment there).
							$pfb_dnsbl_verbatim_reuse = pfb_dnsbl_verbatim_reuse_active(
								$txt_exists,
								$scheduled_selected && file_exists("{$pfbfolder}/{$header}.update"),
								$scheduled_selected && file_exists("{$pfbfolder}/{$header}.fail"),
								$reuse_unset,
								$staging_current_generation);
							$pfb_dnsbl_reuse_decision = pfb_dnsbl_script_reuse_decision(
								$pfb_dnsbl_verbatim_reuse, $pfb_row_script_pre, $pfb_row_script_post,
								"{$pfborig}/{$header}.orig");
							$pfb_dnsbl_user_script = $pfb_dnsbl_reuse_decision['has_user_script'];
							$pfb_dnsbl_script_reparse = $pfb_dnsbl_reuse_decision['reparse'];

							if ($pfb_dnsbl_reuse_decision['verbatim']) {


								if ($row['state'] == 'Hold') {
									$log = "\n[ {$header} ]{$logtab} static hold.";
								} else {
									$log = "\n[ {$header} ]{$logtab} exists.";
								}
								pfb_logger("{$log}", 1);

								// Collect existing list stats
								$lists_dnsbl_all[]	= "{$row['header']}.txt";
								// ADR-31: delegate to pfb_feed_manifest_row() (deny default).
								// ADR-31: pass $mode derived from per-row 'action' (above).
								$pfb_py_feeds[]		= pfb_feed_manifest_row(
									$header, $alias, $logging_type,
									$custom ? 'user' : 'feed',
									$mode, $filter_top1m);
								// issue #1162/#1261: pfb_count_lines() returns NULL on a read
								// failure -- 0 preserves the exec()-era fallback.
								$alias_cnt		= pfb_dnsbl_alias_count_verbatim("{$pfbfolder}/{$header}.txt", $alias_cnt);
							}
							else {
								// #1083/#1960: this branch is entered when the fast-path check above
								// is FALSE -- either the FILE-STATE conditions rejected verbatim reuse
								// (staging generation, txt/update/fail existence, reuse toggle), OR
								// they all held but $pfb_dnsbl_script_reparse pushed the row off the
								// fast path (a configured script with a local '.orig' baseline to
								// reparse). Rebuild via the same reparse-from-.orig machinery a Reload
								// uses, never a network refetch when .orig is available.
								// issue #1960: this re-call is deliberately NOT gated by
								// $pfb_dnsbl_user_script/$pfb_dnsbl_script_reparse -- it answers a
								// DIFFERENT question than the fast path above ("among the file-state
								// conditions, was stale staging generation the ONLY reason reuse was
								// rejected?"). A stale-generation .txt with a configured script still
								// re-runs its pre-script on this cheaper reparse (the
								// normalize/reuse-skip call below is FALSE anyway here, since
								// $downloaded_fresh is FALSE); gating this call would only force an
								// unneeded network refetch for that case, silently changing #1083's
								// Rebuild / pfb_dnsbl_hold_stale_rebuild_skip /
								// pfb_dnsbl_stale_rebuild_converge_txt behaviour that nobody asked for.
								$stale_generation_rebuild = !$staging_current_generation &&
									pfb_dnsbl_verbatim_reuse_active(
										$txt_exists,
										file_exists("{$pfbfolder}/{$header}.update"),
										file_exists("{$pfbfolder}/{$header}.fail"),
										$reuse_unset,
										TRUE);
								// issue #1278: OR in the script-reparse route so a scripted row with
								// a local '.orig' baseline reuses it (Reload, never a network
								// refetch).
								// A Hold row with nothing staged is rebuilt from its previous download; with none it has no copy left to hold and is fetched below.
								// issue #4090: with an '.update' marker the last download is out of date, so a rebuild of all lists fetches this one.
								$pfbreuse_effective = (($pfbreuse == 'on' || $pfb_unstaged_not_due) && !file_exists("{$pfbfolder}/{$header}.update")) ||
									$stale_generation_rebuild || $pfb_dnsbl_script_reparse || (!$txt_exists && $row['state'] == 'Hold');
								if (!$txt_exists && !empty($pfb['scheduled_runtime_cron']) && !$custom
								    && !file_exists("{$pfborig}/{$header}.orig")
								    && pfb_unstaged_fetch_skipped($header, $logtab, $pfb_feed_due)) {
									continue;
								}

								if ($stale_generation_rebuild) {
									$log = "\n[ {$header} ]{$logtab} Rebuild";
								} elseif ($pfbreuse_effective && file_exists("{$pfborig}/{$header}.orig")) {
									$log = "\n[ {$header} ]{$logtab} Reload";
								} else {
									$log = "\n[ {$header} ]{$logtab} Downloading update";
								}
								pfb_logger("{$log}", 1);
								$file_dwn = "{$pfborig}/{$header}";
								$orig_content_stale = FALSE;
								$downloaded_fresh = FALSE;

								// issue #1278: Hold means "download once, never again" -- skip the network
								// fallback entirely and retry next pass; staging stays untouched.
								if (pfb_dnsbl_hold_stale_rebuild_skip($stale_generation_rebuild, $row['state'] == 'Hold', file_exists("{$file_dwn}.orig"))) {
									pfb_logger(" -- Hold: staying held, no baseline to reparse.\n", 1);
									continue;
								}

								if (!$custom) {
									pfb_logger(' .', 1);

									// Allow cURL SSL downgrade 'Flex' if user configured.
									$pflex = FALSE;
									if ($row['state'] == 'Flex') {
										$pflex = TRUE;
									}

									// Determine if list needs to be downloaded or reuse previously downloaded file.
									if ($pfbreuse_effective && file_exists("{$file_dwn}.orig")) {
										// File exists/reuse
										if (!$txt_exists) {
											pfb_unstaged_reload_complete('dnsbl', $header, $pfbfolder, $row['state'] == 'Hold', $pfb_feed_due);
										}
										pfb_logger(' completed .', 1);
									} else {
										// Download file
										if (!(pfb_download(new PfbDownloadRequest(
											listUrl: $row['url'],
											downloadPath: $file_dwn,
											flex: $pflex,
											header: $header,
											format: $row['format'],
											logType: 1,
											versionType: '',
											timeout: 300,
											type: '',
											username: '',
											password: '',
											sourceInterface: $srcint,
											extraHeaders: array(),
										))->success)) {

											// Determine reason for download failure
											pfb_download_failure($alias, $header, $pfbfolder, $row['url'], $row['format'], '');
											// ADR-61: keyed on $alias (pfB_/DNSBL_-prefixed), not $header --
											// the widget's deep-link match needs that prefix (issue #998).
											// issue #1048: close moves to once-per-alias-pass below, so a
											// sibling feed's success can never mask this failure.
											$pfb_dl_failed = TRUE;
											pfb_download_ledger_failure('dnsbl', $alias, $header, $pfb['dbdir']);

											// Keep the last good list at any failure count: reprocess the previous download,
											// else keep a list staged for the current generation; with neither, publish nothing.
											if (file_exists("{$file_dwn}.orig")) {
												pfb_logger("\n  Restoring previously downloaded file\n ", 2);
												$orig_content_stale = TRUE;
											} else {
												if ($txt_exists && $staging_current_generation) {
													pfb_logger("\n  Keeping the published list\n ", 2);
													$lists_dnsbl_all[]	= "{$row['header']}.txt";
													$pfb_py_feeds[]		= pfb_feed_manifest_row(
														$header, $alias, $logging_type,
														$custom ? 'user' : 'feed',
														$mode, $filter_top1m);
													$alias_cnt		= pfb_dnsbl_alias_count_verbatim("{$pfbfolder}/{$header}.txt", $alias_cnt);
												}
												continue;
											}
										}
										else {
											// Clear any previous download fail marker
											unlink_if_exists("{$pfbfolder}/{$header}.fail");
											$downloaded_fresh = TRUE;
											if (!empty($pfb['scheduled_runtime_cron'])) {
												pfb_schedule_state_record_outcome(
													"dnsbl:{$header}", PfbScheduleTerminalResult::Success,
													(string) ($pfb['schedule_state_dir'] ?? '/usr/local/etc')
												);
											}
										}
									}
								}
								else {
									// Collect custom list data.
									$custom_list = pfb_text_area_decode($row['custom'], FALSE, TRUE, TRUE);
									@file_put_contents("{$file_dwn}.orig", $custom_list, LOCK_EX);
									unset($custom_list);
								}

								// issue #1797: normalize once per file; the parse below reads .norm
								// (raw .orig on normalize failure). A fresh download whose NORMALIZED
								// content is byte-identical to the previous pass reuses the staged
								// '.txt' the same way the verbatim-reuse branch does. Not in a
								// rebuild of all lists: it needs every group's count.
								$pfb_norm = pfb_feed_normalize("{$file_dwn}.orig", NULL, TRUE);
								if (pfb_dnsbl_norm_reuse_skip($downloaded_fresh, (bool) $custom, $orig_content_stale,
								    $pfb_norm['changed'], file_exists("{$pfbfolder}/{$header}.txt"), $staging_current_generation,
								    $pfb_dnsbl_user_script) && $reuse_unset) {
									pfb_logger("\n[ {$header} ]{$logtab} unchanged after normalization.", 1);
									$lists_dnsbl_all[]	= "{$row['header']}.txt";
									// ADR-31: same manifest-row shape as the verbatim-reuse branch above.
									$pfb_py_feeds[]		= pfb_feed_manifest_row(
										$header, $alias, $logging_type,
										$custom ? 'user' : 'feed',
										$mode, $filter_top1m);
									$alias_cnt		= pfb_dnsbl_alias_count_norm_skip("{$pfbfolder}/{$header}.txt", $alias_cnt);
									unlink_if_exists("{$pfbfolder}/{$header}.update");
									// The staged list already matches this normalization: restore the record the
									// deferred call dropped, so the next download of the same bytes is not parsed again.
									pfb_dnsbl_rules_write("{$file_dwn}.orig");
									pfb_feed_normalize_commit($pfb_norm);
									continue;
								}

								// The row's last known-good list stays live (manifest row and alias count) when a
								// pre-script or the build fails.
								$pfb_serve_last_good = static function () use (&$lists_dnsbl_all, &$pfb_py_feeds, &$alias_cnt,
								    $row, $header, $alias, $logging_type, $custom, $mode, $filter_top1m, $pfbfolder): void {
								    $lists_dnsbl_all[] = "{$row['header']}.txt";
								    $pfb_py_feeds[] = pfb_feed_manifest_row(
								        $header, $alias, $logging_type, $custom ? 'user' : 'feed', $mode, $filter_top1m);
								    $alias_cnt = pfb_dnsbl_alias_count_script_failure("{$pfbfolder}/{$header}.txt", $alias_cnt);
								};
								// issue #1926: DNSBL pre-script runs on a staged copy of the
								// normalized output (#1925 shape); a failed transform keeps the
								// last known-good staging and the '.update' marker for retry.
								$pfb_parse_path = $pfb_norm['path'];
								$pfb_staged_path = NULL;
								if ($pfb_row_script_pre && is_file("{$pfb_row_script_pre}")) {
									pfb_logger("\nExecuting pre-script: {$list['script_pre']}\n", 1);
									$pfb_pre = pfb_list_pre_script_run($pfb_norm['path'], "{$file_dwn}.pre",
									    $pfb_row_script_pre, $list['script_pre'], $header,
									    escapeshellarg("{$file_dwn}.pre") . " dnsbl {$elog}");
									if (!$pfb_pre['ok']) {
										// issue #1958: pre-script failure genuinely served last-known-good --
										// mark it in the ledger (distinct 'script' stage, never 'download') and
										// retry the transform on the next ordinary pass via the '.update' marker.
										pfb_dnsbl_script_failure_continue($alias,
										    "[ {$alias} - {$header} ] Pre-script FAIL - serving last known-good",
										    $pfb['dbdir'], "{$pfbfolder}/{$header}.update", $pfb_script_state,
										    $staging_current_generation, "{$pfbfolder}/{$header}.txt", $pfb_serve_last_good);
										continue;
									}
									$pfb_parse_path = $pfb_pre['path'];
									$pfb_staged_path = $pfb_pre['path'];
								}

								$run_once = $csv_parser = FALSE;
								$csv_type = '';
								$ipcount = $ip_cnt = $ip_cnt6 = 0;
								$ip_decision = ['count' => 0, 'loggable' => FALSE];
								$ip6_decision = ['count' => 0, 'loggable' => FALSE];
								$pfb_scheme_skipped = 0;	// ADR-22: per-feed strict scheme/path skips
								$dnsbl_lineno = 0;		// issue #1004: per-line counter for the parse-error detail sink
								$pfb['feed_notice_budget'] = array();	// this feed's notices, capped (pfb_log_feed_notice())
								unset($pfb['parse_fail_rows']["{$pfb['dnsbl_parse_err']}|{$header}"]);
								// issue #4272: a custom list is the user's own; only an explicit Adblock header makes it Adblock.
								$abp_feed = $custom ? pfb_dnsbl_feed_has_abp_header($pfb_parse_path) : pfb_dnsbl_feed_is_abp($pfb_parse_path);
								$abp_regex_budget = PFB_ABP_REGEX_IP4_MAX_EXPANSIONS;
								$feed_oversize = 0;	// lines over PFB_FEED_MAX_LINE_BYTES, skipped

								// Parse downloaded file for Domain names
								$pfb_parse_ok = FALSE;	// both files opened and every row written
								if (($fhandle = @fopen($pfb_parse_path, 'r')) !== FALSE) {
									if (($dhandle = @fopen("{$pfbfolder}/{$header}.bk", 'w')) !== FALSE) {
										$pfb_parse_ok = TRUE;
										while (($line = pfb_feed_fgets($fhandle, $feed_oversize)) !== FALSE) {

											// issue #1004: incremented every iteration, regardless of outcome
											$dnsbl_lineno++;

											// Collect original line
											$oline = $line;

											// Issue #946: strip a UTF-8 BOM before ANY per-line classification -- the
											// control-line skip, the ADR-62 per-line capture guard and the CSV
											// autodetection below do not handle a BOM themselves; a BOM-led first line
											// would be misclassified by all three. $oline keeps the original bytes for
											// the parse-error log. This also strips a BOM from captured ABP-shaped
											// lines before their verbatim passthrough to Python -- intentional and
											// harmless (Python's parser is byte-oriented too).
											$line = pfb_dnsbl_strip_bom($line);

											$line = pfb_dnsbl_scrub_line($line);

											// ADR-06 fact 7 / ADR-62: an ABP network anchor or
											// hosts-line target that is itself an IP address is
											// pulled to the firewall alias here -- never passed to
											// Python (no double-handling, no leak) -- checked BEFORE
											// the generic verbatim capture below. An Adblock feed's IPs come only
											// from its Adblock rules (issue #4272).
											if ($pfb['dnsbl_ip'] != 'Disabled' && (!$abp_feed || pfb_dnsbl_is_abp_rule_line($line))) {
												$abp_ip = pfb_dnsbl_abp_extract_ip($line);
												// FALSE is an invalid address; a zone ('%em0') names an interface of one machine.
												if ($abp_ip === FALSE || str_contains($abp_ip, '%')) {
													pfb_parse_fail_log($header, $line, $oline, $pfb['dnsbl_parse_err'], $dnsbl_lineno);
													continue;
												}
												if ($abp_ip !== '') {
													if (!str_contains($line, $abp_ip)) {
														pfb_log_feed_notice("\n  IP literal decoded: [ {$line} ] -> [ {$abp_ip} ]");
													}
													if (pfb_dnsbl_collect_feed_ip(explode('/', $abp_ip, 2)[0], $abp_ip, $custom, $domain_data_ip, $domain_data_ip6)) {
														$ipcount++;
													}
													continue;
												}
												// issue #3434: an IPv4-shaped regex rule also feeds its CIDRs to the IP table; the line still goes to Python.
												$abp_regex_before = $abp_regex_budget;
												$abp_cidrs = pfb_dnsbl_abp_regex_ip4_cidrs($line, $header, $abp_regex_budget);
												if ($abp_regex_before > 0 && $abp_regex_budget === 0) {
													pfb_logger("\n[ {$header} ] IPv4 regex rule limit (" . PFB_ABP_REGEX_IP4_MAX_EXPANSIONS . ") reached; any further rule adds no addresses\n", 2);
												}
												foreach ($abp_cidrs as $abp_cidr) {
													if (pfb_dnsbl_collect_feed_ip(explode('/', $abp_cidr, 2)[0], $abp_cidr, $custom, $domain_data_ip, $domain_data_ip6)) {
														$ipcount++;
													}
												}
											}

											// ADR-62 Decision 2: any self-identifying ABP shape (||/@@
											// anchors, /regex/[$opts], ##-family) is captured BEFORE
											// CSV autodetection and URL/path/'?'-query stripping (which
											// would otherwise truncate/mangle them) and written VERBATIM
											// to the '.bk'/'.txt' staging file; the manifest builder
											// copies it to the '.raw' and Python's build() routes it to
											// parse_abp() (never a domain/IP/path anchor -> silently
											// skipped).
											if (pfb_dnsbl_is_abp_rule_line($line)) {
												$domain_data = pfb_dnsbl_ndjson_emit_row(PfbDnsblRowKind::Abp, $line);
												if (!pfb_dnsbl_concat_write_ok(@fwrite($dhandle, $domain_data), $domain_data)) {
													$pfb_parse_ok = FALSE;
													break;
												}
												continue;
											}

											// issue #5425: an AdGuard HTML filter ('site$$script[...]', '$@$') and an element-hiding row
											// with a non-ASCII site name block no host. Dropped here, or the plain reader would cut a
											// name or an address out of them.
											if (!$custom && preg_match('~^[A-Za-z0-9._,\~*\x80-\xFF-]+(?:\$@?\$|#@?(?:\$\?|[?%$])?#)~', $line) === 1) {
												continue;
											}

											// issue #4272: an Adblock feed's other lines are dropped (path rules such as
											// '.imgur.com/lumbar.gif'), except a hostname, a hosts line or a hostname mask.
											if ($abp_feed) {
												$abp_kept = pfb_dnsbl_abp_feed_line($line);
												if ($abp_kept === NULL) {
													continue;
												}
												if ($abp_kept[0] === PfbDnsblRowKind::Abp) {
													$domain_data = pfb_dnsbl_ndjson_emit_row(...$abp_kept);
													if (!pfb_dnsbl_concat_write_ok(@fwrite($dhandle, $domain_data), $domain_data)) {
														$pfb_parse_ok = FALSE;
														break;
													}
													continue;
												}
												$line = $abp_kept[1];
											}

											// If 'tab' character found, replace with whitespace
											if (strpos($line, "\x09") !== FALSE) {
												$line = str_replace("\x09", ' ', $line);
											}

											// If '%20' found, remove.
											if (strpos($line, '%20') !== FALSE) {
												$line = str_replace('%20', '', $line);
											}

											// Remove comment lines and special format considerations. Checked
											// BEFORE the generic '!'/'//' skip below since these side effects
											// (hpHosts end marker, Spamhaus format, h3x CSV header) must run.
											if (str_starts_with($line, '#')) {
												$pfb_hash_class = pfb_dnsbl_hash_line_classify($line);
												// Exit (hpHosts) when end of domain names found.
												if ($pfb_hash_class['stop']) {
													break;
												}

												// Spamhaus format validation
												if ($pfb_hash_class['rev_format']) {
													$rev_format = TRUE;
												}

												if ($pfb_hash_class['csv_type'] !== NULL) {
													$csv_type	= $pfb_hash_class['csv_type'];
												}
												if ($pfb_hash_class['csv_parser']) {
													$csv_parser	= TRUE;
												}
												continue;
											}

											// ADR-62 Decision 4: universal control-line skip
											// (blank / '!' / '//' / non-IPv6 '[...]'); the '#'
											// classifier above already ran (side effects). A
											// bracketed IPv6 literal is never skipped here --
											// the helper consults pfb_dnsbl_unbracket_ip6().
											if (pfb_dnsbl_is_skippable_control_line($line)) {
												continue;
											}

											// Row before the end-of-line comment cut. A ' #' inside a column is kept.
											$csv_row = $line;

											// Remove any 'End of line' comments (Some contains commas)
											if (strpos($line, ' #') !== FALSE) {
												$line = strstr($line, ' #', TRUE);
											}

											// Default per line so $csvline is defined for the count()/index reads below;
											// str_getcsv overwrites it whenever the CSV path runs. Behaviour-preserving.
											$csvline = array();

											// Convert CSV line into array
											if ($csv_parser) {
												$csvline = pfb_dnsbl_csv_columns($csv_row, $csv_type);
											}
											// issue #5411: every row of a plain feed is examined, not only its first, so a row
											// of columns is read the same wherever it stands.
											elseif (str_contains($csv_row, ',')) {
												$csvline = pfb_dnsbl_csv_columns($csv_row, $csv_type);
												// Two commas, or a Bambenek row whose comment held the extra commas.
												if (substr_count($line, ',') >= 2 || pfb_dnsbl_csv_is_bambenek($csvline)) {
													$csv_parser = TRUE;
												}
											}

											// Remove blank lines
											if (empty($line)) {
												continue;
											}

											// issue #1118: pfb_dnsbl_csv_extract() owns the whole upstream-CSV
											// classify/extract switch (unit-tested off-appliance); action='skip'
											// matches every one of the original block's `continue`/`continue 2` sites.
											$csv_result = pfb_dnsbl_csv_extract($line, $csvline, $csv_type, $csv_parser,
												$run_once, $alienvault_types, $pfb['dnsbl_ip'] != 'Disabled', $custom,
												$domain_data_ip, $domain_data_ip6, $header, $oline, $dnsbl_lineno,
												$pfb['dnsbl_parse_err']);
											$line		= $csv_result['line'];
											$csv_type	= $csv_result['csv_type'];
											$csv_parser	= $csv_result['csv_parser'];
											$run_once	= $csv_result['run_once'];
											if ($csv_result['ip_collected']) {
												$ipcount++;
											}
											if ($csv_result['action'] === 'skip') {
												continue;
											}
											$line = trim($line);

											// Typical Host Feed format - Remove characters before space
											if (!$rev_format) {
												$line_stripped = pfb_dnsbl_hosts_prefix_strip($line);
												if ($line_stripped === FALSE) {
													pfb_parse_fail_log($header, $line, $oline, $pfb['dnsbl_parse_err'], $dnsbl_lineno);
													continue;
												}
												$line = $line_stripped;
											}

											// Remove characters after space
											if (strpos($line, ' ') !== FALSE) {
												$line = strstr($line, ' ', TRUE);
											}

											// Determine if line contains only an alpha-numeric Domain name
											$lite = FALSE;
											if (strpos($line, '.') !== FALSE &&
											    ctype_alnum(str_replace('.', '', $line))) {
												$lite = TRUE;
											}

											$pfb_url_host = (int) pfb_dnsbl_scheme_pos($line) > 0;	// 0 is an empty scheme
											if (!$lite) {
												$strict = ($pfb['dnsbl_parse_mode'] !== PfbDnsblParseMode::Lenient);
												$line = pfb_dnsbl_extract_host($line, $strict, $header, $oline,
													$dnsbl_lineno, $pfb['dnsbl_parse_err'], $pfb_scheme_skipped,
													$pfb['dnsbl_parse_mode'] === PfbDnsblParseMode::Ports);
												if ($line === FALSE) {
													continue;
												}
												$line = pfb_idn_root_dot($line);
											}
											$line = trim($line);

											// Padded octets of a bare address ('192.168.010.1') are decimal, as in an IP feed. In a
											// 'scheme://' host they are octal, as a client reads them: the decode below handles those.
											if (!$pfb_url_host) {
												$line = pfb_ipv4_unpad($line) ?? $line;
											}

											// issue #5424: two IPv4 addresses joined by one '-' load as the networks that cover them.
											// The row is numeric-shaped, so this stands above the invalid-numeric reject. A URL host names no range.
											if (!$pfb_url_host && preg_match('/^([0-9.]+)-([0-9.]+)$/D', $line, $pfb_range) === 1
											    && is_ipaddrv4($pfb_range[1]) && is_ipaddrv4($pfb_range[2])) {
												if ($pfb['dnsbl_ip'] != 'Disabled') {
													foreach (ip_range_to_subnet_array($pfb_range[1], $pfb_range[2]) as $pfb_net) {
														$pfb_net_host = explode('/', $pfb_net, 2)[0];
														if (pfb_dnsbl_collect_feed_ip($pfb_net_host, $pfb_net, $custom, $domain_data_ip, $domain_data_ip6)) {
															$ipcount++;
														}
													}
												}
												continue;
											}

											// A non-canonical IPv4 spelling ('0xc0.0xa8.0x1.0x64', '192.168.356')
											// is the address a client dials, never a domain: decode it (WHATWG
											// rules) for the IP branch below, or log it when it is invalid.
											if (($pfb_numeric = pfb_ipv4_numeric_host($line)) !== NULL && $pfb_numeric['ip'] !== $line) {
												if ($pfb_numeric['ip'] === NULL) {
													pfb_parse_fail_log($header, $line, $oline, $pfb['dnsbl_parse_err'], $dnsbl_lineno);
													continue;
												}
												pfb_log_feed_notice("\n  IP literal decoded: [ {$line} ] -> [ {$pfb_numeric['ip']} ]");
												$line = $pfb_numeric['ip'];
											}

											// Collect any IPs (v4 or v6) found in domain feed. The family
											// check gates the 'continue' regardless of dnsbl_ip -- an IP
											// line never falls through to domain validation either way.
											// A CIDR line is family-checked on its address part and collected whole.
											// An address with a zone ('%em0') does go on, and is logged there as no domain.
											$pfb_ip_host = explode('/', $line, 2)[0];
											if (is_ipaddrv4($pfb_ip_host) || (is_ipaddrv6($pfb_ip_host) && !str_contains($pfb_ip_host, '%'))) {
												if ($pfb['dnsbl_ip'] != 'Disabled' &&
												    pfb_dnsbl_collect_feed_ip($pfb_ip_host, $line, $custom, $domain_data_ip, $domain_data_ip6)) {
													$ipcount++;
												}
												continue;
											}

											// Convert IDN (Unicode domains) to ASCII (punycode)
											if (!empty($line) && !ctype_print($line)) {

												// Convert encodings to UTF-8
												$line = mb_convert_encoding($line, 'UTF-8',
													mb_detect_encoding($line, 'UTF-8, ASCII, ISO-8859-1'));

												$log = "\n  IDN converted: [ {$line} ]  ";
												$line = pfb_idn_to_ascii_wildcard($line);
												if (!empty($line)) {
													pfb_log_feed_notice("{$log} [ {$line} ]");
												}
												else {
													// Record failed parsed line
													pfb_parse_fail_log($header, '', $oline, $pfb['dnsbl_parse_err'], $dnsbl_lineno);
													continue;
												}
											}

											// Remove leading/trailing dots ($line is already
											// whitespace-trimmed above)
											$line = trim($line, '.');

											// Domain Validation
											if (empty(pfb_filter($line, PFB_FILTER_DOMAIN, 'DNSBL_Download'))) {

												// Skip yHost '@' prefixed lines
												if (str_starts_with($line, '@')) {
													continue;
												}

												// Log invalid Domains
												if (!isset($dnsbl_skip[$line])) {
													pfb_parse_fail_log($header, $line, $oline, $pfb['dnsbl_parse_err'], $dnsbl_lineno);
												}
												continue;
											}

											// For DNSBL python, save domain and Logging type
											$domain_data = pfb_dnsbl_ndjson_emit_row(PfbDnsblRowKind::Domain, strtolower($line));
											if (!pfb_dnsbl_concat_write_ok(@fwrite($dhandle, $domain_data), $domain_data)) {
												$pfb_parse_ok = FALSE;
												break;
											}
										}
									}
									if ($dhandle) {
										@fclose($dhandle);
									}
								}
								if ($fhandle) {
									@fclose($fhandle);
								}
								if ($feed_oversize > 0) {
									pfb_logger("\n[ {$header} ] {$feed_oversize} line(s) over " . PFB_FEED_MAX_LINE_BYTES . " bytes skipped\n", 2);
								}
								pfb_log_feed_notices_summary($pfb['feed_notice_budget']);
								unset($pfb['feed_notice_budget']);
								// issue #1926: the staged pre-script copy is transient -- parsed above.
								pfb_list_script_cleanup_staged($pfb_parse_path, $pfb_staged_path, "{$file_dwn}.pre");

								// Close the "Reload . completed ." progress line with its trailing dot
								// BEFORE the strict-parsing WARNING below, else the warning's own
								// leading/trailing newlines strand this dot on its own line.
								if (!empty($domain_data)) {
									pfb_logger(".\n", 1);
								}

								// ADR-22: one WARNING per feed summarising strict-mode skips (silent
								// when none -- lenient never increments the counter).
								pfb_dnsbl_scheme_skip_warn($pfb_scheme_skipped, $header);

								// A feed that fills the IP row cap keeps its previous IP files: neither
								// a truncated list nor an emptied one replaces them.
								$ip_over_cap = pfb_dnsbl_ip_rows_over_cap($domain_data_ip, $domain_data_ip6);
								if ($ip_over_cap) {
									pfb_logger("\n[ {$header} ] IP rows (duplicates included) reached the " . PFB_DNSBL_IP_MAX_ROWS . " row limit -- keeping the previous IP files\n", 2);
								}

								// Save any IPs found in domain feed (the previous files go when it carried none).
								// A build that did not finish touches neither file, and a short write fails it.
								$pfb_parse_ok = pfb_dnsbl_save_feed_ip_files($pfb_parse_ok, $ip_over_cap, "{$pfbfolder}/{$header}", $domain_data_ip, $domain_data_ip6);
								if ($pfb_parse_ok) {
									// issue #1261: display/log-gate only -- NULL (read failure) -> 0.
									if (!$ip_over_cap && !empty($domain_data_ip)) {
										$ip_decision = pfb_dnsbl_ipv4_count_decision("{$pfbfolder}/{$header}_v4.ip");
										$ip_cnt = $ip_decision['count'];
									}
									if (!$ip_over_cap && !empty($domain_data_ip6)) {
										$ip6_decision = pfb_dnsbl_ipv6_count_decision("{$pfbfolder}/{$header}_v6.ip");
										$ip_cnt6 = $ip6_decision['count'];
									}
									// The collected rows are not needed past the save.
									$domain_data_ip = $domain_data_ip6 = array();
								}
								else {
									// The list is not built whole: keep the last good one, serve it, and retry next pass.
									pfb_dnsbl_build_failed_retry($pfbfolder, $header, "{$file_dwn}.orig", $row['state'] == 'Hold');
									if ($staging_current_generation && is_file("{$pfbfolder}/{$header}.txt")) {
										$pfb_serve_last_good();
									}
									continue;
								}

								// issue #1926: DNSBL post-script runs on a throwaway copy of the
								// download — nothing downstream re-parses it (same observable as
								// the IP loop, which discards post-script edits via restore).
								if ($pfb_row_script_post && is_file("{$pfb_row_script_post}")) {
									pfb_logger("\nExecuting post-script: {$list['script_post']}\n", 1);
									if (pfb_list_post_script_stage("{$file_dwn}.orig", "{$file_dwn}.post", 'dnsbl', $alias,
									    "[ {$alias} - {$header} ] Post-script input staging unavailable",
									    $pfb['dbdir'], state: $pfb_script_state)) {
										$pfb_post_status = pfb_list_script_exec($pfb_row_script_post, $list['script_post'], 'post', $header,
										    escapeshellarg("{$file_dwn}.post") . " dnsbl {$elog}");
										unlink_if_exists("{$file_dwn}.post");
										// issue #2059: 'script' stage, never 'download' -- the feed refreshed.
										pfb_list_post_script_failure_record($pfb_post_status, 'dnsbl', $alias,
										    "[ {$alias} - {$header} ] Post-script FAIL - feed updated, side effects incomplete",
										    $pfb['dbdir'], $pfb_script_state);
									} else {
										pfb_logger("\n[ {$header} ] post-script '{$list['script_post']}' could not stage its input; skipping\n", 2);
									}
								}

								if (isset($csvline)) {
									unset($csvline);
								}

								if (!empty($domain_data)) {
									// ADR-06: The build-time De-Duplication / user-whitelist /
									// TOP1M removal passes (dnsbl_scrub) are DROPPED. The Python
									// dict load dedups keys for free, the user whitelist + TOP1M
									// are applied at QUERY TIME via the whiteDB, and redundant
									// subdomains are matched by their parent zone -- so no
									// build-time list pruning is performed here anymore.

									if ($ip_decision['loggable']) {
										pfb_logger("  IPv4 count={$ip_cnt}\n", 1);
									}
									if ($ip6_decision['loggable']) {
										pfb_logger("  IPv6 count={$ip_cnt6}\n", 1);
									}

									$result = array('unbound-checkconf: no errors');
								}
								else {
									$log = "\n No Domains Found! Ensure only domain based Feeds are used for DNSBL!\n";
									pfb_logger("{$log}", 1);

									unlink_if_exists("{$pfbfolder}/{$header}.bk");
									// issue #1083: converge a stale-generation rebuild that
									// found zero domains -- else the pre-NDJSON '.txt' survives and
									// the guard re-triggers 'Rebuild' every subsequent pass.
									pfb_dnsbl_stale_rebuild_converge_txt($stale_generation_rebuild, "{$pfbfolder}/{$header}.txt");
									$result = array('unbound-checkconf: no errors');
								}

								// If parse error found, use previously downloaded file if available


								// It waits until this pass has published and loaded it; nothing is told about this list yet.
								pfb_unapplied_write('pfb_dnsbl_unapplied', '');
								@unlink("{$pfb['dbdir']}/pfb_dnsbl_told");

								// Rename newly downloaded file to final location. Nothing of this feed is published until the
								// list is in place: a rename that fails keeps the last good list and retries next pass.
								if (file_exists("{$pfbfolder}/{$header}.bk") &&
								    !@rename("{$pfbfolder}/{$header}.bk", "{$pfbfolder}/{$header}.txt")) {
									pfb_dnsbl_build_failed_retry($pfbfolder, $header, "{$file_dwn}.orig", $row['state'] == 'Hold');
									if ($staging_current_generation && is_file("{$pfbfolder}/{$header}.txt")) {
										$pfb_serve_last_good();
									}
									continue;
								}

								// Save DNSBL feed info for next steps
								$pfb['domain_update']	= $pfb['aliasupdate'] = $pfb['summary'] = TRUE;
								$lists_dnsbl_all[]	= "{$row['header']}.txt";
								// ADR-31: delegate to pfb_feed_manifest_row() (deny default).
								// ADR-31: pass $mode derived from per-row 'action' (above).
								$pfb_py_feeds[]		= pfb_feed_manifest_row(
									$header, $alias, $logging_type,
									$custom ? 'user' : 'feed',
									$mode, $filter_top1m);


								// Create empty placeholder file
								if (!file_exists("{$pfbfolder}/{$header}.txt")) {
									touch("{$pfbfolder}/{$header}.txt");
								}

								// The list parsed from this normalization is staged: record its
								// source digest only now, so a pass killed or failed earlier parses again.
								pfb_dnsbl_rules_write("{$file_dwn}.orig");
								pfb_feed_normalize_commit($pfb_norm);

								// issue #1162/#1261: pfb_count_lines() returns NULL on a read
								// failure -- 0 preserves the exec()-era fallback.
								$alias_cnt	= pfb_dnsbl_alias_count_rebuild("{$pfbfolder}/{$header}.txt", $alias_cnt);

								// Remove update file indicator -- skip if this row fell through to
								// the stale-.orig download-failure fallback, else a pending rebuild
								// is stranded like #1002 but via the download-failure path. (#1031)
								// The flag of a Custom List that was saved after this pass read the configuration stays for the next pass.
								if (pfb_dnsbl_update_marker_clear_active($orig_content_stale) && (!$custom ||
								    ($pfb_custom_flags["{$pfbfolder}/{$header}.update"] ?? NULL) === (pfb_custom_flag_times($pfbfolder)["{$pfbfolder}/{$header}.update"] ?? NULL))) {
									unlink_if_exists("{$pfbfolder}/{$header}.update");
								}
							}
						}
					}

					// issue #1048: close the download ledger entry once for the WHOLE
					// alias-pass, iff no row in it failed -- a per-row close let a later
					// feed's success mask an earlier feed's still-live failure.
					pfb_download_ledger_close_if_clean('dnsbl', $alias, $pfb_dl_failed, $pfb['dbdir']);

					// issue #1958/#2059: ADR-61 symmetric ownership -- close the 'script'
					// stage entry once for the WHOLE alias-pass, iff no row's pre- or
					// post-script failed.
					pfb_dnsbl_script_failure_close($alias, $pfb['dbdir'], $pfb_script_state);

					// ADR-12: record GENUINELY-changed DNSBL groups for
					// PFB_CHANGED_DNSBL_GROUPS. $pfb['aliasupdate'] is final for the
					// group here (reset at :8859, set TRUE at :9500 ONLY when a feed in
					// this group was actually (re)downloaded+parsed -- stays FALSE on
					// file-reuse). Captured BEFORE the TLD/non-TLD routing split below so
					// it covers BOTH modes. $alias is the DNSBL_<group> name (set :8864)
					// and we are inside the foreach ($lists ...) group loop. The
					// always-rebuilt specials (DNSBL_IDN/DNSBL_TLD_Allow/DNSBL_Regex) are
					// added later, OUTSIDE this loop (:9572/:9586/:9613), so they are
					// excluded here -- only real feed changes ride the env var. De-dup is
					// handled at emit (array_unique). DNSBL groups are NOT firewall
					// aliases, so this is split from the IP-side $pfb['changed_ip_aliases'].
					if ($pfb['aliasupdate']) {
						$pfb['changed_dnsbl_groups'][] = $alias;
					}

					// Update changed group stats immediately when TLD mode is disabled
					if ($pfb['aliasupdate'] && !$pfb['dnsbl_tld_wildcard']) {
						dnsbl_stats_update('update', $alias, $alias_cnt);
					}

					// Defer all active group stats until a TLD-mode reload is committed
					if ($pfb['dnsbl_tld_wildcard']) {
						$dnsbl_tld_group_counts[$alias] = $alias_cnt;
					}
				}
				else {
					dnsbl_stats_update('disabled', $alias, '');
				}
			}

		}

		// Add DNSBL Python options to widget statistics. ADR-08: All-IDN keeps the
		// DNSBL_IDN alias exactly as before; Confusable mode surfaces the homoglyph +
		// suspect groups so the Reports/Alerts pages render their counts. Counts are
		// symbolic (=1) markers -- the Python matcher decides per-query at runtime.
		if ($pfb['dnsbl_idn'] === PfbIdnMode::All) {
			$idn_cnt = 1;
			$pfb['alias_dnsbl_all'][] = 'DNSBL_IDN';
			dnsbl_stats_update('update', 'DNSBL_IDN', $idn_cnt);
		}
		elseif ($pfb['dnsbl_idn'] === PfbIdnMode::Confusable) {
			$pfb['alias_dnsbl_all'][] = 'DNSBL_Homoglyph';
			dnsbl_stats_update('update', 'DNSBL_Homoglyph', 1);
			$pfb['alias_dnsbl_all'][] = 'DNSBL_Homoglyph_Suspect';
			dnsbl_stats_update('update', 'DNSBL_Homoglyph_Suspect', 1);
		}
		if ($pfb['dnsbl_tld_allow'] === PfbToggle::On) {
			$tld_allow_cnt = 0;
			foreach (array('gtld', 'cctld', 'itld', 'bgtld') as $tld_allow_bucket) {
				if (isset($pfb['dnsblconfig']['tld_allow_' . $tld_allow_bucket]) && !empty($pfb['dnsblconfig']['tld_allow_' . $tld_allow_bucket])) {
					$p_cnt = count(explode(',', $pfb['dnsblconfig']['tld_allow_' . $tld_allow_bucket]));
					if (is_numeric($p_cnt) && $p_cnt > 0) {
						$tld_allow_cnt += $p_cnt;
					}
				}
			}

			$pfb['alias_dnsbl_all'][] = 'DNSBL_TLD_Allow';
			dnsbl_stats_update('update', 'DNSBL_TLD_Allow', $tld_allow_cnt);
		}
		// ADR-07: use Python's admitted regex count (feed and user, block and allow) after the
		// shared admission gate and opt-in length cap; otherwise fall back to the
		// configured user-regex count.
		$py_regex_cnt = NULL;
		$raw_rc = pfb_unbound_py_emitted_count($pfb['unbound_py_regex_count']);
		if ($raw_rc !== '') {
			$py_regex_cnt = (int) $raw_rc;
		}
		if ($pfb['dnsbl_regex'] === PfbToggle::On || ($py_regex_cnt !== NULL && $py_regex_cnt > 0)) {
			if ($py_regex_cnt !== NULL) {
				$regex_cnt = $py_regex_cnt;
			} else {
				$regex_cnt = 0;
				if (isset($pfb['dnsbl_regex_list'])) {
					$regex_cnt = count(pfb_text_area_decode($pfb['dnsbl_regex_list'], TRUE, FALSE, FALSE)) ?: 0;
				}
			}
			$pfb['alias_dnsbl_all'][] = 'DNSBL_Regex';
			dnsbl_stats_update('update', 'DNSBL_Regex', $regex_cnt);
		}
		// Upstream blocks are detected while the Resolver forwards (pfb_unbound.ini's forwarding), with pfB-DNS on or off.
		if (config_path_enabled('unbound', 'forwarding')) {
			$pfb['alias_dnsbl_all'][] = 'Upstream';
			dnsbl_stats_update('update', 'Upstream', 0);
		}

	}

	// Collect all DNSBL IP feeds (*_v4.ip) into DNSBLIP_v4.txt, only when the addresses changed (issues #653, #4100).
	if ($pfb['dnsbl_ip'] != 'Disabled') {
		pfb_dnsblip_collect('_v4', $pfb_dnsblip_permit);
	}

	// Remove DNSBL IP feed, if disabled. The prior action is unknown here, so clear the
	// marker/destination from BOTH folders DNSBLIP can land in (denydir + nativedir). (#655)
	if ($pfb['dnsbl_ip'] == 'Disabled') {
		unlink_if_exists("{$pfb['dbdir']}/DNSBLIP_v4.txt");
		unlink_if_exists("{$pfb['dbdir']}/DNSBLIP_v4.txt.fp");
		unlink_if_exists("{$pfb['denydir']}/DNSBLIP_v4.*");
		unlink_if_exists("{$pfb['nativedir']}/DNSBLIP_v4.*");
	}

	// The same for IPv6 (*_v6.ip).
	if ($pfb['dnsbl_ip'] != 'Disabled') {
		pfb_dnsblip_collect('_v6', $pfb_dnsblip_permit);
	}

	// Remove DNSBL IP feed, if disabled. The prior action is unknown here, so clear the
	// marker/destination from BOTH folders DNSBLIP can land in (denydir + nativedir). (#655)
	if ($pfb['dnsbl_ip'] == 'Disabled') {
		unlink_if_exists("{$pfb['dbdir']}/DNSBLIP_v6.txt");
		unlink_if_exists("{$pfb['dbdir']}/DNSBLIP_v6.txt.fp");
		unlink_if_exists("{$pfb['denydir']}/DNSBLIP_v6.*");
		unlink_if_exists("{$pfb['nativedir']}/DNSBLIP_v6.*");
	}

	#########################################
	#	UPDATE Unbound DNS Database	#
	#########################################

	// issue #5497: a changed group order, mode or manifest setting is published even when no list was built again.
	// A scheduled pass applies no saved change, so it leaves this to the next full pass. Lists that an earlier pass built and
	// did not apply, and a feed held back for RAM, go out in either. The held set is not a resolver reload by itself.
	$pfb_dnsbl_republish = !$pfb['domain_update'] && !empty($lists_dnsbl_all) && ($pfb_dnsbl_unapplied || $pfb_dnsbl_held
	    || empty($pfb['scheduled_runtime_cron']) && pfb_dnsbl_manifest_outdated($pfb_py_feeds));
	$pfb['dnsbl_publish_retry'] = !$pfb['domain_update'] && ($pfb_dnsbl_unapplied || $pfb_dnsbl_held);	// no list built in this pass
	if ($pfb_dnsbl_republish) {
		$pfb['domain_update'] = TRUE;
	} elseif (!$pfb['domain_update'] && !$pfb['save'] && !empty($lists_dnsbl_all)
	    && (empty($pfb['scheduled_runtime_cron']) || count($pfb_py_feeds) === $pfb_dnsbl_rows)
	    && pfb_dnsbl_manifest_current($pfb_py_feeds)) {
		// What is configured is what is published: nothing waits. A scheduled pass publishes no saved change, so a feed it has no
		// list of may be one that waits. Without a list the empty publication below closes the entry.
		@unlink("{$pfb['dbdir']}/pfb_dnsbl_told");
		pfb_sync_status_close('dnsbl', 'dnsbl', 'publish', $pfb['dbdir']);
	}

	if ($pfb['domain_update']) {
		if (!empty($lists_dnsbl_all)) {
			pfb_logger("\n------------------------------------------------------------------------\n", 1);

			pfb_logger('Assembling DNSBL database...', 1);

			// ADR-06: Write the per-feed manifest + IP-stripped raw that the Python
			// plugin's init builds the DNSBL structures from. Python then owns
			// parse/normalise/classify (the dropped shell/PHP passes) and emits
			// pfb_py_count itself.
			$pfb['dnsbl_publish_for'] = md5(serialize([$pfb_py_feeds, pfb_unbound_py_manifest_settings()]));	// what a notice is told for
			// Read only while a feed is waiting: no list is built when it goes out, so a pass that ends after this publication
			// leaves the record and the next one reloads.
			$pfb_dnsbl_md5 = ($pfb_dnsbl_held && pfb_own_file($pfb['unbound_py_sources'])) ? @md5_file($pfb['unbound_py_sources']) : FALSE;
			$pfb_dnsbl_manifest = pfb_unbound_python_sources($pfb_py_feeds);
			$pfb_dnsbl_published = pfb_dnsbl_publish_result($pfb_dnsbl_manifest !== FALSE);
			if ($pfb_dnsbl_held && $pfb_dnsbl_published
			    && (pfb_own_file($pfb['unbound_py_sources']) ? @md5_file($pfb['unbound_py_sources']) : FALSE) !== $pfb_dnsbl_md5) {
				pfb_unapplied_write('pfb_dnsbl_unapplied', '');
			}
			// The group loop counted the lists it built. A feed held back for RAM is not in use at that size.
			if ($pfb_dnsbl_manifest !== FALSE && ($pfb_dnsbl_held || !empty($pfb['dnsbl_held']))) {
				$counts = pfb_dnsbl_published_counts($pfb_dnsbl_manifest, $pfb_py_feeds);
				if ($pfb['dnsbl_tld_wildcard']) {
					$dnsbl_tld_group_counts = $counts + $dnsbl_tld_group_counts;
				} else {
					$shown = array_column($pfb['dnsbl_info_stats'] ?? array(), 'entries', 'groupname');
					foreach ($counts as $group => $lines) {
						if (!array_key_exists($group, $shown) || (int) $shown[$group] !== $lines) {
							dnsbl_stats_update('update', $group, $lines);
						}
					}
				}
			}
			// No list is new here, and a cause that stays (lists that do not fit in RAM, a full disk) fails every pass:
			// the hold for it would keep the whitelist, the ini and every reload back for good.
			if ($pfb_dnsbl_republish && $pfb['dnsbl_publish_failed']) {
				$pfb['domain_update'] = $pfb['dnsbl_publish_refused'] = $pfb['dnsbl_publish_failed'] = FALSE;
				pfb_logger("\n The previous lists stay with their group order, modes, TLD lists and TOP1M setting; the whitelist and the other settings are applied.", 1);
			}
		}

		else {
			$log = "\nDNSBL not Updated!\n";
			pfb_logger("{$log}", 1);
		}
	}
	else {
		if ($pfb['enable'] === PfbToggle::On && $pfb['dnsbl'] === PfbToggle::On) {

			// When DNSBL is enabled and no Aliases are defined, or all Aliases are Disabled
			if (empty($lists_dnsbl_all) && !$pfb['save']) {
				// Only log/flag domain_clear when feeds were actually loaded (#546):
				// pfb_dnsbl_has_loaded_feeds() excludes the shipped pfb_py_hsts and the
				// always-present manifest/whitelist so a no-feeds setup never looks "loaded".
				$had_feeds = pfb_dnsbl_has_loaded_feeds($pfb);
				if ($had_feeds) {
					pfb_logger("\nClearing all DNSBL Feeds", 1);
					$pfb['domain_clear'] = TRUE;
				}

				// Materialize the manifest/rawdir as present-but-EMPTY rather than deleting
				// them (#546). Empty-but-present files are byte-identical pass-to-pass, so the
				// fingerprint gate treats empty→empty as unchanged (no reload). A genuine
				// loaded→empty transition still diverges on the first pass (one reload), then
				// stabilises. DO NOT delete pfb_py_wh: pfb_unbound_python() reads it to detect
				// a whitelist change; missing=FALSE !== '' triggers $pfbpython=TRUE every pass.
				// A refused or failed publication keeps the live lists, so their counts stay for the swap gate.
				if (pfb_unbound_python_sources(array()) === FALSE) {
					$pfb['dnsbl_publish_failed'] = TRUE;
				} else {
					$pfb_dnsbl_published = TRUE;	// valid feeds:[] manifest + empty rawdir
					unlink_if_exists($pfb['unbound_py_count']);
					unlink_if_exists($pfb['unbound_py_regex_count']);		// ADR-07
					unlink_if_exists($pfb['unbound_py_resident_count']);
				}
			}
		}
		else {
			foreach (array("{$pfb['dnsbl_file']}.conf") as $pfb_file) {
				if (file_exists($pfb_file)) {
					$pfb['domain_clear'] = TRUE;
					@unlink($pfb_file);
				}
			}
			pfb_top1m_teardown_call();
			unlink_if_exists("{$pfb['dbdir']}/pfb_dnsbl_unapplied");
			@unlink("{$pfb['dbdir']}/pfb_dnsbl_told");
			@unlink("{$pfb['dbdir']}/pfb_dnsbl_held");
			pfb_sync_status_close('dnsbl', 'dnsbl', 'publish', $pfb['dbdir']);
		}
	}

	// Reconcile only after publication, including membership-only passes with no reload.
	if (is_array($pfb['alias_dnsbl_configured']) && empty($pfb['dnsbl_publish_failed'])
	    && ($pfb_dnsbl_published || !$pfb['domain_update'])) {
		$pfb_accounting_reconciled = dnsbl_save_stats();
		if (!$pfb_accounting_reconciled) {
			pfb_dnsbl_accounting_failure();
		}
	}


	#################################
	#	UNBOUND INTEGRATION	#
	#################################

	$pfbupdate = $pfbpython = FALSE;
	// $mode must be a defined string for the consumers below (incl. the typed
	// pfb_manage_dnsbl_vip(string $mode)); the if/elseif does not cover every state
	// (e.g. DNSBL enabled while the DNS Resolver is disabled). '' is a no-op mode.
	$mode = '';
	if ($pfb['enable'] === PfbToggle::On && $pfb['dnsbl'] === PfbToggle::On && $pfb['unbound_state'] === PfbToggle::On) {
		$mode = 'enabled';
	}
	elseif (($pfb['enable'] !== PfbToggle::On || $pfb['dnsbl'] !== PfbToggle::On) && !$pfb['install']) {
		$mode = 'disabled';
	}

	// issue #3515: whether pfB-DNS is wanted is decided here, from the same runtime view as $mode (a removal pass has just
	// turned pfBlockerNG off in it), and handed to pfb_unbound_python(), which re-reads config.xml and would see it back on.
	$pfb_dns_wanted = pfb_dns_wanted();

	// issue #3539: no demand while the previous generation still answers with the VIP. The VIP, the NAT
	// and the web server stay until the reload below has made a generation live that does not.
	$pfb_dnsbl_vip_hold = $mode === 'enabled' && pfb_dnsbl_web_hold();

	// [ ADR-13 ] Provision (or remove) the auto-created DNSBL sinkhole VIP(s) BEFORE the
	// DNSBL config consumers below. pfb_unbound_python() bakes the sinkhole IP
	// ($pfb['dnsbl_vip4']/[vip6]) into the module ini, so the marked VIP must already exist
	// and pfb_dnsvip4/6 must be repointed FIRST — otherwise the module answers blocks with
	// the stale VIP (a one-pass lag). pfb_manage_dnsbl_vip() refreshes $pfb (via pfb_global)
	// so every consumer below sees the provisioned address. No-op when auto-create is off.
	// pfb_create_dnsbl($mode) calls it again idempotently (covers the boot/install path).
	if (!$pfb_dnsbl_vip_hold) {
		if (!pfb_manage_dnsbl_vip($mode)) {
			pfb_mark_pending_changes();	// config.xml did not take the VIP change: the live VIPs stay as stored, the next pass retries
			pfb_logger("\n DNSBL VIP changes could not be written.\n", 2);
		}
	}

	$pfb_unbound_mode = pfb_unbound_ready_mode($mode);

	// Modify Unbound python configuration and mount lib/bin folders, as required
	$pfbpython = pfb_unbound_python($pfb_unbound_mode, $pfb_dns_wanted);

	// Modify Unbound.conf file, as required
	$pfbupdate = pfb_unbound_dnsbl($pfb_unbound_mode);

	// Modify DNSBL NAT and VIP and lighttpd web server conf, as required (held: after the reload below).
	if (!$pfb_dnsbl_vip_hold) {
		pfb_create_dnsbl($mode);
	}

	// Sync DNS-redirect NAT rules (create / reconcile / prune / remove).
	// Each rule uses associated-rule-id='pass' — pfSense emits an inline rdr pass and
	// manages the companion firewall pass automatically; no filter/rule entry is written.
	// Reads dnsbl_redir (toggle) via PfbConfig; manages nat/rule directly
	// (pfSense-core foreign section — ADR-29 exclusion list).
	// Coupled to DNSBL being enabled: rules are created only when $mode === 'enabled'
	// (master enable + DNSBL toggle + resolver up); force-removed otherwise. Feeds/lists
	// are NOT required — only the DNSBL toggle + resolver state.
	{
		$redir_changed = FALSE;
		$redir_toggle  = PfbConfig::read('dnsbl/dnsbl_redir');
		$redir_enabled = ($mode === 'enabled') && ($redir_toggle instanceof PfbToggle && $redir_toggle === PfbToggle::On);

		// Read before any removal below: the detector must still see an external row the writer erases.
		$redir_current = pfb_managed_obj_rows('nat/rule', PFB_DNS_REDIR_DESCR_V4_PFX);

		if (!$redir_enabled) {
			// DISABLED: remove all pfB_DNS_Redirect_* NAT rules.
			if (pfb_remove_managed_obj('nat/rule', PFB_DNS_REDIR_DESCR_V4_PFX)) {
				$redir_changed = TRUE;
			}
		} else {
			// ENABLED: read interfaces (comma-separated) and exception alias.
			$redir_iface_raw = (string) PfbConfig::read('dnsbl/dnsbl_redir_int');
			$redir_exception = trim((string) PfbConfig::read('dnsbl/dnsbl_redir_exclude'));

			$redir_ifaces_raw = array_filter(array_map('trim', explode(',', $redir_iface_raw)), 'strlen');
			$redir_ifaces     = [];
			foreach ($redir_ifaces_raw as $redir_iface_entry) {
				$redir_validated = pfb_filter($redir_iface_entry, PFB_FILTER_WORD, 'dns_redirect_sync');
				if (empty($redir_validated)) {
					pfb_logger(
						"\nDNS redirect: interface failed validation [ " .
						substr(htmlspecialchars((string) $redir_iface_entry), 0, 100) . " ] *skipping*", 2
					);
					continue;
				}
				$redir_ifaces[] = $redir_validated;
			}

			if (empty($redir_ifaces)) {
				// No valid interfaces remain — remove all rules.
				if (pfb_remove_managed_obj('nat/rule', PFB_DNS_REDIR_DESCR_V4_PFX)) {
					$redir_changed = TRUE;
				}
			} else {
				// Build the expected marker set for the current iface × family grid.
				$redir_expected_descrs = [];
				foreach ($redir_ifaces as $redir_iface) {
					$redir_expected_descrs[] = PFB_DNS_REDIR_DESCR_V4_PFX . $redir_iface . PFB_DNS_REDIR_DESCR_V4_SFX;
					$redir_expected_descrs[] = PFB_DNS_REDIR_DESCR_V4_PFX . $redir_iface . PFB_DNS_REDIR_DESCR_V6_SFX;
				}

				// Stale-interface prune: remove pfB_DNS_Redirect_* rows no longer in the expected set.
				$redir_stale_guard = static function (array $row) use ($redir_expected_descrs): bool {
					$descr = $row['descr'] ?? '';
					return str_starts_with($descr, PFB_DNS_REDIR_DESCR_V4_PFX)
						&& !in_array($descr, $redir_expected_descrs, TRUE);
				};
				if (pfb_remove_managed_obj('nat/rule', PFB_DNS_REDIR_DESCR_V4_PFX, $redir_stale_guard)) {
					$redir_changed = TRUE;
				}

				// Bucket existing nat/rule rows: redirect-owned vs other.
				$redir_ex_owned = $redir_ex_other = [];
				foreach (config_get_path('nat/rule', []) as $redir_ex_nat) {
					if (str_starts_with($redir_ex_nat['descr'] ?? '', PFB_DNS_REDIR_DESCR_V4_PFX)) {
						$redir_ex_owned[] = $redir_ex_nat;
					} else {
						$redir_ex_other[] = $redir_ex_nat;
					}
				}

				// Build new NAT rdr rules for each interface × family. The builder resolves the
				// exception source PER rule with a context label (interface + IP version), so when
				// the exception alias is not usable the log names the specific rule that dropped it
				// (#664) instead of an identical line per grid cell. The lookup itself is cheap.
				$redir_new_owned = [];
				foreach ($redir_ifaces as $redir_iface) {
					foreach (['inet', 'inet6'] as $redir_family) {
						$redir_new_owned[] = pfb_dns_redirect_rule($redir_iface, $redir_family, $redir_exception);
					}
				}

				if ($redir_ex_owned !== $redir_new_owned) {
					$redir_changed = TRUE;
					config_set_path('nat/rule', array_merge($redir_ex_other, $redir_new_owned));
				}
			}
		}
		pfb_sync_copied_check('nat', $redir_current, $redir_new_owned ?? [], $pfb['dbdir']);

		if ($redir_changed) {
			write_config('pfBlockerNG: saving DNS-redirect rule changes');
			// The NAT rdr rows changed — flag a pf reload so filter_configure()
			// actually loads them into the ruleset.
			$pfb['filter_configure'] = TRUE;
		}
	}

	// Sync DoT/DoQ block filter rules (create / reconcile / prune / remove).
	// Reads dnsbl_dot_block (toggle) via PfbConfig; manages filter/rule directly
	// (pfSense-core foreign section — ADR-29 exclusion list).
	// Coupled to DNSBL being enabled: rules are created only when $mode === 'enabled'
	// (master enable + DNSBL toggle + resolver up); force-removed otherwise. Feeds/lists
	// are NOT required — only the DNSBL toggle + resolver state.
	{
		$dot_changed = FALSE;
		$dot_toggle  = PfbConfig::read('dnsbl/dnsbl_dot_block');
		$dot_enabled = ($mode === 'enabled') && ($dot_toggle instanceof PfbToggle && $dot_toggle === PfbToggle::On);

		// Read before any removal below: the detector must still see an external row the writer erases.
		$dot_current = pfb_managed_obj_rows('filter/rule', PFB_DOT_BLOCK_DESCR_PFX);

		if (!$dot_enabled) {
			// DISABLED: remove all pfB_DoT_Block_* filter rules.
			if (pfb_remove_managed_obj('filter/rule', PFB_DOT_BLOCK_DESCR_PFX)) {
				$dot_changed = TRUE;
			}
		} else {
			// ENABLED: read interfaces (comma-separated), exception alias, rule action, floating mode.
			$dot_iface_raw    = (string) PfbConfig::read('dnsbl/dnsbl_dot_block_int');
			$dot_exclude_alias = trim((string) PfbConfig::read('dnsbl/dnsbl_dot_block_exclude'));
			$dot_action       = pfb_dot_block_action((string) PfbConfig::read('dnsbl/dnsbl_dot_block_action'));
			$dot_floating_cfg = PfbConfig::read('dnsbl/dnsbl_dot_block_floating');
			$dot_floating     = ($dot_floating_cfg instanceof PfbToggle && $dot_floating_cfg === PfbToggle::On);

			$dot_ifaces_raw = array_filter(array_map('trim', explode(',', $dot_iface_raw)), 'strlen');
			$dot_ifaces     = [];
			foreach ($dot_ifaces_raw as $dot_iface_entry) {
				$dot_validated = pfb_filter($dot_iface_entry, PFB_FILTER_WORD, 'dot_block_sync');
				if (empty($dot_validated)) {
					pfb_logger(
						"\nDoT/DoQ block: interface failed validation [ " .
						substr(htmlspecialchars((string) $dot_iface_entry), 0, 100) . " ] *skipping*", 2
					);
					continue;
				}
				$dot_ifaces[] = $dot_validated;
			}

			if (empty($dot_ifaces)) {
				// No valid interfaces remain — remove all rules.
				if (pfb_remove_managed_obj('filter/rule', PFB_DOT_BLOCK_DESCR_PFX)) {
					$dot_changed = TRUE;
				}
			} else {
				// Build the expected marker set for the current mode. Floating mode owns a
				// single marker (one rule for all interfaces); per-interface mode owns one
				// marker per interface. The stale-prune below removes any owned row not in
				// this set — so switching modes drops the other mode's rule(s) automatically.
				if ($dot_floating) {
					$dot_expected_descrs = [PFB_DOT_BLOCK_FLOATING_DESCR];
				} else {
					$dot_expected_descrs = [];
					foreach ($dot_ifaces as $dot_iface) {
						$dot_expected_descrs[] = PFB_DOT_BLOCK_DESCR_PFX . $dot_iface;
					}
				}

				// Stale-interface prune: remove pfB_DoT_Block_* rows no longer in the expected set.
				$dot_stale_guard = static function (array $row) use ($dot_expected_descrs): bool {
					$descr = $row['descr'] ?? '';
					return str_starts_with($descr, PFB_DOT_BLOCK_DESCR_PFX)
						&& !in_array($descr, $dot_expected_descrs, TRUE);
				};
				if (pfb_remove_managed_obj('filter/rule', PFB_DOT_BLOCK_DESCR_PFX, $dot_stale_guard)) {
					$dot_changed = TRUE;
				}

				// Bucket existing filter/rule rows: dot-owned vs other.
				$dot_ex_owned = $dot_ex_other = [];
				$dot_ex_rules = config_get_path('filter/rule', []);
				foreach ($dot_ex_rules as $dot_ex_rule) {
					if (str_starts_with($dot_ex_rule['descr'] ?? '', PFB_DOT_BLOCK_DESCR_PFX)) {
						$dot_ex_owned[] = $dot_ex_rule;
					} else {
						$dot_ex_other[] = $dot_ex_rule;
					}
				}

				// Preserve each rule's existing tracker by descr so it is stable across
				// re-syncs (the GUI keys rule edit/delete/separators on a unique numeric
				// tracker); mint a deterministic one only for genuinely new rows. Stored
				// as a STRING to match the config-roundtrip type, so the change-detection
				// compare below stays an exact match when nothing changed.
				$dot_existing_trackers = [];
				foreach ($dot_ex_owned as $dot_existing_rule) {
					if (!empty($dot_existing_rule['descr']) && isset($dot_existing_rule['tracker'])) {
						$dot_tracker = (string) $dot_existing_rule['tracker'];
						$dot_existing_trackers[$dot_existing_rule['descr']] = $dot_tracker;
						// Register the preserved tracker so pfb_managed_rule_tracker() treats it as
						// occupied — a newly-minted deterministic id can't then collide with it.
						if (ctype_digit($dot_tracker)) {
							$pfb['trackerids'][] = (int) $dot_tracker;
						}
					}
				}

				// Build the new owned rule(s). The rule shape (incl. the configurable
				// block/reject disposition) is built by the per-mode builder; the
				// deterministic tracker is appended here (last key) so the change-detection
				// compare below stays stable. Floating mode = one rule for all interfaces;
				// per-interface mode = one rule each.
				$dot_new_owned = [];
				if ($dot_floating) {
					$dot_descr = PFB_DOT_BLOCK_FLOATING_DESCR;
					$dot_rule  = pfb_dot_block_floating_rule($dot_ifaces, $dot_exclude_alias, $dot_action);
					$dot_rule['tracker'] = $dot_existing_trackers[$dot_descr] ?? (string) pfb_managed_rule_tracker($dot_descr);
					$dot_new_owned[] = $dot_rule;
				} else {
					foreach ($dot_ifaces as $dot_iface) {
						$dot_descr = PFB_DOT_BLOCK_DESCR_PFX . $dot_iface;
						$dot_rule  = pfb_dot_block_rule($dot_iface, $dot_exclude_alias, $dot_action);
						$dot_rule['tracker'] = $dot_existing_trackers[$dot_descr] ?? (string) pfb_managed_rule_tracker($dot_descr);
						$dot_new_owned[] = $dot_rule;
					}
				}

				if ($dot_floating) {
					if ($dot_ex_owned !== $dot_new_owned) {
						$dot_changed = TRUE;
						config_set_path('filter/rule', array_merge($dot_ex_other, $dot_new_owned));
					}
				} else {
					// Interface rules are first-match: the per-interface rule follows the IP rule
					// order (pass_order) and float mode on every pass, so a misplaced rule moves.
					$dot_placed = pfb_dot_rule_placed(array_merge($dot_ex_other, $dot_new_owned), $pfb['order'] ?? NULL,
					    $pfb['float'] ?? PfbToggle::Off);
					if ($dot_placed !== $dot_ex_rules) {
						$dot_changed = TRUE;
						config_set_path('filter/rule', $dot_placed);
					}
				}
			}
		}
		pfb_sync_copied_check('dot_filter', $dot_current, $dot_new_owned ?? [], $pfb['dbdir']);

		if ($dot_changed) {
			write_config('pfBlockerNG: saving DoT/DoQ block rule changes');
			// The block rule changed — force a pf reload so it loads.
			$pfb['filter_configure'] = TRUE;
		}
	}

	// Fingerprint the loaded input files AFTER this pass rebuilt them.
	// Equal fingerprints => Python would produce a byte-identical blocklist => skip reload.
	// fp_old === null => DNSBL was not active this pass (the block above never ran) --
	// fall back to domain_update / domain_clear as before.
	// The all-missing stable sentinel means empty→empty always yields equal fingerprints,
	// so an unchanged no-feeds steady state no longer triggers a reload every pass.
	$pfb_fp_new = ($pfb_fp_old === null) ? null : pfb_dnsbl_reload_fingerprint($pfb);
	$pfb_data_changed = ($pfb_fp_old === null || $pfb_fp_new === null)
		? ($pfb['domain_update'] || $pfb['domain_clear'])
		: ($pfb_fp_old !== $pfb_fp_new);
	$pfb_accounting_retry = pfb_own_file("{$pfb['dnsbl_file']}.reload")
		&& @file_get_contents("{$pfb['dnsbl_file']}.reload") === 'accounting';
	if (!$pfb_accounting_retry && $pfb_accounting_reconciled && $pfb_dnsbl_published
	    && $pfb_dnsbl_vip_hold && !$pfb_data_changed && pfb_own_content($pfb['unbound_py_vip']) !== '0') {
		if (pfb_unbound_py_replace("{$pfb['dnsbl_file']}.reload", 'accounting')) {
			$pfb_accounting_retry = TRUE;
		} else {
			pfb_dnsbl_accounting_failure(FALSE);
		}
	}

	// An explicit forced DNSBL reload (the updatednsbl trigger — Run Now with Force: Parse) bypasses
	// fingerprint gating, and only yields while publication failed: the operator is applying a change
	// the fingerprint can't see (e.g. an out-of-band edit to a chroot file outside the fingerprinted
	// input set) or recovering from suspected runtime drift. Empty .reload markers also come
	// from routine reuse; the accounting payload instead retains a suppressed activation.
	if (!empty($pfb['updatednsbl']) || ($pfb_accounting_retry && $pfb_accounting_reconciled)
	    || ($pfb_dnsbl_unapplied && $pfb_dnsbl_published)) {
		$pfb_data_changed = TRUE;
	}

	// Load new DNSBL updates to Unbound Resolver, as required. ADR-06 (#51): a pending
	// temporary-unlock store ($pfb['dnsbl_unlock']) also forces the reload so a Cron/
	// Force re-locks it even when no feed changed -- parity with main, where the
	// ungated whitelist regeneration sets $pfbpython for the same effect. The reload
	// path (pfb_update_unbound) then drops the store and clears the manifest's
	// user_unlock. Captured BEFORE the reload: pfb_update_unbound() unlinks the file,
	// so a post-reload file_exists() would always return false (issue #517).
	$pfb_dnsbl_unlock_forced = pfb_dnsbl_unlock_pending();
	if ($pfb_reload_count_high) {
		// The module reads the number when the Resolver starts, and a swap cannot move it down.
		$pfbpython = TRUE;
	}
	if (pfb_dnsbl_reload_needed(!empty($pfb['dnsbl_publish_failed']), !empty($pfb_data_changed), !empty($pfbupdate),
	    !empty($pfbpython), !empty($safesearch_update), !empty($pfb_dnsbl_unlock_forced))) {

		// Create backup of existing DNSBL Unbound database

		// SafeSearch data (safeSearchDB, incl. the issue #149 CNAME redirect rows) is
		// loaded ONLY at python-module init, so a SafeSearch CSV change must RESTART
		// Unbound, not take the zero-downtime data swap (which rebuilds only the DNSBL
		// matcher, not safeSearchDB). Force the config-change/restart path. Pre-#149
		// this restart was an incidental side effect of toggling the native SafeSearch
		// 'pfb_dnsbl.*conf' include (now removed), so it must be requested explicitly.
		if ($safesearch_update) {
			$pfbpython = TRUE;
		}

		pfb_update_unbound($mode, $pfbupdate, $pfbpython, $dnsbl_tld_group_counts);

		// Only intent submitted for activation can later be trusted by the convergence gate.
		if (($pfb_dnsbl_published || ($pfb_accounting_retry && $pfb_accounting_reconciled)) && empty($pfb['dnsbl_publish_failed'])
		    && !pfb_unbound_py_replace($pfb['unbound_py_vip'], empty($pfb['dnsbl_vip_demand']) ? '0' : '1')) {
			unlink_if_exists($pfb['unbound_py_vip']);
		}

		// #468: DNSBL actually changed this pass and the reload above has applied (the
		// zero-downtime swap waited / Unbound restarted). On a RAM-disk /var, re-archive
		// the generated DNSBL state so the boot 'dnsbl_cache restore' brings it back after
		// the next reboot. Gated like the IP side (archive only inside the change branch):
		// DNSBL active (the Resolver may be off: its next start loads these files) +
		// use_mfs_tmpvar. Read $pfb directly (not $mode) to keep the gate self-contained.
		// #520 NOTE: an HSTS-only change now enters this branch too ($pfb_data_changed
		// fingerprints the shipped pfb_py_hsts.txt), so the archive is re-saved even
		// though it EXCLUDES the shipped files -- a harmless no-op re-compress of
		// identical generated content. Deliberately NOT separately gated: the shipped
		// HSTS list ships per-release (changes ~never), so the rare extra save isn't
		// worth a second generated-only fingerprint.
		if (pfb_dnsbl_active() && config_path_enabled('system', 'use_mfs_tmpvar')) {
			pfb_dnsbl_cache('save');
		}
	}

	if ($pfb_dnsbl_published && empty($pfb['dnsbl_publish_failed'])) {
		unlink_if_exists("{$pfb['dbdir']}/pfb_dnsbl_unapplied");
		@unlink("{$pfb['dbdir']}/pfb_dnsbl_told");
	}

	if ($pfb_accounting_retry && empty($pfb['dnsbl_publish_failed'])
	    && ($mode === 'disabled' || ($pfb_accounting_reconciled && pfb_dnsbl_converged()))) {
		unlink_if_exists("{$pfb['dnsbl_file']}.reload");
	}
	$pfb_accounting_pending = !empty($pfb['dnsbl_accounting_failed'])
		|| !empty($pfb['dnsbl_data_failed'])
		|| (pfb_own_file("{$pfb['dnsbl_file']}.reload")
		&& @file_get_contents("{$pfb['dnsbl_file']}.reload") === 'accounting');
	if ($pfb_accounting_pending) {
		if (!pfb_pending_changes()) {
			pfb_mark_pending_changes();
		}
		if (!pfb_due_ledger_is_pending('cron', $pfb['dbdir'])) {
			pfb_due_ledger_set_pending('cron', $pfb['dbdir']);
		}
	}

	// issue #3515: pfB-DNS serves with DNSBL on or off ($mode only says whether DNSBL is): bring up a proxy that died since
	// the last pass, and restart one whose rc script changed. A reload above has already restarted a proxy that hosts the module.
	// A proxy that does not become ready, and is not still starting (issue #4671), has failed its activation: it is rolled back
	// (pfB-DNS turned off, the Resolver and the DNSBL module as before, with a notice), and the pass goes on with the Resolver as
	// that left it; nothing here enables it again.
	if (!pfb_dns_proxy_ensure_running()) {
		pfb_logger("\npfB-DNS: the DNS proxy did not become ready; see the notices", 2);
	}

	// issue #3539: released once the record is '0' and the resolver has converged, this pass or a later one.
	// A failed publication leaves the previous record. A missing record does not release a hold.
	if ($pfb_dnsbl_vip_hold && empty($pfb['dnsbl_publish_failed'])
	    && pfb_own_content($pfb['unbound_py_vip']) === '0' && pfb_dnsbl_converged()) {
		pfb_create_dnsbl($mode);
		$pfb_dnsbl_vip_hold = FALSE;
	}
	// issue #3539: the VIP's port alias and floating rules stay for as long as the web server serves (demand, or a generation still held).
	// issue #4096: without an IPv4 VIP they would have no address.
	$pfb_dnsbl_vip_served = pfb_dnsbl_vip_servable() || ($pfb_dnsbl_vip_hold && !empty($pfb['dnsbl_vip4']));


	#################################
	#	Assign Countries	#
	#################################

	if (!$pfb['save']) {
		$log = "\n\n===[  GeoIP Process  ]============================================\n";
		pfb_logger("{$log}", 1);
	}

	// Download MaxMind Databases if not found
	$maxmind_verify = FALSE;
	// Not in a package removal: a failed download ends the pass, and the files would only be removed (issue #6747)
	if (!empty($pfb['maxmind_key']) && !empty($pfb['maxmind_account']) && ($pfb['hook_lifecycle'] ?? '') !== 'uninstall') {

		$maxmind_verify = TRUE;
		if (!file_exists("{$pfb['geoipshare']}/GeoLite2-Country.mmdb") ||
		    !file_exists("{$pfb['geoipshare']}/GeoLite2-Country-Blocks-IPv4.csv") ||
		    !file_exists("{$pfb['dbdir']}/geoip.txt") ||
		    !file_exists("{$pfb['ccdir']}/Top_Spammers_v4.info")) {

			// Check if MaxMind download already in progress
			exec('/bin/ps -wax', $result_cron);
			if (!preg_grep("/pfblockerng[.]php\s+dc/", $result_cron)) {
				$log = "\nMaxMind Database downloading and processing ( approx 4MB ) ... Please wait ...\n";
				pfb_logger("{$log}", 1);
				$maxmind_status = pfb_reentry_exec('dc', ['scheduled'], $pfb['log']);
				if (!in_array($maxmind_status, [0, 2], TRUE) || !pfb_geoip_generation_ready()) {
					pfb_mark_pending_changes();
					pfb_due_ledger_set_pending('cron', $pfb['dbdir']);
					pfb_logger("MaxMind processing failed; update deferred.\n", 2);
					// A deferral is not a hung pass: record the end, so last_start > last_end means hung or killed only.
					pfb_pass_status_record('last_end', time(), $pfb['save']);
					if ($pfb_sync_absorb) {
						pfb_sync_receive_legacy_absorb($pfb['dbdir']);
					}
					if ($pfb_feed_pass_owner) {
						pfb_feed_pass_release();
					}
					if ($pfb_dispatch_owner) {
						pfb_schedule_dispatch_release();
					}
					return FALSE;
				}
				restart_service('pfb_filter');
			}
			else {
				$log = "\nMaxMind download already in process...\n";
				pfb_logger("{$log}", 1);
			}
		}
	}

	// issue #5460: the alias files that hold addresses before this pass writes any. An empty file counts as missing: a
	// filter reload that finds no alias file has pfSense refresh the alias from the package's local URL, which prints
	// nothing then, so pfSense leaves a 0-byte file.
	$pfb_alias_files_before = array_values(array_filter(glob("{$pfb['aliasdir']}/pfB_*.txt") ?: [],
	    static fn (string $file): bool => @filesize($file) > 0));

	$maxmind_run_once = TRUE;
	foreach ($pfb['continents'] as $continent => $pfb_alias) {
		$cont_key = 'pfblockerng' . strtolower(str_replace(' ', '', $continent));
		if (!empty(config_get_path("installedpackages/{$cont_key}/config"))) {
			$continent_config = config_get_path("installedpackages/{$cont_key}/config/0");
			if (!pfb_group_action_valid($continent_config['action'] ?? NULL, 'geoip')) {
				continue;
			}
			$cc_name = 'pfblockerng' . strtolower(str_replace(' ', '', $continent));
			if (isset($continent_config['action']) && $continent_config['action'] != 'Disabled' && $pfb['enable'] === PfbToggle::On) {

				// Maxmind credential verification and user notification
				if ($maxmind_run_once && !$maxmind_verify) {
					$mmsg = pfb_maxmind_credential_notice($pfb['maxmind_key'], $pfb['maxmind_account']);
					if ($mmsg !== '') {
						pfb_logger("\n\nURGENT:\n    {$mmsg}\n", 1);
						file_notice('pfBlockerNG MaxMind', $mmsg, 'pfBlockerNG', '/pfblockerng/pfblockerng_ip.php', 2);
					}
					$maxmind_run_once = FALSE;
				}

				$urlvalue = '';	// Firewall: Aliases value field

				// Determine if Continent lists require action (IPv4 and IPv6)
				foreach ($cont_types as $c_type => $vtype) {

					// Only the '_v4'/'_v6' suffix may build an alias/path
					if (!pfb_valid_vtype($vtype)) {
						continue;
					}

					$cc_alias = "{$pfb_alias}{$vtype}";

					// Determine 'list' details (return array $pfbarr)
					pfb_determine_list_detail($continent_config['action'], "{$cc_alias}", $cc_name, '0');
					$pfbadv		= $pfbarr['adv'];
					$pfbdescr	= $pfbarr['descr'];
					$pfbfolder	= $pfbarr['folder'];
					$pfborig	= $pfbarr['orig'];
					$logtab		= $pfbarr['logtab'];

					if (!empty($continent_config[$c_type])) {

						// Collect selected GeoIP ISOs
						if (($pfb_output = @fopen("{$pfb['geoip_tmp']}", 'w')) !== FALSE) {
							foreach (explode(',', $continent_config[$c_type]) as $iso) {

								$urlvalue .= "{$iso},";
								$isofile = "{$pfb['ccdir']}/{$iso}{$vtype}.txt";
								if (($handle = @fopen("{$isofile}", 'r')) !== FALSE) {
									while (($line = @fgets($handle)) !== FALSE) {
										@fwrite($pfb_output, $line);
									}
								}
								else {
									pfb_logger("\nCould not open ISO [ {$iso}{$vtype} ]\n", 1);
								}
								if ($handle) {
									@fclose($handle);
								}
							}
						}
						else {
							pfb_logger("\n[ {$cc_alias} ] Could not create GeoIP file handle\n", 1);
						}
						if ($pfb_output) {
							@fclose($pfb_output);
						}

						// Collect md5 of new Continent data
						$continent		= 'md5_0';
						if (file_exists("{$pfb['geoip_tmp']}")) {
							$continent	= @md5_file("{$pfb['geoip_tmp']}");
						}

						// Collect md5 of existing Continent data
						$continent_ex		= 'md5_1';
						if (file_exists("{$pfborig}/{$cc_alias}.orig")) {
							$continent_ex	= @md5_file("{$pfborig}/{$cc_alias}.orig");
						}

						// Check if pfBlockerNG pfctl Continent tables are empty (pfBlockerNG was disabled w/ "keep", then re-enabled)
						$pfctlck = pfb_pfctl_table_count($cc_alias);

						// issue #5460: a missing alias file is published like an empty table.
						// issue #5952: a 0-byte file counts as missing. A valid file holds addresses or the placeholder, never nothing.
						$pfb_alias_file = "{$pfb['aliasdir']}/{$cc_alias}.txt";
						$pfb_alias_exists = file_exists($pfb_alias_file);
						$pfb_alias_empty = $pfb_alias_exists && @filesize($pfb_alias_file) === 0;
						if (!$pfb_alias_exists || $pfb_alias_empty) {
							$pfctlck = 0;
						}
						// issue #5211: whether this pass published the alias file (into an empty table, its data, or the placeholder); a later
						// publication that fails leaves an earlier one in place
						$geoip_published = FALSE;
						if (empty($pfctlck) && file_exists("{$pfbfolder}/{$cc_alias}.txt")) {
							// issue #4191: a mirror that cannot be published drops the baseline, so the next pass publishes again
							$geoip_published = pfb_alias_mirror_copy("{$pfbfolder}/{$cc_alias}.txt", $pfb_alias_file);
							if (!$geoip_published) {
								unlink_if_exists("{$pfborig}/{$cc_alias}.orig");
								// issue #5952: the earlier alias file still holds the data, so the empty table is loaded from it
								if (is_file($pfb_alias_file) && @filesize($pfb_alias_file) > 0) {
									$geoip_published = TRUE;
								}
							}
							// Collect updated alias lists ('Reputation' disabled)
							$pfb_alias_lists[] = "{$cc_alias}";
						}

						// Collect active alias lists (Used for pfctl update when 'Reputation' is enabled).
						$pfb_alias_lists_all[] = "{$cc_alias}";

						// Compare existing (original file) and new Continent data
						if ($continent == $continent_ex && !empty($pfctlck)
						    && $pfb['reuse'] == ''
						    && file_exists("{$pfbfolder}/{$cc_alias}.txt")
						    && !in_array($cc_alias, $pfb_ip_unapplied_before, TRUE)
						    && !file_exists("{$pfb['dbdir']}/geoip.update")) {
							if (!$pfb['save']) {
								$log = "\n[ {$cc_alias} ]{$logtab} exists.";
								pfb_logger("{$log}", 1);
							}
						} else {
							// Do not proceed with changes on user 'save'
							if (!$pfb['save']) {
								$log = "\n[ {$cc_alias} ]{$logtab} Changes found... Updating\n";
								pfb_logger("{$log}", 1);
								pfb_ip_unapplied_mark($cc_alias);

								// A changed Deny continent starts the recompute. IPv6 does so only with De-Duplication on.
								if ($pfbadv && ($vtype == '_v4' || $pfb['dup'] === PfbToggle::On)) {
									pfb_ip_recompute_request($pfb, $pfbadv);
								}

								// Collect updated alias lists ('Reputation' disabled)
								$pfb_alias_lists[] = "{$cc_alias}";

								$geoip_saved = TRUE;
								if ($continent != 'md5_0') {
									// The pipeline also reports empty data as unsaved; that data gets the placeholder below. Its size is
									// read before the rename, which across filesystems is a copy that can leave an empty baseline.
									$geoip_empty = @filesize("{$pfb['geoip_tmp']}") === 0;
									$geoip_saved = pfb_apply_geoip_orig_pipeline(
										"{$pfb['geoip_tmp']}", "{$pfborig}/{$cc_alias}.orig", "{$pfbfolder}/{$cc_alias}.txt",
										static function (string $orig, string $mirror) use ($pfb, $cc_alias, $vtype, $elog, $pfbadv, $pfbfolder): void {
											if ($pfb['agg'] === PfbToggle::On && $vtype == '_v4') {
												exec("{$pfb['script']} cidr_aggregate {$cc_alias} {$pfbfolder} {$elog}");
											}
											if ($pfbadv) {
													pfb_ip_recompute_write_snapshot($mirror, $cc_alias, $pfb['snapdir'], $pfb['origdir']);
											}
										}
									);
									// issue #4929: empty data counts as saved only when the list file is empty after the pipeline
									clearstatcache(TRUE, "{$pfbfolder}/{$cc_alias}.txt");
									$geoip_saved = $geoip_saved || ($geoip_empty && @filesize("{$pfbfolder}/{$cc_alias}.txt") === 0);

									// Save Continent data to aliastable folder. Data that was not saved whole (a short write) keeps the last
									// good alias; it, or a mirror that cannot be published, drops the baseline just advanced, so the next pass
									// finds the data changed and publishes again (issue #4191).
									if (!$geoip_saved
									    || !pfb_alias_mirror_copy("{$pfbfolder}/{$cc_alias}.txt", "{$pfb['aliasdir']}/{$cc_alias}.txt")) {
										unlink_if_exists("{$pfborig}/{$cc_alias}.orig");
									} else {
										$geoip_published = TRUE;
									}
								}

								// Check if file exists and is > 0 in size and save alias file
								$file_chk = 0;
								$cont_chk = "{$pfbfolder}/{$cc_alias}.txt";
								if (file_exists($cont_chk) && @filesize($cont_chk) > 0) {
									$file_chk = exec("{$pfb['grep']} -cv '^#\|^\$' {$cont_chk}");
								}

								if ($file_chk == 0 && $geoip_saved) {
									if ($vtype == '_v6') {
                                                                                $p_ip = "::{$pfb['ip_ph']}";
                                                                        } else {
                                                                                $p_ip = $pfb['ip_ph'];
                                                                        }

									@file_put_contents("{$pfbfolder}/{$cc_alias}.txt", "{$p_ip}\n", LOCK_EX);
									// issue #4191: as above, an unpublished placeholder leaves the change for the next pass
									if (!pfb_alias_mirror_copy("{$pfbfolder}/{$cc_alias}.txt", "{$pfb['aliasdir']}/{$cc_alias}.txt")) {
										unlink_if_exists("{$pfborig}/{$cc_alias}.orig");
									} else {
										$geoip_published = TRUE;
									}
									$log = "[ {$cc_alias} ] Found no unique IPs, adding '{$p_ip}' to avoid empty file\n";
									pfb_logger("{$log}", 1);
								}

								// issue #5211: loaded this pass only from an alias file this pass published (issue #4191)
								if ($geoip_published) {
									$pfb_geoip_alias_lists[] = "{$cc_alias}";
								}
							}
						}

						if (file_exists("{$pfbfolder}/{$cc_alias}.txt")) {
							// Create alias config
							$new_aliases_list[] = "{$cc_alias}";
							$new_aliases[] = array( 'name'		=> "{$cc_alias}",
										'url'		=> "{$pfb['weblocal']}?pfb={$cc_alias}",
										'updatefreq'	=> '32',
										'address'	=> '',
										'descr'		=> "pfBlockerNG {$pfbdescr} GeoIP Alias [ {$urlvalue} ]",
										'type'		=> 'urltable',
										'detail'	=> 'DO NOT EDIT THIS ALIAS'
										);

							// Define firewall rule settings
							pfb_firewall_rule($continent_config['action'], $cc_alias, $vtype, $continent_config['aliaslog'],
							    ...pfb_list_rule_args($pfbarr));
							// Every non-inverted Deny continent, so a restore with De-Duplication off can republish it.
							// $pfb_dedup_families stays the De-Duplication set.
							if (pfb_ip_dedup_family_member(TRUE, $continent_config)) {
								$pfb_geoip_origs[$cc_alias] = "{$pfborig}/{$cc_alias}.orig";
								if ($pfb['dup'] === PfbToggle::On) {
									$pfb_dedup_families[$cc_alias] = $vtype;
								}
							}
						}
						else {
							// unlink Continent list
							unlink_if_exists("{$pfb['aliasdir']}/{$cc_alias}.txt");
						}
					}
				}
			}
		}
	}

	// Remove temp file
	unlink_if_exists("{$pfb['geoip_tmp']}");

	#################################################
	#	Download and Collect IPv4/IPv6 lists	#
	#################################################

	$pfb_ip_regex = pfb_ip_regex_config();
	$pfb['range'] = $pfb_ip_regex['range'];
	$pfb['ipv4'] = $pfb_ip_regex['ipv4'];
	$pfb['ipv6'] = $pfb_ip_regex['ipv6'];

	if ($pfb['enable'] === PfbToggle::On && !$pfb['save']) {

		// issue #1840: init moved to the function's unconditional seeds (near
		// $pfb['repcheck']) -- this loop's TRUE flip below is unaffected.
		$runonce_v4 = $runonce_v6 = TRUE;
		$lists = array();

		// Collect lists and custom list configuration and format into one array ($lists).
		foreach	($ip_types as $ip_type	=> $vtype) {

			// Only the '_v4'/'_v6' suffix may build an alias/path
			if (!pfb_valid_vtype($vtype)) {
				continue;
			}

			foreach (config_get_path("installedpackages/{$ip_type}/config", []) as $key => $list) {
				if (!is_array($list) || !pfb_group_action_valid($list['action'] ?? NULL, 'ipv4') || pfb_ip_group_left_out($list)) {
					continue;
				}
				if (!is_array($list['row'])) {
					$list['row'] = array();
				}

				$list['vtype']	= "{$vtype}";	// Collect list IP type
				$list['key']	= "{$key}";	// Collect list array key location

				// If only the 'customlist' is defined. Remove the 'List row' data.
				if (empty(array_get_path($list, 'row/0/url'))) {
					unset($list['row']);
				}

				if (!empty($list['custom'])) {
					array_init_path($list, 'row');
					$list['row'][] = pfb_dnsbl_custom_row($list['aliasname'], $list['custom']);
				}
				$lists[] = $list;
			}

			// Add DNSBLIP, if configured (IPv4 + IPv6)
			if ($pfb['dnsbl'] === PfbToggle::On && pfb_group_action_valid($pfb['dnsbl_ip'] ?? NULL, 'ipv4')
			    && $pfb['dnsbl_ip'] != 'Disabled' && ($vtype == '_v4' || $vtype == '_v6')) {

				$list = array(	'aliasname'	=> 'DNSBLIP',
						'vtype'		=> "{$vtype}",
						'key'		=> 0,
						'dnsblip'	=> '',
						'srcint'	=> '',
						'action'	=> "{$pfb['dnsbl_ip']}",
						);

				$list['row'][] = array(	'format'	=> 'auto',
							'state'		=> 'Enabled',
							'url'		=> "{$pfb['dbdir']}/DNSBLIP{$vtype}.txt",
							'header'	=> 'DNSBLIP');
				$lists[] = $list;
			}
		}

		$maxmind_run_once = $asn_run_once = TRUE;
		foreach	($lists	as $list) {
			if ($runonce_v4 && $list['vtype'] == '_v4') {
				$runonce_v4 = FALSE;
				$log = "\n\n===[  IPv4 Process  ]=================================================\n";
				pfb_logger("{$log}", 1);
			} elseif ($runonce_v6 && $list['vtype'] == '_v6') {
				$runonce_v6 = FALSE;
				$log = "\n\n===[  IPv6 Process  ]=================================================\n";
				pfb_logger("{$log}", 1);
			}

			if ($list['action'] != 'Disabled' && isset($list['row'])) {
				$alias = "pfB_{$list['aliasname']}{$list['vtype']}";	// Capture Alias name
				if (empty(pfb_filter($alias, PFB_FILTER_WORD, 'Download and Collect IPv4/IPv6 lists'))) {
					pfb_logger("\n Invalid Aliasname:{$list['aliasname']}{$list['vtype']}, *skipping*", 1);
					continue;
				}
				// issue #1048: per-alias-pass failure flag -- a sibling feed's success must
				// never close a DIFFERENT feed's still-open download-failure ledger entry.
				$pfb_dl_failed = FALSE;
				// issue #1958: per-alias-pass script state is independent for each alias.
				$pfb_script_state = ['failed' => FALSE];

				// IP v4/6 Advanced Tunable - (Pre/Post Script processing), resolved once per group;
				// list_scripts/ first, legacy package root as upgrade fallback.
				$pfb_ip_script_pre  = pfb_list_script_path($list, 'ip', 'pre');
				$pfb_ip_script_post = pfb_list_script_path($list, 'ip', 'post');
				foreach	($list['row'] as $row) {
					if (!empty($row['url']) && $row['state'] != 'Disabled') {

						// issue #1270: a header colliding with a reserved package-owned name (e.g.
						// foreign config that bypassed GUI validation) must not download+write to
						// that name's own file; the synthesized DNSBLIP list (below) is exempt.
						if (pfb_reserved_header_skip_active(isset($list['dnsblip']), $row['header'] ?? '')) {
							pfb_logger("\n Reserved Header:{$row['header']}, *skipping*", 1);
							continue;
						}

						$header = "{$row['header']}{$list['vtype']}";	// Capture Header/Label name
						if (empty(pfb_filter($header, PFB_FILTER_WORD, 'Download and Collect IPv4/IPv6 lists'))) {
							pfb_logger("\n Invalid Aliasname:{$list['aliasname']}{$list['vtype']} | Header:{$row['header']}{$list['vtype']}, *skipping*", 1);
							continue;
						}
						$header_esc = escapeshellarg($header);

						// If row is a custom_list, set	flag.
						if (isset($row['custom'])) {
							$custom	= TRUE;
						} else {
							$custom	= FALSE;
						}

						// Maxmind credential verification
						if ($maxmind_run_once && $row['format'] == 'geoip') {
							$mmsg = pfb_maxmind_credential_notice($pfb['maxmind_key'], $pfb['maxmind_account']);
							if ($mmsg !== '') {
								pfb_logger("\n\nURGENT:\n    {$mmsg}\n", 1);
								file_notice('pfBlockerNG MaxMind', $mmsg, 'pfBlockerNG', '/pfblockerng/pfblockerng_ip.php', 2);
							}
							$maxmind_run_once = FALSE;
						}

						// IPinfo ASN Token verification
						if ($asn_run_once && $row['format'] == 'asn') {
							$mmsg = 'To utilize the ASN functionality, you must register for a free IPinfo Account. Review IP Tab for more information.';
							if (empty($pfb['asn_token'])) {
								// issue #1494: $logtype had zero assignments in this function;
								// sibling credential-notice call (MaxMind, above) uses level 1.
								pfb_logger($mmsg, 1);
								file_notice('pfBlockerNG ASN', $mmsg, 'pfBlockerNG', '/pfblockerng/pfblockerng_ip.php', 2);
							}
							$asn_run_once = FALSE;
						}

						// IPv4 / IPv6 Advanced Tunables: Suppression CIDR Limit (issue #760 §3, #3413)
						[$pfbcidr, $pfbcidr_v6] = pfb_list_cidr_floors($list, (string) $row['format'], $pfb['supp_cidr'], $pfb['supp_cidr_v6']);

						// cURL Source Interface (sets CURLOPT_INTERFACE)
						$srcint = $list['srcint'] ?: FALSE;

						// This row's copy of the group's scripts (an unscheduled row clears it below)
						$pfb_script_pre  = $pfb_ip_script_pre;
						$pfb_script_post = $pfb_ip_script_post;
						// Determine 'list' details (return array $pfbarr)
						if (isset($list['dnsblip'])) {
							$list_type = 'pfblockerngdnsblsettings';
						} else {
							// $ip_type is stale here (this download loop runs after the
							// collection loop); derive the section from the list's vtype (#709).
							$list_type = pfb_list_section_for_vtype($list['vtype']);
						}

						pfb_determine_list_detail($list['action'], $header, $list_type, $list['key']);
						$pfbadv		= $pfbarr['adv'];
						$pfbfolder	= $pfbarr['folder'];
						$pfborig	= $pfbarr['orig'];
						$pfbreuse	= $pfbarr['reuse'];
						$logtab		= $pfbarr['logtab'];
						$scheduled_family = $list['vtype'] === '_v4' ? 'ipv4' : 'ipv6';
						// A row with nothing staged is rebuilt, never dropped from the published state. One that is not due
						// keeps its schedule: rebuilt from its previous download, or left for its schedule without one.
						$pfb_feed_due	= pfb_schedule_feed_selected($scheduled_family, $header);
						$pfb_unstaged	= !file_exists("{$pfbfolder}/{$header}.txt");
						// issue #5704: only this family. A typed Custom List is never rebuilt for Suppression. A resolved one
						// whose own list did not change is rebuilt from the resolution it already has; a refused one (.limit)
						// is named too, and with its .update marker it is resolved again.
						// Advanced Invert is not $pfbadv; a Deny list still gets its native folder built back.
						$pfb_deny_action = in_array($list['action'] ?? '', array('Deny_Both', 'Deny_Inbound', 'Deny_Outbound', 'Alias_Deny'), TRUE);
						if ($pfb_deny_action && (($list['vtype'] === '_v4' && !empty($pfb['supp_restore_v4']))
						    || ($list['vtype'] === '_v6' && !empty($pfb['supp_restore_v6'])))) {
							if (!$custom) {
								$pfb['supp_restore_headers'][$header] = TRUE;
							} elseif (pfb_ip_custom_list_resolved($list, TRUE, TRUE)) {
								$pfb_has_update = file_exists("{$pfbfolder}/{$header}.update");
								if (!$pfb_has_update || file_exists("{$pfborig}/{$header}.limit")) {
									$pfb['supp_restore_headers'][$header] = TRUE;
									if (!$pfb_has_update && file_exists("{$pfborig}/{$header}.orig")) {
										$pfb['supp_restore_keep_resolution'][$header] = TRUE;
									}
								}
							}
						}
						// A list whose own steps an ended Update did not finish is built again from its last download, due or not.
						$pfb_unfinished	= pfb_ip_row_unfinished($alias, $header, $pfbfolder, "{$pfborig}/{$header}.orig");
						// issue #5774: a missing snapshot is never seeded from a live file a later step rewrote.
						// The last download is parsed again, with no fetch.
						$pfb_seed_reparse = FALSE;
						$pfb_seed_snap = pfb_ip_recompute_snapshot_path($pfb['snapdir'], $header);
						if (!$pfb_unfinished && $pfbfolder === $pfb['denydir'] && !is_file($pfb_seed_snap)
						    && pfb_ip_recompute_live_rewritten($header, $pfb['snapdir'])
						    && is_file("{$pfborig}/{$header}.orig")) {
							$pfb_seed_reparse = TRUE;
							$pfb_unfinished = TRUE;
						}
						$scheduled_selected = $pfb_unstaged || $pfb_unfinished || $pfb_feed_due;
						$pfb_unstaged_not_due = $pfb_unstaged && !$pfb_feed_due;
						if (!$scheduled_selected && $pfbreuse == '') {	// a rebuild of all lists parses this row, so its scripts run
							$pfb_script_pre = $pfb_script_post = FALSE;
						}

						// Collect active alias list (Used for pfctl update when 'Reputation' is enabled.
						$pfb_alias_lists_all[] = "{$alias}";

						// Set update flags on new downloads available for GeoIP and ASN
						if ($row['format'] == 'geoip' && file_exists("{$pfb['dbdir']}/geoip.update")) {
							touch("{$pfbfolder}/{$header}.update");
						}
						if ($row['format'] == 'asn' && file_exists("{$pfb['dbdir']}/asn.update")) {
							touch("{$pfbfolder}/{$header}.update");
						}

						// issue #1960/#1278: a configured pre/post script re-runs its transform
						// every pass, but the Hold contract ("download once, never again") is
						// protected ONLY by this fast path -- so the script term may push a row
						// off it solely when a local '.orig' baseline exists to reparse (routes
						// to the existing local-reuse branch below, never the network). No
						// baseline -> stay on the fast path. A Hold row with nothing staged is routed below.
						$pfb_ip_verbatim_reuse = file_exists("{$pfbfolder}/{$header}.txt") && !$pfb_unfinished &&
						    (!$scheduled_selected || !file_exists("{$pfbfolder}/{$header}.update")) &&
						    (!$scheduled_selected || !file_exists("{$pfbfolder}/{$header}.fail")) &&
						    $pfbreuse == '';
						$pfb_ip_reuse_decision = pfb_ip_script_reuse_decision(
						    $pfb_ip_verbatim_reuse, $pfb_script_pre, $pfb_script_post,
						    "{$pfborig}/{$header}.orig");
						$pfb_user_script = $pfb_ip_reuse_decision['has_user_script'];
						$pfb_script_reparse = $pfb_ip_reuse_decision['reparse'];

						if ($pfb_ip_reuse_decision['verbatim']) {

							if (!empty($pfb['supp_restore_headers'][$header]) && !file_exists("{$pfborig}/{$header}.orig")) {
								$log = "\n[ {$header} ]{$logtab} No last download; the list is left as it is.";
							} elseif ($row['state'] == 'Hold') {
								$log = "\n[ {$header} ]{$logtab} static hold.";
							} else {
								$log = "\n[ {$header} ]{$logtab} exists.";
							}
							pfb_logger("{$log}", 1);
						}
						else {
							// Short-circuit: skip the stat() below when reuse is off (ADR-28);
							// FALSE here is truth-functionally identical since the callee ANDs $reuse_on anyway.
							// issue #1278: OR in the script-reparse route -- a scripted row with a
							// local '.orig' baseline reuses it (never a network refetch).
							// A Hold row with nothing staged is rebuilt from its previous download; with none it has no copy left to hold and is fetched below.
							// issue #4090: with an '.update' marker the last download is out of date, so a rebuild of all lists fetches this one.
							$pfbreuse_on = (($pfbreuse == 'on' || $pfb_unstaged_not_due) && !file_exists("{$pfbfolder}/{$header}.update"))
							    || $pfb_script_reparse || ($pfb_unstaged && $row['state'] == 'Hold')
							    || ($pfb_unfinished && (!$pfb_feed_due || !file_exists("{$pfbfolder}/{$header}.update")))
							    || $pfb_seed_reparse;
							if ($pfb_unstaged && !empty($pfb['scheduled_runtime_cron']) && !$custom
							    && !file_exists("{$pfborig}/{$header}.orig")
							    && pfb_unstaged_fetch_skipped($header, $logtab, $pfb_feed_due)) {
								continue;
							}
							// issue #6016: the download on hand was refused with the same limit; the row waits until its feed is due.
							if ($pfb_unstaged && !$pfb_feed_due && !$custom && @file_get_contents("{$pfborig}/{$header}.limit") === (string) (int) $pfb['table_limit']) {
								pfb_logger("\n[ {$header} ]{$logtab} over Firewall Maximum Table Entries, waits for its next download.", 1);
								continue;
							}
							$orig_exists_if_reused = $pfbreuse_on && file_exists("{$pfborig}/{$header}.orig");
							if (pfb_ip_reuse_skip_active($pfbreuse_on, $orig_exists_if_reused, isset($list['dnsblip']))) {
								$log = "\n[ {$header} ]{$logtab} Reload";
							} else {
								$log = "\n[ {$header} ]{$logtab} Downloading update";
							}
							pfb_logger("{$log}", 1);
							$file_dwn = "{$pfborig}/{$header}";
							$orig_content_stale = $pfb_unfinished && $pfbreuse_on && !$custom;	// the '.update' marker of a newer download stays
							$downloaded_fresh = FALSE;

							// Force 'Alias Native' setting to any Alias with 'Advanced Inbound/Outbound -Invert src/dst' settings.
							// This will bypass Deduplication and Reputation features.
							if (($pfbarr['aaddrnot_in'] ?? '') === 'on' || ($pfbarr['aaddrnot_out'] ?? '') === 'on') {
								pfb_logger("Using Alias Native\n", 1);
							}

							if (!$custom) {
								pfb_logger(' .', 1);

								// Allow cURL SSL downgrade 'Flex' if user configured.
								$pflex = FALSE;
								if ($row['state'] == 'Flex') {
									$pflex = TRUE;
								}

								// Adjust 'geoip' format to GeoIP path location
								if ($row['format'] == 'geoip') {
									if (strpos($row['url'], ' ') !== FALSE) {
										$row['url'] = strstr($row['url'], ' ', TRUE);
									}
									if (!empty(pfb_filter($row['url'], PFB_FILTER_WORD, 'Adjust geoip format to GeoIP path location'))) {
										$row['url'] = "/usr/local/share/GeoIP/cc/{$row['url']}{$list['vtype']}.txt";
									} else {
										$row['url'] = '';
									}
								}

								// Remove 'whois' source field description
								elseif ($row['format'] == 'asn') {
									if (strpos($row['url'], ' ') !== FALSE) {
										$row['url'] = strstr($row['url'], ' ', TRUE);
									}
								}

								// Determine if	list needs to be downloaded or reuse previously downloaded file.
								$orig_exists_if_reused = $pfbreuse_on && file_exists("{$file_dwn}.orig");
								if (pfb_ip_reuse_skip_active($pfbreuse_on, $orig_exists_if_reused, isset($list['dnsblip']))) {
									// File exists/reuse
									$pfb_reuse_ok = TRUE;

									// Process Emerging Threats IQRisk if required
								if (pfb_feed_url_is_et_iqrisk($row['url'])) {
									// issue #2776: record whether a leftover .raw existed BEFORE the
									// pipeline call -- the supported pure-reuse path (no .raw) also
									// returns FALSE, so only a leftover .raw may fail the pass.
									$et_raw_exists = file_exists("{$file_dwn}.raw");
									// Per feed: a status left by an earlier ET feed of this pass must not be read here.
									$et_status = 0;
									if (!$et_raw_exists) {
										// issue #5384: without the full download the published lists stay.
										pfb_logger("\n[ {$header} ] The full download is not kept; the lists are left as they are\n", 1);
									}
									$et_pipeline_ok = pfb_apply_gunzip_orig_pipeline(
										"{$file_dwn}.raw", "{$file_dwn}.orig",
										static function (string $orig) use ($pfb, $header, $header_esc, $elog, &$et_status): void {
											// issue #2776: the reuse arm reads processet()'s exit status too --
											// the gated shape issue #2683 gave pfb_download()'s et arm, with the
											// same extraction ceiling riding along via pfb_extract_cmd(), and, like that
											// arm, outside the archive time limit: processet() is not an archive command.
											exec(pfb_extract_cmd("{$pfb['script']} et {$header_esc} x x x x x {$pfb['etblock']} {$pfb['etmatch']} " . pfb_et_scope($header) . " {$elog}", PFB_EXTRACT_MAX_BLOCKS, FALSE), $et_output, $et_status);
										}
									);
									// issue #2776 (CodeRabbit round 2): a leftover .raw whose staged
									// gunzip publish fails never runs the consumer above, so $et_status
									// keeps its initial 0 -- escalate that staging failure first, the
									// same way the exit-status gate below escalates a failed processet().
									if ($et_raw_exists && !$et_pipeline_ok) {
										pfb_logger("\n[ {$header} ] ET reuse staging failed ({$file_dwn}.raw publish skipped, pfB_Match_ET_* not refreshed)", 2);
										$pfb_dl_failed = TRUE;
										$pfb_reuse_ok = FALSE;
										pfb_download_ledger_failure('ip', $alias, $header, $pfb['dbdir']);
									}
									// issue #2776: an aborted reuse pass must not read as completed -- the
									// pfB_Match_ET_* publications it should have refreshed stay stale, so
									// escalate the way the download arm's failure above already does.
									elseif (!pfb_download_extraction_succeeded($et_status)) {
										pfb_logger("\n[ {$header} ] ET processet failed on reuse (script exit {$et_status})" . pfb_extract_cap_note($et_status), 2);
										$pfb_dl_failed = TRUE;
										$pfb_reuse_ok = FALSE;
										pfb_download_ledger_failure('ip', $alias, $header, $pfb['dbdir']);
										// issue #5384: the reprocessed list is dropped before the parse; the list in service stays.
										foreach (array('', '.xxhash128', '.md5', '.etag', '.lastmod') as $et_sfx) {
											unlink_if_exists("{$file_dwn}.orig{$et_sfx}");
										}
										unlink_if_exists("{$file_dwn}.raw");
										if (file_exists("{$pfbfolder}/{$header}.txt")) {
											pfb_logger("\n  Keeping the published list\n ", 2);
										}
										continue;
									}
								}
									if ($pfb_unstaged && $pfb_reuse_ok) {
										pfb_unstaged_reload_complete($scheduled_family, $header, $pfbfolder, $row['state'] == 'Hold', $pfb_feed_due);
									}
								}
								else {
									// Download list
									if (!(pfb_download(new PfbDownloadRequest(
										listUrl: $row['url'],
										downloadPath: $file_dwn,
										flex: $pflex,
										header: $header,
										format: $row['format'],
										logType: 1,
										versionType: $list['vtype'],
										timeout: 300,
										type: '',
										username: '',
										password: '',
										sourceInterface: $srcint,
										extraHeaders: array(),
									))->success)) {

										// Determine reason for download failure
										pfb_download_failure($alias, $header, $pfbfolder, $row['url'], $row['format'], $list['vtype']);
										// ADR-61: sync-status ledger, mirrors the download-fail log above. Keyed on
										// $alias (the pfB_*-prefixed table name), not $header (the per-row label,
										// never prefixed) -- the widget's deep-link recognition matches on the
										// pfB_/DNSBL_ prefix, so keying on $header would leave every entry unlinked.
										// issue #1048: close moves to once-per-alias-pass below, so a
										// sibling feed's success can never mask this failure.
										$pfb_dl_failed = TRUE;
											pfb_download_ledger_failure('ip', $alias, $header, $pfb['dbdir']);

										// Keep the last good list at any failure count: reprocess the previous download,
										// else a staged list stays in its alias; with neither, publish nothing.
										if (file_exists("{$file_dwn}.orig")) {
											pfb_logger("\n  Restoring previously downloaded file contents...", 2);
											$orig_content_stale = TRUE;
										}
										else {
											if (file_exists("{$pfbfolder}/{$header}.txt")) {
												pfb_logger("\n  Keeping the published list\n ", 2);
											}
											continue;
										}
									}
									else {
										// Clear any previous download fail marker
										unlink_if_exists("{$pfbfolder}/{$header}.fail");
										$downloaded_fresh = TRUE;
										if (!empty($pfb['scheduled_runtime_cron'])) {
											pfb_schedule_state_record_outcome(
												"{$scheduled_family}:{$header}", PfbScheduleTerminalResult::Success,
												(string) ($pfb['schedule_state_dir'] ?? '/usr/local/etc')
											);
										}
										pfb_logger('.', 1);
									}
								}
								pfb_logger(' completed .', 1);
							}
							else {
								if ($list['whois_convert'] == 'on') {
									// The last resolution is already in .orig; resolving again would replace it.
									if (empty($pfb['supp_restore_keep_resolution'][$header])) {
										$custom_list = str_replace("\n", ',', pfb_text_area_decode($list['custom'], FALSE, TRUE, TRUE));
										if (!empty(pfb_filter($custom_list, PFB_FILTER_CSV_WHOIS, 'Process Domain/AS based custom list'))) {
											exec("{$pfb['script']} whoisconvert {$header_esc} {$list['vtype']} {$custom_list} " . pfb_whois_dnsbl_vip_arg($list['vtype']) . " {$elog}");
										} else {
											pfb_logger("\nFailed to process customlist [AS/Whois convert | " . htmlspecialchars($custom_list) . " ]", 1);
										}
									}
								}
								else {
									// Process IP based custom list
									$custom_list = pfb_text_area_decode($list['custom'], FALSE, TRUE, FALSE);
									@file_put_contents("{$file_dwn}.orig", $custom_list, LOCK_EX);
								}
								pfb_logger(' . completed .', 1);
							}

							$ip_data = '';		// IPs collected from feed
							$ip_suppressed = FALSE;	// TRUE when suppression dropped otherwise-valid IPv6 entries
							$parse_fail = 0;	// Failed parsed lines from feed
							$ip_lineno = 0;		// issue #1004: per-line counter for the parse-error detail sink
							pfb_logger('.', 1);

							// Set 'auto' format for all lists, except for lists that require 'regex' parsing.
							if ($row['format'] == 'regex') {
								$pftype = 'regex';
							}
							else {
								$url = pathinfo($row['url']);

								// Strip any text after '?'
								if (strpos($url['extension'], '?') !== FALSE) {
									$url['extension'] = strstr($url['extension'], '?', TRUE);
								}

								// Determine if list is an IBlock list
								if (strpos($url['dirname'], 'iblocklist') !== FALSE) {
									$url['extension'] = 'iblock';
								}

								// Use 'regex' IP parser for non-standard IP lists.
								if (in_array($url['extension'], array('html', 'htm', 'php', 'aspx', 'cgi', 'csv', 'rules', ''))) {
									$pftype = 'regex';
								} else {
									$pftype = 'auto';
								}
							}

							// issue #1925: normalize once per file; the parse below reads .norm
							// (raw .orig on normalize failure). A fresh download whose NORMALIZED
							// content is byte-identical to the previous pass keeps the staged
							// '.txt' untouched; any pre-script (below) runs on a staged copy of
							// this normalized output, never on the raw download. A
							// rebuild of all lists parses every feed.
							$pfb_norm = pfb_feed_normalize("{$file_dwn}.orig", NULL, TRUE);
							if (!$pfb_unfinished && $pfbreuse == '' && pfb_ip_norm_reuse_skip($downloaded_fresh, (bool) $custom, $orig_content_stale,
							    $pfb_norm['changed'], file_exists("{$pfbfolder}/{$header}.txt"), $pfb_user_script,
							    $pfbreuse_on, isset($list['dnsblip']))) {
								pfb_logger("\n[ {$header} ]{$logtab} unchanged after normalization.\n", 1);
								unlink_if_exists("{$pfbfolder}/{$header}.update");
								// The list already matches: the next download of the same bytes is not parsed again.
								pfb_feed_normalize_commit($pfb_norm);
								continue;
							}

							// issue #1925: the pre-script runs on a staged copy of the
							// normalized output -- '.orig' and '.norm' stay untouched; a
							// failed transform keeps the last known-good staged list.
							$pfb_parse_path = $pfb_norm['path'];
							$pfb_staged_path = NULL;
							if ($pfb_script_pre && is_file("{$pfb_script_pre}")) {
								pfb_logger("\nExecuting pre-script: {$list['script_pre']}\n", 1);
								$pfb_pre = pfb_list_pre_script_run($pfb_norm['path'], "{$file_dwn}.pre",
								    $pfb_script_pre, $list['script_pre'], $header,
								    escapeshellarg("{$file_dwn}.pre") . " {$list['vtype']} {$elog}");
								if (!$pfb_pre['ok']) {
									// issue #1958: pre-script failure genuinely served last-known-good --
									// mark it in the ledger (distinct 'script' stage, never 'download') and
									// retry the transform on the next ordinary pass via the '.update' marker.
									pfb_ip_script_failure_continue($alias,
									    "[ {$alias} - {$header} ] Pre-script FAIL - serving last known-good",
									    $pfb['dbdir'], "{$pfbfolder}/{$header}.update", $pfb_script_state,
									    FALSE, "{$pfbfolder}/{$header}.txt");
									if (!empty($pfb['supp_restore_headers'][$header])) {
										$pfb['supp_apply_failed'] = TRUE;
									}
									continue;
								}
								$pfb_parse_path = $pfb_pre['path'];
								$pfb_staged_path = $pfb_pre['path'];
							}

								$feed_oversize = 0;
								$ip_limit = (int) $pfb['table_limit'];
								$ip_aggregate = $list['vtype'] == '_v4' && $pfb['agg'] === PfbToggle::On;
								$ip_checked = 0;
								$ip_over = FALSE;
								if (($fhandle = @fopen($pfb_parse_path, 'r')) !== FALSE) {
									$ip_notice_budget = array('shown' => 0, 'dropped' => 0);
									unset($pfb['parse_fail_rows']["{$pfb['ip_parse_err']}|{$header}"]);
									while (($line = pfb_feed_fgets($fhandle, $feed_oversize)) !== FALSE) {
										$replayed_line = pfb_ip_parse_line_replay($line, [
											'vtype'         => $list['vtype'],
											'pftype'        => $pftype,
											'custom'        => $custom,
											'resolved'      => pfb_ip_custom_list_resolved($list, $custom, $pfbadv),
											'cidr_floor_v4' => $pfbcidr,
											'cidr_floor_v6' => $pfbcidr_v6,
											'suppression'   => $pfb['supp'],
											'range'         => $pfb['range'],
											'ipv4'          => $pfb['ipv4'],
											'ipv6'          => $pfb['ipv6'],
										], $ip_lineno, $ip_data, $ip_suppressed, $parse_fail);
										$ip_lineno    = $replayed_line['line_number'];
										$line         = $replayed_line['line'];
										$ip_suppressed = $replayed_line['ip_suppressed'];
										$parse_fail   = $replayed_line['parse_fail'];
										pfb_log_feed_notices($replayed_line['messages'], $ip_notice_budget);
										if ($replayed_line['detailed_parse_fail']) {
											pfb_parse_fail_log($header, $line, $replayed_line['raw_line'], $pfb['ip_parse_err'], $ip_lineno, TRUE);
										}
										if (pfb_ip_list_over_limit($ip_data, $ip_checked, $ip_limit, FALSE, $ip_aggregate)) {
											$ip_over = TRUE;
											break;
										}
								}
									$ip_over = $ip_over || pfb_ip_list_over_limit($ip_data, $ip_checked, $ip_limit, TRUE, $ip_aggregate);
									unlink_if_exists("{$file_dwn}.limit");
							}
							if ($fhandle) {
								@fclose($fhandle);
								pfb_log_feed_notices_summary($ip_notice_budget);
							}
							// issue #6016: the last good list stays in service. When Suppression took entries out of it, the snapshot from
							// before Suppression is put back, because this refused download cannot bring those entries back. A row
							// with none, in an alias without entries, gets an empty list, as one without IPs does below.
							if ($ip_over) {
								unlink_if_exists("{$file_dwn}.pre");	// a pre-script's copy
								pfb_dnsbl_build_failed_retry($pfbfolder, $header, "{$file_dwn}.orig", $row['state'] == 'Hold',
									"More than {$ip_limit} networks, the Firewall Maximum Table Entries of pfSense");
								@file_put_contents("{$file_dwn}.limit", (string) $ip_limit);
								$pfb_kept = "{$pfbfolder}/{$header}.txt";
								$pfb_kept_exists = file_exists($pfb_kept);
								if (!$pfb_kept_exists && !@filesize("{$pfb['aliasdir']}/{$alias}.txt")) {
									@file_put_contents($pfb_kept, $list['vtype'] == '_v6' ? "::{$pfb['ip_ph']}\n" : '', LOCK_EX);
								}
								if ($pfb_kept_exists && !empty($pfb['supp_restore_headers'][$header])) {
									$pfb_snap = pfb_ip_recompute_snapshot_path($pfb['snapdir'], $header);
									$pfb_before = ($pfbadv && is_file($pfb_snap)) ? @file_get_contents($pfb_snap) : FALSE;
									// copy() does not check the disk: an empty or cut snapshot is not this list.
									$pfb_whole = FALSE;
									if (is_string($pfb_before) && $pfb_before !== '' && str_ends_with($pfb_before, "\n")) {
										$pfb_agg = @file_get_contents("{$pfborig}/{$header}.aggcount");
										$pfb_whole = is_string($pfb_agg) && substr_count($pfb_before, "\n") === (int) $pfb_agg;
									}
									if ($pfb_whole) {
										pfb_ip_unapplied_mark($alias);
										// pfb_list_stage() unlinks its third path, so that path is a copy and the snapshot stays.
										if (pfb_list_stage($pfb_kept, $pfb_before, "{$pfbfolder}/{$header}.txt.copy")) {
											$pfb_alias_lists[] = "{$alias}";
											$pfb['repcheck'] = TRUE;
											if ($pfb['supp'] === PfbToggle::On) {
												$pfb['supp_update'] = TRUE;
											}
										} else {
											$pfb['supp_apply_failed'] = TRUE;
										}
										unset($pfb_before);
									} else {
										// The record still advances: holding it would rebuild every Deny list on each pass.
										pfb_logger("\n[ {$header} ] The removed Suppression entries wait for a download that fits.\n", 1);
									}
								}
								continue;
							}
							if ($feed_oversize > 0) {
								pfb_logger("\n[ {$header} ] {$feed_oversize} line(s) over " . PFB_FEED_MAX_LINE_BYTES . " bytes skipped\n", 2);
							}

							// One summary line per feed with the final count (mirrors the DNSBL
							// strict-scheme WARNING) -- was previously one spammed line PER failed
							// line, e.g. "[!] Parse Errors [ 1 ]" through "[ 967 ]" for a single feed.
							// Names the feed: this is logtype 2 (also written to the error log,
							// which has no surrounding "[ header ] Reload..." context of its own).
							// Leading \n: closes the unterminated "Reload . completed .." progress
							// line above (a rarely-configured per-list Pre Script tunable can print
							// its own newline-terminated line first instead -- one harmless extra
							// blank line in that case, not a rejoin).
							pfb_ip_parse_fail_warn($parse_fail, $header);
							pfb_logger("\n", 1);

							// IP v4/6 Advanced Tunable - (Post Script processing)
							$pfb_post_staged = FALSE;
							if ($pfb_script_post && is_file("{$pfb_script_post}")) {
								pfb_logger("\nExecuting post-script: {$list['script_post']}\n", 1);
								$file_org_esc = escapeshellarg("{$file_dwn}.orig");
								$pfb_post_staged = pfb_list_post_script_stage("{$file_dwn}.orig", "{$file_dwn}.orig.post", 'ip', $alias,
								    "[ {$alias} - {$header} ] Post-script restore point unavailable",
								    $pfb['dbdir'], state: $pfb_script_state);
								if ($pfb_post_staged) {
									$pfb_post_status = pfb_list_script_exec($pfb_script_post, $list['script_post'], 'post', $header,
									    "{$file_org_esc} {$list['vtype']} {$elog}");
									if ($pfb_post_status !== 0) {
										// issue #1927: restore the download now so the empty-feed check
										// below reads it, not the failed script's leftovers.
										if (file_exists("{$file_dwn}.orig.post")) {
											@rename("{$file_dwn}.orig.post", "{$file_dwn}.orig");
										}
									}
									// issue #2059: 'script' stage, never 'download' -- the feed refreshed.
									pfb_list_post_script_failure_record($pfb_post_status, 'ip', $alias,
									    "[ {$alias} - {$header} ] Post-script FAIL - feed updated, side effects incomplete",
									    $pfb['dbdir'], $pfb_script_state);
								} else {
									pfb_logger("\n[ {$header} ] post-script '{$list['script_post']}' could not stage its restore point; skipping\n", 2);
								}
							}

							// Check to see if list actually failed download or has no IPs listed.
							// issue #1925: probe the content the parse consumed -- a pre-script
							// synthesizes or reduces entries, so the raw download's emptiness is
							// not the feed's (post-script-only feeds still probe '.orig'). Custom
							// rows skip the probe but still discard their transient staged copy.
							$file_chk = pfb_ip_script_probe_staged(
								$custom, $pfb_parse_path, $pfb_staged_path,
								static function (string $parse_path) use ($pfb, $pfb_norm, $file_dwn): string {
										$pfb_probe = ($parse_path === $pfb_norm['path']) ? "{$file_dwn}.orig" : $parse_path;
										if (file_exists($pfb_probe) && @filesize($pfb_probe) > 0) {
											return pfb_ip_feed_content_count($pfb['grep'], $pfb_probe);
										}
										return '';
									}, "{$file_dwn}.pre");

							if (!$custom && $file_chk == 0 && pfb_is_empty($ip_data)) {
									if ($list['vtype'] == '_v6') {
										$p_ip = "::{$pfb['ip_ph']}";
									} else {
										$p_ip = $pfb['ip_ph'];
									}

									$ip_data	= "{$p_ip}\n";
									$log		= "  Empty file, Adding '{$p_ip}' to avoid download failure.\n";
									pfb_logger("{$log}", 1);
							}
							// All parsed IPv6 entries, or all the addresses a Deny Domain/AS Custom List resolved
							// (issue #5317; an IPv4 entry sets $ip_suppressed only for such a list), were suppressed;
							// replace the list with the placeholder so stale (previously-loaded) entries are not left in the alias.
							// The same for the addresses of the DNSBL feeds when none is left (issue #4100): Suppression takes the placeholder too.
							if (empty($ip_data) && ($ip_suppressed || (isset($list['dnsblip']) && $fhandle !== FALSE))) {
								$p_ip     = $list['vtype'] == '_v6' ? "::{$pfb['ip_ph']}" : $pfb['ip_ph'];
								$ip_data  = "{$p_ip}\n";
								$p_family = $list['vtype'] == '_v6' ? 'IPv6' : 'IPv4';
								pfb_logger("  All {$p_family} entries suppressed, adding '{$p_ip}' to avoid stale alias contents.\n", 1);
							}

							// Restore Original Downloaded file after Post Script function
							if ($pfb_post_staged && file_exists("{$file_dwn}.orig.post")) {
								@rename("{$file_dwn}.orig.post", "{$file_dwn}.orig");
							}

							// A list that cannot be written whole leaves the last good one in service, and the next Update builds it again.
							if (!empty($ip_data)) {
								pfb_ip_unapplied_mark($alias);
								if (!pfb_list_stage("{$pfbfolder}/{$header}.txt", $ip_data, pfb_ip_recompute_snapshot_path($pfb['snapdir'], $header))) {
									pfb_dnsbl_build_failed_retry($pfbfolder, $header, "{$file_dwn}.orig", $row['state'] == 'Hold');
									if (!empty($pfb['supp_restore_headers'][$header])) {
										$pfb['supp_apply_failed'] = TRUE;
									}
									continue;
								}
								// A removal rebuilds an inverted Deny list from its download. Hosts still suppressed leave it as an Alerts click would.
								if (!empty($pfb['supp_restore_headers'][$header]) && !$pfbadv && $pfb['supp'] === PfbToggle::On) {
									$pfb_v6 = $list['vtype'] === '_v6';
									$pfb_mask = $pfb_v6 ? '/128' : '/32';
									$pfb_lines = @file("{$pfbfolder}/{$header}.txt", FILE_IGNORE_NEW_LINES) ?: [];
									$pfb_carved = FALSE;
									foreach (($pfb['supp_state_now'][$pfb_v6 ? 'v6' : 'v4'] ?? []) as $pfb_entry) {
										if (!str_ends_with($pfb_entry, $pfb_mask)) {
											continue;
										}
										$pfb_plan = pfb_live_punch_plan(substr($pfb_entry, 0, -strlen($pfb_mask)), $pfb_lines);
										if ($pfb_plan['delete'] === []) {
											continue;
										}
										$pfb_lines = pfb_alerts_suppress_kept($pfb_lines, $pfb_plan);
										$pfb_carved = TRUE;
									}
									$pfb_body = $pfb_lines === [] ? '' : implode("\n", $pfb_lines) . "\n";
									if ($pfb_carved && !pfb_list_stage("{$pfbfolder}/{$header}.txt", $pfb_body, "{$pfbfolder}/{$header}.txt.copy")) {
										$pfb['supp_apply_failed'] = TRUE;
									}
								}
							}

							if (!empty($ip_data)) {
								// Save List to '.txt' format in appropriate folder: done above, the steps on the saved list follow.

								// Call 'shell script' functions (Deny Actions only)
								if ($pfbadv && $list['vtype'] == '_v4') {
									if ($custom) {
										pfb_ip_custom_list_keep_typed($header, pfb_ip_custom_list_resolved($list, $custom, $pfbadv) ? '' : $ip_data, $pfb['snapdir']);
									}
									$args = pfb_ip_preprocess_args($pfb['dup'] === PfbToggle::On, $pfb['agg'] === PfbToggle::On, $pfb['rep'] === PfbToggle::On);
									if (!empty($args)) {
										// issue #1896: boundary conversion -- the shell script reads this
										// positional token raw ('on'/''), never the enum itself.
										$pfb_drep_token = $pfb['drep']->toStored();
										exec("{$pfb['script']} {$args} {$header_esc} {$pfb['max']} " . escapeshellarg($pfb_drep_token) . " {$pfb['ccexclude']} {$pfb['ccwhite']} {$pfb['ccblack']} {$elog}");
									}

									// issue #1084: snapshot the pristine post-preprocessing feed for the
									// batch recompute memberlist -- replaces duplicate()'s per-feed write.
									pfb_ip_recompute_write_snapshot("{$pfbfolder}/{$header}.txt", $header, $pfb['snapdir'], $pfb['origdir']);
								}

								if (!$pfbadv && $list['vtype'] == '_v4') {
									// Call Aggregate process
									if ($pfb['agg'] === PfbToggle::On) {
										exec("{$pfb['script']} cidr_aggregate {$header_esc} {$pfbfolder} {$elog}");
									}
								}

								// issue #1084: v6 Deny has no _255/_agg/_rep chain -- the parsed .txt IS
								// the snapshot the recompute memberlist reads. A v6 change must flip
								// repcheck too (v6 now joins cross-list dedup + the closing pass).
								if ($pfbadv && $list['vtype'] == '_v6') {
									pfb_ip_recompute_write_snapshot("{$pfbfolder}/{$header}.txt", $header, $pfb['snapdir'], $pfb['origdir']);
									$pfb['repcheck'] = TRUE;
								}

								// Collect updated alias lists ('Reputation' disabled)
								$pfb_alias_lists[] = "{$alias}";

								if ($pfbadv && $list['vtype'] == '_v4') {
									// Execute Reputation functions, when changes are found
									// (v4-only: dedup/reputation bookkeeping is v4-only,
									// ADR-53 §1.2).
									$pfb['repcheck'] = TRUE;
								}

								// Enable suppression process due to updates -- BOTH families
								// (ADR-53 review finding A): a v6-only Deny alias must also be
								// able to unlock the v6 suppress pass below, not just v4's.
								if (pfb_supp_update_active($pfbadv, $pfb['supp'] === PfbToggle::On)) {
									$pfb['supp_update'] = TRUE;
								}
							} else {
								if (!$custom) {
									// A row with nothing staged gets an empty list, so it waits for its feed to be due; a list
									// already staged, or an alias file that still holds entries (restored at boot), is the last
									// good one and stays as it is. The empty-file filler writes the IPv4 placeholder, so an
									// IPv6 row gets its own placeholder here.
									if (!file_exists("{$pfbfolder}/{$header}.txt") && !@filesize("{$pfb['aliasdir']}/{$alias}.txt")) {
										@file_put_contents("{$pfbfolder}/{$header}.txt", $list['vtype'] == '_v6' ? "::{$pfb['ip_ph']}\n" : '', LOCK_EX);
									}
									$log = "[ {$alias} {$header} ] No IPs found! Ensure only IP based Feeds are used! ]\n";
								} else {
									$log = "[ {$alias} {$header} ] Custom List: No IPs found! Ensure only IP based Feeds are used! ]\n";
								}
								pfb_logger("{$log}", 1);
							}
							unset($ip_data);

							// The list is built: only now is this download the one a later pass may find unchanged.
							pfb_feed_normalize_commit($pfb_norm);

							// Remove update file indicator -- skip if this row fell through to the
							// stale-.orig download-failure fallback, else a pending rebuild is
							// stranded like #1002 but via the download-failure path. (#1022)
							// The flag of a Custom List that was saved after this pass read the configuration stays for the next pass.
							if (pfb_ip_update_marker_clear_active($orig_content_stale) && (!$custom ||
							    ($pfb_custom_flags["{$pfbfolder}/{$header}.update"] ?? NULL) === (pfb_custom_flag_times($pfbfolder)["{$pfbfolder}/{$header}.update"] ?? NULL))) {
								unlink_if_exists("{$pfbfolder}/{$header}.update");
							}
						}
					}
				}

				// issue #1048: close the download ledger entry once for the WHOLE
				// alias-pass, iff no row in it failed -- a per-row close let a later
				// feed's success mask an earlier feed's still-live failure.
				pfb_download_ledger_close_if_clean('ip', $alias, $pfb_dl_failed, $pfb['dbdir']);
				pfb_ip_limit_ledger($list, $alias, $pfb['origdir'], $pfb['dbdir']);

				// issue #1958/#2059: ADR-61 symmetric ownership -- close the 'script'
				// stage entry once for the WHOLE alias-pass, iff no row's pre- or
				// post-script failed.
				pfb_ip_script_failure_close($alias, $pfb['dbdir'], $pfb_script_state);
			}
		}
	}

	// An alias an earlier Update did not get to apply (it ended partway) counts as changed, as if its lists were built in this pass.
	// Not in a Save: it loads no table, so the alias waits for the next Update.
	$pfb_ip_unapplied = $pfb['save'] ? array() : array_values(array_intersect($pfb_ip_unapplied_before, $pfb_alias_lists_all));
	if (!empty($pfb_ip_unapplied)) {
		$pfb_alias_lists = array_merge($pfb_alias_lists, $pfb_ip_unapplied);
		$pfb['repcheck'] = TRUE;
		$pfb['supp_update'] = $pfb['supp_update'] || $pfb['supp'] === PfbToggle::On;
	}

	// Remove database update file markers
	unlink_if_exists("{$pfb['dbdir']}/geoip.update");
	unlink_if_exists("{$pfb['dbdir']}/asn.update");

	#################################
	#	REPUTATION PROCESSES	#
	#################################

	// issue #1173: a pure priority reorder flips no feed-change repcheck; ownership
	// follows memberlist order, so compare against the last recompute's memberlist and
	// recompute on mismatch.
	if (pfb_ip_recompute_order_scope(
	    $pfb['save'],
	    $pfb['enable'] === PfbToggle::On,
	    $pfb['dup'] === PfbToggle::On,
	    $pfb['drep'] === PfbToggle::On,
	    $pfb['prep'] === PfbToggle::On
	)) {
		foreach (pfb_ip_recompute_order_families($pfb['dup'] === PfbToggle::On) as $pfb_rec_family) {
			if (pfb_ip_recompute_order_changed(
			    pfb_ip_recompute_family_headers($pfb['existing']['deny'] ?? [], $pfb_rec_family),
			    $pfb['snapdir'],
			    "{$pfb['dbdir']}/pfb_recompute_{$pfb_rec_family}.members",
			    $pfb['deny_scope'] ?? array())) {
				pfb_ip_recompute_request($pfb, TRUE);
				break;
			}
		}
	}

	// issue #1084: batch recompute replaces the incremental duplicate()/dmax/pmax pass.
	// enable_dup drives a full v4+v6 pass; dedup-off + reputation alone is v4-only; both
	// off skips recompute (parse output stands) -- see pfb_ip_recompute_matrix().
	// issue #5775: one quiet pass still runs when pmax.applied or pmax.held remains and pRep is off.
	// issue #6007: one quiet pass also runs for a family whose De-Duplication or dMax record differs.
	$pfb_rec_trigger = $pfb['repcheck'] && !$pfb['save'] && $pfb['enable'] === PfbToggle::On;
	$pfb_pmax_record = !$pfb['save'] && $pfb['enable'] === PfbToggle::On
		&& (is_file("{$pfb['snapdir']}/pmax.applied") || is_file("{$pfb['snapdir']}/pmax.held"));
	$pfb_changed_v4  = !$pfb['save'] && $pfb['enable'] === PfbToggle::On && pfb_ip_recompute_settings_changed(
		'v4', $pfb['dup'] === PfbToggle::On, $pfb['drep'] === PfbToggle::On, $pfb['snapdir'], "{$pfb['dbdir']}/pfb_recompute_v4.members");
	$pfb_changed_v6  = !$pfb['save'] && $pfb['enable'] === PfbToggle::On && pfb_ip_recompute_settings_changed(
		'v6', $pfb['dup'] === PfbToggle::On, $pfb['drep'] === PfbToggle::On, $pfb['snapdir'], "{$pfb['dbdir']}/pfb_recompute_v6.members");
	$pfb_rec_matrix  = pfb_ip_recompute_matrix(
		$pfb['dup'] === PfbToggle::On && $pfb_rec_trigger,
		$pfb_rec_trigger,
		$pfb['drep'] === PfbToggle::On,
		$pfb['prep'] === PfbToggle::On,
		$pfb_pmax_record,
		$pfb['dup'] === PfbToggle::On,
		$pfb_changed_v4,
		$pfb_changed_v6
	);
	if (!empty($pfb_rec_matrix['restore_collapsed'])) {
		$pfb['repcheck'] = TRUE;
		if ($pfb['supp'] === PfbToggle::On) {
			$pfb['supp_update'] = TRUE;
		}
		// Name every alias before the recompute closes its record. An Update that ends after that
		// leaves the tables for the next one; a finished Update clears these names.
		foreach ($pfb_alias_lists_all as $pfb_rec_alias) {
			pfb_ip_unapplied_mark($pfb_rec_alias);
		}
	}

	// issue #1084 review: whether the recompute exec actually ran THIS pass, per family --
	// set exactly where the exec fires. Snapshots are pre-suppression captures, but
	// recompute rewrites EVERY family alias whenever it runs, so a downstream gate keyed
	// only on "this alias's OWN feed changed" (suppression body, the FINAL REPORTING
	// closing verb) misses an alias recompute resurrected via an unrelated sibling's
	// change. Consumed by pfb_ip_suppress_body_active() / pfb_ip_closing_pass_active().
	$pfb_recompute_ran_v4 = FALSE;
	$pfb_recompute_ran_v6 = FALSE;
	// pfblockerng.sh reads it as ${pfbcustomlists}, which says how the pMAX/dMAX passes and the closing report's duplication listings treat the lists named here.
	pfb_ip_recompute_memberlist_write("{$pfb['dbdir']}/pfb_recompute_custom.lists", $pfb['custom_deny']);

	foreach (array('v4', 'v6') as $pfb_rec_family) {
		if (!$pfb_rec_matrix["invoke_{$pfb_rec_family}"]) {
			continue;
		}

		$pfb_rec_paths = array();
		foreach (pfb_ip_recompute_family_headers($pfb['existing']['deny'] ?? [], $pfb_rec_family) as $pfb_rec_header) {
			$pfb_rec_paths[] = pfb_ip_recompute_memberlist_line(
				pfb_ip_recompute_seed_snapshot($pfb_rec_header, $pfb['snapdir'], $pfb['denydir']),
				(string) ($pfb['deny_scope'][$pfb_rec_header] ?? '')
			);
		}
		$pfb_rec_memberlist = "{$pfb['dbdir']}/pfb_recompute_{$pfb_rec_family}.members";
		$pfb_rec_countsfile = "{$pfb['dbdir']}/pfb_recompute_{$pfb_rec_family}.counts";
		pfb_ip_recompute_memberlist_write($pfb_rec_memberlist, $pfb_rec_paths);

		// Reputation is v4-only (§1.2); the v6 pass is always a dedup-only passthrough.
		$pfb_rec_repmode = ($pfb_rec_family === 'v4') ? $pfb_rec_matrix['repmode'] : 'off';
		$pfb_rec_max     = ($pfb_rec_repmode === 'dmax') ? $pfb['dmax'] : (($pfb_rec_repmode === 'pmax') ? $pfb['pmax'] : '0');
		$pfb_rec_followup = pfb_ip_recompute_followup($pfb_rec_family, $pfb_rec_matrix, (string) $pfb['pmax']);

		pfb_ip_recompute_mark_ran(
			$pfb_rec_family,
			static function () use ($pfb, $pfb_rec_family, $pfb_rec_memberlist, $pfb_rec_countsfile, $pfb_rec_matrix, $pfb_rec_repmode, $pfb_rec_max, $pfb_rec_followup, $elog): void {
				exec("{$pfb['script']} recompute {$pfb_rec_family} " . escapeshellarg($pfb_rec_memberlist) . ' ' . escapeshellarg($pfb_rec_countsfile)
					. " {$pfb_rec_matrix['dedup']} {$pfb_rec_repmode} {$pfb_rec_max} {$pfb['ccexclude']} {$pfb['ccwhite']} {$pfb['ccblack']} {$pfb_rec_followup} {$elog}");
			},
			$pfb_recompute_ran_v4,
			$pfb_recompute_ran_v6
		);
	}

	// Both dRep and pRep enabled: recompute already applied dMax (the matrix's tie-break)
	// above; run the legacy pMax exec over the emitted deny files -- today's pMax
	// semantics, unmodified (issue #1084).
	if ($pfb_rec_matrix['legacy_pmax_followup']) {
		exec("{$pfb['script']} pmax x {$pfb['pmax']} {$pfb_rec_matrix['dedup']} {$elog}");
	}

	// issue #5680: recompute removes rows from a continent file after its alias file was published.
	// A changed set is published again and loaded this pass; an equal set is left alone.
	// De-Duplication off republishes only while giving rows back (issue #6007).
	if (($pfb['dup'] === PfbToggle::On || !empty($pfb_rec_matrix['restore_collapsed']))
	    && ($pfb_recompute_ran_v4 || $pfb_recompute_ran_v6)) {
		foreach (array_keys($pfb_geoip_origs) as $pfb_cc) {
			$pfb_cc_family = $pfb_dedup_families[$pfb_cc] ?? substr($pfb_cc, -3);
			if (($pfb_cc_family === '_v4' && !$pfb_recompute_ran_v4)
			    || ($pfb_cc_family === '_v6' && !$pfb_recompute_ran_v6)) {
				continue;
			}
			$pfb_cc_deny = "{$pfb['denydir']}/{$pfb_cc}.txt";
			if (!is_file($pfb_cc_deny)) {
				continue;
			}
			$pfb_cc_raw = @file_get_contents($pfb_cc_deny);
			if ($pfb_cc_raw === FALSE) {
				continue;
			}
			$pfb_cc_set = pfb_canonical_alias_set($pfb_cc_raw);
			// An emptied continent publishes the placeholder, as empty GeoIP data does, and is compared as that.
			if ($pfb_cc_set === array()) {
				$pfb_cc_set = array(pfb_placeholder_for_family($pfb['ip_ph'], $pfb_cc_family === '_v6' ? 'v6' : 'v4'));
			}
			$pfb_cc_alias = "{$pfb['aliasdir']}/{$pfb_cc}.txt";
			if (!pfb_alias_set_different($pfb_cc_set, $pfb_cc_alias)) {
				continue;
			}
			// The next Update loads a table this pass marked and did not reach.
			pfb_ip_unapplied_mark($pfb_cc);
			if (pfb_write_canonical_alias($pfb_cc_alias, $pfb_cc_set)) {
				$pfb_geoip_alias_lists[] = $pfb_cc;
			} else {
				// The alias file still holds the previous set, so the table is not loaded from it.
				// Drop the saved continent data so the next pass publishes again (issue #4191).
				$pfb_ip_unwritten[]    = $pfb_cc;
				$pfb_geoip_alias_lists = array_values(array_diff($pfb_geoip_alias_lists, array($pfb_cc)));
				unlink_if_exists($pfb_geoip_origs[$pfb_cc]);
			}
		}
	}

	#################################################
	#	CONFIGURE ALIASES AND FIREWALL RULES	#
	#################################################

	// ADR-40: Snapshot the feed-changed set (populated by the download loop above)
	// before the file-write loop.  The file-write loop will rebuild $pfb_alias_lists
	// as the content-diff set (aliases whose canonical membership set actually changed),
	// which is what the pfctl regions and ADR-12 emit consume.
	// $pfb_feed_changed: input to the hybrid scope gate; keeps the suppression sub-process
	// and "read member files" decision anchored to feed-changed aliases.
	$pfb_feed_changed    = $pfb_alias_lists;
	// reset: refilled below with content-validated aliases. A GeoIP alias is written above, outside that loop, so the
	// GeoIP aliases the GeoIP loop found changes for stay in the set and are loaded this pass (issue #5211).
	$pfb_alias_lists     = array_values(array_unique($pfb_geoip_alias_lists));
	// ADR-40: per-alias map from alias name -> previous canonical set (what was in the
	// mirror BEFORE this pass wrote the new one).  Captured in the write loop (below) so the
	// no-rule-change reload site can compute add/del deltas without a second file read.
	$pfb_alias_prev_sets = array();
	// Alias => the set its alias file held before this pass, for an empty De-Duplication family table.
	$pfb_alias_last_sets = array();

	// ADR-40: hoist cross-list scope and feed-changed alias selection here — both
	// inputs ($pfb['dup'], $pfb['drep'], $pfb['prep'], $pfb_feed_changed,
	// $pfb_alias_lists_all) are invariant across the $ip_types / $lists loops below.
	// Avoids redundant recomputation on every list iteration.
	$pfb_cross_list  = pfb_cross_list_scope(
		$pfb['dup'] === PfbToggle::On,
		$pfb['drep'] === PfbToggle::On || $pfb['prep'] === PfbToggle::On
	) || !empty($pfb_rec_matrix['restore_collapsed']);
	// $final_alias_old: feed-changed aliases only (for suppression gate).
	// Uses $pfb_feed_changed (the pre-write-loop snapshot) — not $pfb_alias_lists
	// which is now being built as the content-diff set this pass.
	$final_alias_old = pfb_select_reload_aliases(
		FALSE,
		$pfb_feed_changed,
		$pfb_alias_lists_all
	);

	foreach ($ip_types as $ip_type => $vtype) {

		// Only the '_v4'/'_v6' suffix may build an alias/path
		if (!pfb_valid_vtype($vtype)) {
			continue;
		}

		$lists = config_get_path("installedpackages/{$ip_type}/config");

		// Add DNSBLIP, if configured (IPv4 + IPv6)
		if ($pfb['dnsbl'] === PfbToggle::On && pfb_group_action_valid($pfb['dnsbl_ip'] ?? NULL, 'ipv4')
		    && $pfb['dnsbl_ip'] != 'Disabled' && ($vtype == '_v4' || $vtype == '_v6')) {

			$list = array(	'aliasname'	=> 'DNSBLIP',
					'vtype'		=> "{$vtype}",
					'key'		=> 0,
					'dnsblip'	=> '',
					'stateremoval'	=> '',
					'action'	=> "{$pfb['dnsbl_ip']}",
					'autoaddrnot_in'  => $pfb['dnsblconfig']['autoaddrnot_in'] ?? '',
					'autoaddrnot_out' => $pfb['dnsblconfig']['autoaddrnot_out'] ?? '',
					'aliaslog'	=> "{$pfb['dnsblconfig']['aliaslog']}");

			$list['row'][] = array( 'format'	=> 'auto',
						'state'		=> 'Enabled',
						'url'		=> "{$pfb['dbdir']}/DNSBLIP{$vtype}.txt",
						'header'	=> 'DNSBLIP');
			$lists[] = $list;
		}

		if (!empty($lists) && $pfb['enable'] === PfbToggle::On) {
			$pfbrunonce = TRUE;
			foreach ($lists as $key => $list) {
				if (!pfb_group_action_valid($list['action'] ?? NULL, 'ipv4') || pfb_ip_group_left_out($list)) {
					continue;
				}
				$alias = "pfB_{$list['aliasname']}{$vtype}";
				if (empty(pfb_filter($alias, PFB_FILTER_WORD, 'Configure Aliases and Firewall Rules'))) {
					pfb_logger("\n Invalid Aliasname:{$list['aliasname']}{$vtype}, *skipping*", 1);
					continue;
				}

				// Skip any Alias that are 'enabled' but Lists/customlists are not defined.
				// issue #5082: record the empty member list, unless the table stays (a loaded block rule, or pf could not be read).
				if (empty($list['row'][0]['url']) && empty($list['custom'])) {
					if (pfb_ip_table_remove($alias, pfb_loaded_block_tables($pfb['pfctl']))) {
						$pfb_alias_members_now[$alias] = '';
						$pfb_alias_member_files_now[$alias] = [];
					} else {
						$pfb_alias_members_held[] = $alias;
					}
					continue;
				}
				if (pfb_ip_dedup_family_member($pfb['dup'] === PfbToggle::On, $list)) {
					$pfb_dedup_families[$alias] = $vtype;
				}

				if (isset($list['dnsblip'])) {
					$list_type = 'pfblockerngdnsblsettings';
				} else {
					$list_type = "{$ip_type}";
				}

				// ADR-40: Content-addressed reload gate (hybrid scope).
				// $pfb_cross_list and $final_alias_old are computed once before the
				// $ip_types / $lists loops (their inputs are loop-invariant) — see
				// the hoist above.

				if ($list['action'] != 'Disabled') {
					// Determine 'list' details (return array $pfbarr). Use the list's own key
					// (the synthetic DNSBLIP entry carries key=0 for the pfblockerngdnsblsettings
					// singleton); real config rows have no 'key', so fall back to the foreach index
					// = the config row index (#710). Mirrors the download-loop call.
					pfb_determine_list_detail($list['action'], '', $list_type, $list['key'] ?? $key);
					$pfbadv		= $pfbarr['adv'];
					$pfbdescr	= $pfbarr['descr'];
					$pfbfolder	= $pfbarr['folder'];
					$pfbupdate	= FALSE;
					$alias_ips	= '';	// IP Collection of all Lists in the Alias
					$urlvalue	= '';	// Firewall: Aliases value field
					// issue #5460: a missing alias file is rebuilt from the member files, like an empty table.
					$pfb_alias_file_absent = !file_exists("{$pfb['aliasdir']}/{$alias}.txt");
					// issue #5704: entries only added. The feed-changed/recompute predicate is unchanged; this is the other way in.
					$pfb_supp_add = $pfbadv && $pfb['supp'] === PfbToggle::On
					    && (($vtype === '_v4' && !empty($pfb['supp_add_v4'])) || ($vtype === '_v6' && !empty($pfb['supp_add_v6'])));
					$suppression_body_active = pfb_ip_suppress_body_for_vtype($pfb['supp'] === PfbToggle::On, $vtype, $pfb['supp_update'], $pfbadv, in_array($alias, $final_alias_old), $pfb_recompute_ran_v4, $pfb_recompute_ran_v6)
					    || $pfb_supp_add;

					if (isset($list['row'])) {
						foreach ($list['row'] as $row) {
							if (!empty($row['url']) && $row['state'] != 'Disabled') {

								// issue #1270: this loop reads config independently of the
								// download loop above -- a reserved header must not be read
								// into an alias/firewall rule here either.
								if (pfb_reserved_header_skip_active(isset($list['dnsblip']), $row['header'] ?? '')) {
									pfb_logger("\n Reserved Header:{$row['header']}, *skipping*", 1);
									continue;
								}

								$header = "{$row['header']}{$vtype}";
								if (empty(pfb_filter($header, PFB_FILTER_WORD, 'Configure Aliases and Firewall Rules'))) {
									pfb_logger("\n Invalid Aliasname:{$list['aliasname']}{$vtype} | Header:{$row['header']}{$vtype}, *skipping*", 1);
									continue;
								}
								$urlvalue	.= "{$header},";

								$pfctlck = pfb_pfctl_table_count($alias);

								// ADR-40: read member files when:
								//   (a) cross-list scope → always (dedup/rep can shift any alias), OR
								//   (b) this alias had a feed change this pass, OR
								//   (c) kernel table is empty (boot/repopulation).
								$member_eligible = $pfb_cross_list
									|| in_array($alias, $final_alias_old)
									|| empty($pfctlck) || $pfb_alias_file_absent
									|| $pfb_supp_add;
								$pfb_member_file = "{$pfbfolder}/{$header}.txt";
								if (pfb_alias_member_file_readable($pfb_member_file) && $member_eligible) {
									pfb_ip_suppress_member($header, $vtype, $pfbfolder, $suppression_body_active, $pfbrunonce);

									$alias_ips .= file_get_contents($pfb_member_file);
									$pfbupdate = TRUE;
								}
							}
						}
					}

					// check custom network list
					$aliasname = "{$list['aliasname']}_custom{$vtype}";

					// Update alias if list file exists and its been updated or if the alias URL table is empty.
					$pfctlck = pfb_pfctl_table_count($alias);
					if (!empty($list['custom'])) {
						$urlvalue .= "{$aliasname},";
						// ADR-40: same scope logic for custom lists.
						$pfb_custom_file = "{$pfbfolder}/{$aliasname}.txt";
						$custom_eligible = pfb_alias_member_file_readable($pfb_custom_file)
							&& ($pfb_cross_list || in_array($alias, $final_alias_old) || empty($pfctlck) || $pfb_alias_file_absent || $pfb_supp_add);
						if ($custom_eligible) {
							// A Custom List that Enable Domain/AS resolved is suppressed like a feed (issue #5431). A typed
							// one keeps what is typed and loses only the rest of a /24 made of its rows (issue #5746); no IPv6 step makes one.
							$pfb_custom_typed = !pfb_ip_custom_list_resolved($list, TRUE, $pfbadv);
							if ($vtype == '_v4' || !$pfb_custom_typed) {
								pfb_ip_suppress_member($aliasname, $vtype, $pfbfolder, $suppression_body_active, $pfbrunonce, $pfb_custom_typed);
							}
							$alias_ips .= file_get_contents($pfb_custom_file);
							$pfbupdate = TRUE;
						}
					}

					// A member list that changed since the last applied pass (a row turned off, deleted or moved in or out, or
					// the Custom List emptied) rebuilds the alias from every current member, though no member's content changed,
					// and replaces its table: a save pass may already have written the alias file without applying it.
					// With no recorded list (first pass after an upgrade, a lost record), the alias file is compared with the
					// member files: only one that disagrees is rebuilt, so an upgrade replaces no table needlessly. A save pass
					// applies no table, so with no record it does not publish that file (unless the table is empty): the next
					// applying pass still finds it disagreeing.
					// A member with no member file (a RAM-disk boot, a list not staged again) is not an empty member: the
					// alias file and the table are kept, nothing is rebuilt from the files that are left, and the alias
					// keeps its last recorded member list, so the next pass that finds every file checks again. This holds on every path
					// that read member files above (cross-list scope, a feed change, an empty table, a missing alias file). With
					// no alias file there is nothing to keep, so the members that are present are published, and a rule that names
					// the alias stays in the ruleset (issue #5460).
					// A member file that is there but cannot be read is missing even when no earlier pass recorded it (issue #5083).
					// A member whose file is gone is missing only when that pass recorded the file.
					$pfb_members_had = pfb_alias_member_files_recorded([$alias])[$alias] ?? [];
					$pfb_members_missing = pfb_alias_members_missing($pfbfolder, $urlvalue, $pfb_members_had);
					$pfb_members_keep = $pfb_members_missing && file_exists("{$pfb['aliasdir']}/{$alias}.txt");
					$pfb_kept_load = FALSE;
					// Only an alias kept as it is keeps its recorded entry; one published from the members present (no
					// alias file to keep) drops it, so the next pass compares its alias file with the member files.
					if (!$pfb_members_missing) {
						$pfb_alias_members_now[$alias] = $urlvalue;
						$pfb_alias_member_files_now[$alias] = pfb_alias_members_with_files($pfbfolder, $urlvalue);
					} elseif ($pfb_members_keep) {
						$pfb_alias_members_held[] = $alias;
						// The other members' updates wait for the missing file: say so on every pass that keeps the alias.
						$pfb_members_split = pfb_alias_members_split($urlvalue);
						$pfb_members_unread = [];
						foreach ($pfb_members_split as $pfb_member_name) {
							$pfb_member_path = "{$pfbfolder}/{$pfb_member_name}.txt";
							if (file_exists($pfb_member_path) && !pfb_alias_member_file_readable($pfb_member_path)) {
								$pfb_members_unread[] = $pfb_member_name;
							}
						}
						$pfb_members_absent = array_values(array_diff(array_intersect($pfb_members_split, $pfb_members_had),
						    pfb_alias_members_with_files($pfbfolder, $urlvalue), $pfb_members_unread));
						$pfb_kept_why = [];
						if ($pfb_members_absent !== []) {
							$pfb_kept_why[] = 'no member file for ' . implode(', ', $pfb_members_absent);
						}
						if ($pfb_members_unread !== []) {
							$pfb_kept_why[] = (count($pfb_members_unread) === 1 ? 'member file for ' : 'member files for ')
							    . implode(', ', $pfb_members_unread) . ' cannot be read';
						}
						$pfb_kept_alias = "{$pfb['aliasdir']}/{$alias}.txt";
						// issue #5086: a 0-byte kept file has nothing to load, so it is not replaced into the table again.
						$pfb_kept_load = empty($pfctlck) && is_file($pfb_kept_alias) && @filesize($pfb_kept_alias) > 0;
						$pfb_kept_files = (count($pfb_members_absent) + count($pfb_members_unread)) === 1 ? 'that file is' : 'those files are';
						$pfb_kept_rest = !$pfb_kept_load ? 'the alias file and its table stay as last applied'
						    : (empty($pfb['save']) ? 'the empty table is loaded from the alias file' : 'the next Update loads the empty table from the alias file');
						pfb_logger("\n [ {$alias} ] Kept as it is: " . implode(', ', $pfb_kept_why)
						    . "; {$pfb_kept_rest} until {$pfb_kept_files} back.\n", 2);
					}
					$pfb_members_changed = $pfb_members_missing ? FALSE : pfb_alias_members_changed($alias, $urlvalue);
					$pfb_save_unrecorded = $pfb_members_changed === NULL && !empty($pfb['save']);
					$pfb_members_changed ??= !$pfb_save_unrecorded && pfb_alias_set_different(pfb_canonical_alias_set(pfb_alias_members_content($pfbfolder, $urlvalue)),
					    "{$pfb['aliasdir']}/{$alias}.txt");
					if (!$pfbupdate && $pfb_members_changed) {
						$alias_ips .= pfb_alias_members_content($pfbfolder, $urlvalue);
						$pfbupdate = TRUE;
					}

					// Determine validity of alias URL tables/rules. ie: Don't create empty URL tables or aliases
					if (empty($alias_ips) && empty($pfctlck) && !$pfb_members_keep) {
						unlink_if_exists("{$pfb['aliasdir']}/{$alias}.txt");
					}
					else {
						// ADR-40: Compute the canonical set from the raw concat, compare
						// against the last-applied mirror (the existing aliasdir file), and write
						// only when the set changed.  This replaces the old pfbupdate flag write
						// (which wrote on every feed-fetch) with a content-addressed gate.
						if ($pfbupdate && !$pfb_members_keep && (!$pfb_save_unrecorded || empty($pfctlck))) {
							$alias_mirror  = "{$pfb['aliasdir']}/{$alias}.txt";
							$canonical_set = pfb_canonical_alias_set($alias_ips);
							$pfb_set_changed = pfb_alias_set_different($canonical_set, $alias_mirror);
							if ($pfb_set_changed || empty($pfctlck) || $pfb_members_changed) {
								// The next pass finds an empty table or a changed member list itself, but not a set the alias file already
								// holds and the table never got: a pass that ended partway, or a save pass, which loads no table.
								if ($pfb_set_changed) {
									pfb_ip_unapplied_mark($alias);
								}
								// ADR-40: capture the previous canonical set before overwriting
								// the mirror, so the reload site has last_set for delta computation.
								// When the kernel table is empty (empty($pfctlck)), stash an empty
								// array so the reload site's force_rpl = empty([]) = TRUE fires a
								// full -T replace to repopulate the kernel (fixes #468 regression:
								// mirror == desired → empty delta → table silently stays empty).
								// When the kernel table is non-empty, stash the mirror content as
								// the true previous set for an accurate forward delta.
								$prev_raw = file_exists($alias_mirror) ? @file_get_contents($alias_mirror) : '';
								// Set changed (or kernel table is empty) → write the new canonical
								// mirror and flag this alias for pfctl reload. A mirror that could not be
								// written (issue #4191: it still holds the previous set) is never loaded
								// into the table, and the member list is not recorded, so the next pass
								// retries the change. No apply entry is opened:
								// its retry would replace the table from the old file and close it.
								// A file that already holds the set is not rewritten (a save pass may have written it). A missing
								// file "holds" an empty set too, so it is written.
								$pfb_rewrite = $pfb_set_changed || !is_readable($alias_mirror);
								if (!$pfb_rewrite || pfb_write_canonical_alias($alias_mirror, $canonical_set)) {
									// issue #5086: a save that does not load tables reports only these files.
									if ($pfb_rewrite) {
										$pfb_alias_files_written ??= [];
										$pfb_alias_files_written[] = "{$alias}";
									}
									$pfb_alias_prev_sets[$alias] = (empty($pfctlck) || $pfb_members_changed) ? array() : pfb_canonical_alias_set($prev_raw ?: '');
									// Only a De-Duplication family table needs the alias file it held while empty.
									if (empty($pfctlck) && isset($pfb_dedup_families[$alias])) {
										$pfb_alias_last_sets[$alias] = pfb_canonical_alias_set($prev_raw ?: '');
									}
									$pfb_alias_lists[] = "{$alias}";
								} else {
									pfb_logger("\n Failed to write {$alias_mirror}: the {$alias} table is left as it is until the next pass.\n", 2);
									unset($pfb_alias_members_now[$alias], $pfb_alias_member_files_now[$alias]);
									$pfb_alias_members_held[] = $alias;
									$pfb_ip_unwritten[] = $alias;
								}
							}
							// When set is unchanged: aliasdir file is already correct; no reload needed.
						} elseif ($pfb_kept_load) {
							// A kept alias whose table is empty and whose alias file holds addresses: load that file
							// by a full replace. A 0-byte file is not loaded again.
							$pfb_alias_prev_sets[$alias] = array();
							$pfb_alias_lists[] = "{$alias}";
						}

						// Add '[s]' to Alias descriptions (Bypass States removal feature)
						$adescr = "pfBlockerNG {$pfbdescr} Alias";
						if ($list['stateremoval'] == 'disabled') {
							$adescr = "pfBlockerNG {$pfbdescr} Alias [s]";
						}

						// Create alias
						$new_aliases_list[] = "{$alias}";
						$new_aliases[] = array(	'name'		=> "{$alias}",
									'url'		=> "{$pfb['weblocal']}?pfb={$alias}",
									'updatefreq'	=> '32',
									'address'	=> '',
									'descr'		=> "{$adescr} [ {$urlvalue} ]",
									'type'		=> 'urltable',
									'detail'	=> 'DO NOT EDIT THIS ALIAS'
									);

						// Define firewall rule settings
						pfb_firewall_rule($list['action'], $alias, $vtype, $list['aliaslog'], ...pfb_list_rule_args($pfbarr));
					}
				}
				else {
					// unlink previous pfblockerNG alias list
					unlink_if_exists("{$pfb['aliasdir']}/{$alias}.txt");
				}
			}
		}
	}
	// Clear variables
	$alias_ips = '';

	// The alias file of an earlier Update that ended partway may already hold the set its table never got: replace the table.
	foreach (array_diff($pfb_ip_unapplied, $pfb_ip_unwritten) as $alias) {
		if (file_exists("{$pfb['aliasdir']}/{$alias}.txt")) {
			$pfb_alias_prev_sets[$alias] = array();
			$pfb_alias_lists[] = "{$alias}";
		}
	}

	// Define DNSBL VIP Ports alias (issue #3539: only while the VIP is served)
	if ($pfb['dnsbl_rule'] != 'Disabled' && $pfb_dnsbl_vip_served && !empty($pfb['dnsbl_port']) && !empty($pfb['dnsbl_port_ssl'])
	    && !empty($pfb['dnsblconfig']['dnsbl_allow_int']) && ($pfb['dnsbl'] === PfbToggle::On)) {

		$new_aliases_list[] = 'pfB_DNSBL_Ports';
		$new_aliases[] = array( 'name'		=> 'pfB_DNSBL_Ports',
					'address'	=> $pfb['dnsbl_iface'] != 'lo0' ? "{$pfb['dnsbl_port']} {$pfb['dnsbl_port_ssl']}" : '80 443',
					'descr'		=> 'pfBlockerNG DNSBL VIP Ports',
					'type'		=> 'port',
					'detail'	=> 'DO NOT EDIT THIS PORT||DO NOT EDIT THIS PORT'
					);

		if (!empty($pfb['dnsbl_vip6'])) {
			$new_aliases_list[] = 'pfB_DNSBL_VIPs';
			$new_aliases[] = array(	'name'		=> 'pfB_DNSBL_VIPs',
						'address'	=> "{$pfb['dnsbl_vip4']} {$pfb['dnsbl_vip6']}",
						'descr'		=> 'pfBlockerNG DNSBL VIPs',
						'type'		=> 'host',
						'detail'	=> 'DO NOT EDIT THIS HOST||DO NOT EDIT THIS HOST'
						);
		}
	}

	#########################################################################
	#  ADR-11: per-type aggregate ("Uber") Native aliases (opt-in)		#
	#  Wired here -- after every member alias materialises (Deny AFTER the	#
	#  per-member suppress step above, so denydir is post-suppression) and	#
	#  while $new_aliases is still being assembled (config write is below)	#
	#  -- so each selected aggregate is registered + its file built BEFORE	#
	#  the alias-reconcile region and filter_configure() load the tables,	#
	#  which themselves precede the ADR-12 post-update hook (closing tail).	#
	#  Native => registered urltable but NEVER pfb_firewall_rule (no rule).	#
	#########################################################################
	pfb_build_aggregate_aliases($new_aliases, $new_aliases_list, $pfb_alias_lists, $pfb_alias_prev_sets);

	#########################################
	#	UPDATE pfSense ALIAS TABLES	#
	#########################################

	// Reload config.xml to get any recent changes
	config_read_file(FALSE, TRUE);

	$exist_aliases = config_get_path('aliases/alias', []);

	// issue #5404: an alias of the DNSBL VIP that this pass does not register stays while a user's rule names it.
	$pfb_user_rules = json_encode(array_filter([...config_get_path('filter/rule', []), ...config_get_path('nat/rule', [])],
	    static fn (array $rule): bool => !str_starts_with($rule['descr'] ?? '', 'pfB_')), JSON_INVALID_UTF8_SUBSTITUTE);
	foreach ($exist_aliases as $cbalias) {
		if (in_array($cbalias['name'], ['pfB_DNSBL_Ports', 'pfB_DNSBL_VIPs'], TRUE) && !in_array($cbalias['name'], $new_aliases_list, TRUE)
		    && str_contains((string) $pfb_user_rules, "\"{$cbalias['name']}\"")) {
			$new_aliases_list[] = $cbalias['name'];
			$new_aliases[] = $cbalias;
		}
	}

	// Copied-object detector: only the pfB aliases, before the non-pfB ones are appended below.
	$pfb_alias_is_managed = static fn (array $alias): bool => str_starts_with($alias['name'], 'pfB_');
	$pfb_aliases_current  = array_values(array_filter($exist_aliases, $pfb_alias_is_managed));
	$pfb_aliases_expected = array_values(array_filter($new_aliases, $pfb_alias_is_managed));
	pfb_sync_copied_check('aliases', $pfb_aliases_current, $pfb_aliases_expected, $pfb['dbdir']);

	foreach ($exist_aliases as $cbalias) {

		if (str_starts_with($cbalias['name'], 'pfB_')) {
			// Remove unreferenced pfB aliastable files
			if (!in_array($cbalias['name'], $new_aliases_list)) {
				unlink_if_exists("{$pfb['aliasdir']}/{$cbalias['name']}.*");
			}
		}
		else {
			$new_aliases[] = $cbalias;
		}
	}

	// Update config.xml, if changes required
	if ($exist_aliases !== $new_aliases) {
		config_set_path('aliases/alias', $new_aliases);
		write_config('pfBlockerNG: saving Aliases');
		// issue #5413: pfSense leaves a rule out of the loaded ruleset while the alias it names is missing, and a user's
		// rule over an alias that is back is no pfB rule change.
		if (array_diff(array_column($pfb_aliases_expected, 'name'), array_column($pfb_aliases_current, 'name')) !== []) {
			$pfb['filter_configure'] = TRUE;
		}
		// issue #5727: a table that stayed because a loaded rule blocks with it goes with that rule, once its alias is gone.
		$pfb_aliases_gone = array_diff(array_column($pfb_aliases_current, 'name'), array_column($pfb_aliases_expected, 'name'));
		if ($pfb_aliases_gone !== [] && array_intersect($pfb_aliases_gone, array_keys(pfb_loaded_block_tables($pfb['pfctl']) ?? [])) !== []) {
			$pfb['filter_configure'] = TRUE;
		}
	}
	// issue #5460: a filter reload that ran while a registered alias had no file, or an empty one, may have left a rule that
	// names it out of the loaded ruleset, and filling the file changes no rule and no alias.
	foreach (array_intersect(array_column($pfb_aliases_current, 'name'), $new_aliases_list) as $pfb_alias_written) {
		$pfb_alias_file = "{$pfb['aliasdir']}/{$pfb_alias_written}.txt";
		if (!in_array($pfb_alias_file, $pfb_alias_files_before, TRUE) && @filesize($pfb_alias_file) > 0) {
			$pfb['filter_configure'] = TRUE;
		}
	}
	unset($new_aliases, $exist_aliases);

	#########################
	#	Assign Rules	#
	#########################

	// Any pfB alias that is neither in this list nor registered will be killed.
	$pfb_active_aliases = null;

	// Only execute if autorules are defined or if an alias has been removed.
	if ($pfb['autorules'] || $pfb['enable'] !== PfbToggle::On || $pfb['remove']) {
		$pfb_active_aliases = [];
		$message = '';
		if (!empty($pfb['deny_inbound']) || !empty($pfb['permit_inbound']) || !empty($pfb['match_inbound']) ||
		    !empty($pfb['deny_self']) || !empty($pfb['permit_self']) || !empty($pfb['match_self'])) {
			if (empty($pfb['inbound_interfaces'])) {
				$message = " Unable to apply rules. Inbound interface option not configured.";
			}
		}
		if (!empty($pfb['deny_outbound']) || !empty($pfb['permit_outbound']) || !empty($pfb['match_outbound'])) {
			if (empty($pfb['outbound_interfaces'])) {
				$message .= "\n Unable to apply rules. Outbound interface option not configured.";
			}
		}

		if (empty($message)) {
			$new_rules = array();

			// Reload config.xml to get any recent changes
			config_read_file(FALSE, TRUE);

			// New vs old rules array comparison
			$orig_rules_nocreated = $new_rules_nocreated = array();

			// Collect all existing rules
			$rules = config_get_path('filter/rule', []);

			// Track pfB aliases referenced by any rule; also build orig_rules_nocreated
			// for the write-gate comparison (done here, before calling the helper, so
			// the helper stays side-effect-free).
			if (!empty($rules)) {
				foreach ($rules as $rule) {
					foreach (array('source', 'destination') as $rtype) {
						if ((str_starts_with($rule[$rtype]['address'] ?? '', 'pfB_')) &&
						    !in_array($rule[$rtype]['address'], $pfb_active_aliases)) {
							$pfb_active_aliases[] = $rule[$rtype]['address'];
						}
					}
					if (isset($rule['created'])) {
						unset($rule['created']);
					}
					$orig_rules_nocreated[] = $rule;
				}
			}

			// Build the DNSBL floating pass rules (ping + permit pair) to pass into the helper.
			$pfb_dnsbl_float = [];
			if ($pfb['enable'] === PfbToggle::On && $pfb['dnsbl'] === PfbToggle::On && $pfb['dnsbl_rule'] != 'Disabled'
			    && $pfb_dnsbl_vip_served
			    && !empty($pfb['dnsbl_port']) && !empty($pfb['dnsbl_port_ssl'])
			    && !empty($pfb['dnsblconfig']['dnsbl_allow_int'])) {

				$rule			= $pfb['base_rule_float'];
				$rule['tracker']	= pfb_tracker('pfB_DNSBL_Ping', '', '');
				$rule['type']		= 'pass';
				$rule['direction']	= 'any';
				$rule['interface']	= "{$pfb['dnsblconfig']['dnsbl_allow_int']}";
				$rule['ipprotocol']	= (!empty($pfb['dnsbl_vip6']) ? $rule['ipprotocol'] = 'inet46' : $rule['ipprotocol'] = 'inet');
				$rule['descr']		= "pfB_DNSBL_Ping{$pfb['suffix']}";
				$rule['protocol']	= 'icmp';
				$rule['icmptype']	= 'echoreq';
				$rule['source']		= array('any' => '');
				$rule['destination']	= array('address' => (!empty($pfb['dnsbl_vip6']) ? 'pfB_DNSBL_VIPs' : $pfb['dnsbl_vip4']));
				$rule['created']	= array('time' => (int)microtime(TRUE), 'username' => 'Auto');
				$pfb_dnsbl_float[]	= $rule;

				$rule			= $pfb['base_rule_float'];
				$rule['tracker']	= pfb_tracker('pfB_DNSBL_Permit', '', '');
				$rule['type']		= 'pass';
				$rule['direction']	= 'any';
				$rule['interface']	= "{$pfb['dnsblconfig']['dnsbl_allow_int']}";
				$rule['ipprotocol']	= (!empty($pfb['dnsbl_vip6']) ? $rule['ipprotocol'] = 'inet46' : $rule['ipprotocol'] = 'inet');
				$rule['descr']		= "pfB_DNSBL_Permit{$pfb['suffix']}";
				$rule['protocol']	= 'tcp/udp';
				$rule['source']		= array('any' => '');
				$rule['destination']	= array('address' => (!empty($pfb['dnsbl_vip6']) ? 'pfB_DNSBL_VIPs' : $pfb['dnsbl_vip4']),
								 'port' => 'pfB_DNSBL_Ports');
				$rule['created']	= array('time' => (int)microtime(TRUE), 'username' => 'Auto');
				$pfb_dnsbl_float[]	= $rule;
			}

			// Build the pfB-generated rule templates (produced by pfb_firewall_rule() above).
			$pfb_generated = [
				'permit_inbound'    => $pfb['permit_inbound']    ?? [],
				'permit_outbound'   => $pfb['permit_outbound']   ?? [],
				'deny_inbound'      => $pfb['deny_inbound']      ?? [],
				'deny_outbound'     => $pfb['deny_outbound']     ?? [],
				'match_inbound'     => $pfb['match_inbound']     ?? [],
				'match_outbound'    => $pfb['match_outbound']    ?? [],
				'permit_self'       => $pfb['permit_self']       ?? [],
				'deny_self'         => $pfb['deny_self']         ?? [],
				'match_self'        => $pfb['match_self']        ?? [],
				'inbound_floating'  => $pfb['inbound_floating']  ?? '',
				'outbound_floating' => $pfb['outbound_floating'] ?? '',
				'dnsbl_float'       => $pfb_dnsbl_float,
			];

			#################################################################################
			#			IP FIREWALL RULES ORDER					#
			#  ORDER 0 |	pfB (p/m/b/r)	| All other	|				#
			#  ORDER 1 |	pfSense (p/m)	| pfB (p/m)	| pfB (b/r) 	| pfSense (b/r)	#
			#  ORDER 2 |	pfB (p/m)	| pfSense (p/m) | pfB (b/r)	| pfSense (b/r)	#
			#  ORDER 3 |	pfB (p/m)	| pfB (b/r) 	| pfSense (p/m)	| pfSense (b/r)	#
			#  ORDER 4 |	pfB (p/m)	| pfB (b/r)	| pfSense (b/r)	| pfSense (p/m)	#
			#################################################################################
			# NOTE (ADR-41): pfb_build_autorule_list() implements this table as a STABLE bucket
			# reorder -- it sorts every surviving rule into one of the four buckets (pfB p/m, pfB
			# b/r, user p/m, user b/r) and concatenates them in the column order above, applied
			# independently to the FLOATING and INTERFACE pf groups. Whole buckets move; nothing
			# inside a bucket is reordered (the per-interface DoT/DoQ block rule is then placed by
			# pfb_dot_rule_placed()), and no user rule is duplicated, dropped, or mutated.
			# All four columns are reproduced (a single before/after anchor cannot: order_1/order_2
			# split the user rules around the pfB block, so a pfB Permit must precede a user Block;
			# order_4 places the user's own Block before its Pass). Absent/unknown order -> order_0.

			$new_rules = pfb_build_autorule_list(
				$rules ?? [],
				$pfb_generated,
				$pfb['order'],
				$pfb['float'],
				$pfb['inbound_interfaces']  ?? [],
				$pfb['outbound_interfaces'] ?? []
			);
			// With no pfB rule to place, the Rule Order moves no user rule, and one described with 'pfB_' first stays.
			$pfb_rule_own = 'pfb_rule_is_pfb_owned';
			if (!empty($pfb['autorules_none'])) {
				$pfb_rule_own = 'pfb_rule_is_pfb_made';
				$pfb_leftover = $pfb['save'] ? [] : array_filter($rules, $pfb_rule_own);
				$new_rules    = array_values(array_diff_key($rules, $pfb_leftover));
				if ($pfb_leftover !== []) {
					file_notice('pfBlockerNG Rules', localize_text('Removed firewall rules that are no longer made by any group: %s',
					    implode(', ', array_unique(array_column($pfb_leftover, 'descr')))), 'pfBlockerNG', '/firewall_rules.php', 2);
				}
			} elseif (!$pfb['autorules'] && $pfb['enable'] !== PfbToggle::On) {
				// issue #6260: nothing is placed, so the rules that stay keep their order.
				$new_rules = array_values(array_diff_key($rules, array_filter($rules, $pfb_rule_own)));
			}

			// Copied-object detector: only the pfB-owned rules, before the write decision below.
			$pfb_rules_current  = array_values(array_filter($rules, $pfb_rule_own));
			// pfb_tracker() builds int trackers and a config reread returns strings, so compare the tracker as a string.
			$pfb_rules_expected = array_map(
				static fn (array $rule): array => isset($rule['tracker']) ? array_replace($rule, array('tracker' => (string) $rule['tracker'])) : $rule,
				array_values(array_filter($new_rules, $pfb_rule_own))
			);
			pfb_sync_copied_check('filter', $pfb_rules_current, $pfb_rules_expected, $pfb['dbdir']);

			unset($pfb['permit_inbound'], $pfb['permit_outbound'], $pfb['deny_inbound'],
			    $pfb['deny_outbound'], $pfb['match_inbound'], $pfb['match_outbound'],
			    $pfb['permit_self'], $pfb['deny_self'], $pfb['match_self']);

			// Remove 'created' tag (New vs old rules array comparison)
			foreach ($new_rules as $rule) {
				if (isset($rule['created'])) {
					unset($rule['created']);
				}
				$new_rules_nocreated[] = $rule;
			}

			// Update config.xml, if changes required
			if ($orig_rules_nocreated != $new_rules_nocreated) {
				config_set_path('filter/rule', $new_rules);
				write_config('pfBlockerNG: saving Firewall rules');
			}
		}
		else {
			$log = "\n\n{$message}\n";
			pfb_logger("{$log}", 1);
		}
	}

	#################################
	#	pfSense Integration	#
	#################################

	// issue #5211: the De-Duplication family load below may add to a GeoIP alias file the entries a refused table of its
	// family lacks. That GeoIP alias drops its saved data after the load, so the next pass publishes its data again.
	$pfb_geoip_alias_md5 = array();
	foreach ($pfb_geoip_origs as $pfb_cc => $pfb_cc_orig) {
		$pfb_geoip_alias_md5[$pfb_cc] = @md5_file("{$pfb['aliasdir']}/{$pfb_cc}.txt");
	}

	// If 'Rule Changes' are found, utilize the 'filter_configure()' function, if not, utilize 'pfctl replace' command
	// Captured here (before the if/else) so it is always defined at the post-hook emit.
	$pfb_ip_unlock_forced = FALSE;
	// issue #4597: a pass that wrote new rules to config.xml but could not launch the reload leaves it owed. The rules
	// then compare equal, so the marker alone requests the reload (below), until a pass launches it. It never takes the
	// rule-change path, whose table cleanup needs the active aliases only a rule change collects.
	$pfb_reload_owed_marker = "{$pfb['dbdir']}/pfb_filter_reload_owed";
	$pfb_reload_owed = file_exists($pfb_reload_owed_marker);
	if ($pfb['autorules'] && ($orig_rules_nocreated ?? []) != ($new_rules_nocreated ?? []) || $pfb['enable'] !== PfbToggle::On || $pfb['remove']) {

		if (!$pfb['save']) {
			$log = "\n===[  Aliastables / Rules  ]================================\n\n";
			pfb_logger("{$log}", 1);

			$log = localize_text("Firewall rule changes found, applying Filter Reload");
			logger(LOG_NOTICE, $log, LOG_PREFIX_PKG_PFBLOCKERNG);
			pfb_logger("{$log}\n", 1);

			$rule_diff = pfb_diff_managed_rules($orig_rules_nocreated ?? [], $new_rules_nocreated ?? []);
			if ($rule_diff['reordered']) {
				pfb_logger(" " . localize_text("Rule order changed (no pfB rules added, modified, or removed)") . "\n", 1);
			} else {
				foreach ($rule_diff['created'] as $descr) {
					pfb_logger(" Created: {$descr}\n", 1);
				}
				foreach ($rule_diff['modified'] as $descr) {
					pfb_logger(" Modified: {$descr}\n", 1);
				}
				foreach ($rule_diff['removed'] as $descr) {
					pfb_logger(" Removed: {$descr}\n", 1);
				}
			}
			if (!empty($pfb_alias_lists)) {
				pfb_logger(localize_text("Alias tables: skipped (Filter Reload rebuilds them from the alias files)") . "\n", 1);
			}
		}

		exec("{$pfb['pfctl']} -s Tables | {$pfb['grep']} '^pfB_'", $pfb_tables);
		if (isset($pfb_tables)) {
			// ADR-40: $pfb_alias_lists is the content-diff set (aliases whose
			// canonical membership set changed this pass).
			// Rule-change path: filter_configure() rebuilds all pf tables from the
			// aliasdir files after this block, so we always do a full -T replace here
			// to pre-sync the kernel before filter_configure runs. The delta apply
			// (pfb_apply_alias_delta) is used only on the no-rule-change path below.
			// issue #5412: a registered alias is active whatever uses it (a user's NAT rule, say): the loaded ruleset may use
			// its table until the reload rebuilds it.
			$pfb_active_aliases = array_unique(array_merge($pfb_active_aliases ?? [], $new_aliases_list));
			$final_alias        = empty($pfb_alias_lists)
				? []
				: array_values(array_intersect(array_unique($pfb_alias_lists), $pfb_active_aliases));
			// Active + changed tables get a full -T replace so the kernel table is in sync before filter_configure()
			// rebuilds the ruleset from the aliasdir file. A changed De-Duplication family table is loaded too when its
			// rule is new this pass, so a later table of its family drops no entry before it holds them.
			$pfb_presync = array();
			foreach (array_unique($pfb_alias_lists) as $pfb_table) {
				if ((in_array($pfb_table, $final_alias, TRUE) && in_array($pfb_table, $pfb_tables, TRUE))
				    || (isset($pfb_dedup_families[$pfb_table]) && file_exists("{$pfb['aliasdir']}/{$pfb_table}.txt"))) {
					$pfb_presync[] = $pfb_table;
				}
			}
			// Remove inactive pfB aliastables that no loaded rule blocks with (issue #5727)
			$pfb_inactive = array_diff($pfb_tables, $pfb_active_aliases, $pfb_presync);
			$pfb_blocking = $pfb_inactive === array() ? array() : pfb_loaded_block_tables($pfb['pfctl']);
			foreach ($pfb_inactive as $pfb_table) {
				if (!pfb_ip_table_remove($pfb_table, $pfb_blocking) && $pfb_blocking !== NULL) {
					pfb_logger(localize_text('%s stays: the loaded firewall rules still block with it, as the last Filter Reload did not load. '
						. 'If pf had no memory for the tables, raise Firewall Maximum Table Entries.', $pfb_table) . "\n", 1);
				}
			}
			// De-Duplication family tables load in configuration order (pfb_ip_dedup_family_walk()), not pf's table order.
			foreach (pfb_ip_dedup_family_walk($pfb['pfctl'], $pfb['aliasdir'], $pfb['dbdir'], $pfb_presync, $pfb_dedup_families,
			    $pfb_alias_prev_sets, last_sets: $pfb_alias_last_sets, scopes: $pfb['alias_scope'] ?? array()) as $pfb_table) {
				pfb_pfctl_table_op($pfb_table, 'replace', '-f ' . escapeshellarg("{$pfb['aliasdir']}/{$pfb_table}.txt"));
			}
		}

		$pfb['filter_configure'] = TRUE;		// Set flag for filter_configure which will create the pfctl tables

		// Call function for Ramdisk processes.
		pfb_aliastables('update');
	}
	else {
		// Don't execute on user 'save'
		if (!$pfb['save']) {
			$log = "\n\n===[  Aliastables / Rules  ]==========================================\n\n";
			pfb_logger("{$log}", 1);

			$log = localize_text($pfb_reload_owed ? "No changes to Firewall rules, applying Filter Reload an earlier pass could not launch"
				: ($pfb['filter_configure'] ? "No changes to Firewall rules, applying Filter Reload"
				: "No changes to Firewall rules, skipping Filter Reload"));
			logger(LOG_NOTICE, $log, LOG_PREFIX_PKG_PFBLOCKERNG);
			pfb_logger("{$log}\n", 1);

			// Remove Alerts IP unlock file and force Reload of all Aliastables
			if (pfb_unlock_pending($pfb['ip_unlock'])) {
				// Captured BEFORE unlink: flag that a temporary unlock forced a re-block this
				// pass, so PFB_IP_CHANGED reports '1' even though filter_configure() did NOT
				// run (issue #519 -- mirrors $pfb_dnsbl_unlock_forced / issue #517 on the DNSBL side).
				$pfb_ip_unlock_forced = TRUE;
				unlink_if_exists("{$pfb['ip_unlock']}");
				unlink_if_exists("{$pfb['ip_unlock']}.reblock");
				$pfb['repcheck'] = TRUE;
				// ADR-40: ip_unlock forces a re-block of all active aliases (the previously
				// unlocked IP must be re-added to every alias it belongs to).  With content
				// gating, $pfb_alias_lists may be empty (if no feed changed this pass), so
				// explicitly add all active aliases to the reload set here — same as the old
				// $pfb_alias_lists_all widening via repcheck, but explicit (#519 contract).
				// An alias file this pass could not write still holds the previous set: its table waits for the next pass.
				$pfb_alias_lists = array_unique(array_merge($pfb_alias_lists, array_diff($pfb_alias_lists_all, $pfb_ip_unwritten)));
			}

			// ADR-40: $pfb_alias_lists is the content-diff set — aliases whose
			// canonical membership set changed this pass (or ip_unlock forced a re-block).
			// Apply each changed alias via forward delta (or replace per mode/churn).
			$final_alias = array_unique($pfb_alias_lists);

			if (!empty($final_alias)) {
				pfb_logger(localize_text("Alias table changes detected, updating:") . "\n", 1);

				// ADR-40: read mode/batch once for the loop (PfbConfig gateway).
				$pfb_delta_mode  = (string) PfbConfig::read('gen/pfb_alias_delta_mode')->toStored();
				$pfb_delta_batch = pfb_alias_delta_batch_clamp((string) PfbConfig::read('gen/pfb_alias_delta_batch'));

				// De-Duplication family tables load in configuration order (pfb_ip_dedup_family_walk()), not this list's order.
				$pfb_ip_open = pfb_ip_apply_open($pfb['dbdir']);
				foreach (pfb_ip_dedup_family_walk($pfb['pfctl'], $pfb['aliasdir'], $pfb['dbdir'], $final_alias, $pfb_dedup_families,
				    $pfb_alias_prev_sets, last_sets: $pfb_alias_last_sets, scopes: $pfb['alias_scope'] ?? array()) as $final) {
					if (file_exists("{$pfb['aliasdir']}/{$final}.txt")) {
						// ADR-40: compute delta from the stashed previous canonical set.
						// Four cases always get force_rpl = TRUE here:
						//   • every alias in the pass that consumed an ip_unlock, content-changed
						//     or not: the unlock removed a host from the live table only, so a
						//     delta from the mirror's last set never adds it back.
						//   • Empty-kernel aliases: stashed as [] explicitly (M1 fix), so
						//     empty([]) = TRUE → full -T replace repopulates the kernel.
						//   • Aliases with no stashed previous set: ?? NULL → empty(NULL) = TRUE.
						//   • Aliases with an open apply entry: the table is short of the last set,
						//     so a delta from that set would not add what it lacks.
						// Otherwise a content-changed alias stashes its actual previous set
						// (non-empty array), so force_rpl = FALSE and the delta path applies.
						$mirror_path = "{$pfb['aliasdir']}/{$final}.txt";
						$desired     = pfb_canonical_alias_set(@file_get_contents($mirror_path) ?: '');
						$previous    = $pfb_alias_prev_sets[$final] ?? $desired;
						// Boot / empty-table signal: if the alias was not in the prev-set stash
						// and the kernel table was empty, force a full replace.
						$force_rpl   = $pfb_ip_unlock_forced || empty($pfb_alias_prev_sets[$final] ?? NULL) || isset($pfb_ip_open[$final]);
						pfb_apply_alias_delta(
							$pfb['pfctl'],
							$final,
							$mirror_path,
							$desired,
							$previous,
							$pfb_delta_mode,
							$pfb_delta_batch,
							$force_rpl
						);
					} else {
						pfb_logger(" Updating [ {$final} ]: Aliastable file not found\n", 1);
					}
				}
				pfb_logger("\n", 1);
				unset($pfb_delta_mode, $pfb_delta_batch, $pfb_ip_open, $desired, $previous, $mirror_path, $force_rpl);

				// Call function for Ramdisk processes.
				pfb_aliastables('update');
			} else {
				$log = "No changes to Aliases, skipping pfctl Update\n";
				pfb_logger("{$log}", 1);
			}
		}
	}
	unset($rules, $new_rules, $orig_rules_nocreated, $new_rules_nocreated);

	foreach ($pfb_geoip_origs as $pfb_cc => $pfb_cc_orig) {
		if (@md5_file("{$pfb['aliasdir']}/{$pfb_cc}.txt") !== $pfb_geoip_alias_md5[$pfb_cc]) {
			unlink_if_exists($pfb_cc_orig);
		}
	}
	unset($pfb_geoip_alias_md5, $pfb_cc, $pfb_cc_orig);


	#################################
	#	SAVE CONFIGURATION	#
	#################################

	// Uncheck the "reuse existing downloads" flag — this update consumed the request,
	// so clear the one-shot. It is the only setting pfBlockerNG persists on the way out
	// of the update, so the save is gated directly on it (no staging array needed).
	if (!$pfb['save'] && $pfb['enable'] === PfbToggle::On &&
	    pfb_cfg_toggle_read($pfb['config']['pfb_reuse']) === PfbToggle::On) {

		pfb_logger("\nSaving config changes", 1);

		// Reload config.xml FIRST to pick up edits made concurrently during this
		// (long-running) update, THEN clear the flag through the gateway so the write
		// lands on the freshly-reloaded config. Writing before the reload would be
		// discarded by it; a single registered-key write needs no whole-config
		// array_replace_recursive() merge. ADR-29: registered key -> PfbConfig.
		config_read_file(FALSE, TRUE);
		// issue #1895: this update-apply pass runs with no web session in scope, so the
		// registered-field write asserts as a system caller, not a page privilege.
		PfbConfig::writeSystem('gen/pfb_reuse', PfbToggle::Off);
		write_config('pfBlockerNG: save settings');

		pfb_logger("... completed", 1);
	}


	// The steps below read and write config.xml: take in what was saved during this pass first.
	config_read_file(FALSE, TRUE);

	// Before the reload (pfSense HA sync) and the XMLRPC sync below can see this pass's own writes.
	if ($pfb_sync_absorb) {
		pfb_sync_receive_legacy_absorb($pfb['dbdir']);
	}

	#################################
	#  Call filter_configure once	#
	#################################

	$log = '';
	$pfb_filter_reload_unknown = FALSE;
	if ($pfb_reload_owed) {
		$pfb['filter_configure'] = TRUE;
	}
	if ($pfb['filter_configure'] || !empty($pfb_feed_changed)) {
		// Remove IP Cache file
		unlink_if_exists($pfb['ip_cache']);
	}

	if ($pfb['filter_configure']) {

		// Remove any IPs in Alerts unlock feature
		unlink_if_exists("{$pfb['ip_unlock']}");
		unlink_if_exists("{$pfb['ip_unlock']}.reblock");

		// Only a LAUNCH failure leaves the firewall state unknown (pending + flagged so
		// the closing clear cannot wipe it): a detached reload's outcome is pfSense's
		// own -- it loads the ruleset under pfSense's filter lock and logs its
		// own results.
		$reload_status = pfb_filter_reload_exec();
		if ($reload_status !== 0) {
			pfb_mark_pending_changes();
			$pfb_filter_reload_unknown = TRUE;
			touch($pfb_reload_owed_marker);
		} else {
			unlink_if_exists($pfb_reload_owed_marker);
		}


		// Stop/Restart pfb_filter service for new rule changes
		if ($pfb['enable'] !== PfbToggle::On) {
			if (is_service_running('pfb_filter')) {
				$log = 'Stopping firewall filter daemon';
				stop_service('pfb_filter');
			}
		}
		else {
			$log = 'Restarting firewall filter daemon';
			restart_service('pfb_filter');
		}
	}
	else {
		// Stop/Start Firewall filter daemon
		if ($pfb['enable'] !== PfbToggle::On && is_service_running('pfb_filter')) {
			$log = 'Stopping firewall filter daemon';
			stop_service('pfb_filter');
		}
		elseif ($pfb['enable'] === PfbToggle::On && !is_service_running('pfb_filter')) {
			$log = 'Starting firewall filter daemon';
			start_service('pfb_filter');
		}
	}

	if (!empty($log)) {
		pfb_logger("\n\n** {$log} **\n", 1);
		logger(LOG_NOTICE, localize_text($log), LOG_PREFIX_PKG_PFBLOCKERNG);
	}

	// The tables are applied now (the delta/replace above, or the filter reload just launched): record each IP alias's
	// member list. A save pass applies no table, so it leaves the record for the next applied pass.
	$pfb_alias_members_before = (string) @file_get_contents(pfb_alias_members_record_path());
	// An alias left as it is applied nothing: it keeps its last applied member list and member files.
	$pfb_alias_member_files_now += pfb_alias_member_files_recorded(array_values(array_unique($pfb_alias_members_held)));
	$pfb_alias_members_now += pfb_alias_members_recorded(array_values(array_unique($pfb_alias_members_held)));
	pfb_alias_members_settle($pfb_alias_members_now, !$pfb['save'] && !$pfb_filter_reload_unknown, $pfb_alias_member_files_now);
	// A filter reload that is still owed loads every table from its alias file. An alias file that was not written keeps its alias waiting.
	if (!$pfb['save']) {
		// An alias file still waiting, or a list this pass could not rebuild or suppress, does not advance the record.
		if (empty($pfb_ip_unwritten) && empty($pfb['supp_apply_failed'])) {
			unlink_if_exists("{$pfb['dbdir']}/pfb_ip_unapplied");
			if (!empty($pfb['supp_state_write']) && is_array($pfb['supp_state_now'])) {
				if (pfb_supp_applied_write(pfb_supp_state_format($pfb['supp_state_now']))) {
					pfb_supp_maybe_clear();
				}
			}
		} elseif (!empty($pfb_ip_unwritten)) {
			pfb_unapplied_write('pfb_ip_unapplied', implode("\n", array_unique($pfb_ip_unwritten)) . "\n");
		}
	}
	pfb_alias_members_archive_changed($pfb_alias_members_before);


	#################################
	#	KILL STATES		#
	#################################

	if (!$pfb['save'] && $pfb['kstates'] === PfbToggle::On && !$pfb['filter_configure']) {
		pfb_remove_states();
	}


	#########################################
	#	XMLRPC - sync process		#
	#########################################

	if (!is_platform_booting() && !$g['pfblockerng_install']) {
		pfblockerng_sync_on_changes();
	}

	#########################################
	#	Define/Apply CRON Jobs		#
	#########################################

	// ADR-43: one fixed 15-minute trigger-tick replaces the cron/dcc/ss_refresh/bl fleet.
	// A single */15 cron entry fires; the tick reads the due-ledger
	// and dispatches each job only when its entry says "due". clearip/cleardnsbl
	// are out of scope (ADR-30 territory) and remain as separate jobs below.
	pfblockerng_configure_tick_cron(
		$pfb['enable'] === PfbToggle::On,
		$pfb['log'],
		NULL,
		FALSE
	);

	pfb_metrics_configure_cron(
		$pfb['enable'] === PfbToggle::On && PfbConfig::read('gen/pfb_metrics_export') === PfbToggle::On
	);

	// Define pfBlockerNG clear [ dnsbl and/or IP ] counter CRON job
	foreach (array( 'clearip', 'cleardnsbl') as $type) {
		$pfb_cmd = "/usr/local/bin/php /usr/local/www/pfblockerng/pfblockerng.php {$type} >/dev/null 2>&1";
		if (config_get_path("installedpackages/pfblockerngglobal/widget-{$type}") !== null) {
			if (config_get_path("installedpackages/pfblockerngglobal/widget-{$type}") != 'never') {
				$pfb_day = '*';
				if (config_get_path("installedpackages/pfblockerngglobal/widget-{$type}") == 'weekly') {
					$pfb_day = '7';
				}

				// Remove unreferenced 'daily' or 'weekly' cron job
				$pfb_other = ($pfb_day == '*') ? '7' : '*';
				if (pfblockerng_cron_exists($pfb_cmd, '0', '0', '*', $pfb_other)) {
					install_cron_job("pfblockerng.php {$type}", FALSE);
				}

				if (!pfblockerng_cron_exists($pfb_cmd, '0', '0', '*', $pfb_day)) {
					install_cron_job($pfb_cmd, TRUE, '0', '0', '*', '*', $pfb_day, 'root');
				}
			}
			else {
				if (pfblockerng_cron_exists($pfb_cmd, '0', '0', '*', '*')) {
					install_cron_job("pfblockerng.php {$type}", FALSE);
			}
				if (pfblockerng_cron_exists($pfb_cmd, '0', '0', '*', '7')) {
					install_cron_job("pfblockerng.php {$type}", FALSE);
				}
			}
		}
		else {
			if (pfblockerng_cron_exists($pfb_cmd, '0', '0', '*', '*')) {
				install_cron_job("pfblockerng.php {$type}", FALSE);
			}
			if (pfblockerng_cron_exists($pfb_cmd, '0', '0', '*', '7')) {
				install_cron_job("pfblockerng.php {$type}", FALSE);
			}
		}
	}

	#################################
	#	FINAL REPORTING		#
	#################################

	// Only run with CRON or Force invoked process
	if ((!$pfb['save'] && $pfb['repcheck'] && $pfb['enable'] === PfbToggle::On) || $pfb['summary']) {
		// issue #1084 review: dedup off + recompute having run the v4 family (the
		// dup-off+rep-on passthrough) still invokes 'closing off' so emptyfiles() refills
		// any alias pMax/dMax collapsed to zero rows -- see pfb_ip_closing_pass_active().
		[$pfb_closing_invoke, $pfb_closing_alias_arg] = pfb_ip_closing_pass_active($pfb['dup'] === PfbToggle::On, $pfb_recompute_ran_v4);
		if ($pfb_closing_invoke) {
			exec("{$pfb['script']} closing {$pfb_closing_alias_arg} {$elog}");
		}
		if ($pfb['dup'] === PfbToggle::On) {
			pfb_sync_status_dedup_check($pfb['log'], $pfb['dbdir']);
		} else {
			// ADR-61: dedup disabled -- its sanity signal doesn't apply; clear any stale entry.
			pfb_sync_status_close('ip', 'dedup', 'dedup', $pfb['dbdir']);
		}
	}

	// ADR-12: post-update hooks. Fire at the closing tail -- AFTER the IP/DNSBL
	// reloads, filter_configure(), and the FINAL REPORTING 'closing' step above --
	// so the change flags are final. Context is derived ONLY from existing flags
	// (no new tracking):
	//   PFB_IP_CHANGED    = $pfb['filter_configure'] || $pfb_ip_unlock_forced -- set TRUE
	//       when firewall rule/aliastable changes were found and a filter reload was
	//       applied (the IP side), OR when a pending $pfb['ip_unlock'] file forced a
	//       pfctl-replace re-block without a filter reload -- captured before the unlink,
	//       issue #519 (mirrors $pfb_dnsbl_unlock_forced / issue #517 on the DNSBL side).
	//   PFB_DNSBL_CHANGED = mirrors the gate that drives pfb_update_unbound above:
	//       $pfb_data_changed (fingerprint-derived, or domain_update/domain_clear when
	//       TLD mode / DNSBL inactive), || $pfbupdate || $pfbpython || $safesearch_update,
	//       || $pfb_dnsbl_unlock_forced (a pending $pfb['dnsbl_unlock'] file forced the
	//       reload — captured before pfb_update_unbound() unlinks it, issue #517).
	//       Reports '1' only when a reload actually fired, so a skipped pass (unchanged
	//       blocklist, fingerprints equal) correctly emits '0'. !empty() guards any flag
	//       whose block did not run — no undefined-variable warning.
	//   PFB_TRIGGER       = $pfb_hook_val (from pfb_req_to_hook_trigger / pfb_hook_trigger).
	//   PFB_CHANGED_IP_ALIASES = the space-separated list of IP firewall aliases UPDATED
	//       this pass (ADR-12) = $pfb_alias_lists (the content-diff set --
	//       pfB_*_v4/_v6 whose canonical membership set actually changed this pass,
	//       as determined by pfb_alias_set_different(); ADR-40).  Reputation/dedup
	//       no longer inflate this to all active aliases -- only moved tables appear here.
	//       The IP locals are in scope only at this tail, so they are merged into
	//       $pfb['changed_ip_aliases'] here, then de-duped at emit.
	//   PFB_CHANGED_DNSBL_GROUPS = the space-separated list of DNSBL groups UPDATED this
	//       pass (ADR-12) = the DNSBL_<group> names appended in the per-group
	//       feed loop under $pfb['aliasupdate'] (genuine feed (re)parse only -- file-reuse
	//       and the always-rebuilt DNSBL_IDN/DNSBL_TLD_Allow/DNSBL_Regex specials are
	//       excluded), de-duped at emit. DNSBL groups are NOT firewall aliases, so they
	//       ride their own var. Both lists are empty on a no-op pass. Semantic =
	//       "updated this pass", Reputation-mode-INDEPENDENT; a member-level diff stays a
	//       future increment.
	// PFB_STATUS has no clean pass-wide ok/partial/error signal today, so it is reported
	// as 'ok' (a stable reserved placeholder; the ADR forbids inventing an accumulator
	// for it -- do not branch a recipe on its value). No enabled 'post' hook =>
	// pfb_run_hooks() returns immediately (byte-identical pass).
	if (!empty($pfb_alias_lists) && is_array($pfb_alias_lists)) {
		// issue #5086: a save that did not load a table reports only the alias files it wrote.
		$pfb_changed_ip = $pfb_alias_lists;
		if (!empty($pfb['save']) && empty($pfb['filter_configure'])) {
			$pfb_changed_ip = array_values(array_intersect($pfb_alias_lists, $pfb_alias_files_written ?? []));
		}
		$pfb['changed_ip_aliases'] = array_merge($pfb['changed_ip_aliases'], $pfb_changed_ip);
	}
	pfb_run_hooks('post', array(
		'TRIGGER'		=> $pfb_hook_val,
		'IP_CHANGED'		=> (!empty($pfb['filter_configure']) || !empty($pfb_ip_unlock_forced)) ? '1' : '0',
		'DNSBL_CHANGED'		=> pfb_dnsbl_reload_needed(!empty($pfb['dnsbl_publish_failed']),
						!empty($pfb_data_changed), !empty($pfbupdate), !empty($pfbpython),
						!empty($safesearch_update), !empty($pfb_dnsbl_unlock_forced)) ? '1' : '0',
		'STATUS'		=> 'ok',
		'CHANGED_IP_ALIASES'	=> implode(' ', array_unique($pfb['changed_ip_aliases'])),
		'CHANGED_DNSBL_GROUPS'	=> implode(' ', array_unique($pfb['changed_dnsbl_groups'])),
	));

	// Terminal marker -- emitted AFTER the post-update hooks so it is genuinely the
	// last line of the update log (the hooks' progressive output, e.g. a HAProxy reload
	// running up to its timeout, must precede it). The Update-page live tail now stops on
	// the dispatched process exiting (its pidfile), not on this marker, but keeping the
	// marker last preserves a clean end-of-run boundary in the log.
	// A real Update pass (NOT a settings-save sync, $pfb['save']) has rebuilt from the current
	// config, so the deferred-settings changes it saw at its start are now applied: settle the
	// "pending changes" marks it saw (a later mark survives) unless this pass's filter reload expired
	// or failed to launch (firewall state unknown; the pending mark must survive so the next tick re-applies),
	// or a DNSBL data file could not be written, or DNSBL accounting or the reload is not confirmed.
	// A limited scheduled pass settles only the change check's own mark and leaves the HA apply record alone.

	if (!$pfb['save']) {
		$pending_cleared = !$pfb_accounting_pending && (
			!pfb_due_ledger_is_pending('cron', $pfb['dbdir'])
			|| pfb_due_ledger_update_entry(
				'cron',
				static function (?array $entry): array {
					$entry ??= ['last_run' => 0, 'next_due' => 0, 'jitter' => 0];
					unset($entry['pending_apply']);
					return $entry;
				},
				$pfb['dbdir']
			)
		);
		if ($pending_cleared && !$pfb_filter_reload_unknown) {
			$pfb_settled = pfb_settle_pending_changes($pfb_pending_seen, $pfb_scheduled_seen);
			if (empty($pfb['scheduled_runtime_cron'])) {
				if ($pfb_settled) {
					pfb_sync_apply_record('applied', $pfb['filter_configure'] ? 'update pass completed; firewall reload started' : 'update pass completed', $pfb['dbdir'], FALSE, $pfb_pass_started);
				}
			} elseif (pfb_pending_marker_pending(pfb_pending_changes_marker())) {
				// A limited pass applies no saved change or received policy: its record stays open for the full pass.
				pfb_logger("\n Saved changes stay pending: this scheduled pass rebuilt only the due feeds.\n", 1);
			}
			if (pfb_sync_receive_state_read($pfb['dbdir'])['accepted_digest'] !== NULL) {	// only a node holding an accepted policy reports what of it cannot take effect
				pfb_sync_findings_record(pfb_sync_effective_findings(pfb_sync_effective_facts()), $pfb['dbdir']);
			}
		} elseif (empty($pfb['scheduled_runtime_cron'])) {
			$reason = $pfb_accounting_pending ? 'DNSBL accounting or reload not confirmed, or a data file could not be written; pending changes kept'
				: 'firewall reload not confirmed; pending changes kept';
			pfb_sync_apply_record('failed', $reason, $pfb['dbdir'], FALSE, $pfb_pass_started);
		}

		if ($pfb['enable'] === PfbToggle::On) {
			pfb_schedule_cache_refresh_locked();
		}
	}

	pfb_pass_status_record('last_end', time(), $pfb['save']);
	if ($pfb['enable'] === PfbToggle::On && !$pfb['save'] || $pfb['summary']) {
		pfb_logger("\n UPDATE PROCESS ENDED\n", 1);
	}

	// issue #1175: release only if this call transitioned the lock (see head of function).
	if ($pfb_feed_pass_owner) {
		pfb_feed_pass_release();
	}
	if ($pfb_dispatch_owner) {
		pfb_schedule_dispatch_release();
	}
	return !$pfb_accounting_pending;
}
