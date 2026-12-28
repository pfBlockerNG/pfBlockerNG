<?php
/*
 * widget-pfblockerng.inc
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2016-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2014-2024 BBcan177@gmail.com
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

//set variables for custom title and link
$pfblockerng_title = '<span title="Open &quot;Reports&quot; &gt; &quot;Unified&quot;">pfBlockerNG</span>';
$pfblockerng_title_link = 'pfblockerng/pfblockerng_alerts.php?view=unified';
// issue #1777: pfSense dashboard widget-include convention (same family as
// $widgetname/$pfblockerng_title above); the widget is a singleton (fixed POST
// action URL, settings keyed off one installedpackages/pfblockerngglobal block).
$pfblockerng_allow_multiple_widget_copies = FALSE;

// issue #1050: the widget sets $nocsrf=TRUE (csrf-magic never runs here), so a
// mutating POST handler gates on this instead. DEFAULT-DENY on an absent header
// (issue #1650): a header-less/legacy client would otherwise bypass the guard
// entirely; every modern browser sends Sec-Fetch-Site, so the legitimate
// same-origin widget POST still passes.
function pfb_widget_post_allowed(array $server): bool {
	if (!isset($server['HTTP_SEC_FETCH_SITE'])) {
		return FALSE;
	}
	return in_array($server['HTTP_SEC_FETCH_SITE'], array('same-origin', 'none'), TRUE);
}

// One line of plain text for the widget's poll payload, which is split on '||' and on newlines: a
// value from a setting or a file can hold neither. Drops the separator character, turns line breaks into a space.
function pfb_widget_text($value): string {
	return preg_replace('/[\r\n]+/', ' ', str_replace('|', '', (string) $value));
}

// The same text encoded for an HTML attribute or element. ENT_SUBSTITUTE keeps one invalid byte
// from blanking the whole value.
function pfb_widget_attr($value): string {
	return htmlspecialchars(pfb_widget_text($value), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

// The status line the DNSBL icon carries while DNSBL answers with the VIP: plain text, encoded
// where it is printed. issue #6254: an IPv6 VIP alone is the address named; with none set,
// the line has no VIP part. $vip6 defaults empty so an IPv4 VIP alone keeps this same line.
function pfb_widget_dnsbl_active_message($vip, $port, $port_ssl, $vip6 = ''): string {
	$vip = (string) $vip;
	$vip6 = (string) $vip6;
	if ($vip === '' && $vip6 === '') {
		return pfb_widget_text('DNSBL is Active.');
	}
	if ($vip !== '' && $vip6 !== '') {
		$vip = "{$vip} and {$vip6}";
	} elseif ($vip === '') {
		$vip = $vip6;
	}
	return pfb_widget_text("DNSBL is Active on vip: {$vip} ports: {$port} & {$port_ssl}");
}

// The widget's DNSBL rows from the resolver's sqlite table: one entry per group, for a group whose
// name is a word only. The file is written by the resolver process, so a name that is not a word
// never reaches the table, whichever column it came with.
function pfb_widget_dnsbl_table(array $rows, string $img_up, string $img_down): array {
	$table = array();
	foreach ($rows as $res) {
		$group = (string) ($res['groupname'] ?? '');
		if (empty(pfb_filter($group, PFB_FILTER_WORD, 'widget'))) {
			continue;
		}
		if (($res['entries'] ?? '') == 'disabled') {
			$table[$group] = array('count' => 'disabled', 'img' => $img_down);
		} else {
			$table[$group] = array('count' => is_numeric($res['entries'] ?? NULL) ? $res['entries'] : 0, 'img' => $img_up);
		}
		$table[$group]['update'] = pfb_iso_timestamp((string) ($res['timestamp'] ?? ''));
		$table[$group]['packets'] = is_numeric($res['counter'] ?? NULL) ? (string) $res['counter'] : '0';
		$table[$group]['type'] = 'DNSBL';
	}
	return $table;
}

// The Packets cell's link to the Alerts report for one alias or group. The name rides a query
// string and sits in an attribute: URL-encoded, then HTML-encoded.
function pfb_widget_packets_link(string $filter, string $alias, $packets): string {
	return '<a href="/pfblockerng/pfblockerng_alerts.php?' . $filter . '=' . htmlspecialchars(rawurlencode($alias), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')
		. '" target="_blank" rel="noopener noreferrer" title="Open &quot;Reports&quot; &gt; &quot;Alerts&quot;" >' . htmlspecialchars((string) $packets, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</a>';
}

// One poll row for the page script: the six fields joined by '||' on a single line. No field can
// hold the separator or a line break, so a stored value cannot move the columns.
function pfb_widget_js_row(array $fields): string {
	return implode('||', array_map('pfb_widget_text', $fields)) . "\n";
}

?>
