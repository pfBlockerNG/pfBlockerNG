<?php
/*
 * pfblockerng_crowdsec_status.php
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2016-2026 Rubicon Communications, LLC (Netgate)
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

// The CrowdSec subtab's Status subtab (docs/specs/crowdsec-integration.md, D7): read-only. Everything but the tables, the lookup and the
// log comes from the status Core answers; only the lookup talks to the LAPI. The bouncer key is never rendered.

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb;
pfb_global();

const PFB_CROWDSEC_PAGE_SIZE = 100;
$families = array('ipv4' => 'IPv4', 'ipv6' => 'IPv6');

$settings = pfb_crowdsec_settings();
$reason = pfb_crowdsec_off_reason();
$status = pfb_crowdsec_status();
$running = $status !== NULL;

$lookup_ip = is_string($_GET['lookup'] ?? NULL) ? trim($_GET['lookup']) : '';
$lookup = $lookup_ip === '' ? NULL : pfb_crowdsec_lookup($lookup_ip, (string) $settings['lapi_url'], (string) $settings['api_key']);

$h = static fn (mixed $text): string => htmlspecialchars((string) $text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$when = static fn (int $ts): string => $ts === 0 ? pfb_text_html('crowdsec.time.never')
    : '<time datetime="' . gmdate('Y-m-d\TH:i:s\Z', $ts) . '">' . htmlspecialchars(date('Y-m-d H:i:s T', $ts)) . '</time>';
$row = static fn (string $label, string $id, string $html): string => "<tr><th>{$label}</th><td id=\"{$id}\">{$html}</td></tr>\n";
$panel = static function (string $title, string $body): void {
	print("<div class=\"panel panel-default\"><div class=\"panel-heading\"><h2 class=\"panel-title\">{$title}</h2></div>\n"
	    . "<div class=\"panel-body\">{$body}</div></div>\n");
};

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.ip'), pfb_text('tab.crowdsec'), pfb_text('tab.status'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_ip.php', PFB_CROWDSEC_PAGE, '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

pfb_crowdsec_display_tabs(PFB_CROWDSEC_STATUS_PAGE);

// Service
$state = $reason !== NULL ? pfb_text('crowdsec.state.off', array('reason' => $reason)) : ($running ? pfb_text('crowdsec.state.running') : pfb_text('crowdsec.state.stopped'));
$panel(pfb_text_html('crowdsec.service.title'), '<table class="table table-condensed">'
    . $row(pfb_text_html('crowdsec.state.label'), 'cs-service', $h($state))
    . ($status === NULL ? ''
    : $row(pfb_text_html('crowdsec.version.label'), 'cs-version', $h($status['version'])) . $row(pfb_text_html('crowdsec.started.label'), 'cs-started', $when($status['start_time']))
    . $row(pfb_text_html('crowdsec.updated.label'), 'cs-updated', $when($status['updated_at'])
    . (pfb_crowdsec_status_fresh($status, time()) ? '' : ' <span class="text-danger">' . pfb_text_html('crowdsec.updated.stale') . '</span>')))
    . '</table>'
    . ($status === NULL ? '<p id="cs-status-missing">' . pfb_text_html('crowdsec.status.none') . '</p>' : ''));

// LAPI
$lapi = $row(pfb_text_html('crowdsec.url.label'), 'cs-lapi-url', $h($settings['lapi_url']));
if ($status !== NULL) {
	$error = $status['last_error_time'] === 0 ? pfb_text_html('crowdsec.last_error.none') : $when($status['last_error_time']) . ' ' . $h($status['last_error']);
	$lapi .= $row(pfb_text_html('crowdsec.last_pull.label'), 'cs-last-pull', $when($status['last_pull']))
	    . $row(pfb_text_html('crowdsec.last_error.label'), 'cs-last-error', $error)
	    . $row(pfb_text_html('crowdsec.requests.label'), 'cs-requests', (string) $status['lapi_requests'])
	    . $row(pfb_text_html('crowdsec.errors.label'), 'cs-errors', (string) $status['lapi_errors']);
}
$panel('LAPI', "<table class=\"table table-condensed\">{$lapi}</table>");

// Decisions and counters
if ($status !== NULL) {
	$banned = $dropped = '';
	foreach ($families as $family => $label) {
		// One Family cell spans the family's origin rows and its Total row
		$cell = '<td rowspan="' . (count($status['banned'][$family]['origins']) + 1) . "\" style=\"vertical-align: middle\">{$label}</td>";
		foreach ($status['banned'][$family]['origins'] as $origin => $count) {
			$banned .= "<tr class=\"cs-banned\">{$cell}<td>{$h($origin)}</td><td>{$count}</td></tr>\n";
			$cell = '';
		}
		$banned .= "<tr class=\"cs-banned\">{$cell}<td><strong>" . pfb_text_html('crowdsec.column.total') . "</strong></td>"
		    . "<td><strong>{$status['banned'][$family]['total']}</strong></td></tr>\n";
		$dropped .= "<tr class=\"cs-dropped\"><td>{$label}</td><td>{$status['dropped'][$family]['packets']}</td>"
		    . "<td>{$status['dropped'][$family]['bytes']}</td></tr>\n";
	}
	// Not striped: a stripe would cut across the Family cell that spans its family's rows
	$panel(pfb_text_html('crowdsec.decisions.title'), '<div class="table-responsive"><table class="table table-condensed">'
	    . '<thead><tr><th>' . pfb_text_html('crowdsec.column.family') . '</th><th>' . pfb_text_html('crowdsec.column.origin') . '</th><th>' . pfb_text_html('crowdsec.column.banned')
	    . "</th></tr></thead><tbody>{$banned}</tbody></table></div>");
	$panel(pfb_text_html('crowdsec.dropped.title'), '<div class="table-responsive"><table class="table table-condensed table-striped">'
	    . '<thead><tr><th>' . pfb_text_html('crowdsec.column.family') . '</th><th>' . pfb_text_html('crowdsec.column.packets') . '</th><th>' . pfb_text_html('crowdsec.column.bytes')
	    . "</th></tr></thead><tbody>{$dropped}</tbody></table></div>");
}

// The tables' contents, PFB_CROWDSEC_PAGE_SIZE entries per page; each table keeps its own page number in the query
foreach (PFB_CROWDSEC_TABLES as $family => $table) {
	$entries = pfb_crowdsec_table_entries($table);
	if ($entries === NULL) {
		$panel(pfb_text_html('crowdsec.table.title', array('table' => $table)), '<p>' . pfb_text_html('crowdsec.table.missing') . '</p>');
		continue;
	}
	$pages = max(1, (int) ceil(count($entries) / PFB_CROWDSEC_PAGE_SIZE));
	$param = "page_{$family}";
	$current = filter_var(is_string($_GET[$param] ?? NULL) ? $_GET[$param] : 1, FILTER_VALIDATE_INT,
	    array('options' => array('min_range' => 1, 'max_range' => $pages, 'default' => 1)));
	$shown = array_slice($entries, ($current - 1) * PFB_CROWDSEC_PAGE_SIZE, PFB_CROWDSEC_PAGE_SIZE);
	$links = '';
	for ($n = 1; $n <= $pages && $pages > 1; $n++) {
		$query = $h('?' . http_build_query(array_merge(array_intersect_key($_GET, array_flip(array('page_ipv4', 'page_ipv6'))), array($param => $n))));
		$links .= $n === $current ? "<li class=\"active\"><span>{$n}</span></li>" : "<li><a href=\"{$query}\">{$n}</a></li>";
	}
	$panel(pfb_text_html('crowdsec.table.title', array('table' => $table)), '<p id="cs-table-' . $family . '-count">'
	    . pfb_text_html('crowdsec.table.entries', array('count' => (string) count($entries), 'page' => (string) $current, 'pages' => (string) $pages)) . '</p>'
	    . "<pre id=\"cs-table-{$family}\">" . $h(implode("\n", $shown)) . '</pre>'
	    . ($links === '' ? '' : "<ul class=\"pagination\">{$links}</ul>"));
}

// Lookup
$result = '';
if ($lookup !== NULL && $lookup['error'] !== NULL) {
	$result = '<div class="alert alert-danger" id="cs-lookup-error">' . $h($lookup['error']) . '</div>';
} elseif ($lookup !== NULL) {
	$rows = '';
	foreach ($lookup['decisions'] as $d) {
		$rows .= "<tr class=\"cs-decision\"><td>{$h($d['value'])}</td><td>{$h($d['scope'])}</td><td>{$h($d['origin'])}</td>"
		    . "<td>{$h($d['scenario'])}</td><td>{$h($d['type'])}</td><td>{$h($d['duration'])}</td></tr>\n";
	}
	$result = '<div id="cs-lookup-result">' . ($rows === '' ? '<p>' . pfb_text_html('crowdsec.lookup.none', array('address' => $lookup_ip)) . '</p>'
	    : '<div class="table-responsive"><table class="table table-condensed table-striped"><thead><tr><th>' . pfb_text_html('crowdsec.column.value')
	    . '</th><th>' . pfb_text_html('crowdsec.column.scope') . '</th><th>' . pfb_text_html('crowdsec.column.origin') . '</th><th>' . pfb_text_html('crowdsec.column.scenario') . '</th><th>' . pfb_text_html('crowdsec.column.type')
	    . '</th><th>' . pfb_text_html('crowdsec.column.expires') . "</th></tr></thead><tbody>{$rows}</tbody></table></div>") . '</div>';
}
$panel(pfb_text_html('crowdsec.lookup.title'), '<form method="get" class="form-inline" action="' . PFB_CROWDSEC_STATUS_PAGE . '">'
    . '<input type="text" class="form-control" name="lookup" placeholder="192.0.2.1" value="' . $h($lookup_ip) . '"> '
    . '<button type="submit" class="btn btn-primary btn-sm"><i class="fa-solid fa-search icon-embed-btn"></i>' . pfb_text_html('crowdsec.lookup.button')
    . '</button><span class="help-block">' . pfb_text_html('crowdsec.lookup.help') . '</span></form>'
    . $result);

// Log
$log = pfb_crowdsec_log_tail();
$panel(pfb_text_html('crowdsec.log.title'), '<pre id="cs-log">' . ($log === array() ? pfb_text_html('crowdsec.log.none') : $h(implode("\n", $log))) . '</pre>');

include('foot.inc');
?>
