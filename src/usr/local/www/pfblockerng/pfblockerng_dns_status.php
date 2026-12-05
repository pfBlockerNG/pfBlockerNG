<?php
/*
 * pfblockerng_dns_status.php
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

// issue #4410: DNS > Status, read-only beside DNS General's configuration: pfB-DNS's status and Clear cache, each upstream server's
// state, and the check of every server in use, which the page loads by AJAX so that it never waits on it.

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb;
pfb_global();

if (($_GET['ajax'] ?? '') === 'ddr') {
	header('Cache-Control: no-store');
	if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
		header('Allow: GET');
		http_response_code(405);
		exit;
	}
	session_write_close();
	if (array_key_exists('listener', $_GET)) {
		http_response_code(400);
		exit;
	}
	header('Content-Type: application/json');
	echo json_encode(['html' => pfb_dns_status_panel(pfb_dns_status())]);
	exit;
}

// issue #4410: the check of every server in use, bounded by Core: asked on load and by Check again, never during the page's render
if (($_GET['ajax'] ?? '') === 'check') {
	header('Cache-Control: no-store');
	if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
		header('Allow: POST');
		http_response_code(405);
		exit;
	}
	session_write_close();
	header('Content-Type: application/json');
	echo json_encode(['html' => pfb_dns_server_check(pfb_core_call('CheckUpstreamServers', [], NULL, 15))]);
	exit;
}

$input_errors = [];
$pfb_cache_cleared = NULL;
// issue #4298: Clear cache empties pfB-DNS's reply cache at once, through Core's API
if ($_POST && isset($_POST['pfb_dns_clear_cache'])) {
	$pfb_reply = pfb_core_call('ClearDNSCache', ['requestId' => bin2hex(random_bytes(16))], NULL, 5);
	$pfb_cache_cleared = ($pfb_reply['status'] === 200) ? (($pfb_reply['body']['cleared'] ?? FALSE) === TRUE) : NULL;
	if ($pfb_reply['status'] !== 200) {
		$input_errors[] = gettext('pfB-DNS: the reply cache could not be cleared: pfBlockerNG Core did not answer.');
	}
}

$pgtitle = array(gettext('Firewall'), gettext('pfBlockerNG'), gettext('DNS'), gettext('Status'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_dns_general.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');
if ($input_errors) {
	print_input_errors($input_errors);
}
$get_req = pfb_alerts_default_page();
$tab_array = array();
$tab_array[] = array(gettext('General'), FALSE, '/pfblockerng/pfblockerng_general.php');
$tab_array[] = array(gettext('IP'), FALSE, '/pfblockerng/pfblockerng_ip.php');
$tab_array[] = array(gettext('DNS'), TRUE, '/pfblockerng/pfblockerng_dns_general.php');
$tab_array[] = array(gettext('Update'), FALSE, '/pfblockerng/pfblockerng_update.php');
$tab_array[] = array(gettext('Reports'), FALSE, "/pfblockerng/pfblockerng_alerts.php{$get_req}");
$tab_array[] = array(gettext('Feeds'), FALSE, '/pfblockerng/pfblockerng_feeds.php');
$tab_array[] = array(gettext('Logs'), FALSE, '/pfblockerng/pfblockerng_log.php');
$tab_array[] = array(gettext('Sync'), FALSE, '/pfblockerng/pfblockerng_sync.php');
pfb_software_add_tab($tab_array);
display_top_tabs($tab_array, TRUE);
$tab_array = array();
$tab_array[] = array(gettext('General'), FALSE, '/pfblockerng/pfblockerng_dns_general.php');
$tab_array[] = array(gettext('Status'), TRUE, '/pfblockerng/pfblockerng_dns_status.php');
$tab_array[] = array(gettext('DNSBL'), FALSE, '/pfblockerng/pfblockerng_dnsbl.php');
$tab_array[] = array(gettext('DNSBL Groups'), FALSE, '/pfblockerng/pfblockerng_category.php?type=dnsbl');
$tab_array[] = array(gettext('DNSBL Category'), FALSE, '/pfblockerng/pfblockerng_blacklist.php');
$tab_array[] = array(gettext('DNSBL SafeSearch'), FALSE, '/pfblockerng/pfblockerng_safesearch.php');
display_top_tabs($tab_array, TRUE);

$status = pfb_dns_status();
print pfb_dns_status_panel($status);
if ($pfb_cache_cleared !== NULL) {
	print_info_box($pfb_cache_cleared ? gettext('pfB-DNS: the reply cache is cleared.') : gettext('pfB-DNS is not serving: there is no reply cache to clear.'),
	    $pfb_cache_cleared ? 'success' : 'info', FALSE);
}
?>
<form method="post" id="pfb-dns-clear-cache" class="form-inline">
	<button type="submit" name="pfb_dns_clear_cache" value="1" class="btn btn-warning btn-sm"><i class="fa-solid fa-trash-can icon-embed-btn"></i><?=gettext('Clear cache')?></button>
	<span class="help-block"><?=gettext('Empties the pfB-DNS reply cache now.')?></span>
</form>
<?php
$pfb_reply = pfb_core_call('GetUpstreamState', [], NULL, 5);
print pfb_dns_upstream_panel($pfb_reply['status'] === 200 ? $pfb_reply['body'] : NULL);
$pfb_dns_on = PfbConfig::read('dns/pfb_dns') === PfbToggle::On;
?>
<div class="panel panel-default" id="pfb-dns-servercheck">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Upstream Server Check')?></h2></div>
	<div class="panel-body">
<?php if (!$pfb_dns_on): ?>
		<p id="pfb-dns-servercheck-off"><?=sprintf(gettext('pfB-DNS is off, so no server is checked. Turn it on in %1$sDNS &gt; General%2$s.'),
		    '<a href="/pfblockerng/pfblockerng_dns_general.php">', '</a>')?></p>
<?php else: ?>
		<p class="pfb-dns-servercheck-toolbar">
			<button type="button" id="pfb-dns-servercheck-again" class="btn btn-primary btn-xs" disabled="disabled"><i class="fa-solid fa-rotate icon-embed-btn" aria-hidden="true"></i><?=gettext('Check again')?></button>
			<span id="pfb-dns-servercheck-at" class="text-muted"></span>
		</p>
		<p class="help-block"><?=gettext('Asks each server in use the root\'s name servers the way pfB-DNS asks it, its certificate verified: one row per address.')?></p>
		<div id="pfb-dns-servercheck-body" role="status" aria-live="polite" aria-busy="true">
			<div class="pfb-dns-servercheck-error"></div>
			<p class="pfb-dns-servercheck-busy"><i class="fa-solid fa-spinner fa-spin" aria-hidden="true"></i> <?=gettext('Checking…')?></p>
			<div class="pfb-dns-servercheck-result"></div>
		</div>
<?php endif; ?>
	</div>
</div>
<?php
include('foot.inc');
?>
<script>
events.push(function() {
	const root = document.getElementById('pfb-dns-status');
	if (!root) {
		return;
	}
	let session = 0;
	let timer = null;
	let controller = null;

	function setNote(visible) {
		const note = root.querySelector('#pfb-dns-ddr-refresh-status');
		if (note) {
			note.textContent = 'Status could not be refreshed. Previous results are retained.';
			note.hidden = !visible;
		}
	}

	async function refresh(current) {
		const own = new AbortController();
		const timeout = setTimeout(function() { own.abort(); }, 15000);
		controller = own;
		root.setAttribute('aria-busy', 'true');
		try {
			const response = await fetch('pfblockerng_dns_status.php?ajax=ddr', {
				cache: 'no-store', credentials: 'same-origin', signal: own.signal
			});
			if (!response.ok || response.redirected ||
			    !(response.headers.get('Content-Type') || '').includes('application/json')) {
				throw new Error('Invalid status response');
			}
			const result = await response.json();
			if (!result || typeof result.html !== 'string') {
				throw new Error('Invalid status panel');
			}
			const parsed = new DOMParser().parseFromString(result.html, 'text/html');
			const panels = parsed.querySelectorAll('#pfb-dns-status');
			if (panels.length !== 1 || panels[0].querySelectorAll('#pfb-dns-status-overview').length !== 1 ||
			    panels[0].querySelectorAll('#pfb-dns-status-service').length !== 1 ||
			    panels[0].querySelectorAll('#pfb-dns-status-name').length !== 1) {
				throw new Error('Missing status overview');
			}
			if (current === session) {
				const collapsed = new Map(Array.from(root.querySelectorAll('.panel-body.collapse')).map(function(body) {
					return [body.id, !body.classList.contains('in')];
				}));
				const focused = root.contains(document.activeElement) ? document.activeElement.getAttribute('href') : null;
				root.replaceChildren(...panels[0].childNodes);
				root.querySelectorAll('.panel-body.collapse').forEach(function(body) {
					if (collapsed.has(body.id)) {
						body.classList.toggle('in', !collapsed.get(body.id));
						const link = root.querySelector('a[href="#' + body.id + '"]');
						if (link) {
							link.classList.toggle('collapsed', collapsed.get(body.id));
							link.setAttribute('aria-expanded', String(!collapsed.get(body.id)));
						}
					}
				});
				if (focused) {
					const link = Array.from(root.querySelectorAll('a[href]')).find(function(item) { return item.getAttribute('href') === focused; });
					if (link) {
						link.focus();
					}
				}
				setNote(false);
			}
		} catch (error) {
			if (current === session) {
				setNote(true);
			}
		} finally {
			clearTimeout(timeout);
			if (controller === own) {
				controller = null;
			}
			if (current === session) {
				root.removeAttribute('aria-busy');
			}
		}
	}

	function cycle(current) {
		timer = setTimeout(function() {
			refresh(current).then(function() {
				if (current === session) {
					cycle(current);
				}
			});
		}, 30000);
	}

	function start() {
		session += 1;
		cycle(session);
	}

	start();
	window.addEventListener('pagehide', function() {
		session += 1;
		clearTimeout(timer);
		timer = null;
		if (controller) {
			controller.abort();
		}
		root.removeAttribute('aria-busy');
	});
	window.addEventListener('pageshow', function(event) {
		if (event.persisted) {
			start();
		}
	});
});
</script>
<?php if ($pfb_dns_on): ?>
<script>
// issue #4410: the server check, asked once the page is shown and by Check again; the previous answer stays, dimmed, until the next
events.push(function() {
	const body = $('#pfb-dns-servercheck-body');
	const again = $('#pfb-dns-servercheck-again');
	const result = body.children('.pfb-dns-servercheck-result');

	function failed() {
		body.children('.pfb-dns-servercheck-error').html($('<div class="alert alert-warning"></div>')
		    .text('The servers could not be checked: pfBlockerNG Core or the page did not answer. The previous result is kept.'));
	}

	function check() {
		again.prop('disabled', true);
		body.attr('aria-busy', 'true').children('.pfb-dns-servercheck-busy').show();
		result.css('opacity', 0.55);
		// a form body, so PHP parses the CSRF token csrf-magic prepends to it
		$.ajax({type: 'post', url: 'pfblockerng_dns_status.php?ajax=check', dataType: 'json', data: {check: 1}, timeout: 20000}).done(function(reply) {
			if (!reply || typeof reply.html !== 'string') {
				failed();
				return;
			}
			result.html(reply.html);
			body.children('.pfb-dns-servercheck-error').empty();
			$('#pfb-dns-servercheck-at').text('Checked at ' + new Date().toTimeString().slice(0, 8));
		}).fail(failed).always(function() {
			again.prop('disabled', false);
			body.attr('aria-busy', 'false').children('.pfb-dns-servercheck-busy').hide();
			result.css('opacity', '');
		});
	}

	again.on('click', check);
	check();
});
</script>
<?php endif; ?>
