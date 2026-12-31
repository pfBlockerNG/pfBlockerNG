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

// issue #4410: DNS > Status, read-only beside DNS General's configuration: pfB-DNS's status and Clear Cache, each upstream server's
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
	echo json_encode(['html' => pfb_dns_status_panel(pfb_dns_status()), 'upstreams' => pfb_dns_upstream_state_panel()]);
	exit;
}

// issue #4410: the check of every server in use, bounded by Core: asked on load and by Check Again, never during the page's render;
// nothing is checked while pfB-DNS is off, even when a page opened before asks
if (($_GET['ajax'] ?? '') === 'check') {
	header('Cache-Control: no-store');
	if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
		header('Allow: POST');
		http_response_code(405);
		exit;
	}
	session_write_close();
	header('Content-Type: application/json');
	echo json_encode(pfb_dns_server_check_answer(PfbConfig::read('dns/pfb_dns') === PfbToggle::On));
	exit;
}

$input_errors = [];
$pfb_cache_cleared = NULL;
// issue #4298: Clear Cache empties pfB-DNS's reply cache at once, through Core's API
if ($_POST && isset($_POST['pfb_dns_clear_cache'])) {
	$pfb_reply = pfb_core_call('ClearDNSCache', ['requestId' => bin2hex(random_bytes(16))], NULL, 5);
	$pfb_cache_cleared = ($pfb_reply['status'] === 200) ? (($pfb_reply['body']['cleared'] ?? FALSE) === TRUE) : NULL;
	if ($pfb_reply['status'] !== 200) {
		$input_errors[] = pfb_text('dns.cache.clear.failed');
	}
}

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.dns'), pfb_text('tab.status'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_dns_general.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');
pfb_display_dns_tabs('status');
if ($input_errors) {
	print_input_errors($input_errors);
}
if ($pfb_cache_cleared !== NULL) {
	print_info_box($pfb_cache_cleared ? pfb_text_html('dns.cache.clear.done') : pfb_text_html('dns.cache.clear.none'),
	    $pfb_cache_cleared ? 'success' : 'info', FALSE);
}
print pfb_dns_server_check_style();
// issue #4410: Clear Cache sits in the Cache row of pfB-DNS Status; the 30 s refresh moves it into the refreshed row
print pfb_dns_status_panel(pfb_dns_status(), '<form method="post" id="pfb-dns-clear-cache" class="form-inline"><button type="submit" name="pfb_dns_clear_cache"'
    . ' value="1" class="btn btn-warning btn-xs" title="' . pfb_text_html('dns.cache.clear.title')
    . '"><i class="fa-solid fa-trash-can icon-embed-btn" aria-hidden="true"></i>' . pfb_text_html('dns.cache.clear.button') . '</button></form>');
print pfb_dns_upstream_state_panel();
$pfb_dns_on = PfbConfig::read('dns/pfb_dns') === PfbToggle::On;
?>
<div class="panel panel-default" id="pfb-dns-servercheck">
	<div class="panel-heading"><h2 class="panel-title"><?=pfb_text_html('dns.check.title')?></h2></div>
	<div class="panel-body">
<?php if (!$pfb_dns_on): ?>
		<?=pfb_dns_server_check_off()?>
<?php else: ?>
		<p class="pfb-dns-servercheck-toolbar">
			<button type="button" id="pfb-dns-servercheck-again" class="btn btn-primary btn-xs" disabled="disabled"><i class="fa-solid fa-rotate icon-embed-btn" aria-hidden="true"></i><?=pfb_text_html('dns.check.again')?></button>
			<span class="pfb-dns-servercheck-busy text-muted"><i class="fa-solid fa-spinner fa-spin" aria-hidden="true"></i> <?=pfb_text_html('dns.server.checking')?></span>
			<span id="pfb-dns-servercheck-at" class="text-muted"></span>
		</p>
		<p class="help-block"><?=pfb_text_html('dns.check.help')?></p>
		<div id="pfb-dns-servercheck-body" role="status" aria-live="polite" aria-busy="true">
			<div class="pfb-dns-servercheck-error"></div>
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
			note.textContent = <?=json_encode(pfb_text('dns.status.not_refreshed'), JSON_HEX_TAG | JSON_HEX_AMP)?>;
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
			const upstreams = typeof result.upstreams === 'string'
			    ? new DOMParser().parseFromString(result.upstreams, 'text/html').querySelectorAll('#pfb-dns-upstreams') : [];
			if (panels.length !== 1 || panels[0].querySelectorAll('#pfb-dns-status-overview').length !== 1 ||
			    panels[0].querySelectorAll('#pfb-dns-status-service').length !== 1 ||
			    panels[0].querySelectorAll('#pfb-dns-status-name').length !== 1 ||
			    panels[0].querySelectorAll('#pfb-dns-status-cache').length !== 1) {
				throw new Error('Missing status overview');
			}
			if (current === session) {
				const collapsed = new Map(Array.from(root.querySelectorAll('.panel-body.collapse')).map(function(body) {
					return [body.id, !body.classList.contains('in')];
				}));
				const focused = root.contains(document.activeElement) ? document.activeElement.getAttribute('href') : null;
				const clear = document.getElementById('pfb-dns-clear-cache');
				const refocus = clear && clear.contains(document.activeElement) ? document.activeElement : null;
				root.replaceChildren(...panels[0].childNodes);
				const cacheCell = root.querySelector('#pfb-dns-status-cache td');
				if (clear && cacheCell) {
					cacheCell.append(' ', clear);	// Clear Cache stays in the refreshed Cache row
					if (refocus) {
						refocus.focus();	// a keyboard user stays on Clear Cache
					}
				}
				const shown = document.getElementById('pfb-dns-upstreams');
				if (upstreams.length === 1 && shown) {
					shown.replaceWith(upstreams[0]);	// Down's seconds left move on with the refresh
				}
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
// issue #4410: the server check, asked once the page is shown and by Check Again; the previous answer stays, dimmed, until the next
events.push(function() {
	const texts = <?=json_encode(array(
		'noAnswer' => pfb_text('dns.check.no_answer'),
		'kept' => pfb_text('dns.check.kept'),
		'checkedAt' => pfb_text('dns.check.at', array('time' => '{time}'))
	), JSON_HEX_TAG | JSON_HEX_AMP)?>;
	const body = $('#pfb-dns-servercheck-body');
	const again = $('#pfb-dns-servercheck-again');
	const busy = $('.pfb-dns-servercheck-toolbar .pfb-dns-servercheck-busy');
	const result = body.children('.pfb-dns-servercheck-result');
	const error = body.children('.pfb-dns-servercheck-error');
	let request = null;

	function warn(html) {	// above the previous result, which stays
		error.html(html);
	}

	function failed(xhr, status) {
		if (status !== 'abort') {
			warn($('<div class="alert alert-warning"></div>').text(texts.noAnswer
			    + (result.children().length ? ' ' + texts.kept : '')));
		}
	}

	function check() {
		again.prop('disabled', true);
		body.attr('aria-busy', 'true');
		busy.show();
		result.css('opacity', 0.55);
		// a form body, so PHP parses the CSRF token csrf-magic prepends to it
		request = $.ajax({type: 'post', url: 'pfblockerng_dns_status.php?ajax=check', dataType: 'json', data: {check: 1}, timeout: 20000});
		request.done(function(reply) {
			if (!reply || typeof reply.html !== 'string') {
				failed(null, 'error');
			} else if (reply.ok === false) {	// Core did not answer, or answered with an error: nothing was checked
				warn(reply.html);
			} else {
				result.html(reply.html);
				error.empty();
				$('#pfb-dns-servercheck-at').text(reply.checkedAt ? texts.checkedAt.replaceAll('{time}', reply.checkedAt) : '');
			}
		}).fail(failed).always(function() {
			request = null;
			again.prop('disabled', false);
			body.attr('aria-busy', 'false');
			busy.hide();
			result.css('opacity', '');
		});
	}

	again.on('click', check);
	window.addEventListener('pagehide', function() {
		if (request) {
			request.abort();
		}
	});
	check();
});
</script>
<?php endif; ?>
