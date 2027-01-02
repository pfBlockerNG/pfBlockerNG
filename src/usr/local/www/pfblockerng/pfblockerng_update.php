<?php
/*
 * pfblockerng_update.php
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2016-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2015-2024 BBcan177@gmail.com
 * All rights reserved.
 *
 * Portions of this code are based on original work done for
 * pfSense from the following contributors:
 *
 * pkg_mgr_install.php
 * Part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2005 Colin Smith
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

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('pfsense-utils.inc');
require_once('functions.inc');
require_once('util.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb;
pfb_global();

// AJAX view of the one Update: the poller fetches ?ajax=update[&after=<cursor>] and appends the returned log. The reply is
// Core's GetUpdate (issue #3941); `after` is the `next` of the previous reply, passed back as the string it is. Must run
// before any head/HTML output.
if (($_GET['ajax'] ?? '') === 'update') {
	// Release the PHP session write-lock immediately: this poll only READS from Core, it never writes the session.
	// guiconfig.inc holds an EXCLUSIVE per-session lock for the whole request, so without this every 1s poll serialises
	// behind any other same-session request (other tabs, nav background requests, the dispatching POST). During a long
	// no-output gap -- e.g. an HAProxy graceful-restart drain in an update hook -- one such blocked poll leaves the
	// client's in-flight guard stuck and freezes the live view until a manual reload.
	session_write_close();
	$pfb_view_response = pfb_update_view_response($_GET, 'pfb_core_call');
	foreach ($pfb_view_response['headers'] as $pfb_view_header) {
		header($pfb_view_header);
	}
	print($pfb_view_response['body']);
	exit;
}

// Post status message to terminal window.
function pfbupdate_status($status) {
	print("\n<script type=\"text/javascript\">");
	print("\n//<![CDATA[");
	print("\nthis.document.forms[0].pfb_status.value = " . pfb_js_string($status) . ";");
	print("\n//]]>");
	print("\n</script>");
	/* ensure that contents are written out */
	ob_flush();
}

$pconfig = array();
if ($_POST) {
	$pconfig = $_POST;
}

// Consume the wizard token before head.inc begins sending the page.
$pfb_wizard_reload = ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET' && ($_GET['wizard'] ?? '') === 'reload';
$pfb_wizard = $pfb_wizard_reload && pfb_wizard_reload_token_take($_GET['token'] ?? NULL);
if ($pfb_wizard) {
	$pconfig['run']            = '';
	$pconfig['pfb_scope']      = 'both';
	$pconfig['pfb_force_parse'] = 'on';	// reparse cached lists, no re-download
}

// Validate user-supplied scope and forced parts; default to 'both', no parse and 'none' for unexpected input.
$pfb_allowed_scopes = array('ip', 'dnsbl', 'both');
if (isset($pconfig['pfb_scope']) && !in_array($pconfig['pfb_scope'], $pfb_allowed_scopes, TRUE)) {
	$pconfig['pfb_scope'] = 'both';
}
$pfb_force_parse	= ($pconfig['pfb_force_parse'] ?? '') === 'on';
$pfb_force_download	= is_string($pconfig['pfb_force_download'] ?? NULL) ? $pconfig['pfb_force_download'] : '';
$pfb_force_download	= (PfbForceDownload::tryFrom($pfb_force_download) ?? PfbForceDownload::None)->value;

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.update'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

pfb_display_top_tabs('update');

// Update sub-tabs: Run (this page), Hooks (pre/post update scripts), and Edit Hooks
// (issue #1669 Part B: the gated hook-script authoring editor, directly after Hooks).
// Second display_top_tabs row, matching the Feeds page IPv4/IPv6/DNSBL sub-tab idiom.
$tab_array_sub = pfb_edit_hooks_tabs('run');
display_top_tabs($tab_array_sub, TRUE);
if ($pfb_wizard_reload && !$pfb_wizard) {
	print_info_box(pfb_text_html('update.wizard.reload_expired'), 'warning');
}
pfb_print_pending_changes_box(TRUE);

// ADR-43: the scheduler is a single fixed quarter-hour tick that Core runs while pfBlockerNG is enabled (the feed `interval`
// only gates the feed job *inside* the tick, not the tick itself). So the "Next Schedule Check" tracks the tick boundary; the
// per-feed cadence lives in the Schedule view below.
$pfb_tick_min = 15;

if ($pfb['enable'] === PfbToggle::On) {
	list($next_hour, $next_min, $sec_remain) =
	    pfb_next_tick_boundary($pfb_tick_min, (int) date('G'), (int) date('i'), (int) date('s'));

	$sec_final	= str_pad(($sec_remain % 60),          2, '0', STR_PAD_LEFT);
	$min_remain	= (int) floor($sec_remain / 60);
	$min_final	= str_pad(($min_remain % 60),          2, '0', STR_PAD_LEFT);
	$hour_final	= str_pad((int) floor($min_remain / 60), 2, '0', STR_PAD_LEFT);

	$cronreal	= str_pad($next_hour, 2, '0', STR_PAD_LEFT) . ':' . str_pad($next_min, 2, '0', STR_PAD_LEFT);
	$nextcron	= "{$hour_final}:{$min_final}:{$sec_final}";
}

// issue #1204: the suppression sentinel outranks the enabled check below, so a
// stray .pfb_cron_disable file is always visible even on an otherwise-healthy schedule.
if (pfb_cron_disabled()) {
	$cronreal = ' ' . pfb_text_html('update.next.disabled_by', array('file' => pfb_cron_disable_path()));
	$nextcron = '--';
} elseif ($pfb['enable'] !== PfbToggle::On) {
	$cronreal = ' ' . pfb_text_html('update.next.disabled');
	$nextcron = '--';
}

$status = pfb_text_html('update.next.label') . "&emsp;<strong>{$cronreal}</strong>&emsp;"
	. pfb_text_html('update.next.wait', array(), array('time' => "<strong><span style=\"color: red;\">{$nextcron}</span></strong>"))
	. ' ' . pfb_text_html('update.next.feeds');

// Ask Core whether an Update runs (captured once: reused by the status line AND the auto-tail decision below).
$pfb_task_running = pfb_update_running('pfb_core_call');
if ($pfb_task_running) {
	$status = '<span style="color: red;">&emsp;&emsp;'
		. pfb_text_html('update.status.running')
		. '</span>&emsp;<i class="fa-solid fa-spinner fa-pulse fa-lg"></i>';
}

// Auto-tail an IN-PROGRESS update on a plain page load (no Run Now / wizard dispatch, no View
// button click) — stream it live like the View button instead of showing a stale last-run tail.
$pfb_auto_tail = pfb_update_autotail($pfb_task_running, isset($pconfig['run']), isset($_POST['log_view']) || isset($_POST['log_view_end']));
$status .= '<br />&emsp;<small><span style="color: red;">' . pfb_text_html('update.status.refresh') . '</span></small>';

// Whether the client should poll the Update view (?ajax=update) once the page has rendered. TRUE
// when an update is already in progress (auto-tail); also set TRUE by the View button and the Run
// Now dispatch below. A plain visit with no active run leaves it FALSE (empty box, per #666).
$pfb_poll        = $pfb_auto_tail;
$pfb_poll_status = $pfb_auto_tail ? pfb_text('update.view.running') : '';

// The Schedule view is Core's (issue #3941): the scheduler and its state live there.
$pfb_schedule = pfb_update_schedule_view('pfb_core_call');

/**
 * Format a schedule entry as "Last: YYYY-MM-DD HH:MM:SS  Next: YYYY-MM-DD HH:MM:SS"; "—" stands for a time the entry lacks.
 *
 * @param array{last_run?: int, next_due?: int} $entry
 */
function pfb_ledger_entry_html(array $entry): string {
	$last = isset($entry['last_run']) ? date('Y-m-d H:i:s', (int)$entry['last_run']) : '—';
	$next = isset($entry['next_due']) ? date('Y-m-d H:i:s', (int)$entry['next_due']) : '—';
	return pfb_text_html('update.schedule.last', array('time' => $last)) . '&emsp;' . pfb_text_html('update.schedule.next', array('time' => $next));
}

/**
 * Format one Schedule row from Core's answer: its entry, or "Not scheduled" when Core has none. When Core gave no schedule the row
 * says why: "The pfBlockerNG service is not answering" (the transport's reason on hover) when no reply came at all, else Core's own message, as Core
 * is up and refused. Both are escaped.
 */
function pfb_schedule_entry_html(?string $error, ?array $entry, bool $unreachable = FALSE): string {
	if ($error !== NULL) {
		return $unreachable
			? '<em title="' . htmlspecialchars($error, ENT_QUOTES) . '">' . pfb_text_html('update.schedule.down') . '</em>'
			: '<em>' . pfb_text_html('update.schedule.error', array('reason' => $error)) . '</em>';
	}
	return $entry === NULL ? '<em>' . pfb_text_html('update.schedule.none') . '</em>' : pfb_ledger_entry_html($entry);
}

/**
 * Format the DNSBL Category ('bl') schedule row.
 *
 * Unlike the feed/extras jobs, the category job is only scheduled when the DNSBL Category feature is enabled and a group that is
 * on uses a category of a provider that is on. When the feature is off, "Not scheduled" reads as if a scheduled job is missing, so report WHY it is not
 * scheduled instead.
 */
function pfb_dnsbl_category_schedule_html(array $pfb, ?array $entry, ?string $error = NULL, bool $unreachable = FALSE): string {
	$bl = $pfb['blconfig'] ?? array();
	if (($pfb['enable'] ?? PfbToggle::Off) !== PfbToggle::On ||
	    empty($bl['blacklist_enable']) || $bl['blacklist_enable'] === 'Disable') {
		return '<em>' . pfb_text_html('common.disabled') . '</em>';
	}
	foreach (pfb_category_providers_on($bl) as $provider) {
		if (pfb_category_provider_uses($provider) !== []) {
			return pfb_schedule_entry_html($error, $entry, $unreachable);	// active — show Core's schedule
		}
	}
	return '<em>' . pfb_text_html('update.schedule.unselected') . '</em>';
}

// Create Form
$form = new Form(FALSE);

// ---- Update Settings section ----
$section = new Form_Section(pfb_text('update.section.settings'));
$section->addInput(new Form_StaticText(
	pfb_text('common.links'),
	'<small>'
	. '<a href="/firewall_aliases.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.aliases') . '</a>&emsp;'
	. '<a href="/firewall_rules.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.rules') . '</a>&emsp;'
	. '<a href="/status_logs_filter.php" target="_blank" rel="noopener noreferrer">' . pfb_text_html('common.links.logs') . '</a></small>'
));

// Run Scope selector (ip / dnsbl / both)
$pfb_scope_val = $pconfig['pfb_scope'] ?? 'both';
$group = new Form_Group(pfb_text('update.scope.label'));
$group->add(new Form_Checkbox(
	'pfb_scope',
	NULL,
	pfb_text('update.scope.both'),
	$pfb_scope_val === 'both',
	'both'
))->displayAsRadio('pfb_scope_both')->setAttribute('title', pfb_text('update.scope.both.title'))->setWidth(2);

$group->add(new Form_Checkbox(
	'pfb_scope',
	NULL,
	'IP',
	$pfb_scope_val === 'ip',
	'ip'
))->displayAsRadio('pfb_scope_ip')->setAttribute('title', pfb_text('update.scope.ip.title'))->setWidth(2);

$group->add(new Form_Checkbox(
	'pfb_scope',
	NULL,
	'DNSBL',
	$pfb_scope_val === 'dnsbl',
	'dnsbl'
))->displayAsRadio('pfb_scope_dnsbl')->setAttribute('title', pfb_text('update.scope.dnsbl.title'))->setWidth(2);

$group->setHelp(pfb_text_html('update.scope.help'));
$section->add($group);

$section->addInput(new Form_Checkbox(
	'pfb_force_parse',
	pfb_text('update.parse.label'),
	pfb_text('common.enable'),
	$pfb_force_parse,
	'on'
))->setHelp(pfb_text_html('update.parse.help'));

$group = new Form_Group(pfb_text('update.download.label'));
foreach (PfbForceDownload::cases() as $pfb_choice) {
	$group->add(new Form_Checkbox('pfb_force_download', NULL, $pfb_choice->label(), $pfb_force_download === $pfb_choice->value, $pfb_choice->value))
		->displayAsRadio("pfb_force_download_{$pfb_choice->value}")->setWidth(2);
}
$group->setHelp(pfb_text_html('update.download.help')
	. '<div class="infoblock"><dl>'
	. '<dt>' . pfb_text_html('update.download.none') . '</dt><dd>' . pfb_text_html('update.download.none.help') . '</dd>'
	. '<dt>' . pfb_text_html('update.download.scheduled') . '</dt><dd>' . pfb_text_html('update.download.scheduled.help') . '</dd>'
	. '<dt>' . pfb_text_html('update.download.feeds') . '</dt><dd>' . pfb_text_html('update.download.feeds.help') . '</dd>'
	. '<dt>' . pfb_text_html('update.download.all') . '</dt><dd>' . pfb_text_html('update.download.all.help')
	. '<ul><li>' . pfb_text_html('update.download.all.help.ip') . '</li>'
	. '<li>' . pfb_text_html('update.download.all.help.dnsbl') . '</li></ul>'
	. pfb_text_html('update.download.all.help.limits') . '</dd>'
	. '</dl><p>' . pfb_text_html('update.download.help.fails') . '</p></div>');
$section->add($group);

$group = new Form_Group(NULL);
$btn_run = new Form_Button(
	'run',
	pfb_text('update.run.label'),
	NULL,
	'fa-solid fa-play-circle'
);
// No setWidth(): a per-button column wrapper floats the two buttons flush together on
// desktop (the gap only showed on mobile, where the columns stack). Keep them inline and
// space them with a margin on Run instead.
$btn_run->removeClass('btn-primary')->addClass('btn-primary btn-xs')->setAttribute('style', 'margin-right: 0.5em;');

// The button toggles the log view. pfSense posts the translated label of a button and prints it as the text, so the name tells the two apart
$pfb_view_start = isset($pconfig['log_view']);

$btn_logview = new Form_Button(
	$pfb_view_start ? 'log_view_end' : 'log_view',
	$pfb_view_start ? pfb_text('update.view.end') : pfb_text('update.view.start'),
	NULL,
	'fa-regular fa-circle-play'
);
$btn_logview->removeClass('btn-primary')->addClass('btn-primary btn-xs')
	    ->setAttribute('title', $pfb_view_start ? pfb_text('update.view.end.title') : pfb_text('update.view.start.title'));
$group->add(new Form_StaticText(
		NULL,
		$btn_run . $btn_logview
));

$section->add($group);
$form->add($section);

// ---- Schedule section ----
$section = new Form_Section(pfb_text('update.section.schedule'));
$section->addInput(new Form_StaticText(
	pfb_text('common.status'),
	$status
));
$section->addInput(new Form_StaticText(
	pfb_text('update.schedule.feeds'),
	pfb_schedule_entry_html($pfb_schedule['error'], $pfb_schedule['feeds'], $pfb_schedule['unreachable'])
));
$section->addInput(new Form_StaticText(
	pfb_text('update.schedule.extras'),
	pfb_schedule_entry_html($pfb_schedule['error'], $pfb_schedule['dcc'], $pfb_schedule['unreachable'])
));
$section->addInput(new Form_StaticText(
	pfb_text('tab.dnsbl_category'),
	pfb_dnsbl_category_schedule_html($pfb, $pfb_schedule['bl'], $pfb_schedule['error'], $pfb_schedule['unreachable'])
));
$form->add($section);

// ---- Log section ----
// The output textarea always starts EMPTY on load — no prefill of the last log tail. The
// live paths fill it dynamically: Run Now / View / an in-progress update stream into it (and
// scroll as they write); use the View button to inspect the last log.
$section = new Form_Section(pfb_text('common.log'));
$section->addInput(new Form_Textarea(
	'pfb_status',
	NULL,
	pfb_text('update.view.standby')
))->removeClass('form-control')->addClass('row-fluid col-sm-12')->setAttribute('rows', '1')->setAttribute('wrap', 'off')
  ->setAttribute('readonly', 'readonly')->setAttribute('style', 'width: 100%; background-color: #fafafa; color: #212121;');

$section->addInput(new Form_Textarea(
	'pfb_output',
	NULL,
	NULL
))->removeClass('form-control')->addClass('row-fluid col-sm-12')->setAttribute('rows', '30')->setAttribute('wrap', 'off')
  ->setAttribute('readonly', 'readonly')->setAttribute('style', 'width: 100%; background-color: #fafafa; color: #212121;');

$form->add($section);
print($form);

// View / End-View button: start (or stop) the client-side live-log poll. After 'End View' the next
// visit of the page still auto-tails an in-progress update.
if ($pfb_view_start) {
	$pfb_poll        = TRUE;
	$pfb_poll_status = pfb_text('update.view.on') . '    ** ' . pfb_text('update.view.on.exit') . ' ** ';
}

// Run Now handler (and the Wizard reload): ask Core for a manual Update of the scope with the forced parts.
// An Update that already runs is reported, and the poller views it.
if ($pfb['enable'] === PfbToggle::On && isset($pconfig['run']) && isset($pconfig['pfb_scope'])) {
	$pfb_poll = TRUE;
	pfbupdate_status(pfb_update_start($pconfig['pfb_scope'], $pfb_force_parse, $pfb_force_download, 'pfb_core_call'));

	if ($pfb_wizard) {

		$pfb_wizard_feeds = array_column(array_merge(...array_map(static fn(string $gtype): array => pfb_shared_feeds_stored("feeds/{$gtype}", 0), array_keys(PFB_FEEDS_SECTIONS))), 'name');
		$pfb_wizard_box = static fn(): string =>
'<div class="pull-left alert alert-info clearfix" style="width: 100%;" role="alert">
	<p>' . ($pfb_wizard_feeds === [] ? pfb_text_html('update.wizard.saved.nothing') : pfb_text_html('update.wizard.saved')) . '</p>
	<ul>'
		. (PfbConfig::read('dnsbl/pfb_dnsbl') === PfbToggle::On ? '
		<li>' . pfb_text_html('update.wizard.clients') . '</li>' : '')
		. (in_array('AdGuard_DNS_Filter', $pfb_wizard_feeds, TRUE) && !in_array('HaGeZi_Referral_Allowlist', $pfb_wizard_feeds, TRUE) ? '
		<li>' . pfb_text_html('update.wizard.links') . '</li>' : '') . '
		<li>' . pfb_text_html('update.wizard.alerts') . '</li>
		<li>' . pfb_text_html('update.wizard.stats') . '</li>
	</ul>
	<p><small>' . pfb_text_html('update.wizard.copy') . '</small></p>
</div>';
		print($pfb_wizard_box());

		$wizard_log = pfb_text_english($pfb_wizard_box);	// a log stays in English
		$wizard_log = str_replace(array("\x09", '</p><br />'), array('', '<br />'), $wizard_log);
		$wizard_log = str_replace(array('</p>', '<br />'), "\n", $wizard_log);
		$wizard_log = str_replace('<li>', ' - ', $wizard_log);
		$wizard_log = html_entity_decode(strip_tags($wizard_log), ENT_QUOTES);
		@file_put_contents('/var/log/pfblockerng/wizard.log', "{$wizard_log}", LOCK_EX);
	}
}
?>

<script type="text/javascript">
//<![CDATA[

events.push(function(){

	// Expand log textareas to full width
	$('textarea[name="pfb_status"], textarea[name="pfb_output"]').each(function() {
		var $row = $(this).closest('.row.form-group, .form-group');
		$row.find('label.col-sm-2').remove();
		$row.find('div.col-sm-10').removeClass('col-sm-10').addClass('col-sm-12');
	});

	// Scroll to the bottom of the page after wizard
	var pfb_wizard = "<?=$pfb_wizard;?>";
	if (pfb_wizard) {
		$("html, body").animate({ scrollTop: $(document).height() }, 2000);
	}

	// Run Now no longer yanks the whole page to the bottom on click: it reloads into the
	// AJAX poll tail, which sticky-follows the live log WITHIN the output box on its own.
	// The old whole-page animate scrolled the pre-reload page (matching neither View nor the
	// post-reload state) and left the reloaded page scrolled down. Match View: no page scroll.

<?php if ($pfb_poll): ?>
	// Live view of the Update. The page has fully rendered (foot.inc ran, so the nav menu works); the log
	// streams in by polling ?ajax=update, which relays Core's GetUpdate, and appending the returned log.
	// Sticky auto-follow: re-pin to the bottom only when the user is already at the bottom, so scrolling
	// up to read is not yanked back.
	(function() {
		var out     = document.forms[0].pfb_output;
		var stat    = document.forms[0].pfb_status;
		var after     = null;   // Core's cursor: the `next` of the last reply, sent back as the string it is
		var startedAt = null;   // update.startedAt of the Update being followed
		var timer   = null;
		var pending = false;    // at most one poll in flight -- guards against overlapping requests
		var done    = false;    // (mobile resume / catch-up ticks) both reading the same cursor
		var initStatus = <?=pfb_js_string($pfb_poll_status);?>;
		var doneStatus = <?=pfb_js_string(pfb_text('update.view.idle'));?>;
		var errorStatus = <?=pfb_js_string(pfb_text('update.view.stopped', array('reason' => '{reason}')));?>;
		if (initStatus) { stat.value = initStatus; }
		function stop(text) {
			done = true;
			if (timer) { clearInterval(timer); timer = null; }
			stat.value = text;
		}
		function poll() {
			if (pending || done) { return; }   // skip the tick while a request is outstanding
			pending = true;
			var url = '/pfblockerng/pfblockerng_update.php?ajax=update' + (after !== null ? '&after=' + encodeURIComponent(after) : '');
			// timeout: a poll normally returns in ms; if one ever blocks, abort at 5s so .always()
			// clears the in-flight guard and the next tick retries (the cursor only advances on a
			// successful .done, so a retry re-reads the same range -- no data lost). Without it, a
			// single blocked poll would freeze the view until a manual reload.
			$.ajax({ url: url, type: 'GET', dataType: 'json', cache: false, timeout: 5000 }).done(function(r) {
				if (!r) { return; }
				if (r.error) { stop(errorStatus.replaceAll('{reason}', () => r.error)); return; }
				var at = r.update ? r.update.startedAt : null;
				if (at !== null && startedAt !== null && at !== startedAt) {
					// Another Update, or a restarted Core whose cursor may match this one's: start a clean log and
					// read the Update again from its start (a cursor is not valid across either).
					out.value = '';
					after = null;
					startedAt = at;
					setTimeout(poll, 0);
					return;
				}
				// A Core that restarted has no Update yet (update null): what is shown stays, and the Update followed
				// stays the one whose startedAt a later Update is compared with.
				if (at !== null) { startedAt = at; }
				if (r.log) {
					var atBottom = (out.scrollHeight - out.scrollTop - out.clientHeight) <= 16;
					out.value += r.log;
					if (atBottom) { out.scrollTop = out.scrollHeight; }
				}
				after = r.next;
				if (r.done && r.log === '') { stop(doneStatus); }
			}).always(function() { pending = false; });
		}
		poll();
		timer = setInterval(poll, 1000);
		// Mobile browsers suspend timers when the tab is backgrounded; re-poll once on return so
		// the view catches up from its stored cursor (the in-flight guard prevents a double read).
		document.addEventListener('visibilitychange', function() {
			if (!document.hidden && !done) { poll(); }
		});
	})();
<?php endif; ?>
});
//]]>
</script>
<?php include('foot.inc'); ?>
