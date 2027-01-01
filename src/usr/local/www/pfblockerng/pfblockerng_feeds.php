<?php
/*
 * pfblockerng_feeds.php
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

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb;
pfb_global();

// Active sub-tab type (?type=ipv4|ipv6|dnsbl). The other pages' plain "Feeds" links have none.
$gtype = 'ipv4';
if (is_string($_REQUEST['type'] ?? NULL) && isset(PFB_FEEDS_SECTIONS[$_REQUEST['type']])) {
	$gtype = $_REQUEST['type'];
}

$input_errors = array();

if ($_POST) {
	// Issue #5692: the feeds catalog's own two actions
	if (isset($_POST['accept_catalog']) || isset($_POST['save_catalog'])) {
		$catalog_error = isset($_POST['accept_catalog']) ? pfb_feeds_catalog_accept($_POST['accept_catalog'])
			: pfb_feeds_catalog_updates_save($_POST['pfb_feeds_catalog_updates'] ?? NULL);
		if ($catalog_error === NULL) {
			header("Location: /pfblockerng/pfblockerng_feeds.php?type={$gtype}");
			exit;
		}
		$input_errors[] = $catalog_error;
	}
	elseif (is_string($_POST['delete'] ?? NULL)) {
		$input_errors = pfb_feed_delete($gtype, $_POST['delete']);
		if (!$input_errors) {
			header("Location: /pfblockerng/pfblockerng_feeds.php?type={$gtype}&deleted=1");
			exit;
		}
	}
}

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.feeds'), pfb_list_type_name($gtype));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', "/pfblockerng/pfblockerng_feeds.php?type={$gtype}", '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}

pfb_feeds_display_tabs($gtype);
if (isset($_GET['saved'])) {
	print_info_box(pfb_text_html('feeds.saved'), 'success');
} elseif (isset($_GET['deleted'])) {
	print_info_box(pfb_text_html('feeds.deleted'), 'success');
} elseif (isset($_GET['gone'])) {
	print_info_box(pfb_text_html('feed.error.gone'), 'warning');
}
$over_http = pfb_feed_credentials_over_http(array_map(static fn(mixed $f): mixed => is_array($f) ? pfb_feed_now($f, pfb_catalog_feeds($gtype)) : $f, pfb_shared_feeds_stored("feeds/{$gtype}", 0)));
if ($over_http) {
	print_info_box(pfb_text_html('feeds.over_http', array('names' => implode(', ', $over_http))), 'warning', FALSE);
}
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=pfb_text_html('feeds.section.own')?></h2></div>
	<div class="panel-body table-responsive">
		<form action="/pfblockerng/pfblockerng_feeds.php" method="post">
		<input type="hidden" name="type" value="<?=$gtype?>" />
		<table id="pfb_feeds" class="table table-striped table-hover table-condensed">
			<thead>
				<tr>
					<th><?=pfb_text_html('feed.name.label')?></th>
					<th><?=pfb_text_html('feeds.kind.label')?></th>
					<th><?=pfb_text_html('feed.address.label')?></th>
					<th><?=pfb_text_html('feed.frequency.label')?></th>
					<th><?=pfb_text_html('feed.groups.label')?></th>
					<th><?=pfb_text_html('common.actions')?></th>
				</tr>
			</thead>
			<tbody>
<?=pfb_feeds_rows_html($gtype)?>
			</tbody>
		</table>
		</form>
	</div>
</div>
<div class="pfb-own-actions clearfix">
	<nav class="action-buttons pull-right">
		<a class="btn btn-success btn-sm" id="addfeed" href="<?=htmlspecialchars(pfb_feed_url($gtype, '', 'download'))?>"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=pfb_text_html('feeds.add')?></a>
		<a class="btn btn-success btn-sm" id="addsource" href="<?=htmlspecialchars(pfb_feed_url($gtype, '', PFB_FEED_TYPED))?>"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=pfb_text_html('feeds.add_source')?></a>
	</nav>
	<div class="infoblock">
<?php print_info_box('<p>' . pfb_text_html('feeds.help') . '</p><p>' . pfb_text_html('feeds.help.source') . '</p>', 'info', FALSE); ?>
	</div>
</div>
<div id="pfb_catalog" data-locale="<?=htmlspecialchars(strtr((string) config_get_path('system/language', '') ?: 'en', '_', '-'))?>">
<?=pfb_feeds_finder_html()?>
	<div class="panel panel-default">
		<div class="panel-heading"><h2 class="panel-title"><?=pfb_text_html('feeds.section.catalog')?></h2></div>
		<div class="panel-body">
			<p class="pfb-catalog-note"><?=pfb_text_html('feeds.catalog.note', [], array('package' => '<em>pfBlockerNG</em>'))?></p>
			<div role="status">
				<p class="pfb-status" data-similar hidden><?=pfb_text_html('feeds.find.similar')?></p>
				<p class="pfb-status" data-none hidden><?=pfb_text_html('feeds.find.none')?></p>
			</div>
		</div>
		<div class="list-group">
<?=pfb_feeds_by_category_html($gtype)?>
		</div>
	</div>
</div>
<style>
.pfb-own-actions { margin: 10px 0 15px; }
.pfb-own-actions .action-buttons { margin: 0 0 10px; }
.pfb-own-actions > [id^="showinfo"] { margin-top: 5px; }
.pfb-own-actions > [class^="infoblock"] { clear: both; }
#pfb_catalog { margin-bottom: 20px; }
#pfb_catalog [hidden] { display: none; }
#pfb_catalog .pfb-catalog-note { margin: 0; padding: 10px 15px; }
#pfb_catalog .pfb-status { margin: 0 15px 10px; }
#pfb_catalog details { padding: 0; }
#pfb_catalog summary { cursor: pointer; display: list-item; padding: 10px 15px; }
#pfb_catalog summary > [id^="showinfo"] { font-size: 16px !important; margin: 0 0 0 6px !important; vertical-align: -1px; }
#pfb_catalog .pfb-cat-info { cursor: default; display: block; }
#pfb_catalog .pfb-cat-info > .alert { display: block; margin: 8px 0 0; padding: 8px 12px; }
#pfb_catalog table { min-width: 938px; table-layout: fixed; }
#pfb_catalog th, #pfb_catalog td { white-space: normal; }
#pfb_catalog td { overflow-wrap: break-word; }
#pfb_catalog td.text-nowrap { white-space: nowrap; }
#pfb_catalog th { width: 9%; }
#pfb_catalog th:nth-child(1) { width: 26.5%; }
#pfb_catalog th:nth-child(2) { width: 10.5%; }
#pfb_catalog th:nth-child(3) { width: 10%; }
#pfb_catalog th:nth-child(5) { width: 11%; }
#pfb_catalog th:nth-child(7) { width: 10%; }
#pfb_catalog th:nth-child(8) { width: 8%; }
#pfb_catalog th:nth-child(9) { width: 6%; }
#pfb_catalog .pfb-first { white-space: nowrap; }
#pfb_catalog table i.fa-solid { font-size: 14px; }
#pfb_catalog .pfb-languages { display: inline-block; text-align: left; white-space: normal; }
.pfb-action { align-items: center; background: none; border: 0; display: inline-flex; font-size: 15px !important; height: 28px; justify-content: center; margin: -4px 0; padding: 0; position: relative; vertical-align: middle; width: 28px; }
.pfb-action:hover { text-decoration: none; }
button.pfb-action.fa-trash-can { color: #d9534f; }
i.pfb-action { opacity: .67; }
@media (max-width: 767px), (pointer: coarse) { .pfb-action { height: 40px; width: 40px; } }
#pfb_catalog .fa-question { opacity: .67; }
button.pfb-info-button { color: #337ab7; margin-left: -4px; }
.pfb-info { --pfb-edge: 30px; height: fit-content; margin: auto; max-height: calc(100dvh - 20px); max-width: min(60ch, 100vw - 2 * var(--pfb-edge)); overflow: auto; overflow-wrap: anywhere; padding: 10px 14px; text-align: left; white-space: pre-line; width: max-content; }
.pfb-info ul { margin: 0; padding-left: 1.2em; }
/* Below its button, from there to the right. Without room there: further to the left, else above the name, else as much as fits below, and it scrolls. A browser that cannot do this shows it in the middle. */
@supports (anchor-scope: all) {
	td:has(> .pfb-info) { anchor-name: --pfb-feed; anchor-scope: --pfb-feed; }
	.pfb-info { inset: auto; margin: 4px var(--pfb-edge) 4px 0; position-area: bottom span-right; position-try: --pfb-below, --pfb-above, --pfb-above-left, --pfb-scroll, --pfb-scroll-left; }
}
@position-try --pfb-below { margin: 4px var(--pfb-edge); position-area: bottom; }
@position-try --pfb-above { position-anchor: --pfb-feed; position-area: top span-right; }
@position-try --pfb-above-left { margin: 4px var(--pfb-edge); position-anchor: --pfb-feed; position-area: top; }
@position-try --pfb-scroll { align-self: stretch; height: auto; }
@position-try --pfb-scroll-left { align-self: stretch; height: auto; margin: 4px var(--pfb-edge); position-area: bottom; }
@media (max-width: 767px) { .pfb-info { --pfb-edge: 20px; } }
</style>
<form action="/pfblockerng/pfblockerng_feeds.php?type=<?=$gtype?>" method="post" name="iform" id="iform" class="form-horizontal">
<input type="hidden" name="type" id="type" value="<?=$gtype?>" />
<?php

pfb_feeds_catalog($catalog_state);
$section = new Form_Section(pfb_text('feeds.catalog.section'));
$section->addInput(new Form_StaticText(pfb_text('feeds.catalog.version.label'), pfb_feeds_catalog_status($catalog_state)));
$section->addInput(new Form_Select(
	'pfb_feeds_catalog_updates',
	pfb_text('feeds.catalog.updates.label'),
	PfbConfig::read('gen/pfb_feeds_catalog_updates'),
	pfb_feeds_catalog_update_options()
))->setHelp(pfb_text_html('feeds.catalog.updates.help')
	. '<div class="infoblock"><ul>'
	. '<li>' . pfb_text_html('feeds.catalog.updates.help.notify') . '</li>'
	. '<li>' . pfb_text_html('feeds.catalog.updates.help.auto') . '</li>'
	. '<li>' . pfb_text_html('feeds.catalog.updates.help.off') . '</li>'
	. '</ul><p>' . pfb_text_html('feeds.catalog.updates.help.groups') . '</p></div>')
->setWidth(5);

$btn_save = new Form_Button(
	'save_catalog',
	pfb_text('feeds.catalog.updates.save'),
	NULL,
	'fa-solid fa-save'
);
$btn_save->removeClass('btn-primary')->addClass('btn-primary btn-sm');
$section->addInput(new Form_StaticText(
	NULL,
	$btn_save
));
print ($section);

?>
</form>
<?=pfb_js_asset('pfblockerng_feeds_catalog.js', '/usr/local/www/pfblockerng/pfblockerng_feeds_catalog.js')?>

<script>pfbFeedCatalog(document.getElementById('pfb_catalog'));</script>
<?php include('foot.inc');?>
