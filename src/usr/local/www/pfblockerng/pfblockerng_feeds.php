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

$fconfig	= PfbConfig::readSection('installedpackages/pfblockerngglobal');

convert_feeds_json();	// for $pfb['feeds_list']

// Active sub-tab type (?type=ipv4|ipv6|dnsbl). The other pages' plain "Feeds" links have none.
$gtype = 'ipv4';
if (is_string($_REQUEST['type'] ?? NULL) && isset(PFB_FEEDS_SECTIONS[$_REQUEST['type']])) {
	$gtype = $_REQUEST['type'];
}

// $pfb['feeds_list'], from convert_feeds_json(): the catalog's groups of each type, by their own name, with the name they have here
$type_data = is_array($pfb['feeds_list'][$gtype] ?? NULL) ? $pfb['feeds_list'][$gtype] : array();
$pconfig = array();
foreach (array_keys($type_data) as $o_aliasname) {
	$l_aliasname = strtolower((string) $o_aliasname);
	$pconfig['feed_' . $l_aliasname] = $fconfig['feed_' . $l_aliasname] ?? '';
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
		$input_errors[] = htmlspecialchars($catalog_error);
	}
	elseif (is_string($_POST['delete'] ?? NULL)) {
		$input_errors = array_map('htmlspecialchars', pfb_feed_delete($gtype, $_POST['delete']));
		if (!$input_errors) {
			header("Location: /pfblockerng/pfblockerng_feeds.php?type={$gtype}&deleted=1");
			exit;
		}
	}
	elseif (isset($_POST['save'])) {
		$input_errors = array_map('htmlspecialchars', pfb_feeds_group_names_save($_POST, $gtype, $type_data));
		if (!$input_errors) {
			header("Location: /pfblockerng/pfblockerng_feeds.php?type={$gtype}");
			exit;
		}
		$pconfig = array_replace($pconfig, array_intersect_key(array_filter($_POST, 'is_string'), $pconfig));	// the form as it was posted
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
<nav class="action-buttons">
	<a class="btn btn-success btn-sm" id="addfeed" href="<?=htmlspecialchars(pfb_feed_url($gtype, '', 'download'))?>"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=pfb_text_html('feeds.add')?></a>
	<a class="btn btn-success btn-sm" id="addsource" href="<?=htmlspecialchars(pfb_feed_url($gtype, '', PFB_FEED_TYPED))?>"><i class="fa-solid fa-plus icon-embed-btn" aria-hidden="true"></i><?=pfb_text_html('feeds.add_source')?></a>
</nav>
<div class="infoblock">
<?php print_info_box('<p>' . pfb_text_html('feeds.help') . '</p><p>' . pfb_text_html('feeds.help.source') . '</p>', 'info', FALSE); ?>
</div>
<form action="/pfblockerng/pfblockerng_feeds.php?type=<?=$gtype?>" method="post" name="iform" id="iform" class="form-horizontal">
<input type="hidden" name="type" id="type" value="<?=$gtype?>" />
<?php

$section = new Form_Section(pfb_text('feeds.names.section'), 'feedsettings', COLLAPSIBLE|SEC_CLOSED);
$section->addInput(new Form_StaticText(NULL, pfb_text_html('feeds.names.help')));
foreach (array_keys($type_data) as $o_aliasname) {
	$l_aliasname = 'feed_' . strtolower((string) $o_aliasname);
	$section->addInput(new Form_Input($l_aliasname, (string) $o_aliasname, 'text', $pconfig[$l_aliasname]))->setWidth(3);
}

$btn_save = new Form_Button(
	'save',
	pfb_text('feeds.names.save'),
	NULL,
	'fa-solid fa-save'
);

$btn_save->removeClass('btn-primary')->addClass('btn-primary btn-sm');
$section->addInput(new Form_StaticText(
	NULL,
	$btn_save
));
print ($section);

// After the names of the predefined groups: Enter in a name field presses the form's first button, which must be its save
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
->setWidth(3);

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
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=pfb_text_html('feeds.section.catalog')?></h2></div>
	<div class="panel-body">
		<p><?=pfb_text_html('feeds.catalog.help', array('count' => (string) count(pfb_catalog_offers($gtype))))?></p>
		<p><?=pfb_text_html('common.warning')?> <?=pfb_text_html('feeds.catalog.warning')?></p>
		<div id="pfb_catalog" data-locale="<?=htmlspecialchars(strtr((string) config_get_path('system/language', '') ?: 'en', '_', '-'))?>">
<?=pfb_feeds_finder_html()?>
<?=pfb_feeds_by_category_html($gtype)?>
		</div>
	</div>
</div>
<style>
#pfb_feeds td.pfb-address { overflow-wrap: anywhere; }
#pfb_catalog summary { cursor: pointer; display: list-item; padding: 6px 0; }
#pfb_catalog .pfb-first { white-space: nowrap; }
#pfb_catalog .pfb-notes { white-space: pre-line; }
#pfb_catalog .pfb-finder label { margin: 0 12px 8px 0; font-weight: normal; }
</style>
<?=pfb_js_asset('pfblockerng_feeds_catalog.js', '/usr/local/www/pfblockerng/pfblockerng_feeds_catalog.js')?>

<script>pfbFeedCatalog(document.getElementById('pfb_catalog'));</script>
<?php include('foot.inc');?>
