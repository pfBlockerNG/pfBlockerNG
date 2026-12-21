<?php
/*
 * pfblockerng_log.php
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2016-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2015-2024 BBcan177@gmail.com
 * All rights reserved.
 *
 * Portions of this code are based on original work done for the
 * Snort package for pfSense from the following contributors:
 *
 * Copyright (c) 2009 Robert Zelaya Sr. Developer
 * Copyright (c) 2005 Bill Marquette
 * Copyright (c) 2004 Manuel Kasper (BSD 2 clause)
 * All rights reserved.
 *
 * Adapted for Suricata by:
 * Copyright (c) 2016 Bill Meeks
 * All rights reserved.
 *
 * Javascript and Integration modifications by J. Nieuwenhuizen and J. Van Breedam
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

// Get log files from directory
function getlogs($logdir, $log_extentions = array('log'), $logtype = array()) {
	if (!is_array($log_extentions)) {
		$log_extentions = array($log_extentions);
	}

	// Get logfiles
	$log_filenames = array();
	foreach ($log_extentions as $extention) {
		if ($extention != '*') {
			$log_filenames = array_merge($log_filenames, glob($logdir . '*' . $extention));
		} else {
			$log_filenames = array_merge($log_filenames, glob($logdir . '*'));
		}
	}

	// Convert to filenames only, keeping the ones this user may open (pfb_validate_filepath() agrees)
	$log_filenames = array_map('basename', $log_filenames);
	$log_filenames = array_filter($log_filenames, fn($name) => pfb_log_name_visible((array)$logtype, $name));

	asort($log_filenames);
	return $log_filenames;
}

/*	Define logtypes:
		name	=>	Displayname of the type
		ext	=>	Log extentions (array for multiple extentions)
		logdir	=>	Log directory
		clear	=>	Add clear button (TRUE/FALSE)
		download=>	Add download button (TRUE/FALSE)
		own_prefix =>	Names the package owns in a shared folder (with others_page)
		others_page =>	pfSense page a user must be allowed to open to see any other name	*/

$pfb_logtypes = array(	'defaultlogs'	=> array('name'		=> 'Log Files',
						'logdir'	=> "{$pfb['logdir']}/",
						'logs'		=> array('pfblockerng.log', 'error.log', 'ip_block.log', 'ip_permit.log', 'ip_match.log',
									'dnsbl.log', 'unified.log', 'extras.log', 'dnsbl_parsed_error.log', 'ip_parsed_error.log', 'dns_reply.log',
									'py_error.log', 'maxmind_ver', 'wizard.log'),
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'masterfiles'	=> array('name'		=> 'Masterfiles',
						'logdir'	=> "{$pfb['dbdir']}/",
						'logs'		=> array('masterfile', 'mastercat'),
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'originallogs'	=> array('name'		=> 'Original IP Files',
						'ext'		=> array('orig', 'raw'),
						'logdir'	=> "{$pfb['origdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'origdnslogs'	=> array('name'		=> 'Original DNSBL Files',
						'ext'		=> array('orig', 'raw'),
						'logdir'	=> "{$pfb['dnsorigdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),	
			'denylogs'	=> array('name'		=> 'Deny Files',
						'ext'		=> 'txt',
						'txt'		=> 'deny',
						'logdir'	=> "{$pfb['denydir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'dnsbl'		=> array('name'		=> 'DNSBL Files',
						'ext'		=> array('txt', 'ip'),
						'txt'		=> 'dnsbl',
						'logdir'	=> "{$pfb['dnsdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'permitlogs'	=> array('name'		=> 'Permit Files',
						'ext'		=> 'txt',
						'txt'		=> 'permit',
						'logdir'	=> "{$pfb['permitdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'matchlogs'	=> array('name'		=> 'Match Files',
						'ext'		=> 'txt',
						'txt'		=> 'match',
						'logdir'	=> "{$pfb['matchdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			// issue #1250: machine-generated match artifacts, relocated off matchdir.
			'matchgenlogs'	=> array('name'		=> 'Match Generated Files',
						'ext'		=> 'txt',
						'logdir'	=> "{$pfb['matchgendir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'nativelogs'	=> array('name'		=> 'Native Files',
						'ext'		=> 'txt',
						'logdir'	=> "{$pfb['nativedir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'aliaslogs'	=> array('name'		=> 'Alias Files',
						'ext'		=> 'txt',
						'logdir'	=> "{$pfb['aliasdir']}/",
						'own_prefix'	=> PFB_MANAGED_FILTER_PFX,
						'others_page'	=> 'diag_tables.php',
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'etiprep'	=> array('name'		=> 'Proofpoint/ET IPRep Files',
						'ext'		=> '.*',
						'logdir'	=> "{$pfb['etdir']}/",
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'GeoIP'		=> array('name'		=> 'GeoIP Files',
						'ext'		=> 'txt',
						'logdir'	=> "{$pfb['ccdir']}/",
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'python'	=> array('name'		=> 'DNSBL mode',
						'ext'		=> array('pfb_py*.txt'),
						'logdir'	=> "{$pfb['dnsbldir']}/",
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'dnsbl_psl'	=> array('name'		=> 'DNSBL Public Suffix List',
						'ext'		=> array('dnsbl_psl'),
						'logdir'	=> '/usr/local/pkg/pfblockerng/',
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'dnsbl_safe'	=> array('name'		=> 'DNSBL SafeSearch',
						'ext'		=> array('pfb_dnsbl*.conf'),
						'logdir'	=> '/usr/local/pkg/pfblockerng/',
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'top1m'		=> array('name'		=> 'TOP1M Whitelist',
						'ext'		=> array('pfbalexawhitelist.txt'),
						'logdir'	=> "{$pfb['dbdir']}/",	
						'download'	=> TRUE,
						'clear'		=> TRUE
						)
		);

// Dynamically add any configured DNSBL Categeory Feeds
if ($pfb['blconfig'] &&
    !empty($pfb['blconfig']['blacklist_selected']) &&
    isset($pfb['blconfig']['item'])) {
	$pfb_logtypes = array_merge($pfb_logtypes, pfb_log_blacklist_logtypes($pfb['blconfig']['item'], $pfb['dbdir']));
}

/*	Function to validate file/path for a requested action ('load'/'download'/'clear').
	issue #1649: authorize against each logtype's OWN tuple -- its logdir, the capability
	flag for the requested action, and its filename whitelist -- never the union of every
	logtype's logdir. The whitelist is the logtype's enumerated 'logs' basenames (exact
	match, as the page's own dropdown offers) or its 'ext' patterns (glob "*<ext>",
	mirroring getlogs()). A logtype must carry one or the other; a bare logdir match never
	authorizes, so a sibling logtype sharing a directory (e.g. masterfiles + top1m both
	under /var/db/pfblockerng/) cannot lend blanket access to unlisted files there.	*/
function pfb_validate_filepath($validate, $pfb_logtypes, $action) {

	$path = pathinfo($validate, PATHINFO_DIRNAME) . '/';
	$file = basename($validate);

	// A name is exact: no glob metacharacter, which a later pass could expand.
	if (strpbrk($file, '*?[]{}\\') !== FALSE) {
		return FALSE;
	}

	if ($path == '/var/unbound/' && !str_starts_with($file, 'pfb_') && !file_exists("{$file}")) {
		return FALSE;
	}

	foreach ($pfb_logtypes as $type) {
		if ($type['logdir'] != $path) {
			continue;
		}

		if (!pfb_log_name_visible($type, $file)) {
			continue;
		}

		// The requested action must be enabled for this logtype ('load' has no flag).
		if (($action == 'clear' && empty($type['clear'])) ||
		    ($action == 'download' && empty($type['download']))) {
			continue;
		}

		// Enumerated logs list: authorize only its exact basenames.
		if (isset($type['logs'])) {
			if (in_array($file, (array)$type['logs'], TRUE)) {
				return TRUE;
			}
			continue;
		}
		// The dropdown lists a directory with glob(), which never offers a hidden name.
		if (isset($type['ext']) && !str_starts_with($file, '.')) {
			foreach ((array)$type['ext'] as $extention) {
				if ($extention == '*' || fnmatch("*{$extention}", $file)) {
					return TRUE;
				}
			}
		}
	}

	return FALSE;
}

/*	The Alias Files folder is pfSense's own and holds the table of every URL Table alias. A logtype
	with 'own_prefix' offers its own names to every user of this page, and any other name only to
	a user who may also open 'others_page', the pfSense page that shows those files (issue #5229).	*/
function pfb_log_name_visible(array $type, string $file): bool {
	if (!isset($type['own_prefix']) || str_starts_with($file, $type['own_prefix'])) {
		return TRUE;
	}
	return isset($type['others_page']) && function_exists('isAllowedPage') && isAllowedPage($type['others_page']);
}

enum PfbLogTarget {
	case Act;	// a listed file: an existing regular file
	case Absent;	// nothing at the name: a second Clear, a reload that sends the form again
	case Refuse;	// not authorized for the action, or a link, a directory or a special file
}

/*	What Clear or Download ($action) may do with the requested name: act only on a file the Log
	Browser lists (an existing regular file, the way getlogs() offers it), do nothing when the
	name is absent so the page just renders, and refuse anything else.	*/
function pfb_log_action_target($path, $pfb_logtypes, $action): PfbLogTarget {
	if (!pfb_validate_filepath($path, $pfb_logtypes, $action)) {
		return PfbLogTarget::Refuse;
	}
	if (!file_exists($path) && !is_link($path)) {
		return PfbLogTarget::Absent;
	}
	$st = @lstat((string)$path);
	return ($st !== FALSE && ($st['mode'] & 0170000) === 0100000) ? PfbLogTarget::Act : PfbLogTarget::Refuse;
}

/*	The Load answer for a validated name: the |code|info|base64| envelope the page's script reads.
	Only a regular file is opened, through the same handle that is then read.	*/
function pfb_log_load_envelope($path) {
	if (!file_exists($path)) {
		return "|1|" . gettext('Log file does not exist') . "|IA==|";
	}
	if (($fhandle = pfb_log_open_regular($path)) === FALSE) {
		return "|2|" . gettext('Failed to read log file') . "|IA==|";
	}

	$linecnt = pfb_count_lines($path, $fhandle);

	// issue #1156/#1261: pfb_count_lines() returns NULL on a read failure; silently skipping the
	// cap would stream the whole file unbounded, so answer with the handler's error convention.
	if ($linecnt === NULL) {
		@fclose($fhandle);
		return "|2|" . gettext('Failed to determine log line count') . "|IA==|";
	}
	$maxcnt = 10000; // Max line limit

	// Each line is kept to PFB_LOG_VIEW_LINE_MAX bytes and the window to
	// PFB_LOG_VIEW_MAX_BYTES, so one oversized feed file cannot exhaust memory.
	@rewind($fhandle);
	$window = pfb_log_read_window($fhandle, $maxcnt, PFB_LOG_VIEW_MAX_BYTES, PFB_LOG_VIEW_LINE_MAX, $linecnt);
	@fclose($fhandle);
	$line_limit = '';
	if ($window['lines_dropped']) {
		$line_limit = " [ Displaying last {$maxcnt} lines only ]";
	}
	if ($window['bytes_dropped']) {
		$line_limit .= ' [ Displaying the last ' . (PFB_LOG_VIEW_MAX_BYTES >> 20) . ' MiB only ]';
	}

	if ($window['lines'] > 0) {
		return "|0|File successfully loaded: Total Lines: {$window['lines']}{$line_limit}|" . base64_encode($window['data']) . "|";
	}
	return "|0|File successfully loaded: Total Lines: 0|IA==|";
}

/*	Clear one listed file by its exact name. The logs the DNSBL writer holds open are emptied in
	place, so the writer keeps appending to the same file; any other file is removed. A link,
	a directory or an absent name is left alone, and nothing is created or re-owned.	*/
function pfb_clear_logfile($path) {
	if (in_array(basename($path), array('dnsbl.log', 'unified.log', 'dns_reply.log', 'py_error.log'), TRUE)) {
		if (($fp = pfb_log_open_regular($path, 'r+n')) !== FALSE) {
			@ftruncate($fp, 0);
			@fclose($fp);
		}
		return;
	}

	$st = @lstat($path);
	if ($st !== FALSE && ($st['mode'] & 0170000) === 0100000) {
		@unlink($path);
	}
}

/*	One log type per DNSBL Category row. The folder follows the row's validated `xml`
	identity, never its display title: a title can carry a path. A row with no valid
	identity gets no log type.	*/
function pfb_log_blacklist_logtypes($items, $dbdir) {
	$logtypes = array();
	foreach ((array)$items as $item) {
		if (!is_array($item)) {
			continue;
		}
		$id = $item['xml'] ?? NULL;
		if (!pfb_blacklist_identity_valid($id) || str_contains($id, ',')) {
			continue;
		}
		// Keyed by the validated identity: a display title can never replace a built-in log type.
		$bl_title = htmlspecialchars((string)($item['title'] ?? $id));
		$logtypes['blacklist_' . $id] = array(	'name'		=> 'Original ' . $bl_title . ' Files',
							'ext'		=> '*',
							'logdir'	=> "{$dbdir}/" . strtolower($id) . '/',
							'download'	=> TRUE,
							'clear'		=> FALSE);
	}
	return $logtypes;
}

$pconfig = array();
if ($_POST) {
	$pconfig = $_POST;
}

if (!isset($pconfig['logtype'])) {
	$pconfig['logtype'] = '';
}
if (!isset($pconfig['logFile'])) {
	$pconfig['logFile'] = '';
}

// Send logfile to screen
if (isset($_REQUEST) && isset($_REQUEST['ajax'])) {

	clearstatcache();
	$pfb_logfilename = htmlspecialchars($_REQUEST['file']);
	if (!pfb_validate_filepath($pfb_logfilename, $pfb_logtypes, 'load')) {
		print ("|3|" . gettext('Invalid filename/path') . "|IA==|");
		exit;
	}

	// Load log
	if ($_REQUEST['action'] == 'load') {
		print (pfb_log_load_envelope($pfb_logfilename));
		exit;
	}
}

// Download/Clear logfile
if (isset($pconfig['logFile']) && !empty($pconfig['logFile']) && (isset($pconfig['download']) || isset($pconfig['clear']))) {
	
	$s_logfile = htmlspecialchars($pconfig['logFile']);
	// issue #1649: validate against the capability actually requested (clear wins,
	// mirroring the clear-then-download branch order below).
	$pfb_log_action = !empty($pconfig['clear']) ? 'clear' : 'download';
	$pfb_log_target = pfb_log_action_target($s_logfile, $pfb_logtypes, $pfb_log_action);
	if ($pfb_log_target === PfbLogTarget::Refuse) {
		print ("|3|" . gettext('Invalid filename/path') . "|IA==|");
		exit;
	}

	// An absent name has nothing to act on: the page renders.
	// Clear selected file
	if ($pfb_log_target === PfbLogTarget::Act && $pconfig['clear']) {
		pfb_clear_logfile($s_logfile);
	}

	// Download log
	elseif ($pfb_log_target === PfbLogTarget::Act && $pconfig['download']) {
		// issue #1097: a lost TOCTOU race must skip headers/exit, not throw on fpassthru(FALSE)
		if (($fd = pfb_log_open_regular($s_logfile)) !== FALSE) {
			session_cache_limiter('public');
			header("Content-Type: application/octet-stream");
			// issue #1097: size from the open handle -- the path can vanish after fopen()
			if (($fd_stat = fstat($fd)) !== FALSE) {
				header("Content-Length: " . $fd_stat['size']);
			}
			header("Content-Disposition: attachment; filename=\"" .
				trim(htmlentities(basename($s_logfile))) . "\"");
			if (isset($_SERVER['HTTPS'])) {
				header('Pragma: ');
				header('Cache-Control: ');
			} else {
				header("Pragma: private");
				header("Cache-Control: private, must-revalidate");
			}
			@fpassthru($fd);
			@fclose($fd);
			exit;
		}
	}
} else {
	$s_logfile = '';
}

$pgtitle = array(gettext('Firewall'), gettext('pfBlockerNG'), gettext('Log Browser'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

// Define default Alerts Tab href link (Top row)
$get_req = pfb_alerts_default_page();

$tab_array	= array();
$tab_array[]	= array(gettext('General'),	FALSE,	'/pfblockerng/pfblockerng_general.php');
$tab_array[]	= array(gettext('IP'),		FALSE,	'/pfblockerng/pfblockerng_ip.php');
$tab_array[]	= array(gettext('DNS'),		FALSE,	'/pfblockerng/pfblockerng_dns_general.php');
$tab_array[]	= array(gettext('Update'),	FALSE,	'/pfblockerng/pfblockerng_update.php');
$tab_array[]	= array(gettext('Reports'),	FALSE,	"/pfblockerng/pfblockerng_alerts.php{$get_req}");
$tab_array[]	= array(gettext('Feeds'),	FALSE,	'/pfblockerng/pfblockerng_feeds.php');
$tab_array[]	= array(gettext('Logs'),	TRUE,	'/pfblockerng/pfblockerng_log.php');
$tab_array[]	= array(gettext('Sync'),	FALSE,	'/pfblockerng/pfblockerng_sync.php');
pfb_software_add_tab($tab_array);
display_top_tabs($tab_array, TRUE);
pfb_print_pending_changes_box();

// Create Form
$form = new Form(FALSE);

// Build 'Shortcut Links' section
$section = new Form_Section('Log/File Browser selections');

// Collect main logtypes
$options = array();
foreach ($pfb_logtypes as $type => $log_type) {
	$options[$type] = $log_type['name'];
}

$section->addInput(new Form_Select(
	'logtype',
	'Log/File type:',
	$pconfig['logtype'],
	$options
))->setHelp('Choose which type of log/file you want to view.');

// Collect selected logs
$logs = array();
$clearable = $downloadable = FALSE;
// issue #1198: a scalar logtype that is not a key here warns at the offset below -- fall back.
$selected = array_key_exists($pconfig['logtype'], $pfb_logtypes) ? $pconfig['logtype'] : 'defaultlogs';
$pfb_sel = $pfb_logtypes[$selected];

if (isset($pfb_sel['logs'])) {
	$logs = $pfb_sel['logs'];
} else {
	$logs = getlogs($pfb_sel['logdir'], $pfb_sel['ext'], $pfb_sel);
}

$logdir		= $pfb_sel['logdir'] ?: '/var/db/pfblockerng';
$clearable	= $pfb_sel['clear'] ?: FALSE;
$downloadable	= $pfb_sel['download'] ?: FALSE;

// Add filepath to selected logs
$options = array();
$options[''] = 'Select Log/File to load';
foreach ($logs as $id => $log) {
	if ($id == 'logs' && is_array($log)) {
		foreach ($log as $opt) {
			$options["{$logdir}" . "{$opt}"] = $opt;
		}
	} else {
		$options["{$logdir}" . "{$log}"] = $log;
	}
}

$section->addInput(new Form_Select(
	'logFile',
	'Log/File selection:',
	$pconfig['logFile'],
	$options
))->setHelp('Choose which log/file you want to view.');
$form->add($section);

// Add appropriate buttons for logfile
$logbtns = '&emsp;&nbsp;<i class="fa-solid fa-arrows-rotate icon-pointer" onclick="loadFile()" title="Refresh current logfile."></i>';
if ($downloadable) {
	$logbtns .= '&emsp;<i class="fa-solid fa-download icon-pointer" name="download[]" id="downloadicon" title="Download current logfile."></i>';
}
if ($clearable) {
	$logbtns .= '&emsp;<i class="fa-solid fa-trash-can icon-pointer no-confirm" name="clear[]" id="clearicon" title="Clear selected logfile."></i>';
}

$section = new Form_Section('Log/File Details');
$section->addInput(new Form_StaticText(
	NULL,
	'<div id="fileStatusBox"><strong id="fileStatus">' . gettext('Select Log/File to load') . '</strong></div>'
	. '<div style="display:none;" id="filePathBox"><strong>Log/File Path:&emsp;</strong>'
	. '<div style="display:inline;" id="fbTarget"></div>'
	. '<div style="display:inline; margin-right:10px;" class="pull-right" id="fileRefreshBtn">'
	. $logbtns . '</div></div>'
));
$form->add($section);


$section = new Form_Section('Log');
$section->addInput(new Form_Textarea(
	'fileContent',
	NULL,
	''
))->removeClass('form-control')->addClass('row-fluid col-sm-12')->setAttribute('rows', '30')->setAttribute('wrap', 'off')
  ->setAttribute('readonly', 'readonly')->setAttribute('style', 'width: 100%');

$form->add($section);

$form->addGlobal(new Form_Input('download', 'download', 'hidden', ''));
$form->addGlobal(new Form_Input('clear', 'clear', 'hidden', ''));

$form->addGlobal(new Form_Input('action', 'action', 'hidden', ''));
$form->addGlobal(new Form_Input('load', 'load', 'hidden', ''));
$form->addGlobal(new Form_Input('file', 'file', 'hidden', ''));

print($form);
?>
<!-- issue #1881: the auto-scroll target lives OUTSIDE the form -- as a Form_StaticText
     row it was an empty .form-group whose theme border drew a stray separator. -->
<?=pfb_log_anchor_layout_render()['endofpage']?>

<script type="text/javascript">	
//<![CDATA[

function loadFile() {
	$("#fileStatus").html("<?=gettext("Loading file, please wait"); ?> ...");
	$("#fileStatusBox").show(250);
	$("#filePathBox").show(250);
	$("#fbTarget").text("");
	var ajaxRequest

	ajaxRequest = $.ajax({
			url: "/pfblockerng/pfblockerng_log.php",
			type: "post",
			data: { ajax: "ajax",
					action: "load",
					file: $("#logFile").val()
				},
			complete: loadComplete
	});
}

function loadComplete(req) {
	$("#fileContent").show(250);
	var values = req.responseText.split("|");
	values.shift(); values.pop();
	fileText = values[1];

	if (values.shift() == "0") {
		var fileinfo = values.shift();
		var fileContent = window.atob(values[0]);
		// Text, not markup: the path comes from the file list, which a feed provider can name.
		$("#fileStatus").text(fileinfo);
		$("#fbTarget").text($("#logFile").val());
		$("#fileRefreshBtn").show();
		$("#fileContent").prop("disabled", false);
		$("#fileContent").val(fileContent);
		$("#fileContent").css("overflow", "scroll");

		var endofpage = document.getElementById("endofpage")
		endofpage.scrollIntoView();
	} else {
		$("#fileStatus").text(fileText);
		$("#fbTarget").text("");
		$("#fileRefreshBtn").hide();
		$("#fileContent").val("");
		$("#fileContent").prop("disabled", true);
	}
	values = null;
}

events.push(function() {

	// Expand textarea to full width
	$('label[class="col-sm-2 control-label"]:eq(3)').remove();
	$('div[class="col-sm-10"]:eq(3)').removeClass('col-sm-10').addClass('col-sm-12');

	// Select log type and clear download variable
	$('#logtype').on('click', function() {
		$('#download').val('');
	});
	$('#logtype').on('change', function() {
		$('form').submit();
	});

	$('#logFile').on('change', function() {
		$("option[value='']").remove();
		loadFile();
	});

	// Download selected logfile 
	$('[id^=downloadicon]').click(function(event) {
		if (confirm(event.target.title)) {
			$('#download').val('download');
			$('#fileContent').val('');
			$('form').submit();
		}
	});

	// Clear selected logfile
	$('[id^=clearicon]').click(function(event) {
		if (confirm(event.target.title)) {
			$('#clear').val('clear');
			$('#fileContent').val('');
			$('form').submit();
		}
	});
});
//]]>
</script>
<?php include('foot.inc'); ?>
