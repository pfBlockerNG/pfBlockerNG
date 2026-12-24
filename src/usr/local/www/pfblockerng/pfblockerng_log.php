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
function getlogs($logdir, $log_extentions = array('log')) {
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

	// Convert to filenames only
	$log_filenames = array_map('basename', $log_filenames);

	asort($log_filenames);
	return $log_filenames;
}

/*	Define logtypes:
		name	=>	Displayname of the type
		ext	=>	Log extentions (array for multiple extentions)
		logdir	=>	Log directory
		clear	=>	Add clear button (TRUE/FALSE)
		download=>	Add download button (TRUE/FALSE)	*/

$pfb_logtypes = array(	'defaultlogs'	=> array('name'		=> 'Log Files',
						'logdir'	=> "{$pfb['logdir']}/",
						'logs'		=> array('pfblockerng.log', 'error.log', 'extras.log', 'wizard.log'),
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			// issue #4450: the logs Core writes, in its own folder (its 'corelogs' type, go/pfb_core/logs_api.go), read through Core
			'corelogs'	=> array('name'		=> 'Core Log Files',
						'core'		=> 'corelogs',
						'logdir'	=> "{$pfb['corelogdir']}/",
						'logs'		=> array('pfblockerng.log', 'error.log', 'extras.log', 'ip_block.log', 'ip_permit.log', 'ip_match.log',
									'unified.log', 'dnsbl.log', 'dns_reply.log', 'py_error.log',
									'dnsbl_parsed_error.log', 'ip_parsed_error.log', 'maxmind_ver'),
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'masterfiles'	=> array('name'		=> 'Masterfiles',
						'core'		=> 'masterfiles',
						'logdir'	=> "{$pfb['dbdir']}/",
						'logs'		=> array('masterfile', 'mastercat'),
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'originallogs'	=> array('name'		=> 'Original IP Files',
						'core'		=> 'originallogs',
						'ext'		=> array('orig', 'raw'),
						'logdir'	=> "{$pfb['origdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			// #3977: the Core Updater keeps each DNSBL feed's download beside its build, in the DNSBL feed folder
			'origdnslogs'	=> array('name'		=> 'Original DNSBL Files',
						'core'		=> 'origdnslogs',
						'ext'		=> array('orig', 'raw'),
						'logdir'	=> "{$pfb['dnsdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),	
			'denylogs'	=> array('name'		=> 'Deny Files',
						'core'		=> 'denylogs',
						'ext'		=> 'txt',
						'txt'		=> 'deny',
						'logdir'	=> "{$pfb['denydir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'dnsbl'		=> array('name'		=> 'DNSBL Files',
						'core'		=> 'dnsbl',
						'ext'		=> array('txt', 'ip'),
						'txt'		=> 'dnsbl',
						'logdir'	=> "{$pfb['dnsdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'permitlogs'	=> array('name'		=> 'Permit Files',
						'core'		=> 'permitlogs',
						'ext'		=> 'txt',
						'txt'		=> 'permit',
						'logdir'	=> "{$pfb['permitdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'matchlogs'	=> array('name'		=> 'Match Files',
						'core'		=> 'matchlogs',
						'ext'		=> 'txt',
						'txt'		=> 'match',
						'logdir'	=> "{$pfb['matchdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			// issue #1250: machine-generated match artifacts, relocated off matchdir.
			'matchgenlogs'	=> array('name'		=> 'Match Generated Files',
						'core'		=> 'matchgenlogs',
						'ext'		=> 'txt',
						'logdir'	=> "{$pfb['matchgendir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'nativelogs'	=> array('name'		=> 'Native Files',
						'core'		=> 'nativelogs',
						'ext'		=> 'txt',
						'logdir'	=> "{$pfb['nativedir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'aliaslogs'	=> array('name'		=> 'Alias Files',
						'ext'		=> 'txt',
						'logdir'	=> "{$pfb['aliasdir']}/",
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'etiprep'	=> array('name'		=> 'Proofpoint/ET IPRep Files',
						'core'		=> 'etiprep',
						'ext'		=> '*',
						'logdir'	=> "{$pfb['etdir']}/",
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'GeoIP'		=> array('name'		=> 'GeoIP Files',
						'core'		=> 'GeoIP',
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
						'core'		=> 'psl',
						'ext'		=> array('dnsbl_psl'),
						'logdir'	=> PFB_CORE_DIR . '/share/',	// issue #4454: Core's install holds the PSL and SafeSearch
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'dnsbl_safe'	=> array('name'		=> 'DNSBL SafeSearch',
						'core'		=> 'safesearch',
						'ext'		=> array('pfb_dnsbl*.conf'),
						'logdir'	=> PFB_CORE_DIR . '/share/',
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'top1m'		=> array('name'		=> 'TOP1M Whitelist',
						'core'		=> 'top1m',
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
	foreach ($pfb['blconfig']['item'] as $item) {
		$bl_title = htmlspecialchars($item['title']);
		$log = array( $bl_title . 'logs' => array(	'name'		=> 'Original ' . $bl_title . ' Files',
								'ext'		=> '*',
								'logdir'	=> "{$pfb['dbdir']}/" . strtolower($bl_title) . '/',
								'core'		=> 'category',
								'folder'	=> strtolower($bl_title),
								'download'	=> TRUE,
								'clear'		=> FALSE));
		$pfb_logtypes = array_merge($pfb_logtypes, $log);
	}
}

/*	Function to validate file/path for a requested action ('load'/'download'/'clear').
	issue #1649: authorize against each logtype's OWN tuple -- its logdir, the capability
	flag for the requested action, and its filename whitelist -- never the union of every
	logtype's logdir. The whitelist is the logtype's enumerated 'logs' basenames (exact
	match, as the page's own dropdown offers) or its 'ext' patterns (glob "*<ext>",
	mirroring getlogs()). A logtype must carry one or the other; a bare logdir match never
	authorizes, so a sibling logtype sharing a directory (e.g. masterfiles + top1m both
	under /var/db/pfblockerng/core/) cannot lend blanket access to unlisted files there.	*/
function pfb_validate_filepath($validate, $pfb_logtypes, $action) {

	$path = pathinfo($validate, PATHINFO_DIRNAME) . '/';
	$file = basename($validate);

	if ($path == '/var/unbound/' && !str_starts_with($file, 'pfb_') && !file_exists("{$file}")) {
		return FALSE;
	}

	foreach ($pfb_logtypes as $type) {
		if ($type['logdir'] != $path) {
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
		if (isset($type['ext'])) {
			foreach ((array)$type['ext'] as $extention) {
				if ($extention == '*' || fnmatch("*{$extention}", $file)) {
					return TRUE;
				}
			}
		}
	}

	return FALSE;
}

/*	#4453: the Core type, category folder and name of a file the page offers for $action in a folder Core writes; NULL when
	the file is the driver's own, read in place. Core opens its files itself: root never opens a path in Core's folders.	*/
function pfb_log_core_target($validate, $pfb_logtypes, $action) {
	$file = basename($validate);
	foreach ($pfb_logtypes as $type) {
		if (isset($type['core']) && pfb_validate_filepath($validate, array($type), $action)) {
			return array('type' => $type['core'], 'name' => $file) + (isset($type['folder']) ? array('folder' => $type['folder']) : array());
		}
	}
	return NULL;
}

// The files Core offers for a type; NULL when Core did not list them (it did not answer, or refused the type).
function pfb_log_core_list($pfb_sel) {
	$params = array('type' => $pfb_sel['core']) + (isset($pfb_sel['folder']) ? array('folder' => $pfb_sel['folder']) : array());
	$reply = pfb_core_call('ListLogs', $params, NULL, PFB_CORE_PAGE_TIMEOUT);
	$files = $reply['status'] == 200 ? ($reply['body']['files'] ?? NULL) : NULL;
	return is_array($files) ? array_values(array_filter($files, 'is_string')) : NULL;
}

// The AJAX 'load' answer for a file Core serves: its last 10000 lines (at most 8 MiB) and its line count.
function pfb_log_core_load($target) {
	$maxcnt = 10000;
	$reply = pfb_core_call('ReadLog', $target + array('tail' => $maxcnt), NULL, 30);
	$lines = $reply['body']['lines'] ?? NULL;
	if ($reply['status'] == 200 && is_int($lines)) {
		if ($lines == 0) {
			return "|0|File successfully loaded: Total Lines: 0|IA==|";
		}
		// Core bounds a preview at 8 MiB too, so count what came back
		$data = (string) ($reply['body']['data'] ?? '');
		$text = (string) base64_decode($data);
		$shown = substr_count($text, "\n") + ($text !== '' && substr($text, -1) !== "\n" ? 1 : 0);
		$line_limit = $shown < $lines ? " [ Displaying last {$shown} lines only ]" : '';
		return "|0|File successfully loaded: Total Lines: {$lines}{$line_limit}|{$data}|";
	}
	switch (pfb_core_error_code($reply['body'])) {
		case 'not_found':
			return "|1|" . gettext('Log file does not exist') . "|IA==|";
		case 'invalid_argument':
			return "|3|" . gettext('Invalid filename/path') . "|IA==|";
	}
	return "|2|" . gettext('Failed to read log file') . "|IA==|";
}

function pfb_log_core_clear($target) {
	$reply = pfb_core_call('ClearLog', array('requestId' => bin2hex(random_bytes(16))) + $target, NULL, PFB_CORE_PAGE_TIMEOUT);
	return $reply['status'] == 200;
}

// Download a file Core serves: TRUE once the reply started, which nothing else may follow, though it was cut off part way.
function pfb_log_core_download($target, $path) {
	$started = FALSE;
	pfb_core_send_body('ReadLog', $target + array('tail' => 0), static function (?int $length) use ($path, &$started): void {
		$started = TRUE;
		pfb_log_download_headers($path, $length);
	});
	return $started;
}

function pfb_log_download_headers($path, $length) {
	header("Content-Type: application/octet-stream");
	if ($length !== NULL) {
		header("Content-Length: {$length}");
	}
	header("Content-Disposition: attachment; filename=\"" . trim(htmlentities(basename($path))) . "\"");
	if (isset($_SERVER['HTTPS'])) {
		header('Pragma: ');
		header('Cache-Control: ');
	} else {
		header("Pragma: private");
		header("Cache-Control: private, must-revalidate");
	}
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
		if (($pfb_core_target = pfb_log_core_target($pfb_logfilename, $pfb_logtypes, 'load')) !== NULL) {
			print (pfb_log_core_load($pfb_core_target));
		}
		elseif (!file_exists($pfb_logfilename)) {
			print ("|1|" . gettext('Log file does not exist') . "|IA==|");
		}
		elseif (($fhandle = @fopen("{$pfb_logfilename}", 'r')) !== FALSE) {

			$linecnt = pfb_count_lines($pfb_logfilename);

			// issue #1156/#1261: pfb_count_lines() returns NULL on a read failure (e.g.
			// a TOCTOU race after the fopen() above); silently skipping the cap would
			// stream the whole file unbounded, so answer with the handler's error convention.
			if ($linecnt === NULL) {
				print ("|2|" . gettext('Failed to determine log line count') . "|IA==|");
				exit;
			}
			$maxcnt = 10000; // Max line limit

			$validate = FALSE;
			$line_limit = '';
			if ($linecnt > $maxcnt) {
				$validate = TRUE;
				$skipcnt = ($linecnt - $maxcnt);
				$line_limit = " [ Displaying last {$maxcnt} lines only ]";
			}

			$data = '';
			$linecnt = 0;
			while (($line = @fgets($fhandle)) !== FALSE) {
				if ($validate && $skipcnt >= $linecnt) {
					$linecnt++;
					continue;
				}

				// Raw: this only ever feeds the #fileContent <textarea> via JS .val()
				// (never HTML-parsed). A future .html()/innerHTML consumer must escape
				// at that point instead.
				$data .= $line;
				$linecnt++;
			}

			if ($linecnt > 0) {
				$data = base64_encode($data);
				print ("|0|File successfully loaded: Total Lines: {$linecnt}{$line_limit}|{$data}|");
				if (isset($data)) {
					unset($data);
				}
			}
			else {
				print ("|0|File successfully loaded: Total Lines: 0|IA==|");
			}
		}
		else {
			print ("|2|" . gettext('Failed to read log file') . "|IA==|");
		}
		exit;
	}
}

// Download/Clear logfile
if (isset($pconfig['logFile']) && !empty($pconfig['logFile']) && (isset($pconfig['download']) || isset($pconfig['clear']))) {
	
	$s_logfile = htmlspecialchars($pconfig['logFile']);
	// issue #1649: validate against the capability actually requested (clear wins,
	// mirroring the clear-then-download branch order below).
	$pfb_log_action = !empty($pconfig['clear']) ? 'clear' : 'download';
	if (!pfb_validate_filepath($s_logfile, $pfb_logtypes, $pfb_log_action)) {
		print ("|3|" . gettext('Invalid filename/path') . "|IA==|");
		exit;
	}

	$pfb_core_target = pfb_log_core_target($s_logfile, $pfb_logtypes, $pfb_log_action);

	// Clear selected file
	if ($pconfig['clear']) {
		if ($pfb_core_target !== NULL) {
			if (!pfb_log_core_clear($pfb_core_target)) {
				$pfb_core_failed = sprintf(gettext('%s could not be cleared: the pfBlockerNG service did not confirm it.'), basename($s_logfile));
			}
		} else {
			unlink_if_exists($s_logfile);
		}
	}

	// Download a file Core serves: its headers go out only once Core answers with the body
	elseif ($pfb_core_target !== NULL) {
		session_cache_limiter('public');
		if (pfb_log_core_download($pfb_core_target, $s_logfile)) {
			exit;
		}
		$pfb_core_failed = sprintf(gettext('%s could not be downloaded: the pfBlockerNG service did not send it.'), basename($s_logfile));
	}

	// Download log
	elseif($pconfig['download']) {
		if (file_exists($s_logfile)) {
			session_cache_limiter('public');
			// issue #1097: a lost TOCTOU race must skip headers/exit, not throw on fpassthru(FALSE)
			if (($fd = @fopen($s_logfile, "rb")) !== FALSE) {
				// issue #1097: size from the open handle -- the path can vanish after fopen()
				$fd_stat = fstat($fd);
				pfb_log_download_headers($s_logfile, $fd_stat === FALSE ? NULL : $fd_stat['size']);
				@fpassthru($fd);
				@fclose($fd);
				exit;
			}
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
$tab_array[]	= array(gettext('Diagnostics'),	FALSE,	'/pfblockerng/pfblockerng_diagnostics.php');
$tab_array[]	= array(gettext('Sync'),	FALSE,	'/pfblockerng/pfblockerng_sync.php');
pfb_software_add_tab($tab_array);
display_top_tabs($tab_array, TRUE);
pfb_print_pending_changes_box();
if (!empty($pfb_core_failed)) {
	print_info_box($pfb_core_failed, 'danger');
}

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
} elseif (isset($pfb_sel['core'])) {
	$logs = pfb_log_core_list($pfb_sel);
	if ($logs === NULL) {
		$logs = array();
		print_info_box(gettext('The files of this type could not be listed: the pfBlockerNG service did not answer.'), 'danger');
	}
} else {
	$logs = getlogs($pfb_sel['logdir'], $pfb_sel['ext']);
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
	$("#fbTarget").html("");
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
		$("#fileStatus").html(fileinfo);
		$("#fbTarget").html($("#logFile").val());
		$("#fileRefreshBtn").show();
		$("#fileContent").prop("disabled", false);
		$("#fileContent").val(fileContent);
		$("#fileContent").css("overflow", "scroll");

		var endofpage = document.getElementById("endofpage")
		endofpage.scrollIntoView();
	} else {
		$("#fileStatus").html(fileText);
		$("#fbTarget").html("");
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
