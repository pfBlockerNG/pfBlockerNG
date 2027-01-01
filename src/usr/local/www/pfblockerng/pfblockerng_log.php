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
function getlogs($logdir, $log_extentions = array('log'), $prefix = '*') {
	if (!is_array($log_extentions)) {
		$log_extentions = array($log_extentions);
	}

	// Get logfiles
	$log_filenames = array();
	foreach ($log_extentions as $extention) {
		if ($extention != '*') {
			$log_filenames = array_merge($log_filenames, glob($logdir . $prefix . $extention));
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
		prefix	=>	Optional glob prefix for ext (defaults to '*')
		logdir	=>	Log directory
		clear	=>	Add clear button (TRUE/FALSE)
		download=>	Add download button (TRUE/FALSE)	*/

$pfb_logtypes = array(	'defaultlogs'	=> array('name'		=> pfb_text('logs.type.package'),
						'logdir'	=> "{$pfb['logdir']}/",
						'logs'		=> array('pfblockerng.log', 'error.log', 'extras.log', 'wizard.log'),
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			// issue #4450: the logs Core writes, in its own folder (its 'corelogs' type, go/pfb_core/logs_api.go), read through Core
			'corelogs'	=> array('name'		=> pfb_text('logs.type.core'),
						'core'		=> 'corelogs',
						'logdir'	=> "{$pfb['corelogdir']}/",
						'logs'		=> array('pfblockerng.log', 'error.log', 'extras.log', 'ip_block.log', 'ip_permit.log', 'ip_match.log',
									'unified.log', 'dnsbl.log', 'dns_reply.log', 'py_error.log',
									'dnsbl_parsed_error.log', 'ip_parsed_error.log', 'maxmind_ver'),
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'masterfiles'	=> array('name'		=> pfb_text('logs.type.masterfiles'),
						'core'		=> 'masterfiles',
						'logdir'	=> "{$pfb['dbdir']}/",
						'logs'		=> array('masterfile', 'mastercat'),
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'originallogs'	=> array('name'		=> pfb_text('logs.type.original_ip'),
						'core'		=> 'originallogs',
						'ext'		=> array('orig', 'raw'),
						'logdir'	=> "{$pfb['origdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			// #3977: the Core Updater keeps each DNSBL feed's download beside its build, in the DNSBL feed folder
			'origdnslogs'	=> array('name'		=> pfb_text('logs.type.original_dnsbl'),
						'core'		=> 'origdnslogs',
						'ext'		=> array('orig', 'raw'),
						'logdir'	=> "{$pfb['dnsdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),	
			'denylogs'	=> array('name'		=> pfb_text('logs.type.deny'),
						'core'		=> 'denylogs',
						'ext'		=> 'txt',
						'txt'		=> 'deny',
						'logdir'	=> "{$pfb['denydir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'dnsbl'		=> array('name'		=> pfb_text('logs.type.dnsbl'),
						'core'		=> 'dnsbl',
						'ext'		=> array('txt', 'ip'),
						'txt'		=> 'dnsbl',
						'logdir'	=> "{$pfb['dnsdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'permitlogs'	=> array('name'		=> pfb_text('logs.type.permit'),
						'core'		=> 'permitlogs',
						'ext'		=> 'txt',
						'txt'		=> 'permit',
						'logdir'	=> "{$pfb['permitdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'matchlogs'	=> array('name'		=> pfb_text('logs.type.match'),
						'core'		=> 'matchlogs',
						'ext'		=> 'txt',
						'txt'		=> 'match',
						'logdir'	=> "{$pfb['matchdir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			// issue #1250: machine-generated match artifacts, relocated off matchdir.
			'matchgenlogs'	=> array('name'		=> pfb_text('logs.type.match_generated'),
						'core'		=> 'matchgenlogs',
						'ext'		=> 'txt',
						'logdir'	=> "{$pfb['matchgendir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'nativelogs'	=> array('name'		=> pfb_text('logs.type.native'),
						'core'		=> 'nativelogs',
						'ext'		=> 'txt',
						'logdir'	=> "{$pfb['nativedir']}/",
						'download'	=> TRUE,
						'clear'		=> TRUE
						),
			'aliaslogs'	=> array('name'		=> pfb_text('logs.type.alias'),
						'ext'		=> '.txt',
						'prefix'	=> function_exists('isAllowedPage') && isAllowedPage('diag_tables.php') ? '*' : PFB_MANAGED_FILTER_PFX . '*',
						'logdir'	=> "{$pfb['aliasdir']}/",
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'etiprep'	=> array('name'		=> pfb_text('logs.type.et_iprep'),
						'core'		=> 'etiprep',
						'ext'		=> '*',
						'logdir'	=> "{$pfb['etdir']}/",
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'GeoIP'		=> array('name'		=> pfb_text('logs.type.geoip'),
						'core'		=> 'GeoIP',
						'ext'		=> 'txt',
						'logdir'	=> "{$pfb['ccdir']}/",
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'python'	=> array('name'		=> pfb_text('logs.type.dnsbl_mode'),
						'ext'		=> array('pfb_py*.txt'),
						'logdir'	=> "{$pfb['dnsbldir']}/",
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'dnsbl_psl'	=> array('name'		=> pfb_text('logs.type.psl'),
						'core'		=> 'psl',
						'ext'		=> array('dnsbl_psl'),
						'logdir'	=> PFB_CORE_DIR . '/share/',	// issue #4454: Core's install holds the PSL and SafeSearch
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'dnsbl_safe'	=> array('name'		=> pfb_text('logs.type.safesearch'),
						'core'		=> 'safesearch',
						'ext'		=> array('pfb_dnsbl*.conf'),
						'logdir'	=> PFB_CORE_DIR . '/share/',
						'download'	=> TRUE,
						'clear'		=> FALSE
						),
			'top1m'		=> array('name'		=> pfb_text('logs.type.top1m'),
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
		$log = array( $bl_title . 'logs' => array(	'name'		=> pfb_text('logs.type.category', array('title' => $bl_title)),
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
	match, as the page's own dropdown offers) or its 'ext' patterns (using the optional glob prefix, as getlogs() does). A logtype must carry one or the other; a bare logdir match never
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
				if ($extention == '*' || fnmatch(($type['prefix'] ?? '*') . $extention, $file)) {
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
			return '|0|' . pfb_text_html('logs.status.loaded', array('lines' => '0')) . '|IA==|';
		}
		// Core bounds a preview at 8 MiB too, so count what came back
		$data = (string) ($reply['body']['data'] ?? '');
		$text = (string) base64_decode($data);
		$shown = substr_count($text, "\n") + ($text !== '' && substr($text, -1) !== "\n" ? 1 : 0);
		$line_limit = $shown < $lines ? ' ' . pfb_text_html('logs.status.limit', array('lines' => (string) $shown)) : '';
		return '|0|' . pfb_text_html('logs.status.loaded', array('lines' => (string) $lines)) . "{$line_limit}|{$data}|";
	}
	switch (pfb_core_error_code($reply['body'])) {
		case 'not_found':
			return "|1|" . pfb_text_html('logs.error.missing') . "|IA==|";
		case 'invalid_argument':
			return "|3|" . pfb_text_html('logs.error.path') . "|IA==|";
	}
	return "|2|" . pfb_text_html('logs.error.read') . "|IA==|";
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

/**
 * What Logs shows for each of $files (key => file name), issue #6518. The files of a feed are named after its ID, with `-v6` after it for an
 * IPv6 feed, so such a file is shown under the name of its feed, and two entries that would look alike also show their file names. Any other
 * file keeps its name. Each type has its own IDs: the DNSBL feeds name the files of the DNSBL folder ($dnsbl), the IP feeds those of the others.
 */
function pfb_log_file_labels($files, $dnsbl) {
	$names = array();
	foreach ($dnsbl ? array('dnsbl' => '') : array('ipv4' => '', 'ipv6' => '-v6') as $type => $suffix) {
		foreach (pfb_shared_feeds_stored("feeds/{$type}", 0) as $feed) {
			if (is_array($feed) && is_string($feed['id'] ?? NULL) && preg_match(PFB_FEED_ID, $feed['id']) && is_string($feed['name'] ?? NULL) && $feed['name'] !== '') {
				$names[$feed['id'] . $suffix] = $feed['name'];
			}
		}
	}

	$labels = array();
	foreach ($files as $key => $file) {
		list($stem, $kind) = explode('.', $file, 2) + array(1 => '');
		$labels[$key] = isset($names[$stem]) && $kind !== '' ? pfb_text('logs.file.feed', array('name' => $names[$stem], 'kind' => $kind)) : $file;
	}
	$shown = array_count_values($labels);
	foreach ($labels as $key => $label) {
		if ($shown[$label] > 1) {
			$labels[$key] = pfb_text('logs.file.feed_file', array('label' => $label, 'file' => $files[$key]));
		}
	}
	return $labels;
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
		print ("|3|" . pfb_text_html('logs.error.path') . "|IA==|");
		exit;
	}

	// Load log
	if ($_REQUEST['action'] == 'load') {
		if (($pfb_core_target = pfb_log_core_target($pfb_logfilename, $pfb_logtypes, 'load')) !== NULL) {
			print (pfb_log_core_load($pfb_core_target));
		}
		elseif (!file_exists($pfb_logfilename)) {
			print ("|1|" . pfb_text_html('logs.error.missing') . "|IA==|");
		}
		elseif (($fhandle = @fopen("{$pfb_logfilename}", 'r')) !== FALSE) {

			$linecnt = pfb_count_lines($pfb_logfilename);

			// issue #1156/#1261: pfb_count_lines() returns NULL on a read failure (e.g.
			// a TOCTOU race after the fopen() above); silently skipping the cap would
			// stream the whole file unbounded, so answer with the handler's error convention.
			if ($linecnt === NULL) {
				print ("|2|" . pfb_text_html('logs.error.count') . "|IA==|");
				exit;
			}
			$maxcnt = 10000; // Max line limit

			$validate = FALSE;
			$line_limit = '';
			if ($linecnt > $maxcnt) {
				$validate = TRUE;
				$skipcnt = ($linecnt - $maxcnt);
				$line_limit = ' ' . pfb_text_html('logs.status.limit', array('lines' => (string) $maxcnt));
			}

			$data = '';
			$linecnt = 0;
			while (($line = @fgets($fhandle)) !== FALSE) {
				if ($validate && $skipcnt > $linecnt) {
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
				print ('|0|' . pfb_text_html('logs.status.loaded', array('lines' => (string) $linecnt)) . "{$line_limit}|{$data}|");
				if (isset($data)) {
					unset($data);
				}
			}
			else {
				print ('|0|' . pfb_text_html('logs.status.loaded', array('lines' => '0')) . '|IA==|');
			}
		}
		else {
			print ("|2|" . pfb_text_html('logs.error.read') . "|IA==|");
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
		print ("|3|" . pfb_text_html('logs.error.path') . "|IA==|");
		exit;
	}

	$pfb_core_target = pfb_log_core_target($s_logfile, $pfb_logtypes, $pfb_log_action);

	// Clear selected file
	if ($pconfig['clear']) {
		if ($pfb_core_target !== NULL) {
			if (!pfb_log_core_clear($pfb_core_target)) {
				$pfb_core_failed = pfb_text_html('logs.error.clear', array(), array('file' => basename($s_logfile)));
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
		$pfb_core_failed = pfb_text_html('logs.error.download', array(), array('file' => basename($s_logfile)));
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

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('logs.title'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

pfb_display_top_tabs('logs');
pfb_print_pending_changes_box();
if (!empty($pfb_core_failed)) {
	print_info_box($pfb_core_failed, 'danger');
}

// Create Form
$form = new Form(FALSE);

// Build 'Shortcut Links' section
$section = new Form_Section(pfb_text('logs.section.select'));

// Collect main logtypes
$options = array();
foreach ($pfb_logtypes as $type => $log_type) {
	$options[$type] = $log_type['name'];
}

$section->addInput(new Form_Select(
	'logtype',
	pfb_text('logs.type.label'),
	$pconfig['logtype'],
	$options
))->setHelp(pfb_text_html('logs.type.help'));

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
		print_info_box(pfb_text_html('logs.error.list'), 'danger');
	}
} else {
	$logs = getlogs($pfb_sel['logdir'], $pfb_sel['ext'], $pfb_sel['prefix'] ?? '*');
}

$logdir		= $pfb_sel['logdir'] ?: '/var/db/pfblockerng';
$clearable	= $pfb_sel['clear'] ?: FALSE;
$downloadable	= $pfb_sel['download'] ?: FALSE;

// Add filepath to selected logs
$options = array();
$options[''] = pfb_text('logs.file.select');
foreach ($logs as $id => $log) {
	if ($id == 'logs' && is_array($log)) {
		foreach ($log as $opt) {
			$options["{$logdir}" . "{$opt}"] = $opt;
		}
	} else {
		$options["{$logdir}" . "{$log}"] = $log;
	}
}

// issue #6518: a feed's file is listed under the name of the feed. A list read from a folder is sorted by what it shows, and a fixed list
// keeps its order.
$files = array_slice($options, 1, NULL, TRUE);
if (!isset($pfb_sel['logs'])) {
	$files = pfb_log_file_labels($files, $logdir === "{$pfb['dnsdir']}/");
	natcasesort($files);
}
$options = array('' => $options['']) + $files;

$section->addInput(new Form_Select(
	'logFile',
	pfb_text('logs.file.label'),
	$pconfig['logFile'],
	$options
))->setHelp(pfb_text_html('logs.file.help'));
$form->add($section);

// Add appropriate buttons for logfile
$logbtns = '&emsp;&nbsp;<i class="fa-solid fa-arrows-rotate icon-pointer" onclick="loadFile()" title="' . pfb_text_html('logs.refresh') . '"></i>';
if ($downloadable) {
	$logbtns .= '&emsp;<i class="fa-solid fa-download icon-pointer" name="download[]" id="downloadicon" title="' . pfb_text_html('logs.download') . '"></i>';
}
if ($clearable) {
	$logbtns .= '&emsp;<i class="fa-solid fa-trash-can icon-pointer no-confirm" name="clear[]" id="clearicon" title="' . pfb_text_html('logs.clear') . '"></i>';
}

$section = new Form_Section(pfb_text('logs.section.details'));
$section->addInput(new Form_StaticText(
	NULL,
	'<div id="fileStatusBox"><strong id="fileStatus">' . pfb_text_html('logs.file.select') . '</strong></div>'
	. '<div style="display:none;" id="filePathBox"><strong>' . pfb_text_html('logs.path') . '&emsp;</strong>'
	. '<div style="display:inline;" id="fbTarget"></div>'
	. '<div style="display:inline; margin-right:10px;" class="pull-right" id="fileRefreshBtn">'
	. $logbtns . '</div></div>'
));
$form->add($section);


$section = new Form_Section(pfb_text('common.log'));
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

var lastLoad;

function loadFile() {
	$("#fileStatus").html(<?=pfb_js_string(pfb_text_html('logs.status.loading'))?>);
	$("#fileStatusBox").show(250);
	$("#filePathBox").show(250);
	$("#fbTarget").html("");
	// Download and Clear act on the file of the list, so the text of the file before it is not left on the page
	$("#fileContent").val("");

	// An answer is shown only while its request is the last one: the list still names its file then
	var request = lastLoad = $.ajax({
			url: "/pfblockerng/pfblockerng_log.php",
			type: "post",
			data: { ajax: "ajax",
					action: "load",
					file: $("#logFile").val()
				},
			complete: function(req) {
				if (request === lastLoad) {
					loadComplete(req);
				}
			}
	});
}

function loadComplete(req) {
	$("#fileContent").show(250);
	var values = req.responseText.split("|");
	values.shift(); values.pop();
	fileText = values[1];

	if (values.shift() == "0") {
		var fileinfo = values.shift();
		var binary = window.atob(values[0]);
		var bytes = new Uint8Array(binary.length);
		for (var i = 0; i < bytes.length; i++) {
			bytes[i] = binary.charCodeAt(i);
		}
		var fileContent = new TextDecoder().decode(bytes);
		$("#fileStatus").html(fileinfo);
		$("#fbTarget").text($("#logFile").val());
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

	// issue #6518: a file listed under the name of its feed still says its file name
	$('#logFile option').each(function() {
		if (this.value) {
			this.title = this.value.slice(this.value.lastIndexOf('/') + 1);
		}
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
