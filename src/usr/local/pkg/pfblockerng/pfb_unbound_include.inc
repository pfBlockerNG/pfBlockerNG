<?php
/*
 * pfb_unbound_include.inc
 * pfBlockerNG - Unbound resolver python integration
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2015-2026 Rubicon Communications, LLC (Netgate)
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

require_once('config.inc');
require_once('globals.inc');

global $g;

config_read_file(FALSE, TRUE);

// Enable logging if called via pfBlockerNG
$verbose = FALSE;
if ($g['pfblockerng_include_verbose']) {
	$verbose = TRUE;
	require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');
	pfb_global();
}

// The log folder is root's, and unbound owns only the three logs the module writes (unified.log is
// root's: ADR-38 Amendment 1). The module can create no file in the folder, so they are made here, before
// Unbound loads it, on every Unbound start and at boot. A folder an older release handed to unbound is moved
// aside (pfb_log_folder.inc), here or by the install before this start. The chroot's nullfs mount still holds
// that old folder then, so it is unmounted, and the mount below makes it again on the new one.
function pfb_unbound_log_folder_boot(): void {
	$lib = '/usr/local/pkg/pfblockerng/pfb_log_folder.inc';
	if (!file_exists($lib)) {
		return;
	}
	require_once($lib);
	pfb_log_folder_reset('/var/log/pfblockerng');
	pfb_log_folder_unmount_stale('/var/log/pfblockerng', '/var/unbound/var/log/pfblockerng');
}
pfb_unbound_log_folder_boot();

$python_mode = FALSE;
if (config_path_enabled('unbound', 'python') && !empty(config_get_path('unbound/python_script'))) {
	$python_mode = TRUE;
}

// Function to mount/unmount required folders into Unbound chroot
function pfb_python_mount($python_mode, $verbose, $type_mount, $type_umount, $type_perms, $folder, $grep_string) {
	global $g;
	$found = FALSE;

	// Force Resolver path
	$unbound_chroot_path = '/var/unbound';

	exec("/sbin/mount | /usr/bin/grep '{$grep_string}' 2>&1", $validate, $retval);

	// Temporary workaround for Redmine: https://redmine.pfsense.org/issues/11456
	if ($type_umount == 'devfs' && is_array($validate) && count($validate) > 1) {
		if ($verbose) {
			pfb_logger("\n   Removing duplicate mounts (" . count($validate) . "): /{$folder}", 1);
		}

		foreach ($validate as $v) {
			if (!empty($v)) {
				exec("/sbin/umount -t {$type_umount} '{$unbound_chroot_path}/{$folder}' 2>&1", $output, $retval);
				if ($retval != 0) {
					break;
				}
			}
		}
		$validate = '';
	}

	if ($python_mode) {
		// Add DNS Resolver python integration
		if (empty($validate)) {
			if ($verbose) {
				pfb_logger("\n   Mounting: /{$folder}", 1);
				$found = TRUE;
			}

			if (!is_dir("{$unbound_chroot_path}/{$folder}")) {
				safe_mkdir("{$unbound_chroot_path}/{$folder}");
			}

			// A link on the way puts the mount on another folder. The Resolver starts without dev, the log folder and GeoIP.
			// Without lib the module does not load and the Resolver does not start, so lib is mounted there all the same.
			clearstatcache(TRUE);
			$root = realpath($unbound_chroot_path);
			$place = realpath("{$unbound_chroot_path}/{$folder}");
			if ($root !== FALSE && $place !== FALSE && $place !== "{$root}/{$folder}") {
				$required = $folder == 'lib';
				$log_err = ($required ? 'Mounted all the same: ' : 'Not mounted: ')
				    . "{$unbound_chroot_path}/{$folder} is not at its own place, it is {$place}";
				log_error("[Unbound-pymod]: {$log_err}");
				if ($verbose) {
					pfb_logger("\n   {$log_err}", 1);
				}
				if (!$required) {
					return $found;
				}
			}

			$output = $retval = '';
			if ($type_mount == 'nullfs') {
				exec("/sbin/mount_nullfs -o {$type_perms} '/{$folder}' '{$unbound_chroot_path}/{$folder}' 2>&1", $output, $retval);
			} else {
				exec("/sbin/mount -t {$type_mount} '{$unbound_chroot_path}/{$folder}' 2>&1", $output, $retval);
			}

			if ($retval != 0) {
				$log_err = "Failed to mount /{$folder}";
				// #468: this file is require_once'd by pfSense core services_unbound_configure()
				// on the NON-verbose boot path, where pfBlockerNG's logger() fallback is NOT
				// loaded -- a bare logger() call is a FATAL that wedges rc.bootup. log_error()
				// (pfSense core util.inc) is always present in that context.
				log_error("[Unbound-pymod]: {$log_err}");
				if ($verbose) {
					pfb_logger("\n   {$log_err}", 1);
				}
			}
		}
	}

	// Remove DNS Resolver python integration
	elseif (!empty($validate)) {
		$found = TRUE;
		exec("/sbin/umount -t {$type_umount} '{$unbound_chroot_path}/{$folder}' 2>&1", $output, $retval);
		if ($retval == 0) {
			if (is_dir("{$unbound_chroot_path}/{$folder}")) {
				if ($verbose) {
					pfb_logger("\n  Unmounting: /{$folder}", 1);
				}
				if (strpos($folder, '/') !== FALSE) {
					$folder_ex = explode('/', $folder);
					if (!empty($folder_ex)) {
						foreach ($folder_ex as $folder_remove) {
							$folder_remove = implode('/', $folder_ex);
							if ($folder_remove == 'usr/local') {
								break;
							}

							if (!empty($folder_remove) && is_dir("{$unbound_chroot_path}/{$folder_remove}")) {
								@rmdir("{$unbound_chroot_path}/{$folder_remove}");
							}
							array_pop($folder_ex);
						}
					}
				}
				else {
					@rmdir("{$unbound_chroot_path}/{$folder}");
				}
			}
		}
		else {
			$log_err = "Failed to unmount /{$folder}";
			// #468: see the mount branch above -- bare logger() is fatal on the non-verbose
			// boot path; log_error() (pfSense core) is always available here.
			log_error("[Unbound-pymod]: {$log_err}");
			if ($verbose) {
				pfb_logger("\n   {$log_err}", 1);
			}
		}
	}
	return $found;
}

// Force Resolver path
$unbound_chroot_path = '/var/unbound';

$f1 = pfb_python_mount($python_mode, $verbose, 'nullfs', 'nullfs', 'ro', 'lib', "on {$unbound_chroot_path}/lib (nullfs");
$f2 = pfb_python_mount($python_mode, $verbose, 'devfs devfs', 'devfs', '', 'dev', "devfs on {$unbound_chroot_path}/dev");
$f3 = pfb_python_mount($python_mode, $verbose, 'nullfs', 'nullfs', 'rw', 'var/log/pfblockerng', "on {$unbound_chroot_path}/var/log/pfblockerng (nullfs");
$f4 = pfb_python_mount($python_mode, $verbose, 'nullfs', 'nullfs', 'ro', 'usr/local/share/GeoIP', "on {$unbound_chroot_path}/usr/local/share/GeoIP (nullfs");

if ($verbose && !$f1 && !$f2 && !$f3 && !$f4) {
	pfb_logger("\n  No changes required.", 1);
}
