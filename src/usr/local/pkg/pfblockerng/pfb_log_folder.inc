<?php
/*
 * pfb_log_folder.inc
 * pfBlockerNG - the log folder is root's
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

/*
 * Core functions only: the Unbound boot hook and the DNS-proxy hook load this file on the boot path, where none
 * of pfBlockerNG's own includes are loaded, and so does pfblockerng.inc.
 *
 * The log folder is root's, and the Unbound account owns only the logs the DNSBL module and the DNS proxy
 * write (unified.log is root's: the host daemon writes it, ADR-38 Amendment 1). The account can then place no
 * name in the folder for a root writer to follow, and it can create no file there, so its logs are made here,
 * before Unbound or the proxy loads the module.
 *
 * An older release handed the folder to the account. Such a folder is not repaired in place: it is renamed,
 * once, to <folder>.old.<timestamp> (root:wheel 0700), and a new root:wheel 0755 folder takes its place.
 * Nothing in the old folder is read, copied or re-owned, so nothing the account left there (a link, a hard link,
 * a special file, a user flag) is acted on, and Reports and Alerts start their history again.
 */

// The logs in the root-owned log folder that the Unbound account writes.
const PFB_UNBOUND_LOGS = array('dnsbl.log', 'dns_reply.log', 'py_error.log');

// The system log, never a file in the folder. $pfb['log_folder_syslog'] (a callable) stands in for it in tests.
function pfb_log_folder_syslog(int $priority, string $message): void {
	global $pfb;

	if (is_array($pfb) && isset($pfb['log_folder_syslog']) && is_callable($pfb['log_folder_syslog'])) {
		($pfb['log_folder_syslog'])($priority, $message);
		return;
	}
	@openlog('pfBlockerNG', LOG_PID, LOG_USER);
	@syslog($priority, $message);
	@closelog();
}

// The tool at $key in $pfb (a test double), or $default.
function pfb_log_folder_tool(string $key, string $default): string {
	global $pfb;

	return (is_array($pfb) && isset($pfb[$key])) ? $pfb[$key] : $default;
}

// Clear the user flags that stop root from renaming or re-owning an inode. -h: a link itself, never its target.
function pfb_log_folder_clear_flags(string $path): void {
	exec(escapeshellarg(pfb_log_folder_tool('chflags', '/bin/chflags')) . ' -h nouchg,nouappnd,nouunlnk ' . escapeshellarg($path) . ' >/dev/null 2>&1');
}

// A name beside $dir that nothing uses yet: <dir>.old.<timestamp>, with a counter when that name is taken.
function pfb_log_folder_old_name(string $dir): ?string {
	$base = "{$dir}.old." . date('YmdHis');
	for ($i = 0; $i < 100; $i++) {
		$name = ($i === 0) ? $base : "{$base}.{$i}";
		if (@lstat($name) === FALSE) {
			return $name;
		}
	}
	return NULL;
}

// Close an old folder: root:wheel 0700. Until root owns it, the account may set a flag on it or change its mode:
// its flags are cleared first, and its mode is set once it is root's.
function pfb_log_folder_close(string $old): void {
	pfb_log_folder_clear_flags($old);
	@chown($old, 'root');
	@chgrp($old, 'wheel');
	@chmod($old, 0700);
}

// Rename the folder $dir aside and make a new one in its place. Returns the old folder, or NULL when the folder
// could not be renamed. $made: whether the new folder was made.
function pfb_log_folder_move_aside(string $dir, ?bool &$made = NULL): ?string {
	$made = FALSE;
	$old = pfb_log_folder_old_name($dir);
	if ($old === NULL) {
		return NULL;
	}
	pfb_log_folder_clear_flags($dir);	// rename(2) refuses an inode flagged uappnd, uunlnk or uchg
	if (!@rename($dir, $old)) {
		return NULL;
	}
	pfb_log_folder_close($old);
	if (!@mkdir($dir, 0755)) {
		return $old;
	}
	@chmod($dir, 0755);
	@chgrp($dir, 'wheel');
	$made = TRUE;
	return $old;
}

// Make the three module logs regular files of the Unbound account in the root-owned folder $dir. What stands at
// one of their names and is not a regular file is moved, whole and unread, into a new old folder beside $dir.
function pfb_log_folder_module_logs(string $dir): bool {
	$ok = TRUE;
	$old = NULL;
	foreach (PFB_UNBOUND_LOGS as $name) {
		$path = "{$dir}/{$name}";
		$st = @lstat($path);
		if ($st !== FALSE && ($st['mode'] & 0170000) !== 0100000) {
			$made = FALSE;
			if ($old === NULL && ($old = pfb_log_folder_old_name($dir)) !== NULL) {
				$made = @mkdir($old, 0700);	// root's, in root's folder: closed as made
				$old = $made ? $old : NULL;
			}
			if ($old === NULL || !@rename($path, "{$old}/{$name}")) {
				if ($made) {
					@rmdir($old);
					$old = NULL;
				}
				pfb_log_folder_syslog(LOG_ERR, "{$path} is not a regular file and could not be moved aside");
				$ok = FALSE;
				continue;
			}
			pfb_log_folder_syslog(LOG_NOTICE, "{$path} was not a regular file: moved to {$old}");
		}
		if ($st === FALSE || ($st['mode'] & 0170000) !== 0100000) {
			if (!@touch($path)) {
				pfb_log_folder_syslog(LOG_ERR, "{$path} could not be made");
				$ok = FALSE;
				continue;
			}
		}
		@lchown($path, 'unbound');
		@lchgrp($path, 'unbound');
	}
	return $ok;
}

// Make sure the log folder $dir is root's and holds the module's three logs (see the top of this file), on every
// pass: the boot hooks, the install and every update. A folder of root's that another account can write in (open
// to every account, or to a group other than wheel) is moved aside like one of another account. Returns FALSE,
// and tells the system log, when it is not: a link at the folder (never followed), something else at its name, or
// a step that failed. $root: the owner the folder must have (tests run as another user).
function pfb_log_folder_reset(string $dir, ?int $root = NULL): bool {
	$root ??= posix_geteuid();
	$dir = rtrim($dir, '/');
	$st = @lstat($dir);
	if ($st === FALSE) {
		if (!@mkdir($dir, 0755)) {
			pfb_log_folder_syslog(LOG_ERR, "The log folder {$dir} could not be made");
			return FALSE;
		}
		@chmod($dir, 0755);
		@chgrp($dir, 'wheel');
	} elseif (($st['mode'] & 0170000) !== 0040000) {
		pfb_log_folder_syslog(LOG_ERR, "The log folder {$dir} is not a folder (a link is never followed): no log is made in it");
		return FALSE;
	} elseif ($st['uid'] !== $root || ($st['mode'] & 0002) !== 0 || (($st['mode'] & 0020) !== 0 && $st['gid'] !== 0)) {
		$old = pfb_log_folder_move_aside($dir, $made);
		if ($old === NULL) {
			pfb_log_folder_syslog(LOG_ERR, "The log folder {$dir} is open to another account and could not be moved aside; the next pass tries again");
			return FALSE;
		}
		if (!$made) {
			pfb_log_folder_syslog(LOG_ERR, "The log folder {$dir} was open to another account: moved aside to {$old}, unread, but a new folder could not be made; the next pass tries again");
			return FALSE;
		}
		pfb_log_folder_syslog(LOG_NOTICE, "The log folder {$dir} was open to another account: moved aside to {$old}, unread, and a new folder made");
	}
	return pfb_log_folder_module_logs($dir);
}

// Uninstall: remove the old folders the move-aside made beside $dir (never through a link). Returns how many.
// The account's own inodes in them may carry a user flag that stops rm(1): those flags are cleared, on each inode
// itself. An inode of root's (a hard link the account made to a file elsewhere) keeps its flags. $root: as above.
function pfb_log_folder_remove_old(string $dir, ?int $root = NULL): int {
	$root ??= posix_geteuid();
	$dir = rtrim($dir, '/');
	$removed = 0;
	foreach ((glob("{$dir}.old.*", GLOB_NOSORT) ?: array()) as $old) {
		$st = @lstat($old);
		if (preg_match('/^' . preg_quote($dir, '/') . '\.old\.\d{14}(?:\.\d+)?$/', $old) !== 1 || $st === FALSE || ($st['mode'] & 0170000) !== 0040000) {
			continue;
		}
		exec('/usr/bin/find -P ' . escapeshellarg($old) . " ! -uid {$root} -exec " . escapeshellarg(pfb_log_folder_tool('chflags', '/bin/chflags'))
		    . ' -h nouchg,nouappnd,nouunlnk {} + >/dev/null 2>&1');
		exec('/bin/rm -rf ' . escapeshellarg($old) . ' >/dev/null 2>&1', $out, $rc);
		if ($rc === 0) {
			$removed++;
		}
	}
	return $removed;
}

// A nullfs mount holds the folder it was made on, so once that folder is moved aside, a mount at $mirror shows the
// old folder. Through nullfs a folder keeps its inode number. A link at $dir is never followed.
function pfb_log_folder_mount_stale(string $dir, string $mirror): bool {
	exec(escapeshellarg(pfb_log_folder_tool('mount', '/sbin/mount')) . ' 2>/dev/null', $lines);
	$mounted = FALSE;
	foreach ($lines as $line) {
		$mounted = $mounted || str_contains($line, " on {$mirror} (nullfs");
	}
	$host = @lstat($dir);
	$seen = @stat($mirror);
	return $mounted && $host !== FALSE && ($host['mode'] & 0170000) === 0040000 && $seen !== FALSE && $host['ino'] !== $seen['ino'];
}

// Unmount every stale mount at $mirror (mounts can stack up), before the mount step mounts the folder at $dir.
// Returns FALSE, and tells the system log, when one stays.
function pfb_log_folder_unmount_stale(string $dir, string $mirror): bool {
	for ($i = 0; $i < 8 && pfb_log_folder_mount_stale($dir, $mirror); $i++) {
		exec(escapeshellarg(pfb_log_folder_tool('umount', '/sbin/umount')) . ' -t nullfs ' . escapeshellarg($mirror) . ' >/dev/null 2>&1', $out, $rc);
		if ($rc !== 0) {
			break;
		}
	}
	if (pfb_log_folder_mount_stale($dir, $mirror)) {
		pfb_log_folder_syslog(LOG_ERR, "{$mirror} still shows the log folder moved aside and could not be unmounted: the DNSBL module writes no log until it is");
		return FALSE;
	}
	return TRUE;
}
