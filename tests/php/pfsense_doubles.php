<?php
/*
 * pfsense_doubles.php — runtime doubles for the pfSense-provided functions that
 * pfblockerng.inc references but that don't exist off-appliance.
 *
 * The PHPStan stubs in stubs/pfsense/ only assert symbol existence (empty
 * bodies) — useless as behavioural doubles. Here we define the small set the
 * unit-tested code paths (and pfblockerng.inc's load-time top-level code)
 * actually invoke, with FAITHFUL behaviour where a tested function's result
 * depends on it:
 *
 *   - is_ipaddrv4 / is_ipaddrv6 / is_ipaddr / is_linklocal — mirror pfSense
 *     util.inc CONTROL FLOW exactly: a bare ip2long() check for v4 (NO
 *     long2ip() round-trip); for v6 the "/" reject + link-local-only "%zone"
 *     strip + double-"::" reject, via filter_var() standing in for
 *     Net_IPv6::checkIPv6 (no PEAR off-appliance). pfb_filter (IP/IPV4) and
 *     pfb_dnsbl_abp_extract_ip depend on their precise accept/reject behaviour.
 *     NOTE on v4: PHP's ip2long() delegates to libc inet_pton(AF_INET), whose
 *     handling of leading-zero octets like '192.000.002.005' is
 *     PLATFORM-DEPENDENT. All three verdicts executed 2026-07-18 via
 *     php -r 'var_dump(ip2long("192.000.002.005"));' (issue #1468):
 *       - macOS (Darwin, PHP 8.5.8): int(3221225989) — ACCEPTED;
 *       - glibc (Debian bookworm container, PHP 8.3): bool(false) — rejected;
 *       - FreeBSD (live pfSense CE guest, PHP 8.4.23): bool(false) —
 *         rejected (inet_pton4's leading-zero guard).
 *     A bare ip2long() double is therefore platform-dependent on a Mac dev
 *     box, so is_ipaddrv4 adds an explicit leading-zero reject after the
 *     ip2long() check: a no-op where libc already rejects, and a pin to the
 *     appliance verdict where it doesn't. Single-zero octets ('0.0.0.0',
 *     '0.1.2.3') stay accepted on all three platforms (probed same day).
 *     Verdict fidelity to the appliance beats verbatim control-flow
 *     mirroring for a double. The v6 %zone fix IS a real verdict flip — see
 *     IpAddrDoublesTest.
 *
 * Everything else is a minimal no-op/throwaway double: it exists only so the
 * symbol resolves. Functions reached only by code paths the seed suite does NOT
 * exercise (URL/HOSTNAME validation, host resolution) get a conservative stub.
 *
 * Each double is guarded by function_exists() so a future real include never
 * collides with it.
 */

if (!function_exists('is_ipaddrv4')) {
	// pfSense util.inc: a bare ip2long() check, NO long2ip() round-trip —
	// rejects '1.2.3' / out-of-range / non-strings. Leading-zero octets are
	// libc-dependent (macOS accepts, FreeBSD/glibc reject — file-header NOTE,
	// #1468), so the trailing preg pins the FreeBSD/appliance verdict: it
	// only ever fires on a platform whose inet_pton accepted the shape.
	function is_ipaddrv4($ipaddr) {
		if (!is_string($ipaddr) || empty($ipaddr) || ip2long($ipaddr) === FALSE) {
			return false;
		}
		if (preg_match('/(?:^|\.)0\d/', $ipaddr) === 1) {
			return false;
		}
		return true;
	}
}

if (!function_exists('is_linklocal')) {
	// pfSense util.inc: 4 for a 169.254.0.0/16 v4 address, 6 for a link-local v6
	// address, FALSE otherwise. Off-appliance there is no PEAR Net_IPv6, so the
	// v6 branch approximates NET_IPV6_LOCAL_LINK (fe80::/10, first hextet
	// fe80–febf) with a first-hextet pattern check on the address (checked
	// BEFORE any '%zone' is stripped, same as upstream — the zone is part of
	// the string Net_IPv6::getAddressType sees).
	function is_linklocal($ipaddr) {
		if (is_ipaddrv4($ipaddr)) {
			$ip4 = explode('.', $ipaddr);
			if ($ip4[0] === '169' && $ip4[1] === '254') {
				return 4;
			}
			return false;
		}
		if (is_string($ipaddr) && preg_match('/^fe[89ab][0-9a-f]:/i', $ipaddr) === 1) {
			return 6;
		}
		return false;
	}
}

if (!function_exists('is_ipaddrv6')) {
	// pfSense util.inc verbatim ordering: string/empty guard -> reject a "/mask"
	// suffix -> strip a "%zone" ONLY when the address is link-local (a non-link-
	// local zoned address like '2001:db8::1%em0' keeps its zone and fails to
	// validate) -> reject a double "::" (redmine #13069) -> validate. filter_var()
	// with FILTER_FLAG_IPV6 stands in for Net_IPv6::checkIPv6() (no PEAR off-appliance).
	function is_ipaddrv6($ipaddr) {
		if (!is_string($ipaddr) || empty($ipaddr)) {
			return false;
		}
		if (strstr($ipaddr, '/')) {
			return false;
		}
		if (strstr($ipaddr, '%') && is_linklocal($ipaddr)) {
			$tmpip = explode('%', $ipaddr);
			$ipaddr = $tmpip[0];
		}
		if (substr_count($ipaddr, '::') > 1) {
			return false;
		}
		return (filter_var($ipaddr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false);
	}
}

if (!function_exists('is_ipaddr')) {
	// pfSense util.inc: returns 4 for an IPv4 address, 6 for an IPv6 address, FALSE
	// otherwise (verbatim upstream semantics — pfb_get_vips() switches on case 4/6,
	// so a bool double would mis-bucket every v6 VIP into v4 via loose TRUE==4).
	function is_ipaddr($ipaddr) {
		if (is_ipaddrv4($ipaddr)) {
			return 4;
		}
		if (is_ipaddrv6($ipaddr)) {
			return 6;
		}
		return FALSE;
	}
}

if (!function_exists('is_subnetv4')) {
	// pfSense util.inc: 'ipv4/bits' with a 1-3 digit prefix of 0-32 and a valid v4 network part.
	function is_subnetv4($subnet) {
		if (!is_string($subnet) || strpos($subnet, '/') === false) {
			return false;
		}
		list($ip, $bits) = explode('/', $subnet, 2);
		return (is_ipaddrv4($ip) && preg_match('/^\d{1,3}$/', $bits) === 1 && (int) $bits <= 32);
	}
}

if (!function_exists('is_subnetv6')) {
	// pfSense util.inc: 'ipv6/bits' with a 1-3 digit prefix of 0-128 and a valid v6 network part.
	function is_subnetv6($subnet) {
		if (!is_string($subnet) || strpos($subnet, '/') === false) {
			return false;
		}
		list($ip, $bits) = explode('/', $subnet, 2);
		// pfSense's is_subnet() regex has no '%', so a zone-id network is not a subnet.
		return (is_ipaddrv6($ip) && strpos($ip, '%') === false && preg_match('/^\d{1,3}$/', $bits) === 1 && (int) $bits <= 128);
	}
}

if (!function_exists('is_subnet')) {
	// pfSense util.inc: v4 OR v6 subnet.
	function is_subnet($subnet) {
		return (is_subnetv4($subnet) || is_subnetv6($subnet));
	}
}

if (!function_exists('is_domain')) {
	// pfSense util.inc verbatim (master, 2026-07): the domain-shape regex is_hostname() delegates to.
	function is_domain($domain, $allow_wildcard = false, $trailing_dot = true) {
		if (!is_string($domain)) {
			return false;
		}
		if (!$trailing_dot && ($domain[strlen($domain) - 1] == '.')) {
			return false;
		}
		if ($allow_wildcard) {
			$domain_regex = '/^(?:(?:[a-z_0-9\*]|[a-z_0-9][a-z_0-9\-]*[a-z_0-9])\.)*(?:[a-z_0-9]|[a-z_0-9][a-z_0-9\-]*[a-z_0-9\.])$/i';
		} else {
			$domain_regex = '/^(?:(?:[a-z_0-9]|[a-z_0-9][a-z_0-9\-]*[a-z_0-9])\.)*(?:[a-z_0-9]|[a-z_0-9][a-z_0-9\-]*[a-z_0-9\.])$/i';
		}
		return (bool) preg_match($domain_regex, $domain);
	}
}

if (!function_exists('is_hostname')) {
	// pfSense util.inc verbatim (master, 2026-07): PFB_FILTER_HOSTNAME's validator.
	function is_hostname($hostname, $allow_wildcard = false) {
		if (!is_string($hostname)) {
			return false;
		}
		if (is_domain($hostname, $allow_wildcard)) {
			// A single trailing dot ("test.") is not a valid host in the root domain.
			if ((substr_count($hostname, '.') == 1) && ($hostname[strlen($hostname) - 1] == '.')) {
				return false;
			}
			return true;
		}
		return false;
	}
}

if (!function_exists('is_port')) {
	// pfSense util.inc verbatim (#723): digits 1..65535, OR a service name resolvable
	// via getservbyname() when \$validate_name (the default) — 'domain'/'http' are
	// valid ports to real pfSense, so the double must not model them as rejected.
	function is_port($port, $validate_name = true) {
		if (ctype_digit(strval($port)) && ((intval($port) >= 1) && (intval($port) <= 65535))) {
			return true;
		}
		if ($validate_name && (getservbyname($port, "tcp") || getservbyname($port, "udp") || getservbyname($port, "sctp"))) {
			return true;
		}
		return false;
	}
}

if (!function_exists('system_get_uniqueid')) {
	// Called at pfblockerng.inc load time (cURL user-agent). Any stable string.
	function system_get_uniqueid() {
		return 'phpunit-0000000000000000';
	}
}

if (!function_exists('write_rcfile')) {
	// The package writes its rc scripts with it. Capture the rc
	// array (keyed by its 'file') so a test can assert the generated start/stop bodies
	// (e.g. the #662 daemon-fd-detach), and count the writes per file. On disk it is a no-op unless a test
	// sets $GLOBALS['pfb_test_rcfile_dir']: then the file is written there, wrapped as pfSense's
	// service-utils.inc write_rcfile() wraps it (a test can then run it and a rewrite-on-change check can
	// compare against it).
	function write_rcfile($rc) {
		if (isset($rc['file'])) {
			$GLOBALS['pfb_test_rcfiles'][$rc['file']] = $rc;
			$GLOBALS['pfb_test_rcfile_writes'][$rc['file']] = ($GLOBALS['pfb_test_rcfile_writes'][$rc['file']] ?? 0) + 1;
			$dir = $GLOBALS['pfb_test_rcfile_dir'] ?? NULL;
			if (is_string($dir) && !empty($rc['start'])) {
				$restart = $rc['restart'] ?? "\trc_stop\n\trc_start\n";
				file_put_contents("{$dir}/{$rc['file']}",
					"#!/bin/sh\n# This file was automatically generated\n# by the pfSense service handler.\n\n"
					. "rc_start() {\n\t{$rc['start']}\n}\n\nrc_stop() {\n\t{$rc['stop']}\n}\n\nrc_restart() {\n{$restart}\n}\n\n"
					. "case \$1 in\n\tstart)\n\t\trc_start\n\t\t;;\n\tstop)\n\t\trc_stop\n\t\t;;\n\trestart)\n\t\trc_restart\n\t\t;;\nesac\n\n");
				chmod("{$dir}/{$rc['file']}", 0755);
			}
		}
		return true;
	}
}

if (!function_exists('is_platform_booting')) {
	// pfSense pfsense-utils.inc: TRUE only while /var/run/booting exists (early boot).
	// sync_package_pfblockerng() checks this (|| $g['pfblockerng_install']) right after
	// its own syslog registration to bail out of a boot-time/install pass before doing
	// any real work -- off-appliance there is no such marker, so FALSE (not booting) is
	// the faithful answer and lets tests drive the real post-boot code paths.
	function is_platform_booting() {
		return $GLOBALS['pfb_test_booting'] ?? false;
	}
}

if (!function_exists('platform_booting')) {
	// pfSense globals.inc: is_platform_booting() unless asked for a console process only, which the package never does.
	function platform_booting(): bool {
		return is_platform_booting();
	}
}

if (!function_exists('safe_mkdir')) {
	// pfSense util.inc: recursive mkdir if absent. Faithful.
	function safe_mkdir($path, $mode = 0755) {
		if (!is_dir($path)) {
			return @mkdir($path, $mode, true);
		}
		return true;
	}
}

if (!function_exists('rmdir_recursive')) {
	// pfSense pfsense-utils.inc: delete a tree, as the tests' tearDown() needs it. pfSense's own also globs $path, and stops at an
	// entry named "0" (issue #5087): OutpostApplyCorpusWorker.php runs its real body.
	function rmdir_recursive($path) {
		if (!is_dir($path) || is_link($path)) {
			return @unlink($path);
		}
		foreach (scandir($path) ?: [] as $entry) {
			if ($entry === '.' || $entry === '..') {
				continue;
			}
			rmdir_recursive("{$path}/{$entry}");
		}
		return @rmdir($path);
	}
}

if (!function_exists('unlink_if_exists')) {
	// Mirrors the real pfSense util.inc implementation: the argument is a glob
	// PATTERN, not a literal path — matches are unlinked, an empty match falls
	// back to a literal @unlink. Tests must model that re-glob behaviour.
	function unlink_if_exists($fn) {
		$to_do = glob($fn);
		if (is_array($to_do) && count($to_do) > 0) {
			$results = @array_map("unlink", $to_do);
			$result = !in_array(false, $results, true);
		} else {
			$result = @unlink($fn);
		}
		return $result;
	}
}

if (!function_exists('lookup_ca')) {
	// pfSense certs.inc lookup_ca() and lookup_cert(), verbatim apart from the sandbox config reader (master 9363ac5b and
	// RELENG_2_7_2): the first <ca> / <cert> entry whose refid matches, with its config index; item NULL when none does.
	function lookup_ca($refid) {
		$ca_item = ['idx' => null, 'item' => null];
		foreach (config_get_path('ca', []) as $idx => $ca) {
			if (!is_array($ca) || empty($ca)) {
				continue;
			}
			if ($ca['refid'] == $refid) {
				$ca_item = ['idx' => $idx, 'item' => $ca];
				break;
			}
		}

		return $ca_item;
	}

	function lookup_cert($refid) {
		$cert_item = ['idx' => null, 'item' => null];
		foreach (config_get_path('cert', []) as $idx => $cert) {
			if (!is_array($cert) || empty($cert)) {
				continue;
			}
			if ($cert['refid'] == $refid) {
				$cert_item = ['idx' => $idx, 'item' => $cert];
				break;
			}
		}

		return $cert_item;
	}
}

// --- config.lib.inc doubles (faithful path walkers over $GLOBALS['config']) ---
//
// pfb_manage_dnsbl_vip() (ADR-13 / PFBL-01) reads and writes config via the pfSense
// config path API. These mirror config.lib.inc's array_get_path/array_set_path
// semantics over a plain $GLOBALS['config'] array the tests seed, so the lifecycle
// code runs unmodified off-appliance. write_config() records each invocation in
// $GLOBALS['pfb_test_write_config_calls'] so tests can assert a path persisted
// config -- or, just as load-bearing, that an abort path did NOT.

if (!function_exists('config_get_path')) {
	// pfSense config.lib.inc config_get_path() + util.inc array_get_path().
	function config_get_path(string $path, $default = null) {
		if (str_ends_with(trim($path), '/') || str_contains($path, '//')) {
			return $default;
		}
		$node = $GLOBALS['config'] ?? null;
		if (!is_array($node)) {
			return $default;
		}
		foreach (explode('/', $path) as $key) {
			if (mb_strlen($key) === 0) {
				continue;
			}
			if (!is_array($node) || !array_key_exists($key, $node)) {
				return $default;
			}
			$node = $node[$key];
		}
		if ($default !== null && $node === '') {
			return $default;
		}
		return $node;
	}
}

if (!function_exists('config_set_path')) {
	// pfSense config.lib.inc config_set_path() wrapping util.inc array_set_path()
	// (issue #1918) -- ported onto $GLOBALS['config'] directly (the double has no
	// separate array_set_path()/$config global to pass by reference).
	// array_set_path() verified byte-identical across three refs on the public
	// pfsense/pfsense mirror (.agents/context/lang-php.md "Resolving pfSense-provided
	// PHP functions from upstream"): `master`, `ed6c2eb8` (CE 2.8.0), `9363ac5b`.
	//
	// Departures from a byte-for-byte transcription, each probed inert: upstream's
	// loose `==`/`!=` on $path/$vkey and its `mb_strlen(...) == 0` are strict here
	// ($path and $vkey are always strings, mb_strlen() always an int), and
	// upstream's log_invalid_config_path() side effect is dropped -- pure logging,
	// with no double in this file and no caller that observes it.
	//
	// Deliberately NOT `global $config;`: upstream's `global` statement itself
	// materialises $GLOBALS['config'] = null the first time it runs, so a config
	// that never existed still ends up present-and-null upstream. Reading
	// $GLOBALS['config'] directly here instead leaves it genuinely absent when
	// unset -- identical to every consumer in this tree, since config_get_path(),
	// config_del_path() and config_path_enabled() all treat absent and null the
	// same; only array_key_exists('config', $GLOBALS) tells the two apart. Pinned
	// by ConfigSetPathParityTest's "$config unset" row (NOTE-A: the one relaxed
	// assertion in that matrix).
	//
	// The `!empty($el[$key])` intermediate check below is deliberate, upstream
	// verbatim: it is what makes a '', '0', 0, false, null or [] intermediate get
	// OVERWRITTEN rather than descended into. PHPStan's NoEmptyOnStringRule does
	// not analyse tests/, so it does not flag it here.
	function config_set_path(string $path, $value, $default = null) {
		// config_set_path() wrapper.
		if (str_contains($path, '//')) {
			return $default;
		}
		if ($path === '') {
			if (!is_array($value)) {
				return $default;
			}
			if (!is_array($GLOBALS['config'] ?? null)) {
				// initialize config when it's being completely replaced
				$GLOBALS['config'] = [];
			}
		} elseif ($path === '/') {
			// prevent unintentionally treating $config as a list array
			return $default;
		}
		if (!is_array($GLOBALS['config'] ?? null)) {
			return $default;
		}

		// array_set_path() body, operating on $GLOBALS['config'] as the root array.
		$vpath = explode('/', $path);
		// check for trailing forward-slash
		$append = ($path !== '' && $vpath[array_key_last($vpath)] === '');

		// get the path's leaf node; ignore trailing and contiguous forward-slashes
		do {
			$vkey = array_pop($vpath);
		} while (isset($vkey) && mb_strlen($vkey) === 0);

		$arr = &$GLOBALS['config'];

		// path is root, make sure $arr is always an array
		if ($vkey === null) {
			// avoid creating a single-element root (e.g. [0 => []])
			if ($append) {
				$arr[] = is_array($value) ? $value : [$value];
			} else {
				$arr = is_array($value) ? $value : [$value];
			}
			return $value;
		}

		// traverse the array and get a reference to the leaf node
		$el = &$arr;
		foreach ($vpath as $key) {
			if (mb_strlen($key) === 0) {
				continue;
			}
			if (array_key_exists($key, $el) && !empty($el[$key])) {
				if (!is_array($el[$key])) {
					return $default;
				}
			} else {
				$el[$key] = [];
			}
			$el = &$el[$key];
		}

		// set the leaf node value
		if ($append) {
			// upstream reads bare `is_array($el[$vkey])`; `?? null` avoids an
			// "Undefined array key" warning under PHPUnit for the same branch
			// when $vkey is not yet a key of $el.
			if (is_array($el[$vkey] ?? null)) {
				$el[$vkey][] = $value;
			} else {
				$el[$vkey] = [$value];
			}
		} else {
			$el[$vkey] = $value;
		}

		return $value;
	}
}

if (!function_exists('config_del_path')) {
	// pfSense config.lib.inc config_del_path() + util.inc array_del_path().
	function config_del_path(string $path, $default = null) {
		if (str_ends_with(trim($path), '/') || str_contains($path, '//')) {
			return $default;
		}
		$node = &$GLOBALS['config'];
		if (!is_array($node)) {
			return $default;
		}
		$vpath = explode('/', $path);
		$vkey = array_pop($vpath);
		foreach ($vpath as $key) {
			if (mb_strlen($key) === 0) {
				continue;
			}
			if (!is_array($node) || !array_key_exists($key, $node)) {
				return $default;
			}
			$node = &$node[$key];
		}
		if (!is_array($node) || !array_key_exists($vkey, $node)) {
			return $default;
		}
		$ret = $node[$vkey];
		unset($node[$vkey]);
		return $ret;
	}
}

if (!function_exists('config_path_enabled')) {
	// pfSense config.lib.inc config_path_enabled() + util.inc array_path_enabled().
	function config_path_enabled(string $path, $enable_key = 'enable', $default = false) {
		if (str_ends_with(trim($path), '/') || str_contains($path, '//')) {
			return $default;
		}
		if (!is_array($GLOBALS['config'] ?? null)) {
			return $default;
		}
		$node = config_get_path($path, $default);
		return is_array($node) ? isset($node[$enable_key]) : $default;
	}
}

if (!function_exists('try_lock')) {
	// pfSense util.inc: a named lock, polled for up to $timeout seconds; the handle, or NULL when the lock stayed taken. Each attempt is
	// recorded in $GLOBALS['pfb_test_lock_events'], and the locks held now are in $GLOBALS['pfb_test_lock_holders'] by name.
	function try_lock($lock, $timeout = 5) {
		$GLOBALS['pfb_test_lock_events'][] = ['try_lock', $lock, $timeout];
		if (isset($GLOBALS['pfb_test_lock_holders'][$lock])) {
			return NULL;
		}
		return $GLOBALS['pfb_test_lock_holders'][$lock] = fopen('php://memory', 'r');
	}

	function unlock($cfglckkey = 0) {
		unset($GLOBALS['pfb_test_lock_holders'][array_search($cfglckkey, $GLOBALS['pfb_test_lock_holders'] ?? [], TRUE)]);
		fclose($cfglckkey);
	}
}

if (!function_exists('config_read_file')) {
	// pfSense config.lib.inc: reload config from disk. Off-appliance the config
	// lives in $GLOBALS['config'] (seeded per test) — no disk file exists, so
	// this is a deliberate no-op: pfb_global() calls it to pick up any in-flight
	// changes, but in tests the caller already seeded $GLOBALS['config'] before
	// calling pfb_global(). Records each call's arguments (so tests can assert
	// whether, and how, a path reloaded config; returns TRUE like pfSense's bool). Also runs an optional
	// $GLOBALS['pfb_test_config_read_hook'] callable, which stands in for the file on disk: a test uses it to
	// replace the in-memory config with what another process wrote since this one read it.
	function config_read_file(bool $use_backup = false, bool $use_cache = true): bool {
		$GLOBALS['pfb_test_config_read_calls'][] = [$use_backup, $use_cache];
		if (is_callable($GLOBALS['pfb_test_config_read_hook'] ?? NULL)) {
			$GLOBALS['pfb_test_config_read_hook']();
		}
		return true;
	}
}

if (!function_exists('write_config')) {
	// Persisting is out of scope off-appliance; record the call (so tests can
	// assert whether a code path wrote config) and report success like pfSense.
	function write_config($desc = 'Unknown', $backup = true, $write_config_only = false) {
		if (isset($GLOBALS['pfb_test_write_config_hook']) && is_callable($GLOBALS['pfb_test_write_config_hook'])) {
			$GLOBALS['pfb_test_write_config_hook']($desc);
		}
		$GLOBALS['pfb_test_write_config_calls'][] = $desc;
		// The modes too: with $write_config_only FALSE pfSense also backs up, syncs CARP peers and runs the package plugins.
		$GLOBALS['pfb_test_write_config_args'][] = [$desc, $backup, $write_config_only];
		// pfb_test_write_config_result: -1 or FALSE fails the save the way pfSense's write_config() does.
		return $GLOBALS['pfb_test_write_config_result'] ?? true;
	}
}

if (!function_exists('read_package_config')) {
	// pfSense pkg-utils.inc: the <package> of the installed package's info.xml, false when there is none.
	function read_package_config($package_name) {
		return $GLOBALS['pfb_test_package_info'][$package_name] ?? false;
	}
}

if (!function_exists('install_package_xml')) {
	// pfSense pkg-utils.inc: it records the installed version in config.xml before it runs the package's commands. Of those commands only
	// the mark at their end is modelled, and pfb_test_install_package_xml_hook stands in for what comes before it.
	function install_package_xml($package_name) {
		$GLOBALS['pfb_test_install_package_xml_calls'][] = $package_name;
		foreach (config_get_path('installedpackages/package', []) as $idx => $package) {
			if ($package['name'] === $package_name) {
				config_set_path("installedpackages/package/{$idx}", read_package_config($package_name));
			}
		}
		if (isset($GLOBALS['pfb_test_install_package_xml_throws'])) {
			throw $GLOBALS['pfb_test_install_package_xml_throws'];
		}
		if (isset($GLOBALS['pfb_test_install_package_xml_hook'])) {
			$GLOBALS['pfb_test_install_package_xml_hook']();
		}
		pfb_install_step_mark();
		return true;
	}
}

if (!function_exists('parse_xml_config_pkg')) {
	// pfSense xmlparse.inc: a package's XML as an array, [] when it cannot be read. Only what the package reads back is
	// modelled: the repeated `menu` and `service` elements as lists of their children's text, as listtags_pkg() makes them
	// (the retired real-pkg oracle, legacy/archive/pkg_oracle, ran the pinned core parser against the shipped file; it no longer runs).
	function parse_xml_config_pkg($cffile, $rootobj, $isstring = "false") {
		$xml = @simplexml_load_file((string) $cffile);
		if ($xml === FALSE || $xml->getName() !== $rootobj) {
			return [];
		}
		$cfg = [];
		foreach (['menu', 'service'] as $list) {
			foreach ($xml->{$list} as $node) {
				$entry = [];
				foreach ($node->children() as $child) {
					$entry[$child->getName()] = trim((string) $child, "\t\n\r");
				}
				$cfg[$list][] = $entry;
			}
		}
		return $cfg;
	}
}

if (!function_exists('services_unbound_configure')) {
	// pfSense services.inc: stop, regenerate unbound.conf from config.xml, start. The real one needs a
	// live Resolver; record each call's $restart_dhcp argument (so tests can assert whether, how often and
	// with what argument a path regenerated it) and the `unbound` section as config.xml held it at call
	// time (what the real function would render into unbound.conf), and report success.
	function services_unbound_configure($restart_dhcp = true, $interface = '') {
		$GLOBALS['pfb_test_unbound_configure_calls'][] = $restart_dhcp;
		$GLOBALS['pfb_test_unbound_configure_resolver'][] = config_get_path('unbound');
		if (isset($GLOBALS['pfb_test_unbound_configure_hook'])) {
			$GLOBALS['pfb_test_unbound_configure_hook']();
		}
		return 0;
	}
}

if (!function_exists('services_dhcpd_configure')) {
	function services_dhcpd_configure($family = 'all') {
		$GLOBALS['pfb_test_service_calls'][] = [__FUNCTION__, $family];
		return 0;
	}
}

if (!function_exists('get_configured_vip_ipv4')) {
	// pfSense util.inc (faithful-lite): resolve a '_vip<uniqid>' id against
	// virtualip/vip and return the entry's v4 address, null when unresolved.
	function get_configured_vip_ipv4($vipinterface = '') {
		if (!is_string($vipinterface) || !str_starts_with($vipinterface, '_vip')) {
			return null;
		}
		$uniqid = substr($vipinterface, strlen('_vip'));
		foreach (config_get_path('virtualip/vip', []) as $vip) {
			if (($vip['uniqid'] ?? '') === $uniqid && is_ipaddrv4($vip['subnet'] ?? '')) {
				return $vip['subnet'];
			}
		}
		return null;
	}
}

if (!function_exists('get_configured_vip_ipv6')) {
	// pfSense util.inc (faithful-lite): v6 counterpart of the above.
	function get_configured_vip_ipv6($vipinterface = '') {
		if (!is_string($vipinterface) || !str_starts_with($vipinterface, '_vip')) {
			return null;
		}
		$uniqid = substr($vipinterface, strlen('_vip'));
		foreach (config_get_path('virtualip/vip', []) as $vip) {
			if (($vip['uniqid'] ?? '') === $uniqid && is_ipaddrv6($vip['subnet'] ?? '')) {
				return $vip['subnet'];
			}
		}
		return null;
	}
}

// --- VIP doubles (ADR-13; the DNS listen VIPs and the issue #4053 upgrade cleanup) ---
//
// Conservative doubles that keep VIP lookups deterministic without coupling to real pfSense state.

if (!function_exists('get_configured_vip_interface')) {
	// pfSense util.inc: the friendly interface a VIP id lives on. The test sentinels are
	// not real VIPs, so report a non-'lo0' interface -> the validator's "VIP not found on
	// interface" check fails for them. That is fine: those tests only assert the error is
	// NOT the v6-required message, never that validation passes.
	function get_configured_vip_interface($vipif) {
		// Constrain to the '_vip_test_*' sentinels the tests supply, so this
		// test-specific behaviour can't leak into unrelated tests sharing this file.
		if (is_string($vipif) && str_starts_with($vipif, '_vip_test_')) {
			return 'opt-double';
		}

		// pfSense returns NULL for a uniqid absent from virtualip/vip (deleted VIP).
		if (is_string($vipif) && str_starts_with($vipif, '_vip_gone_')) {
			return null;
		}

		// A VIP the test put in virtualip/vip (the id pfb_manage_dnsbl_vip() stores is '_vip<uniqid>'): its interface, as upstream reads it.
		if (is_string($vipif) && str_starts_with($vipif, '_vip')) {
			foreach (config_get_path('virtualip/vip', []) as $vip) {
				if (($vip['uniqid'] ?? '') === substr($vipif, 4)) {
					return $vip['interface'] ?? null;
				}
			}
		}

		throw new LogicException(__FUNCTION__ . '() double not implemented for VIP id: ' . (string) $vipif);
	}
}

if (!function_exists('convert_friendly_interface_to_friendly_descr')) {
	// pfSense interfaces.inc: friendly name -> human description. Identity is enough for
	// the "VIP not found on interface %s" message the doubled-interface path produces.
	function convert_friendly_interface_to_friendly_descr($interface) {
		return $interface;
	}
}

if (!function_exists('pkg_version_compare')) {
	// pfSense pkg.inc / pkg-utils.inc: compare two package versions, returning the
	// FreeBSD pkg(8) symbol '<' | '=' | '>' for ($v1 <=> $v2). The real function shells
	// to `pkg version -t <v1> <v2>`; off-appliance we reproduce that ordering with PHP's
	// version_compare (which orders the pkg-style versions the decision core sees —
	// semver, the `_N` port revision the catalog uses for upgrade legs, and nightly's
	// dated `YYYYMMDD` versions). pfb_update_available() keys on the '<' result.
	function pkg_version_compare($v1, $v2) {
		$cmp = version_compare((string) $v1, (string) $v2);
		if ($cmp < 0) {
			return '<';
		}
		if ($cmp > 0) {
			return '>';
		}
		return '=';
	}
}

// --- sysctl doubles (issue #5290) ---
//
// pfSense util.inc: get_single_sysctl() answers from $GLOBALS['pfb_test_sysctl'] (name => value; '' when absent, as pfSense), and
// set_single_sysctl() stores there, or refuses with FALSE when $GLOBALS['pfb_test_sysctl_fail'] is set.
if (!function_exists('get_single_sysctl')) {
	function get_single_sysctl($name) {
		return $GLOBALS['pfb_test_sysctl'][$name] ?? '';
	}
}
// pfSense pfsense-utils.inc: pf's own table entries limit, as `pfctl -sm` prints it; '' when pfctl says nothing.
if (!function_exists('pfsense_current_table_entries_size')) {
	function pfsense_current_table_entries_size() {
		return $GLOBALS['pfb_test_table_entries_limit'] ?? '';
	}
}
if (!function_exists('set_single_sysctl')) {
	function set_single_sysctl($name, $value) {
		if (!empty($GLOBALS['pfb_test_sysctl_fail'])) {
			return FALSE;
		}
		$GLOBALS['pfb_test_sysctl'][$name] = $value;
		return TRUE;
	}
}

// --- ADR-19 Phase 3 doubles (cron software-update check) ---
//
// The orchestrator pfb_software_update_check() is unit-tested with the pkg IO injected
// via its $io override (so no real `pkg` shells off-appliance). These three pfSense
// functions it still reaches are doubled here, test-driveable via $GLOBALS:
//   * file_notice()        -> appended to $GLOBALS['pfb_test_file_notices'] so a test can
//                             assert a notice fired exactly when (and as often as) expected.
//   * is_subsystem_dirty() -> reads $GLOBALS['pfb_test_pkg_locked'] for the 'pkg' subsystem
//                             (default false) so the pkg-lock short-circuit can be exercised.
//   * get_dnsavailable()   -> reads $GLOBALS['pfb_test_dns_available'] (default true).

if (!function_exists('file_notice')) {
	function file_notice($id, $notice, $category = 'General', $url = '', $priority = 1, $local_only = false) {
		$GLOBALS['pfb_test_file_notices'][] = array(
			'id'         => $id,
			'notice'     => $notice,
			'category'   => $category,
			'url'        => $url,
			'priority'   => $priority,
			'local_only' => $local_only,
		);
		if (isset($GLOBALS['pfb_test_file_notice_hook']) && is_callable($GLOBALS['pfb_test_file_notice_hook'])) {
			($GLOBALS['pfb_test_file_notice_hook'])($id, $notice);
		}
		// pfSense's notices.inc: a notice that is not local-only is also sent through notify_all_remote()
		if (!$local_only) {
			notify_all_remote($notice);
		}
	}
}

// notify_all_remote() (pfSense notices.inc) sends a message through the box's configured notification
// channels (SMTP, Telegram, Pushover, Slack, ...); the double appends it to
// $GLOBALS['pfb_test_remote_notifications'] so a test can count what was sent.
if (!function_exists('notify_all_remote')) {
	function notify_all_remote($msg) {
		$GLOBALS['pfb_test_remote_notifications'][] = $msg;
	}
}

if (!function_exists('update_status')) {
	// pfblockerng_install.inc progress text: recorded in $GLOBALS['pfb_test_update_status'] for the tests that read it; a test that does resets it first.
	function update_status($status) {
		$GLOBALS['pfb_test_update_status'][] = $status;
		if (!empty($GLOBALS['pfb_test_update_status_prints'])) {	// as pfSense's does: a print, then a flush of the buffer
			print($status);
			ob_flush();
		}
	}
}

if (!function_exists('is_subsystem_dirty')) {
	function is_subsystem_dirty($subsystem = '') {
		if ($subsystem === 'pkg') {
			return (bool) ($GLOBALS['pfb_test_pkg_locked'] ?? false);
		}
		return false;
	}
}

if (!function_exists('get_dnsavailable')) {
	function get_dnsavailable($ipproto = 'inet') {
		return (bool) ($GLOBALS['pfb_test_dns_available'] ?? true);
	}
}

if (!function_exists('isAllowedPage')) {
	// pfSense pfsense-utils.inc: TRUE when the current user may reach $page (honours the
	// admin uid-0 short-circuit + 'page-all' wildcard — see pfblockerng_software.php's
	// SECONDARY PRIVILEGE GATE comment, issue #485). Tests seed
	// $GLOBALS['pfb_test_allowed_pages'] (page => bool); an absent key defaults to TRUE so
	// every pre-existing test (none of which cares about this priv) is unaffected.
	function isAllowedPage($page) {
		$map = $GLOBALS['pfb_test_allowed_pages'] ?? [];
		return (bool) ($map[$page] ?? true);
	}
}

if (!function_exists('getUserEntry')) {
	// pfSense auth.inc (CE 2.8): ['idx' => N, 'item' => user] for a local user from config
	// system/user, NULL when there is none. Tests seed $GLOBALS['config']['system']['user'].
	function getUserEntry($name) {
		foreach ($GLOBALS['config']['system']['user'] ?? [] as $idx => $user) {
			if (($user['name'] ?? NULL) === $name) {
				return ['idx' => $idx, 'item' => $user];
			}
		}
		return NULL;
	}
}

if (!function_exists('userHasPrivilege')) {
	// pfSense auth.inc: TRUE when the user entry, or a group in config system/group whose 'member'
	// list holds the user's uid, lists $privid. For user-config-readonly only, uid 0 and members of
	// the 'admins' group never hold it (redmine #10492).
	function userHasPrivilege($userent, $privid = false) {
		if (!$privid || !is_array($userent)) {
			return FALSE;
		}
		$privs = $userent['priv'] ?? [];
		$admin = ($userent['uid'] ?? NULL) === '0';
		foreach ($GLOBALS['config']['system']['group'] ?? [] as $group) {
			if (isset($userent['uid']) && in_array($userent['uid'], (array) ($group['member'] ?? []), TRUE)) {
				$privs = array_merge($privs, (array) ($group['priv'] ?? []));
				$admin = $admin || ($group['name'] ?? '') === 'admins';
			}
		}
		if ($privid === 'user-config-readonly' && $admin) {
			return FALSE;
		}
		return in_array($privid, $privs, TRUE);
	}
}

// --- pfb_collect_localip() doubles ---
//
// These support testing the local-IP collection logic off-appliance.
// Tests seed $GLOBALS['pfb_test_*'] maps; the doubles serve those values.

if (!function_exists('get_interfaces_with_gateway')) {
	// pfSense interfaces.inc: returns an array of friendly interface names that have
	// a gateway configured. Tests seed $GLOBALS['pfb_test_interfaces_with_gateway']
	// (a plain list of names, default []); absent the key → empty list.
	function get_interfaces_with_gateway() {
		return $GLOBALS['pfb_test_interfaces_with_gateway'] ?? [];
	}
}

if (!function_exists('interface_has_gateway')) {
	// pfSense interfaces.inc: TRUE for an interface that reaches the Internet through a gateway (a WAN-type
	// one), FALSE for a LAN-type one. Reads the same $GLOBALS['pfb_test_interfaces_with_gateway'] list as
	// get_interfaces_with_gateway() above.
	function interface_has_gateway($friendly) {
		return in_array($friendly, $GLOBALS['pfb_test_interfaces_with_gateway'] ?? [], TRUE);
	}
}

if (!function_exists('interface_has_gatewayv6')) {
	// pfSense interfaces.inc: the IPv6 twin of interface_has_gateway(). Reads $GLOBALS['pfb_test_interfaces_with_gatewayv6'].
	function interface_has_gatewayv6($friendly) {
		return in_array($friendly, $GLOBALS['pfb_test_interfaces_with_gatewayv6'] ?? [], TRUE);
	}
}

if (!function_exists('get_staticroutes')) {
	// pfSense util.inc: the static routes of config.xml (staticroutes/route) that are subnets, without the
	// disabled ones when $returnenabledroutesonly (alias expansion is not modelled).
	function get_staticroutes($returnsubnetsonly = false, $returnhostnames = false, $returnenabledroutesonly = false) {
		$routes = [];
		foreach (config_get_path('staticroutes/route', []) as $route) {
			if (($returnenabledroutesonly && isset($route['disabled'])) || !is_subnet($route['network'] ?? '')) {
				continue;
			}
			$routes[] = $route;
		}
		return $returnsubnetsonly ? array_column($routes, 'network') : $routes;
	}
}

if (!function_exists('lookup_gateway_interface_by_name')) {
	// pfSense gwlb.inc: the friendly interface a gateway name sits on, FALSE for an unknown gateway. Tests seed
	// $GLOBALS['pfb_test_gateway_interfaces'] (map of gateway name => friendly interface name, default []).
	function lookup_gateway_interface_by_name($name) {
		return $GLOBALS['pfb_test_gateway_interfaces'][$name] ?? false;
	}
}

if (!function_exists('find_interface_ip')) {
	// pfSense interfaces.inc: the primary IPv4 address of a real interface, or null when it has none.
	// Tests seed $GLOBALS['pfb_test_find_interface_ip'] (map of real interface => address, default []).
	function find_interface_ip($interface, $flush = false) {
		return $GLOBALS['pfb_test_find_interface_ip'][$interface] ?? null;
	}
}

if (!function_exists('find_interface_ipv6')) {
	// pfSense interfaces.inc: the preferred non-link-local IPv6 address of a real interface, or null when it has none.
	// Tests seed $GLOBALS['pfb_test_find_interface_ipv6'] (map of real interface => address, default []).
	function find_interface_ipv6($interface, $flush = false) {
		return $GLOBALS['pfb_test_find_interface_ipv6'][$interface] ?? null;
	}
}

if (!function_exists('get_configured_interface_list_by_realif')) {
	// pfSense interfaces.inc: real interface => friendly name, of the enabled interfaces.
	// Tests seed $GLOBALS['pfb_test_realif_list'] (default []).
	function get_configured_interface_list_by_realif($with_disabled = false) {
		return $GLOBALS['pfb_test_realif_list'] ?? [];
	}
}

if (!function_exists('get_interface_ip')) {
	// pfSense interfaces.inc: returns the runtime IPv4 address for a friendly interface
	// name, or null when unconfigured. lo0 defaults to native IPv4; an explicit null models an IPv6-only host.
	function get_interface_ip($interface = 'wan', $gateways_status = false) {
		$map = $GLOBALS['pfb_test_interface_ip'] ?? [];
		return array_key_exists($interface, $map) ? $map[$interface] : ($interface === 'lo0' ? '127.0.0.1' : null);
	}
}

if (!function_exists('get_interface_ipv6')) {
	// pfSense interfaces.inc: returns the runtime IPv6 address for a friendly interface
	// name, or null when unconfigured. Tests seed $GLOBALS['pfb_test_configured_ipv6']
	// (map of name => ipv6 string, default []); absent key → null.
	function get_interface_ipv6($interface = 'wan', $flush = false, $linklocal_fallback = false, $gateways_status = false) {
		$map = $GLOBALS['pfb_test_configured_ipv6'] ?? [];
		return $map[$interface] ?? null;
	}
}

if (!function_exists('get_interface_subnetv6')) {
	// pfSense interfaces.inc: returns the runtime IPv6 prefix length (integer as string)
	// for a friendly interface name, or null when unconfigured. Tests seed
	// $GLOBALS['pfb_test_interface_subnetv6'] (map of name => bits string, default []).
	// As upstream, '_vip<uniqid>' answers with the prefix length of that virtual IP.
	function get_interface_subnetv6($interface = 'wan') {
		$map = $GLOBALS['pfb_test_interface_subnetv6'] ?? [];
		foreach (config_get_path('virtualip/vip', []) as $vip) {
			if (isset($vip['uniqid']) && $interface === "_vip{$vip['uniqid']}") {
				return $vip['subnet_bits'] ?? null;
			}
		}
		return $map[$interface] ?? null;
	}
}

if (!function_exists('link_interface_to_bridge')) {
	// pfSense interfaces.inc: the bridge that friendly interface $int is a member of, or null.
	function link_interface_to_bridge($int) {
		foreach (config_get_path('bridges/bridged', []) as $bridge) {
			if (in_array($int, explode(',', $bridge['members']))) {
				return $bridge['bridgeif'];
			}
		}
		return null;
	}
}

if (!function_exists('get_interface_subnet')) {
	// pfSense interfaces.inc: returns the runtime IPv4 prefix length (integer as string)
	// for a friendly interface name, or null when unconfigured. Tests seed
	// $GLOBALS['pfb_test_interface_subnet'] (map of name => bits string, default []).
	function get_interface_subnet($interface = 'wan') {
		$map = $GLOBALS['pfb_test_interface_subnet'] ?? [];
		return $map[$interface] ?? null;
	}
}

if (!function_exists('get_dynamic_nameservers')) {
	// pfSense system.inc: the DNS servers learned from DHCP/PPP/OpenVPN. Tests seed $GLOBALS['pfb_test_dynamic_nameservers']. Default → [].
	function get_dynamic_nameservers($iface = '') {
		return $GLOBALS['pfb_test_dynamic_nameservers'] ?? [];
	}
}

if (!function_exists('get_configured_ipv6_addresses')) {
	// pfSense interfaces.inc: returns a map of friendly-interface-name => runtime-IPv6-addr
	// for every interface that currently has an IPv6 address (incl. track6/dhcp6/SLAAC).
	// Tests seed $GLOBALS['pfb_test_configured_ipv6'] (same map the per-interface
	// get_interface_ipv6() reads from, so one seed covers both). Default → [].
	// As upstream, the IPv6 IP aliases and CARP addresses of virtualip/vip follow, keyed '_vip<uniqid>'.
	function get_configured_ipv6_addresses($linklocal_fallback = false) {
		$addresses = $GLOBALS['pfb_test_configured_ipv6'] ?? [];
		foreach (config_get_path('virtualip/vip', []) as $vip) {
			if (isset($vip['uniqid']) && in_array($vip['mode'] ?? '', ['ipalias', 'carp'], TRUE) && is_ipaddrv6($vip['subnet'] ?? '')) {
				$addresses["_vip{$vip['uniqid']}"] ??= inet_ntop(inet_pton($vip['subnet']));
			}
		}
		return $addresses;
	}
}

if (!function_exists('pfSense_get_ifaddrs')) {
	// pfSense PHP module: every address a REAL interface carries, as ['addrs' => [['addr' => ...], ...], 'addrs6' => ...],
	// or NULL for an interface the system does not have. Tests seed $GLOBALS['pfb_test_ifaddrs'] (real name => addresses).
	function pfSense_get_ifaddrs(string $interface): ?array {
		$addresses = $GLOBALS['pfb_test_ifaddrs'][$interface] ?? NULL;
		if ($addresses === NULL) {
			return NULL;
		}
		$rows = static fn (string $family): array => array_map(static fn (string $ip): array => ['addr' => $ip], array_values(array_filter($addresses, $family)));
		return ['addrs' => $rows('is_ipaddrv4'), 'addrs6' => $rows('is_ipaddrv6')];
	}
}

if (!function_exists('gen_subnetv6')) {
	// pfSense util.inc: given an IPv6 address and a prefix-length integer/string,
	// return the BARE network address (no prefix-length suffix). This matches the
	// real pfSense gen_subnetv6() behaviour — it returns just the masked address
	// (e.g. "2001:db8:1:2::"), NOT "addr/bits".  Callers that need CIDR notation
	// must append "/{$bits}" themselves (see pfb_collect_localip()).
	function gen_subnetv6($ipaddr, $bits) {
		$bits = (int) $bits;
		if ($bits < 0 || $bits > 128) {
			return '';
		}
		$packed = @inet_pton((string) $ipaddr);
		if ($packed === false) {
			return '';
		}
		// Build a 128-bit mask with $bits leading 1s.
		$mask   = str_repeat("\xff", (int) ($bits / 8));
		$remain = $bits % 8;
		if ($remain > 0) {
			$mask .= chr(0xff & (0xff << (8 - $remain)));
		}
		$mask = str_pad($mask, 16, "\x00");
		// AND each byte of the address with the mask.
		$net = '';
		for ($i = 0; $i < 16; $i++) {
			$net .= chr(ord($packed[$i]) & ord($mask[$i]));
		}
		// Return bare network address only — NO "/{$bits}" suffix (matches pfSense).
		return inet_ntop($net);
	}
}

if (!function_exists('subnetv4_expand')) {
	// pfSense util.inc: expand a CIDR subnet (e.g. '192.168.1.0/24') to a flat array
	// of all host IP strings in that range. Faithful but capped at 65536 hosts so an
	// accidental wide subnet can't OOM a test run.
	function subnetv4_expand($subnet) {
		if (strpos($subnet, '/') === false) {
			return [];
		}
		[$ip, $bits] = explode('/', $subnet, 2);
		$bits = (int) $bits;
		if ($bits < 0 || $bits > 32) {
			return [];
		}
		$base  = ip2long($ip);
		if ($base === false) {
			return [];
		}
		$count = 1 << (32 - $bits);
		// Mask to the network address.
		$mask  = $bits === 0 ? 0 : (~0 << (32 - $bits));
		$base  = $base & $mask;
		// Cap to avoid OOM in tests.
		$cap = min($count, 65536);
		$out = [];
		for ($i = 0; $i < $cap; $i++) {
			$out[] = long2ip($base + $i);
		}
		return $out;
	}
}

if (!function_exists('ip_in_subnet')) {
	// pfSense util.inc: TRUE when $addr falls within $subnet (supports both IPv4 and IPv6).
	// Faithful implementation using inet_pton for both families.
	function ip_in_subnet($addr, $subnet) {
		if (strpos($subnet, '/') === false) {
			return false;
		}
		[$net_addr, $bits_raw] = explode('/', $subnet, 2);

		// ADR-53 review finding H3: real pfSense gates ip_in_subnet() on
		// is_subnetv4()/is_subnetv6(), whose shared is_subnet() (util.inc)
		// requires the mask to match `\d{1,3}` (digits only -- no sign, no
		// decimal point) and be <= 32 (v4) / <= 128 (v6). The previous version
		// of this double coerced the mask via a bare (int) cast with no range
		// check, so a malformed mask silently fell through as either an exact-
		// host match (an out-of-range mask like '/33') or "matches EVERY
		// address" (a non-numeric mask like '/abc', which (int) coerces to 0)
		// -- real pfSense rejects both outright (always FALSE). This matters
		// because pfb_ip_covering_entry() and pfb_live_punch_plan() use this
		// double under PHPUnit: a wrong one could hide a match that is too wide.
		if (!preg_match('/^\d{1,3}$/', $bits_raw)) {
			return false;
		}
		$bits = (int) $bits_raw;

		$addr_packed = @inet_pton((string) $addr);
		$net_packed  = @inet_pton((string) $net_addr);
		if ($addr_packed === false || $net_packed === false) {
			return false;
		}
		$len = strlen($addr_packed);
		if ($len !== strlen($net_packed)) {
			// Different address families.
			return false;
		}
		if ($bits > $len * 8) {
			// Out-of-range mask for this family (e.g. v4 '/33', v6 '/129').
			return false;
		}
		// Compare $bits leading bits.
		$full_bytes = (int) ($bits / 8);
		$rem        = $bits % 8;
		for ($i = 0; $i < $full_bytes; $i++) {
			if (ord($addr_packed[$i]) !== ord($net_packed[$i])) {
				return false;
			}
		}
		if ($rem > 0 && $full_bytes < $len) {
			$mask = 0xff & (0xff << (8 - $rem));
			if ((ord($addr_packed[$full_bytes]) & $mask) !== (ord($net_packed[$full_bytes]) & $mask)) {
				return false;
			}
		}
		return true;
	}
}

// --- ADR-35 Phase 1 doubles — VIP lifecycle + NAT/service management ---
//
// SPECIALNET_VIPS: pfSense constant (value 12) from globals.inc. Defined here for
// the runtime double layer (the PHPStan stubs/pfsense/globals.php value is for static
// analysis only and is not loaded at runtime off-appliance).
if (!defined('SPECIALNET_VIPS')) {
	define('SPECIALNET_VIPS', 12);
}
//
//
// pfb_manage_dnsbl_vip() calls interface_vip_bring_down() on disable and
// interface_ipalias_configure() on enable (after VIP create).
// The apply calls is_service_running(), restart_service() and stop_service().
// These are all pfSense runtime functions absent off-appliance; doubles here make
// the VIP/NAT oracle tests in DnsblMarkedVipTest runnable without a live box.

if (!function_exists('interface_vip_bring_down')) {
	// pfSense interfaces.inc: un-apply a VIP alias from the interface (live pf change).
	// Off-appliance: record the call for test inspection; no pf present.
	function interface_vip_bring_down($vip) {
		$GLOBALS['pfb_test_vip_bring_down_calls'][] = $vip;
		$GLOBALS['pfb_test_vip_live_calls'][] = ['down', $vip];	// one ordered log of both live calls
		return TRUE;
	}
}

if (!function_exists('interface_ipalias_configure')) {
	// pfSense interfaces.inc: apply a VIP alias to the interface (live pf change).
	// Off-appliance: record the call for test inspection; no pf present.
	function interface_ipalias_configure($vip) {
		$GLOBALS['pfb_test_ipalias_configure_calls'][] = $vip;
		$GLOBALS['pfb_test_vip_live_calls'][] = ['up', $vip];
		return TRUE;
	}
}

if (!function_exists('is_service_running')) {
	// pfSense service-utils.inc: TRUE when the named rc.d service is running.
	// Default TRUE so the 'if ($pfbupdate || !is_service_running())' block only
	// fires when $pfbupdate is TRUE (the NAT/config changed), matching real usage.
	// Tests can override via $GLOBALS['pfb_test_service_running'] (service => bool).
	function is_service_running($service, $ps = []) {
		$map = $GLOBALS['pfb_test_service_running'] ?? [];
		return (bool) ($map[$service] ?? TRUE);
	}
}

if (!function_exists('restart_service')) {
	// pfSense services.inc: restart a named rc.d service. Off-appliance nothing runs: the call is recorded
	// in $GLOBALS['pfb_test_service_calls'] and handed to an optional $GLOBALS['pfb_test_service_hook'] callable
	// ($fn, $service) so a test can snapshot state at call time (ordering assertions).
	function restart_service($service) {
		$GLOBALS['pfb_test_service_calls'][] = ['restart_service', $service];
		if (is_callable($GLOBALS['pfb_test_service_hook'] ?? NULL)) {
			$GLOBALS['pfb_test_service_hook']('restart_service', $service);
		}
		return TRUE;
	}
}

if (!function_exists('start_service')) {
	// pfSense services.inc: start a named rc.d service. Recorded like restart_service() above.
	function start_service($name, $after_sync = false) {
		$GLOBALS['pfb_test_service_calls'][] = ['start_service', $name];
		if (is_callable($GLOBALS['pfb_test_service_hook'] ?? NULL)) {
			$GLOBALS['pfb_test_service_hook']('start_service', $name);
		}
		return TRUE;
	}
}

if (!function_exists('filter_configure')) {
	// pfSense filter.inc: queue a filter reload (check_reload_status does it, asynchronously). Off-appliance nothing reloads: each call
	// is counted in $GLOBALS['pfb_test_filter_configure_calls'].
	function filter_configure() {
		$GLOBALS['pfb_test_filter_configure_calls'] = ($GLOBALS['pfb_test_filter_configure_calls'] ?? 0) + 1;
	}
}

if (!function_exists('stop_service')) {
	// pfSense services.inc: stop a named rc.d service. Recorded like restart_service() above.
	function stop_service($service) {
		$GLOBALS['pfb_test_service_calls'][] = ['stop_service', $service];
		if (is_callable($GLOBALS['pfb_test_service_hook'] ?? NULL)) {
			$GLOBALS['pfb_test_service_hook']('stop_service', $service);
		}
		return TRUE;
	}
}

if (!function_exists('get_interface_info')) {
	// pfSense pfsense-utils.inc: per-interface status array, or NULL for a name that is not a configured
	// interface (an IP entry, 'lo0'). Tests seed $GLOBALS['pfb_test_interface_info'] (name => ['status' =>
	// 'up'|'down'|'no carrier', 'enable' => bool]); an absent key reads as NULL, as upstream.
	function get_interface_info($ifdescr) {
		return $GLOBALS['pfb_test_interface_info'][$ifdescr] ?? NULL;
	}
}

if (!function_exists('get_configured_ip_addresses')) {
	// pfSense util.inc: map of friendly interface / VIP id => runtime IPv4 address (NULL when unconfigured).
	// Tests seed $GLOBALS['pfb_test_configured_ip_addresses']; default [].
	function get_configured_ip_addresses() {
		return $GLOBALS['pfb_test_configured_ip_addresses'] ?? [];
	}
}

if (!function_exists('cert_create')) {
	// pfSense cert.inc: generate a self-signed certificate and populate $cert['prv'/'crt'].
	// Off-appliance: write empty base64-encoded blobs so the caller's file_put_contents
	// has valid (though empty) data. Returns TRUE (success) so the error-log branch is
	// not triggered, keeping the test clean.
	function cert_create(&$cert, $caref, $keylen, $lifetime, $dn, $type = 'self-signed', $digest = 'sha256', $curve = '', $pkcs_alg = '') {
		$cert['prv'] = base64_encode('');
		$cert['crt'] = base64_encode('');
		return TRUE;
	}
}

if (!function_exists('get_configured_vip_list')) {
	// pfSense util.inc: map of VIP id ('_vip<uniqid>') => bare address (the row's subnet) for
	// every CARP and IP-alias VIP. Used by pfb_get_vips() and pfb_pick_free_vip().
	// Tests seed $GLOBALS['pfb_test_vip_list'] (map of id => addr); default empty map.
	// $family filters as upstream does: 'inet' keeps IPv4 addresses, 'inet6' IPv6, anything else all.
	function get_configured_vip_list($family = 'all', $type = '') {
		$list = $GLOBALS['pfb_test_vip_list'] ?? [];
		return match ($family) {
			'inet'  => array_filter($list, 'is_ipaddrv4'),
			'inet6' => array_filter($list, 'is_ipaddrv6'),
			default => $list,
		};
	}
}

if (!function_exists('get_possible_listen_ips')) {
	// pfSense interfaces.inc: the DNS Resolver's Network Interfaces, token => label: the configured interfaces (each with a
	// _lloc<if> link-local entry when asked), each virtual IP as _vip<uniqid> => address, then lo0. Off-appliance: every
	// interface counts as having a link-local address, and a VIP gets no " (descr)" suffix.
	function get_possible_listen_ips($include_ipv6_link_local = false) {
		$interfaces = get_configured_interface_with_descr();
		foreach ($include_ipv6_link_local ? $interfaces : [] as $iface => $descr) {
			$interfaces["_lloc{$iface}"] = "{$descr} IPv6 Link-Local";
		}
		foreach (get_configured_vip_list() as $vip => $address) {
			$interfaces[$vip] = $address;
		}
		$interfaces['lo0'] = 'Localhost';
		return $interfaces;
	}
}

if (!function_exists('get_specialnet')) {
	// pfSense util.inc: returns an associative array of special network names/
	// addresses (VIPs, loopback, etc.) indexed by their IP/address. Used by pfb_get_vips()
	// to filter VIPs to only the ones in the SPECIALNET_VIPS set.
	// Tests seed $GLOBALS['pfb_test_specialnet'] (addr => label); default lists every
	// address from pfb_test_vip_list with pfSense's SPECIALNET_VIPS label "<address> (<descr>)",
	// the descr taken from the virtualip/vip row at that address ('' when none).
	function get_specialnet($interface = '', $types = []) {
		// If a test has explicitly seeded this, use it.
		if (isset($GLOBALS['pfb_test_specialnet'])) {
			return $GLOBALS['pfb_test_specialnet'];
		}
		$descr = array_column(config_get_path('virtualip/vip', []), 'descr', 'subnet');
		$map = [];
		foreach ($GLOBALS['pfb_test_vip_list'] ?? [] as $addr) {
			$map[$addr] = "{$addr} (" . ($descr[$addr] ?? '') . ')';
		}
		return $map;
	}
}

if (!function_exists('where_is_ipaddr_configured')) {
	// pfSense interfaces.inc: returns a list of interface names where $addr is configured
	// (including subnet membership). Used by pfb_pick_free_vip()
	// to detect VIP/subnet overlap.
	//
	// Seedable for picker tests: if $GLOBALS['pfb_test_configured_subnets'] is set to an
	// array of CIDR strings (e.g. ['10.0.0.0/8']), returns ['seeded'] (non-empty = "conflict")
	// when $ip falls inside any of them; otherwise returns [] (no conflict). When the global
	// is unset, always returns [] — preserving the off-appliance default so existing tests
	// are unaffected. Only IPv4 CIDRs are supported for seeding (the picker test is v4-only).
	function where_is_ipaddr_configured($ip, $ignore_if = '', $check_localip = FALSE, $check_subnets = FALSE, $cidrprefix = '') {
		$subnets = $GLOBALS['pfb_test_configured_subnets'] ?? null;
		if ($subnets === null) {
			return [];
		}
		$ip_long = ip2long($ip);
		if ($ip_long === FALSE) {
			// IPv6 address or unparseable — no subnet seed support; treat as free.
			return [];
		}
		foreach ($subnets as $cidr) {
			[$net, $bits] = explode('/', $cidr, 2) + [1 => '32'];
			$bits = $check_subnets ? $bits : '32'; // the interface's own address alone
			$net_long = ip2long($net);
			if ($net_long === FALSE) {
				continue;
			}
			$mask = $bits === '32' ? 0xFFFFFFFF : ~((1 << (32 - (int) $bits)) - 1);
			// Cast to unsigned 32-bit via sprintf round-trip to avoid sign-bit issues.
			$mask      = (int) sprintf('%u', $mask & 0xFFFFFFFF);
			$net_long  = (int) sprintf('%u', $net_long & 0xFFFFFFFF);
			$ip_masked = (int) sprintf('%u', $ip_long & 0xFFFFFFFF);
			if (($ip_masked & $mask) === ($net_long & $mask)) {
				return ['seeded'];
			}
		}
		return [];
	}
}

if (!function_exists('is_validaliasname')) {
	// pfSense util.inc: alias names are alphanumeric + underscore, max 32 chars,
	// must not start with a digit.
	function is_validaliasname($name, $return_message = false, $object = 'alias') {
		if (!is_string($name) || $name === '') {
			return FALSE;
		}
		if (strlen($name) > 32) {
			return FALSE;
		}
		return (bool) preg_match('/^[a-zA-Z_][a-zA-Z0-9_]*$/', $name);
	}
}

if (!function_exists('is_alias')) {
	// pfSense util.inc: TRUE if a firewall alias with this name exists. Off-appliance,
	// resolve against the seeded $GLOBALS['pfb_test_aliases'] name list (empty by default).
	function is_alias($name) {
		return in_array((string) $name, $GLOBALS['pfb_test_aliases'] ?? [], TRUE);
	}
}

if (!function_exists('alias_get_type')) {
	// pfSense util.inc: return the 'type' of the named firewall alias, or '' when no
	// alias of that name exists. RESERVED SYSTEM TABLE NAMES TAKE PRECEDENCE over the
	// configuration (get_reserved_table_names(), matched case-insensitively) — the 8
	// static entries below are byte-identical across CE 2.8.0..master (globals.inc
	// $reserved_table_names, verified 2026-07-07; upstream can register more at runtime
	// via add_reserved_table()). Then config-based (reads aliases/alias via
	// config_get_path) — NOT the $aliastable cache that is_alias() uses.
	function alias_get_type($name) {
		$reserved = [
			'bogons'          => 'urltable',
			'bogonsv6'        => 'urltable',
			'sshguard'        => 'host',
			'snort2c'         => 'host',
			'virusprot'       => 'host',
			'vpn_networks'    => 'network',
			'negate_networks' => 'network',
			'tonatsubnets'    => 'network',
		];
		$lower = strtolower((string) $name);
		if (isset($reserved[$lower])) {
			return $reserved[$lower];
		}
		foreach (config_get_path('aliases/alias', []) as $a) {
			if (($a['name'] ?? '') === (string) $name) {
				return (string) ($a['type'] ?? '');
			}
		}
		return '';
	}
}

if (!function_exists('phpsession_begin')) {
	function phpsession_begin(): void {}
}

if (!function_exists('phpsession_end')) {
	function phpsession_end(bool $write = FALSE): void {}
}

if (!function_exists('print_info_box')) {
	// pfSense guiconfig.inc: print an alert box. Off-appliance, record [message, class] in
	// $GLOBALS['pfb_test_info_boxes'] (when a test seeds it) so a page region's boxes can be asserted.
	function print_info_box($msg, $class = 'alert-warning', $btnname = 'close') {
		if (isset($GLOBALS['pfb_test_info_boxes'])) {
			$GLOBALS['pfb_test_info_boxes'][] = [$msg, $class];
		}
	}
}

if (!function_exists('display_top_tabs')) {
	// pfSense guiconfig.inc: print a tab row. Off-appliance, record [rows, info boxes shown before it] in
	// $GLOBALS['pfb_test_top_tabs'] (when a test seeds it) so a page's rows and their order against its boxes can be asserted.
	function display_top_tabs(& $tab_array, $no_drop_down = false, $type = 'pills', $usepost = "") {
		if (isset($GLOBALS['pfb_test_top_tabs'])) {
			$GLOBALS['pfb_test_top_tabs'][] = [$tab_array, count($GLOBALS['pfb_test_info_boxes'] ?? [])];
		}
	}
}

if (!function_exists('get_configured_interface_with_descr')) {
	// pfSense interfaces.inc: returns a map of interface_name => friendly description.
	// Off-appliance, use pfb_test_interfaces if seeded; otherwise return an empty map.
	function get_configured_interface_with_descr($all = FALSE, $filter = FALSE) {
		return $GLOBALS['pfb_test_interfaces'] ?? [];
	}
}

if (!function_exists('cert_build_list')) {
	// pfSense certs.inc: refid => descr of the certificates the selector offers. Off-appliance: every
	// $GLOBALS['config']['cert'] entry with a private key (the key/digest compatibility test is not mirrored).
	function cert_build_list($type = 'cert', $consumer = '', $selectsource = false, $addnone = false) {
		$list = [];
		foreach ((array) config_get_path($type, []) as $cert) {
			if (!empty($cert['prv'])) {
				$list[$cert['refid']] = $cert['descr'];
			}
		}
		return $list;
	}
}

if (!function_exists('ipsec_enabled')) {
	// pfSense ipsec.inc: TRUE iff an IPsec phase1 entry is configured. pfb_build_if_list()
	// calls it to decide whether to add the synthetic 'enc0' interface; no IPsec config
	// exists off-appliance, so FALSE is the faithful answer.
	function ipsec_enabled() {
		return false;
	}
}

// --- ADR-38 Phase 3 doubles ---

if (!function_exists('system_syslogd_start')) {
	// pfSense syslog.inc: (re)start syslogd, processing package <logging> elements
	// to add extra sockets and routing drop-ins.  Off-appliance this is a no-op:
	// we never assert syslogd restarts in the unit-test suite (that is the live-VM
	// smoke's job).  The call in pfblockerng_install.inc therefore resolves safely.
	function system_syslogd_start(bool $sighup = false): void {
		// No-op off-appliance.
	}
}

// --- issue #1769: logger() capture double ---
//
// pfSense core's logger() (Plus/master) and extra.inc's own function_exists()-guarded
// CE-compat fallback (pfblockerng_extra.inc, for released CE <= 2.8.1) both ultimately
// call the REAL syslog() -- genuinely uncapturable off-appliance (no portable syslog
// read-back in CI/dev boxes). Record each call instead so tests can assert on it
// directly. Defining logger() HERE means extra.inc's function_exists('logger') guard
// sees it already defined and never defines its own fallback -- bootstrap.php's
// "Coupling caveat" note flags exactly this: it drops `logger` from the package
// function inventory golden snapshot (regenerated alongside this double, same commit).
if (!function_exists('logger')) {
	function logger(int $priority, mixed $message, ?string $prefix = null, ?int $facilities = null): void {
		$GLOBALS['pfb_test_logger_calls'][] = [
			'priority' => $priority,
			'message'  => is_string($message) ? $message : var_export($message, true),
			'prefix'   => $prefix,
		];
	}
}

// --- mwexec_bg() capture double (issue #3452) ---
//
// Records each backgrounded command instead of spawning it, so tests can assert what the package
// would have started.
if (!function_exists('mwexec_bg')) {
	function mwexec_bg($command, $clearsigmask = false): void {
		$GLOBALS['pfb_test_mwexec_bg'][] = $command;
	}
}

// --- mwexec() capture double (issue #3561) ---
//
// pfSense util.inc runs a command and returns its exit status. Records each command in $GLOBALS['pfb_test_mwexec'] and
// answers with the status $GLOBALS['pfb_test_mwexec_hook'](command) returns (the hook also stands in for what the command does).
if (!function_exists('mwexec')) {
	function mwexec($command, $nologentry = false, $clearsigmask = false, $background = false) {
		$GLOBALS['pfb_test_mwexec'][] = $command;
		return is_callable($GLOBALS['pfb_test_mwexec_hook'] ?? NULL) ? (int) $GLOBALS['pfb_test_mwexec_hook']($command) : 0;
	}
}

// --- pfb_tracker() doubles (#482) ---
//
// pfb_tracker() calls four pfSense interface helpers that have no off-appliance
// equivalent and were not previously exercised by the unit suite.  These minimal
// doubles make pfb_tracker() callable in tests; each is seedable via $GLOBALS so
// tests can control the char-sum and thus the natural tracker ID.

if (!function_exists('get_real_interface')) {
	// pfSense interfaces.inc: map friendly interface name to the real OS interface
	// (e.g. 'lan' -> 'em1').  Tests seed $GLOBALS['pfb_test_real_interface'] (map
	// of name => real-name, or NULL: pfSense's answer for an interface that is not configured); absent key returns the input
	// unchanged (identity). $GLOBALS['pfb_test_real_interface_inet6'] overrides the map for $type 'inet6' (a 6rd or 6to4
	// WAN answers <name>_stf there).
	function get_real_interface($interface = 'wan', $type = '') {
		$v6 = $GLOBALS['pfb_test_real_interface_inet6'] ?? [];
		if ($type === 'inet6' && array_key_exists($interface, $v6)) {
			return $v6[$interface];
		}
		$map = $GLOBALS['pfb_test_real_interface'] ?? [];
		return array_key_exists($interface, $map) ? $map[$interface] : $interface;
	}
}

if (!function_exists('guess_interface_from_ip')) {
	// pfSense interfaces.inc: the device of the route to an address, FALSE without one. pfSense puts the address into a shell
	// command as it is. Tests seed $GLOBALS['pfb_test_route_interface'].
	function guess_interface_from_ip($ipaddress) {
		return $GLOBALS['pfb_test_route_interface'] ?? FALSE;
	}
}

if (!function_exists('ipsec_dump_spd')) {
	// pfSense ipsec.inc: the kernel's IPsec policies, as setkey prints them. Tests seed $GLOBALS['pfb_test_ipsec_spd'].
	function ipsec_dump_spd() {
		return $GLOBALS['pfb_test_ipsec_spd'] ?? [];
	}
}

if (!function_exists('get_interface_mtu')) {
	// pfSense interfaces.inc: the MTU of a REAL interface, or an empty value when unknown. Tests seed
	// $GLOBALS['pfb_test_interface_mtu'] (map of real-name => MTU); absent key: a 1500-byte interface, loopback 16384.
	function get_interface_mtu($interface) {
		return $GLOBALS['pfb_test_interface_mtu'][$interface] ?? ($interface === 'lo0' ? '16384' : '1500');
	}
}

if (!function_exists('get_configured_interface_list')) {
	// pfSense util.inc: name => name of every enabled, assigned interface. Tests seed $GLOBALS['pfb_test_interfaces']
	// (the map get_configured_interface_with_descr() reads); absent: the one interface every box has, `lan`.
	function get_configured_interface_list($with_disabled = false) {
		$names = array_keys($GLOBALS['pfb_test_interfaces'] ?? ['lan' => 'LAN']);
		return array_combine($names, $names);
	}
}

if (!function_exists('is_numericint')) {
	// pfSense util.inc: TRUE for an integer or a string of digits.
	function is_numericint($arg) {
		return is_int($arg) || (is_string($arg) && ctype_digit($arg));
	}
}

if (!function_exists('unbound_acls_config')) {
	// pfSense unbound.inc: writes <unbound chroot><$cfgsubdir>/access_lists.conf from the in-memory Resolver (its active_interface,
	// the automatic-rows switch and the Access Lists). Records each call's subdirectory and the Resolver as it was then.
	function unbound_acls_config($cfgsubdir = '') {
		$GLOBALS['pfb_test_unbound_acls_calls'][] = ['subdir' => $cfgsubdir, 'unbound' => config_get_path('unbound')];
		if (isset($GLOBALS['pfb_test_unbound_acls_throw'])) {
			throw $GLOBALS['pfb_test_unbound_acls_throw'];
		}
	}
}

if (!function_exists('unbound_auto_ednsbufsize')) {
	// pfSense unbound.inc, CE 2.8.0 (ed6c2eb8) and master (9363ac5b): the automatic edns-buffer-size, the smallest MTU of
	// the given interface names (all configured ones when the list is empty or holds `all`) minus the IPv4 and UDP
	// headers, floored at 1232 when an interface that set a new minimum has IPv6, else 512. With no argument it reads the
	// live active_interface, as pfSense does.
	function unbound_auto_ednsbufsize($active_interfaces = null) {
		if (!is_array($active_interfaces)) {
			$active_interfaces = array_filter(explode(',', (string) config_get_path('unbound/active_interface')));
		}
		if (empty($active_interfaces) || in_array('all', $active_interfaces)) {
			$active_interfaces = get_configured_interface_list();
		}
		$active_ipv6_interface = false;
		$interface_mtu_minimum = null;
		foreach ($active_interfaces as $interface) {
			$interface_mtu = get_interface_mtu(get_real_interface($interface));
			if (empty($interface_mtu) || !is_numericint($interface_mtu)) {
				continue;
			}
			if ((!isset($interface_mtu_minimum)) || ($interface_mtu < $interface_mtu_minimum)) {
				$interface_mtu_minimum = $interface_mtu;
				if (!$active_ipv6_interface && get_interface_ipv6($interface)) {
					$active_ipv6_interface = true;
				}
			}
		}
		$buffer_size = isset($interface_mtu_minimum) ? ($interface_mtu_minimum - 68) : 0;
		$buffer_size_minimum = $active_ipv6_interface ? 1232 : 512;
		return max($buffer_size, $buffer_size_minimum);
	}
}

if (!function_exists('ip2long32')) {
	// pfSense util.inc: like ip2long() but returns an UNSIGNED 32-bit integer
	// (avoids sign issues on 64-bit PHP where ip2long returns a signed int for
	// addresses >= 128.0.0.0).  Faithful: cast the signed result to unsigned via
	// sprintf('%u').
	function ip2long32($ip) {
		$long = ip2long((string) $ip);
		if ($long === false) {
			return 0;
		}
		return (int) sprintf('%u', $long);
	}
}

// ADR-53 P8: pfb_v4_carve_single() (pfblockerng_extra.inc) calls the REAL
// pfSense long2ip32() to render the gap-range endpoints it feeds into
// ip_range_to_subnet_array() -- never redefined in production code.
// Off-appliance it doesn't exist, so it needs a faithful double.
//
// Upstream body verified BYTE-IDENTICAL at the same three dated refs already
// established for ip_range_to_subnet_array() above (src/etc/inc/util.inc;
// CLAUDE.md "Resolve pfSense-provided PHP functions from upstream"): CE 2.8.0
// (ed6c2eb84595aab998c3b3efaf16d226bd62c38d), CE 2.8.1
// (97f9eb5c819fd7f0c5f232d2581e5080be1cb18a), master tip
// (9363ac5b8651a1c7a333180425ce7719070f95f9). On 64-bit PHP (PHP_INT_SIZE ==
// 8, our test environment and the pfSense appliance target) the 32-bit-ARM
// branch never runs, so the double omits it and mirrors only the live path.
if (!function_exists('long2ip32')) {
	function long2ip32($ip) {
		return long2ip($ip & 0xFFFFFFFF);
	}
}

if (!function_exists('find_interface_subnet')) {
	// pfSense interfaces.inc: returns the IPv4 prefix-length (as a string) for the
	// REAL interface name (i.e. after get_real_interface() has resolved it).
	// Tests seed $GLOBALS['pfb_test_find_interface_subnet'] (map of real-name =>
	// bits string, default []); absent key returns null.
	function find_interface_subnet($real_interface) {
		$map = $GLOBALS['pfb_test_find_interface_subnet'] ?? [];
		return $map[$real_interface] ?? null;
	}
}

if (!function_exists('find_interface_subnetv6')) {
	// pfSense interfaces.inc: IPv6 counterpart of find_interface_subnet.
	// Tests seed $GLOBALS['pfb_test_find_interface_subnetv6'] (map of real-name =>
	// bits string, default []); absent key returns null.
	function find_interface_subnetv6($real_interface) {
		$map = $GLOBALS['pfb_test_find_interface_subnetv6'] ?? [];
		return $map[$real_interface] ?? null;
	}
}

if (!function_exists('isvalidpid')) {
	// pfSense util.inc: TRUE when the pidfile names a live process. Test double: liveness is
	// controlled per pidfile via $GLOBALS['pfb_test_valid_pids'] (map of pidfile => bool or a
	// callable(): bool for a per-call sequence, default []); an absent key reads as not running.
	function isvalidpid($pidfile) {
		$v = $GLOBALS['pfb_test_valid_pids'][$pidfile] ?? FALSE;
		return is_callable($v) ? (bool) $v() : !empty($v);
	}
}

if (!function_exists('sigkillbypid')) {
	// pfSense util.inc: signal the live PID named by a validated pidfile. Tests seed
	// an optional effect and observe calls through the same pattern as sigkillbyname().
	function sigkillbypid($pidfile, $sig) {
		$GLOBALS['pfb_test_sigkillbypid_calls'][] = array($pidfile, $sig);
		$effect = $GLOBALS['pfb_test_sigkillbypid_effect'] ?? NULL;
		if (is_callable($effect)) {
			$effect($pidfile, $sig);
		}
		return 0;
	}
}

// --- ADR-61 Phase 3 doubles: pfb_dnsbl_converged() + pfb_reload_unbound() restart path ---

if (!function_exists('is_process_running')) {
	// pfSense util.inc: TRUE when a process by that name has a live PID. Tests seed
	// $GLOBALS['pfb_test_process_running'][$process] with either a bool (constant
	// answer) or a callable(): bool (a per-call sequence, e.g. "running, then
	// stopped, then running again"). Default FALSE -- a dev/CI box never has a real
	// 'unbound' process, matching every call site's real off-appliance behaviour;
	// every test that needs it "up" sets the override explicitly.
	function is_process_running($process) {
		$v = $GLOBALS['pfb_test_process_running'][$process] ?? FALSE;
		return is_callable($v) ? (bool) $v() : (bool) $v;
	}
}

if (!function_exists('sigkillbyname')) {
	// pfSense util.inc: signal every process matching a name. The stop-timeout
	// escalation in pfb_stop_start_unbound() (issue #3055) reaches this; tests seed
	// $GLOBALS['pfb_test_sigkillbyname_effect'] with a callable(string $name, string
	// $sig): void to model what the signal does to
	// $GLOBALS['pfb_test_process_running']. Calls are recorded in
	// $GLOBALS['pfb_test_sigkillbyname_calls'] as [name, signal] pairs.
	function sigkillbyname($procname, $sig) {
		$GLOBALS['pfb_test_sigkillbyname_calls'][] = array($procname, $sig);
		$effect = $GLOBALS['pfb_test_sigkillbyname_effect'] ?? NULL;
		if (is_callable($effect)) {
			$effect($procname, $sig);
		}
		return 0;
	}
}

// --- pfb_remove_states() doubles (#702/#705) ---
//
// The kill-states validation walk (pfb_remove_states) reaches two util.inc
// helpers with no prior double: the RFC1918/CGN class check on the IPv4 branch
// and the DNS-server suppression source. Both are needed so the REAL function
// runs off-appliance (the pfctl boundary itself is the committed
// fixtures/fake_pfctl.sh stub).

if (!function_exists('is_private_ip')) {
	// pfSense util.inc: TRUE when the IPv4 address falls within a private range.
	// Faithful port of the upstream list-walk over ip_in_subnet().
	function is_private_ip($iptocheck) {
		foreach (['10.0.0.0/8', '100.64.0.0/10', '172.16.0.0/12', '192.168.0.0/16'] as $private) {
			if (ip_in_subnet($iptocheck, $private)) {
				return true;
			}
		}
		return false;
	}
}

if (!function_exists('get_dns_servers')) {
	// pfSense util.inc: the system's configured DNS servers. Test double: seedable
	// via $GLOBALS['pfb_test_dns_servers'] (default: none configured).
	function get_dns_servers() {
		return $GLOBALS['pfb_test_dns_servers'] ?? [];
	}
}

// --- ADR-53 P5 doubles: pure IPv6 CIDR set-subtraction engine ---
//
// pfb_cidr_subtract_v6()/pfb_suppress_file_v6() (pfblockerng_extra.inc) call the
// REAL pfSense ip_range_to_subnet_array() on-appliance -- it is never redefined
// in production code. Off-appliance it doesn't exist, so it needs a faithful
// double here.
//
// Upstream body verified BYTE-IDENTICAL at three dated refs on the public
// pfsense/pfsense mirror (src/etc/inc/util.inc; CLAUDE.md "Resolve pfSense-
// provided PHP functions from upstream"):
//   - CE 2.8.0 (min supported)  -- ed6c2eb84595aab998c3b3efaf16d226bd62c38d,
//     the youngest master commit at/before the 2025-05-28 release.
//   - CE 2.8.1 (latest released) -- 97f9eb5c819fd7f0c5f232d2581e5080be1cb18a,
//     the youngest master commit at/before the 2025-09-04 release.
//   - master tip -- 9363ac5b8651a1c7a333180425ce7719070f95f9 (2026-03-31).
// ip_range_to_subnet_array()'s body below is VENDORED VERBATIM from that
// source (its own doc comment kept intact). Its two callees --
// ip6_to_bin()/bin_to_compressed_ip6() -- use PEAR's Net_IPv6
// (Uncompress()/compress()) upstream, which doesn't exist off-appliance (the
// same "no PEAR off-appliance" constraint as is_ipaddrv6() above), so those two
// are faithful REIMPLEMENTATIONS using PHP's builtin inet_pton()/inet_ntop():
// packing/unpacking the same 128-bit value produces byte-identical
// binary-string / canonical-compressed output to the PEAR routines for any
// address inet_pton() itself accepts (RFC 5952 compression is exactly what
// inet_ntop() already implements).

if (!function_exists('ip6_to_bin')) {
	// FAITHFUL REIMPLEMENTATION (no PEAR off-appliance): pack the address with
	// inet_pton() and expand every byte to 8 bits, producing the same 128-char
	// '0'/'1' string upstream's Net_IPv6::Uncompress()+base_convert() loop does.
	function ip6_to_bin($ip) {
		// Mirror Net_IPv6::removeNetmaskSpec(): drop a trailing "/prefix" if present.
		$slash = strpos($ip, '/');
		if ($slash !== false) {
			$ip = substr($ip, 0, $slash);
		}
		$packed = @inet_pton($ip);
		if ($packed === false) {
			return '';
		}
		$bin = '';
		foreach (str_split($packed) as $byte) {
			$bin .= sprintf('%08b', ord($byte));
		}
		return $bin;
	}
}

if (!function_exists('bin_to_compressed_ip6')) {
	// FAITHFUL REIMPLEMENTATION (no PEAR off-appliance): pack the 128-bit binary
	// string back into 16 raw bytes and let inet_ntop() render the canonical
	// (RFC 5952) compressed form -- the same output Net_IPv6::compress() gives.
	function bin_to_compressed_ip6($bin) {
		$bin = str_pad($bin, 128, '0', STR_PAD_LEFT);
		$packed = '';
		foreach (str_split($bin, 8) as $byte_bin) {
			$packed .= chr(bindec($byte_bin));
		}
		return inet_ntop($packed);
	}
}

if (!function_exists('is_iprange')) {
	// pfSense util.inc, VENDORED VERBATIM: 4 or 6 for an "a-b" range of one family, else false.
	// Body byte-identical at CE 2.8.0 (ed6c2eb84595), CE 2.8.1 (97f9eb5c819f) and master
	// (62d7ebfacbdd, 2026-03-17) on the public pfsense/pfsense mirror.
	function is_iprange($range) {
		if (substr_count($range, '-') != 1) {
			return false;
		}
		list($ip1, $ip2) = explode ('-', $range);
		if (is_ipaddrv4($ip1) && is_ipaddrv4($ip2)) {
			return 4;
		}
		if (is_ipaddrv6($ip1) && is_ipaddrv6($ip2)) {
			return 6;
		}
		return false;
	}
}

if (!function_exists('ip_range_to_subnet_array')) {
	/*
	 * Convert an IPv4 or IPv6 IP range to an array of subnets which can contain the range.
	 * Algorithm and embodying code PD'ed by Stilez - enjoy as you like :-)
	 *
	 * Documented on pfsense dev list 19-20 May 2013. Summary:
	 *
	 * The algorithm looks at patterns of 0's and 1's in the least significant bit(s), whether IPv4 or IPv6.
	 * These are all that needs checking to identify a _guaranteed_ correct, minimal and optimal subnet array.
	 *
	 * As a result, string/binary pattern matching of the binary IP is very efficient. It uses just 2 pattern-matching rules
	 * to chop off increasingly larger subnets at both ends that can't be part of larger subnets, until nothing's left.
	 *
	 * (a) If any range has EITHER low bit 1 (in startip) or 0 (in endip), that end-point is _always guaranteed_ to be optimally
	 * represented by its own 'single IP' CIDR; the remaining range then shrinks by one IP up or down, causing the new end-point's
	 * low bit to change from 1->0 (startip) or 0->1 (endip). Only one edge case needs checking: if a range contains exactly 2
	 * adjacent IPs of this format, then the two IPs themselves are required to span it, and we're done.
	 * Once this rule is applied, the remaining range is _guaranteed_ to end in 0's and 1's so rule (b) can now be used, and its
	 * low bits can now be ignored.
	 *
	 * (b) If any range has BOTH startip and endip ending in some number of 0's and 1's respectively, these low bits can
	 * *always* be ignored and "bit-shifted" for subnet spanning. So provided we remember the bits we've place-shifted, we can
	 * _always_ right-shift and chop off those bits, leaving a smaller range that has EITHER startip ending in 1 or endip ending
	 * in 0 (ie can now apply (a) again) or the entire range has vanished and we're done.
	 * We then loop to redo (a) again on the remaining (place shifted) range until after a few loops, the remaining (place shifted)
	 * range 'vanishes' by meeting the exit criteria of (a) or (b), and we're done.
	 *
	 * VENDORED VERBATIM from pfSense util.inc -- see the doubles-file-header
	 * attribution above for the three dated refs this was diffed byte-identical
	 * against.
	 */
	function ip_range_to_subnet_array($ip1, $ip2) {

		if (is_ipaddrv4($ip1) && is_ipaddrv4($ip2)) {
			$proto = 'ipv4';  // for clarity
			$bits = 32;
			$ip1bin = decbin(ip2long32($ip1));
			$ip2bin = decbin(ip2long32($ip2));
		} elseif (is_ipaddrv6($ip1) && is_ipaddrv6($ip2)) {
			$proto = 'ipv6';
			$bits = 128;
			$ip1bin = ip6_to_bin($ip1);
			$ip2bin = ip6_to_bin($ip2);
		} else {
			return array();
		}

		// it's *crucial* that binary strings are guaranteed the expected length;  do this for certainty even though for IPv6 it's redundant
		$ip1bin = str_pad($ip1bin, $bits, '0', STR_PAD_LEFT);
		$ip2bin = str_pad($ip2bin, $bits, '0', STR_PAD_LEFT);

		if ($ip1bin == $ip2bin) {
			return array($ip1 . '/' . $bits); // exit if ip1=ip2 (trivial case)
		}

		if ($ip1bin > $ip2bin) {
			list ($ip1bin, $ip2bin) = array($ip2bin, $ip1bin);  // swap if needed (ensures ip1 < ip2)
		}

		$rangesubnets = array();
		$netsize = 0;

		do {
			// at loop start, $ip1 is guaranteed strictly less than $ip2 (important for edge case trapping and preventing accidental binary wrapround)
			// which means the assignments $ip1 += 1 and $ip2 -= 1 will always be "binary-wrapround-safe"

			// step #1 if start ip (as shifted) ends in any '1's, then it must have a single cidr to itself (any cidr would include the '0' below it)

			if (substr($ip1bin, -1, 1) == '1') {
				// the start ip must be in a separate one-IP cidr range
				$new_subnet_ip = substr($ip1bin, $netsize, $bits - $netsize) . str_repeat('0', $netsize);
				$rangesubnets[$new_subnet_ip] = $bits - $netsize;
				$n = strrpos($ip1bin, '0');  //can't be all 1's
				$ip1bin = ($n == 0 ? '' : substr($ip1bin, 0, $n)) . '1' . str_repeat('0', $bits - $n - 1);  // BINARY VERSION OF $ip1 += 1
			}

			// step #2, if end ip (as shifted) ends in any zeros then that must have a cidr to itself (as cidr cant span the 1->0 gap)

			if (substr($ip2bin, -1, 1) == '0') {
				// the end ip must be in a separate one-IP cidr range
				$new_subnet_ip = substr($ip2bin, $netsize, $bits - $netsize) . str_repeat('0', $netsize);
				$rangesubnets[$new_subnet_ip] = $bits - $netsize;
				$n = strrpos($ip2bin, '1');  //can't be all 0's
				$ip2bin = ($n == 0 ? '' : substr($ip2bin, 0, $n)) . '0' . str_repeat('1', $bits - $n - 1);  // BINARY VERSION OF $ip2 -= 1
				// already checked for the edge case where end = start+1 and start ends in 0x1, above, so it's safe
			}

			// this is the only edge case arising from increment/decrement.
			// it happens if the range at start of loop is exactly 2 adjacent ips, that spanned the 1->0 gap. (we will have enumerated both by now)

			if ($ip2bin < $ip1bin) {
				continue;
			}

			// step #3 the start and end ip MUST now end in '0's and '1's respectively
			// so we have a non-trivial range AND the last N bits are no longer important for CIDR purposes.

			$shift = $bits - max(strrpos($ip1bin, '0'), strrpos($ip2bin, '1'));  // num of low bits which are '0' in ip1 and '1' in ip2
			$ip1bin = str_repeat('0', $shift) . substr($ip1bin, 0, $bits - $shift);
			$ip2bin = str_repeat('0', $shift) . substr($ip2bin, 0, $bits - $shift);
			$netsize += $shift;
			if ($ip1bin == $ip2bin) {
				// we're done.
				$new_subnet_ip = substr($ip1bin, $netsize, $bits - $netsize) . str_repeat('0', $netsize);
				$rangesubnets[$new_subnet_ip] = $bits - $netsize;
				continue;
			}

			// at this point there's still a remaining range, and either startip ends with '1', or endip ends with '0'. So repeat cycle.
		} while ($ip1bin < $ip2bin);

		// subnets are ordered by bit size. Re sort by IP ("naturally") and convert back to IPv4/IPv6

		ksort($rangesubnets, SORT_STRING);
		$out = array();

		foreach ($rangesubnets as $ip => $netmask) {
			if ($proto == 'ipv4') {
				$i = str_split($ip, 8);
				$out[] = implode('.', array(bindec($i[0]), bindec($i[1]), bindec($i[2]), bindec($i[3]))) . '/' . $netmask;
			} else {
				$out[] = bin_to_compressed_ip6($ip) . '/' . $netmask;
			}
		}

		return $out;
	}
}

// --- services.inc cron doubles (issue #1204) ---
//
// pfblockerng_retire_cron_jobs() (pfblockerng.inc) drives install_cron_job() to
// remove every legacy package entry (the package installs none). Faithful to
// the real services.inc control flow: the FIRST cron/item whose command SUBSTRING-
// matches $command (strstr, not equality) is "the" entry; $active=true installs or
// overwrites it (appends when none matched); $active=false removes it. The removal
// reindexes (the real one leaves the hole) -- harmless: no caller indexes cron items,
// they only iterate. write_config() is not called; these tests assert cron state only.

if (!function_exists('configure_cron')) {
	// pfSense services.inc: rewrites /etc/crontab from config/cron/item. Nothing to
	// render off-appliance; tests assert state via config_get_path('cron/item').
	function configure_cron() {
	}
}

if (!function_exists('install_cron_job')) {
	function install_cron_job($command, $active = FALSE, $minute = '0', $hour = '*', $mday = '*', $month = '*', $wday = '*', $who = 'root', $write_config = TRUE) {
		// Opt-in probe: $GLOBALS['pfb_test_install_cron_hook'](string $command, bool $active) runs where the real one may start cron.
		if (isset($GLOBALS['pfb_test_install_cron_hook'])) {
			$GLOBALS['pfb_test_install_cron_hook']($command, (bool) $active);
		}
		$items = config_get_path('cron/item', []);
		$found = null;
		foreach ($items as $idx => $item) {
			if (strstr($item['command'] ?? '', $command)) {
				$found = $idx;
				break;
			}
		}

		if ($active) {
			$entry = compact('minute', 'hour', 'mday', 'month', 'wday', 'who', 'command');
			config_set_path('cron/item/' . ($found ?? count($items)), $entry);
		} elseif ($found !== null) {
			config_del_path("cron/item/{$found}");
			config_set_path('cron/item', array_values(config_get_path('cron/item', [])));
		}

		configure_cron();
	}
}

// --- xmlrpc_client.inc double (issue #1778) ---
//
// Until issue #6625 pfblockerng_do_xmlrpc_sync() made its request with this client; the copy of the released code in SyncPolicyTransportTest
// still does. The send itself now uses the double of XML_RPC2_Client below, which keeps the same records.
// pfblockerng_do_xmlrpc_sync() require_once()s 'xmlrpc_client.inc' (empty shim,
// tests/php/shims/). This double captures setConnectionData()'s arguments into
// $GLOBALS['pfb_test_xmlrpc_connection'] instead of making a real network call,
// so XmlrpcSyncIdnTargetTest can call the REAL pfblockerng_sync_on_changes() end
// to end and assert exactly what reaches the connection -- no eval-extraction of
// the caller needed. Every connection and call is also appended, in order, to
// $GLOBALS['pfb_test_xmlrpc_connections'] and ['pfb_test_xmlrpc_calls'] ([method, params,
// timeout]; tests reset both) so a transport test can assert exactly what a real client
// would be asked to send. xmlrpc_method() returns a truthy stub response so the
// caller's isset($resp) success branch runs (pfb_logger " done." vs " Failed!").
// The opt-in failure of issue #3453 is with the XML_RPC2_Client double below.

if (!class_exists('pfsense_xmlrpc_client')) {
	class pfsense_xmlrpc_client {
		public function setConnectionData($ip, $port, $username, $password, $protocol) {
			$GLOBALS['pfb_test_xmlrpc_connection'] = $GLOBALS['pfb_test_xmlrpc_connections'][] = [
				'ip'       => $ip,
				'port'     => $port,
				'username' => $username,
				'password' => $password,
				'protocol' => $protocol,
			];
		}

		public function xmlrpc_method($method, $params, $timeout = null) {
			$GLOBALS['pfb_test_xmlrpc_calls'][] = [$method, $params, $timeout];
			return ['status' => 'ok'];
		}
	}
}

// Issue #6625: the send makes its request with PEAR's XML_RPC2 client itself (pfb_sync_xmlrpc_request()), so that the peer gets the limit in
// seconds. This double takes that client's place under the records of the double above: create() records the connection (read back from the
// URL), the first call of a client records [method, params, the number handed to the peer, the client's own limit in milliseconds], and every
// call counts in $GLOBALS['pfb_test_xmlrpc_attempts']. $GLOBALS['pfb_test_xmlrpc_fail'][<ip>] is still the error text of pfSense's client: the
// double throws, or answers, what makes pfSense's code build that text (a text of no known form is the message of a plain exception; '' is a
// reply of NULL). $GLOBALS['pfb_test_xmlrpc_fail_times'][<ip>] limits the failure to that many calls. $GLOBALS['pfb_test_xmlrpc_request_uris']
// holds what $_SERVER['REQUEST_URI'] was at each call.
// The second between two attempts is not slept under PHPUnit: it is recorded in $GLOBALS['pfb_test_sleeps']. A function, as some tests
// put back the globals of before them, which would take a global seam away.
function pfb_test_sleep(int $seconds): void {
	$GLOBALS['pfb_test_sleeps'][] = $seconds;
}
if (!class_exists('XML_RPC2_Client')) {
	class XML_RPC2_FaultException extends Exception {
		public function getFaultCode() { return $this->getCode(); }
		public function getFaultString() { return $this->getMessage(); }
	}
	class XML_RPC2_CurlException extends Exception {}
	class XML_RPC2_InvalidUriException extends Exception {}
	class XML_RPC2_Client {
		private int $calls = 0;

		private function __construct(private string $ip, private array $options) {}

		public static function create($url, $options) {
			if (parse_url($url) === FALSE) {	// as the real client: the whole URL, password included, is in the message (issue #6665)
				throw new XML_RPC2_InvalidUriException("Client URI '{$url}' is not valid");
			}
			preg_match('~^(\w+)://([^:@]*):([^@]*)@(.*):([^:/]*)/xmlrpc\.php$~', $url, $m);
			$GLOBALS['pfb_test_xmlrpc_connection'] = $GLOBALS['pfb_test_xmlrpc_connections'][] = [
				'ip' => $m[4], 'port' => $m[5], 'username' => rawurldecode($m[2]), 'password' => rawurldecode($m[3]), 'protocol' => $m[1],
			];
			$GLOBALS['pfb_test_xmlrpc_options'] = $options;
			return new self($m[4], $options);
		}

		public function __call($method, $args) {
			if ($this->calls++ === 0) {
				$GLOBALS['pfb_test_xmlrpc_calls'][] = [$method, $args[0], $args[1], $this->options['connectionTimeout']];
			}
			$GLOBALS['pfb_test_xmlrpc_attempts'] = ($GLOBALS['pfb_test_xmlrpc_attempts'] ?? 0) + 1;
			$GLOBALS['pfb_test_xmlrpc_request_uris'][] = $_SERVER['REQUEST_URI'] ?? NULL;
			$text = $GLOBALS['pfb_test_xmlrpc_fail'][$this->ip] ?? NULL;
			if ($text === NULL || $this->calls > ($GLOBALS['pfb_test_xmlrpc_fail_times'][$this->ip] ?? PHP_INT_MAX)) {
				return ['status' => 'ok'];
			}
			if ($text === '') {
				return NULL;
			}
			if (str_starts_with($text, 'An authentication failure')) {
				return 'Authentication failed';
			}
			if (preg_match('/^Exception calling XMLRPC method \S+ #(-?\d+) : (.*)$/s', $text, $m) === 1) {
				throw new XML_RPC2_FaultException($m[2], (int) $m[1]);
			}
			if (preg_match('/^CurlException calling XMLRPC method \S+ #(.*)$/s', $text, $m) === 1) {
				throw new XML_RPC2_CurlException('curl', 0, new Exception($m[1]));
			}
			if (preg_match('/^A communications error occurred while attempting to call XMLRPC method \S+: (.*)$/s', $text, $m) === 1) {
				throw new XML_RPC2_CurlException("HTTP_Request2_ConnectionException: {$m[1]} in /usr/local/share/pear/HTTP/Request2/Adapter/Curl.php:1");
			}
			throw new Exception(preg_match('/^Exception calling XMLRPC method \S+ # (.*)$/s', $text, $m) === 1 ? $m[1] : $text);
		}
	}
}

// array_get_path()/array_set_path(): verbatim pfsense/pfsense util.inc bodies at 9363ac5b
// (src/etc/inc/util.inc:4645-4664, :4726-4779), incl. the empty-string rule (issue #3452).
if (!function_exists('array_get_path')) {
function array_get_path(array &$arr, string $path, $default = null) {
	$vpath = explode('/', $path);
	$el = $arr;
	foreach ($vpath as $key) {
		if (mb_strlen($key) == 0) {
			continue;
		}
		if (is_array($el) && array_key_exists($key, $el)) {
			$el = $el[$key];
		} else {
			return ($default);
		}
	}

	if (($default !== null) && ($el === '')) {
		return ($default);
	}

	return ($el);
}
}

if (!function_exists('array_set_path')) {
function array_set_path(array &$arr, string $path, $value, $default = null) {
	$vpath = explode('/', $path);
	// check for trailing forward-slash
	if (($path != '') && ($vpath[array_key_last($vpath)] === '')) {
		$append = true;
	} else {
		$append = false;
	}

	// get the path's leaf node; ignore trailing and contiguous forward-slashes
	do {
		$vkey = array_pop($vpath);
	} while (isset($vkey) && (mb_strlen($vkey) == 0));

	// path is root, make sure $arr is always an array
	if ($vkey == null) {
		// avoid creating a single-element root (e.g. [0 => []])
		if ($append) {
			$arr[] = (is_array($value)) ? $value : [$value];
		} else {
			$arr = (is_array($value)) ? $value : [$value];
		}
		return ($value);
	}

	// traverse the array and get reference to the leaf node
	$el =& $arr;
	foreach ($vpath as $key) {
		if (mb_strlen($key) == 0) {
			continue;
		}
		if (array_key_exists($key, $el) && !empty($el[$key])) {
			if (!is_array($el[$key])) {
				return ($default);
			}
		} else {
			$el[$key] = [];
		}
		$el =& $el[$key];
	}

	// set the leaf node value
	if ($append) {
		if (is_array($el[$vkey])) {
			$el[$vkey][] = $value;
		} else {
			$el[$vkey] = [$value];
		}
	} else {
		$el[$vkey] = $value;
	}
	
	return ($value);
}
}

// array_init_path(): pfSense util.inc (master), which the custom-list branch of the IP download loop calls.
if (!function_exists('array_init_path')) {
function array_init_path(mixed &$arr, ?string $path): void {
	if (!is_array($arr)) {
		$arr = [];
	}
	if ($path === null) {
		return;
	}
	$tmp = &$arr;
	foreach (explode('/', $path) as $key) {
		if (!is_array($tmp[$key] ?? null)) {
			$tmp[$key] = [];
		}
		$tmp = &$tmp[$key];
	}
}
}

// listtags(): verbatim pfsense/pfsense xmlparse.inc body at 9363ac5b
// (src/etc/inc/xmlparse.inc:28-57), the tags write_config() treats as lists (issue #3452).
if (!function_exists('listtags')) {
/* The following items will be treated as arrays in config.xml */
function listtags() {
	/*
	 * Please keep this list alpha sorted and no longer than 80 characters
	 * I know it's a pain, but it's a pain to find stuff too if it's not
	 */
	$ret = array(
		'acls', 'alias', 'aliasurl', 'allowedip', 'allowedhostname', 'authserver',
		'bridged', 'build_port_path',
		'ca', 'cacert', 'cert', 'crl', 'clone', 'config',
		'container', 'columnitem', 'checkipservice',
		'depends_on_package', 'disk', 'dnsserver', 'dnsupdate', 'domainoverrides', 'dyndns',
		'earlyshellcmd', 'element', 'encryption-algorithm-option',
		'field', 'fieldname',
		'gateway_item', 'gateway_group', 'gif', 'gre', 'group',
		'hash-algorithm-option', 'hosts', 'ifgroupentry', 'igmpentry', 'interface_array', 'item', 'key',
		'lagg', 'laggroup', 'lbaction', 'lbpool', 'l7rules', 'lbprotocol',
		'member', 'menu', 'tab', 'mobilekey', 'mobilegroup', 'monitor_type', 'mount',
		'npt', 'ntpserver',
		'onetoone', 'openvpn-server', 'openvpn-client', 'openvpn-csc', 'option',
		'package', 'passthrumac', 'phase1', 'phase2', 'ppp', 'pppoe', 'priv', 'proxyarpnet', 'pool',
		'qinqentry', 'queue',
		'pages', 'pipe', 'radnsserver', 'roll', 'route', 'row', 'rrddatafile', 'rule',
		'schedule', 'service', 'servernat', 'servers', 'sshkeyfile',
		'serversdisabled', 'shellcmd', 'staticmap', 'subqueue', 'switch', 'swport',
		'timerange', 'tunnel', 'user', 'vip', 'virtual_server', 'vlan', 'vlangroup', 'voucherdbfile',
		'vxlan', 'wgpeer', 'winsserver', 'wolentry', 'widget', 'xmldatafile'
	);
	return array_flip($ret);
}
}

// --- pfSense_get_pf_rules() double (widget packet counts) ---
// Widget packet counts read the live pf rule set; tests seed $GLOBALS['pfb_test_pf_rules'], returned as-is
// (untyped, so a test can seed the non-array a failed kernel read gives).
if (!function_exists('pfSense_get_pf_rules')) {
	function pfSense_get_pf_rules() {
		return $GLOBALS['pfb_test_pf_rules'] ?? [];
	}
}

// --- is_pkg_installed() double (metrics export gate) ---
// Tests seed $GLOBALS['pfb_test_installed_pkgs'] with the package names that are "installed".
if (!function_exists('is_pkg_installed')) {
	function is_pkg_installed(string $n): bool {
		return in_array($n, $GLOBALS['pfb_test_installed_pkgs'] ?? [], TRUE);
	}
}

if (!function_exists('get_notices')) {
	// pfSense notices.inc: the queue as file_notice() filed it, keyed by time; the doubled file_notice() keeps its rows in
	// $GLOBALS['pfb_test_file_notices'], escaped as the real queue stores them.
	function get_notices($category = 'all') {
		$rows = [];
		foreach ($GLOBALS['pfb_test_file_notices'] ?? [] as $key => $notice) {
			$rows[$key] = [
				'id'       => htmlentities((string) $notice['id']),
				'notice'   => htmlentities((string) $notice['notice']),
				'url'      => htmlentities((string) $notice['url']),
				'category' => htmlentities((string) $notice['category']),
				'priority' => htmlentities((string) $notice['priority']),
			];
		}
		return $rows ?: false;
	}
}

if (!function_exists('close_notice')) {
	// pfSense notices.inc close_notice(): removes ONE row per call, as the real one does: the row keyed $id (a timestamp), then
	// the oldest row whose stored (encoded) id is $id, each at most once; 'all' empties the queue. A caller that means every
	// row of an id closes them by key, one call each.
	function close_notice($id) {
		if ($id === 'all') {
			$GLOBALS['pfb_test_file_notices'] = [];
			return;
		}
		$rows = $GLOBALS['pfb_test_file_notices'] ?? [];
		foreach (array_keys($rows) as $key) {
			if ($id == $key) {
				unset($rows[$key]);
				break;
			}
		}
		foreach ($rows as $key => $row) {
			if ($id == htmlentities((string) $row['id'])) {
				unset($rows[$key]);
				break;
			}
		}
		$GLOBALS['pfb_test_file_notices'] = $rows;
	}
}

if (!class_exists('Form_Input', FALSE)) {
	// pfSense's Form_Input for page-statement tests (PageStatementLoader.php): keeps what the page passes,
	// renders as Form_Element::__toString does (every attribute value through htmlspecialchars()), and
	// takes the chained setters a page calls on it.
	class Form_Input
	{
		public string $help = '';
		/** The <div> around the field, which this double does not render. */
		public object $column;

		/** @param array<string, mixed> $attributes */
		public function __construct(
			public string $name,
			public ?string $title,
			public string $type = 'text',
			public mixed $value = '',
			public array $attributes = []
		) {
			$this->column = new class {
				public function addClass(string ...$classes): static
				{
					return $this;
				}
			};
		}

		public function setHelp(mixed $help): static
		{
			$this->help = (string) $help;
			return $this;
		}

		/** pfSense's limit: the label has the other two of the twelve columns. */
		public function setWidth(int $width): static
		{
			if ($width < 1 || $width > 10) {
				throw new Exception('Incorrect size, pass a number between 1 and 10');
			}
			return $this;
		}

		public function addClass(string ...$classes): static
		{
			return $this;
		}

		public function removeClass(string $class): static
		{
			return $this;
		}

		public function setAttribute(string $key, mixed $value = NULL): static
		{
			$this->attributes[$key] = $value;
			return $this;
		}

		public function __toString(): string
		{
			return '<input name="' . htmlspecialchars($this->name) . '" id="' . htmlspecialchars($this->name) . '" type="' . htmlspecialchars($this->type)
				. '" value="' . htmlspecialchars((string) $this->value) . '"' . $this->dataAttributes() . '/>';
		}

		protected function dataAttributes(): string
		{
			$html = '';
			foreach ($this->attributes as $key => $value) {
				$html .= preg_match('/^((data|aria)-|readonly$)/', $key) === 1 && $value !== NULL ? " {$key}=\"" . htmlspecialchars((string) $value) . '"' : '';
			}
			return $html;
		}
	}
}

if (!class_exists('Form_Select', FALSE)) {
	// pfSense's Form_Select: it marks the selected options with the loose comparisons of Form_Select::_getInput().
	class Form_Select extends Form_Input
	{
		public function __construct(string $name, ?string $title, private mixed $selected, private array $options, private bool $multiple = FALSE)
		{
			parent::__construct($multiple ? "{$name}[]" : $name, $title);
		}

		public function __toString(): string
		{
			$options = '';
			foreach ($this->options as $value => $name) {
				$selected = $this->multiple ? in_array($value, (array) $this->selected) : $this->selected == $value;
				$options .= '<option value="' . htmlspecialchars((string) $value) . '"' . ($selected ? ' selected' : '') . '>'
					. htmlspecialchars((string) $name) . '</option>';
			}
			return '<select name="' . htmlspecialchars($this->name) . "\"{$this->dataAttributes()}>{$options}</select>";
		}
	}
}

if (!class_exists('Form_Section', FALSE)) {
	// The other parts of pfSense's Form_* classes, for a whole page (pfb_test_page_render()): the labels, fields and help texts, without the layout.
	class Form_StaticText extends Form_Input
	{
		public function __construct(?string $title, private mixed $text)
		{
			parent::__construct('', $title);
		}

		public function __toString(): string
		{
			return (string) $this->text;
		}
	}

	class Form_Button extends Form_Input
	{
		public function __construct(string $name, ?string $title, private ?string $link = NULL, private ?string $icon = NULL)
		{
			parent::__construct($name, $title, $link === NULL ? 'submit' : 'button', $title);
		}

		public function __toString(): string
		{
			return '<button name="' . htmlspecialchars($this->name) . '" id="' . htmlspecialchars($this->name) . '" type="' . htmlspecialchars($this->attributes['type'] ?? $this->type)
				. '" value="' . htmlspecialchars((string) $this->value) . '"' . $this->dataAttributes() . '>' . htmlspecialchars((string) $this->title) . '</button>';
		}
	}

	class Form_Checkbox extends Form_Input
	{
		public function __construct(string $name, ?string $title, private ?string $description, private bool $checked, string $value = 'yes')
		{
			parent::__construct($name, $title, 'checkbox', $value);
		}

		public function __toString(): string
		{
			return '<label><input name="' . htmlspecialchars($this->name) . '" type="checkbox" value="' . htmlspecialchars((string) $this->value) . '"' . ($this->checked ? ' checked' : '') . (isset($this->attributes['disabled']) ? ' disabled' : '')
				. '/> ' . htmlspecialchars((string) $this->description) . '</label>';
		}
	}

	class Form_Textarea extends Form_Input
	{
		public function __construct(string $name, ?string $title, string $value)
		{
			parent::__construct($name, $title, 'textarea', $value);
		}

		public function __toString(): string
		{
			return '<textarea name="' . htmlspecialchars($this->name) . '">' . htmlspecialchars((string) $this->value) . '</textarea>';
		}
	}

	class Form_Section
	{
		/** @var list<Form_Input|Form_Section> */
		private array $parts = [];

		public function __construct(private ?string $title)
		{
		}

		public function add(Form_Input|Form_Section $part): Form_Input|Form_Section
		{
			return $this->parts[] = $part;
		}

		public function addInput(Form_Input $input): Form_Input
		{
			return $this->parts[] = $input;
		}

		public function addPassword(Form_Input $input): Form_Input
		{
			$this->parts[] = $input;
			return $this->parts[] = new Form_Input("{$input->name}_confirm", NULL, 'password', $input->value);
		}

		public function addClass(string ...$classes): static
		{
			return $this;
		}

		public function __toString(): string
		{
			$html = "<h2>{$this->title}</h2>";
			foreach ($this->parts as $part) {
				$html .= $part instanceof Form_Input ? "<div><label>{$part->title}</label>{$part}<span class=\"help-block\">{$part->help}</span></div>" : $part;
			}
			return $html;
		}
	}

	class Form_Group extends Form_Section
	{
		private array $classes = ['form-group'];

		public function addClass(string ...$classes): static
		{
			array_push($this->classes, ...$classes);
			return $this;
		}

		public function __toString(): string
		{
			return '<div class="' . implode(' ', $this->classes) . '">' . parent::__toString() . '</div>';
		}

		public function setHelp(string $help): static
		{
			return $this;
		}
	}

	class Form extends Form_Section
	{
		public function __construct(mixed $button = NULL)
		{
			parent::__construct(NULL);
		}

		public function addGlobal(Form_Input $input): Form_Input
		{
			return $this->addInput($input);
		}

		public function __toString(): string
		{
			return '<form method="post">' . parent::__toString() . '</form>';
		}
	}
}

defined('COLLAPSIBLE') || define('COLLAPSIBLE', 0x08);
defined('SEC_CLOSED') || define('SEC_CLOSED', 0x04);
if (!function_exists('isAjax')) {
	function isAjax() { return isset($_SERVER['HTTP_X_REQUESTED_WITH']); }
}
if (!function_exists('print_callout')) {
	function print_callout($msg, $class = 'info', $heading = '') { print("<div class=\"callout\">{$msg}</div>"); }
}
if (!function_exists('print_input_errors')) {
	/** pfSense's guiconfig.inc escapes each error itself: the page gives it plain text. */
	function print_input_errors($input_errors) { print('<div class="input-errors"><ul><li>' . implode('</li><li>', array_map('htmlspecialchars', $input_errors)) . '</li></ul></div>'); }
}

// Stand-ins for the functions of pfSense that expand a firewall alias.

if (!function_exists('alias_make_table')) {
	/** pfSense's util.inc: fills $aliastable, which the expansion reads. */
	function alias_make_table() { $GLOBALS['aliastable'] = array_column($GLOBALS['config']['aliases']['alias'] ?? [], 'address', 'name'); }
}
if (!function_exists('filter_expand_alias_array')) {
	/** pfSense's filter.inc: the members, those of nested aliases too, and one empty string when a host name is among them, or nothing is. */
	function filter_expand_alias_array($name) {
		if (($GLOBALS['pfb_test_expand_throws'] ?? FALSE) === TRUE) {
			throw new RuntimeException('no expansion');
		}
		return isset($GLOBALS['aliastable'][$name]) ? ($GLOBALS['pfb_test_expanded'][$name] ?? ['']) : ['no alias table'];
	}
}

/** A feeds bundle (issue #5692) of $catalog and its $texts by locale, as Core's share holds one; pfSense's pages do not check its signature. */
function pfb_test_feeds_bundle(array $catalog, array $texts = ['en' => []], array $categories = []): string
{
	return "signature\n" . json_encode(['format' => 1, 'version' => 'v2026-12-23.1.aaaaaaa', 'catalog' => $catalog, 'categories' => $categories, 'scripts' => [], 'texts' => $texts],
		JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES) . "\n";
}

if (!function_exists('get_ipprotocols')) {
	/** The protocols of pfSense's firewall rules, by the value that a rule stores. */
	function get_ipprotocols($type = ''): array
	{
		return $type === 'portsonly' ? ['tcp' => 'TCP', 'udp' => 'UDP', 'tcp/udp' => 'TCP/UDP', 'sctp' => 'SCTP'] : ['any' => 'Any', 'tcp' => 'TCP', 'udp' => 'UDP', 'tcp/udp' => 'TCP/UDP', 'icmp' => 'ICMP'];
	}
}
