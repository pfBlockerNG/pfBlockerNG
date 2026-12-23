<?php
/*
 * ip6_to_bin() and is_ipaddrv6() as pfSense has them for an address with a dotted IPv4 tail, loaded before
 * bootstrap.php so that the doubles in pfsense_doubles.php step aside.
 *
 * ip6_to_bin(), from util.inc: pfSense uncompresses the address with Net_IPv6::Uncompress(), which
 * keeps a dotted IPv4 tail as written and counts it as two groups, then appends base_convert($group, 16, 2)
 * padded to 16 bits for each ':'-separated part. base_convert() skips the dots, so '198.51.100.0' is read
 * as the hex number 19851100: the string is not 128 bits long. For the addresses tests use, this gives
 * the same strings as pfSense 2.8 util.inc with Net_IPv6 1.3.0b4.
 */
function ip6_to_bin($ip) {
	$slash = strpos($ip, '/');
	if ($slash !== false) {
		$ip = substr($ip, 0, $slash);
	}
	if (str_contains($ip, '::')) {
		[$left, $right] = explode('::', $ip, 2);
		$head = $left === '' ? [] : explode(':', $left);
		$tail = $right === '' ? [] : explode(':', $right);
		$used = count($head) + count($tail) + (str_contains($right, '.') ? 1 : 0);
		$ip = implode(':', array_merge($head, array_fill(0, 8 - $used, '0'), $tail));
	}
	$bin = '';
	foreach (explode(':', $ip) as $group) {
		$bin .= str_pad(@base_convert($group, 16, 2), 16, '0', STR_PAD_LEFT);
	}
	return $bin;
}

/*
 * is_ipaddrv6() as util.inc has it, over Net_IPv6 1.3.0b4's checkIPv6(), here pfb_fixture_check_ipv6(). An address
 * with a '.' is uncompressed, its last ':' becomes '_' and the text is cut at each '_' (SplitV64()); only the first
 * two parts are read, as six or eight hex groups and an IPv4 tail. So a zero-padded octet ('198.051.100.000'), text
 * after the tail behind an '_' ('198.51.100.0_1') and some spellings with an '_' or a '::' are taken, which
 * filter_var() refuses.
 */
function is_ipaddrv6($ipaddr) {
	if (!is_string($ipaddr) || in_array($ipaddr, ['', '0'], true)) {
		return false;
	}
	if (strstr($ipaddr, '/')) {
		return false;
	}
	if (strstr($ipaddr, '%') && is_linklocal($ipaddr)) {
		$ipaddr = explode('%', $ipaddr)[0];
	}
	if (substr_count($ipaddr, '::') > 1) {
		return false;
	}
	try {
		return pfb_fixture_check_ipv6($ipaddr);
	} catch (\Throwable $th) {
		return false;
	}
}

/* Net_IPv6::Uncompress() for an address without a prefix length. */
function pfb_fixture_uncompress_ipv6(string $uip): string {
	if (strpos($uip, '::') === false) {
		return $uip;
	}
	[$ip1, $ip2] = explode('::', $uip);
	$c1 = $ip1 == '' ? -1 : substr_count($ip1, ':');
	$c2 = $ip2 == '' ? -1 : substr_count($ip2, ':');
	if (strstr($ip2, '.')) {
		$c2++;
	}
	if ($c1 == -1 && $c2 == -1) {
		return '0:0:0:0:0:0:0:0';
	}
	if ($c1 == -1) {
		return str_replace('::', str_repeat('0:', 7 - $c2), $uip);
	}
	if ($c2 == -1) {
		return str_replace('::', str_repeat(':0', 7 - $c1), $uip);
	}
	return str_replace('::', ':', str_replace('::', str_repeat(':0:', max(1, 6 - $c2 - $c1)), $uip));
}

/* Net_IPv6::checkIPv6() for an address without a prefix length, with SplitV64(). */
function pfb_fixture_check_ipv6(string $ip): bool {
	$ip = pfb_fixture_uncompress_ipv6($ip);
	$part = [$ip, ''];
	if (strstr($ip, '.')) {
		if (strrpos($ip, ':') === false) {
			return false;
		}
		$ip[strrpos($ip, ':')] = '_';
		$part = explode('_', $ip);
	}
	if (in_array($part[0], ['', '0'], true)) {
		return false;
	}
	$count = 0;
	foreach (explode(':', $part[0]) as $group) {
		if (strlen($group) > 4) {
			return false;
		}
		$dec = hexdec($group);
		$hex = strtoupper(preg_replace('/^[0]{1,3}(.*[0-9a-fA-F])$/', '\\1', $group));
		if ($group >= 0 && $dec <= 65535 && $hex == strtoupper(dechex($dec))) {
			$count++;
		}
	}
	if ($count == 8) {
		return true;
	}
	if ($count != 6 || in_array($part[1] ?? '', ['', '0'], true)) {
		return false;
	}
	$count = 0;
	foreach (explode('.', $part[1]) as $octet) {
		if ($octet >= 0 && (int) $octet <= 255 && preg_match('/^\d{1,3}$/', $octet)) {
			$count++;
		}
	}
	return $count == 4;
}
