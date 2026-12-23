<?php
/*
 * is_ipaddrv6() in the shape pfSense gives it on an appliance, loaded before bootstrap.php so that
 * the double in pfsense_doubles.php steps aside. pfSense checks the address with Net_IPv6::checkIPv6(),
 * which compares each group with its hexdec() value as a PHP numeric string: a last group of one to
 * three digits followed by blanks, four characters at most ('9 ', '35  '), passes as that number.
 * pfSense 2.8 util.inc and Net_IPv6 1.3.0b4 return TRUE for '2620:fe::9 ' and '2620:119:35::35 ',
 * and FALSE for '2606:4700:a4::4444 '. Everything else is the double's check.
 */
function is_ipaddrv6($ipaddr) {
	if (!is_string($ipaddr) || $ipaddr === '' || strstr($ipaddr, '/')) {
		return false;
	}
	if (strstr($ipaddr, '%') && is_linklocal($ipaddr)) {
		$ipaddr = explode('%', $ipaddr)[0];
	}
	if (substr_count($ipaddr, '::') > 1) {
		return false;
	}
	$last = substr((string) strrchr(":{$ipaddr}", ':'), 1);
	if (strlen($last) <= 4 && preg_match('/^(\d{1,3}) +$/', $last, $digits) === 1) {
		$ipaddr = substr($ipaddr, 0, -strlen($last)) . $digits[1];
	}
	return (filter_var($ipaddr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false);
}
