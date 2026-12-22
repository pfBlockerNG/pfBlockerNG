<?php

declare(strict_types=1);

/** A firewall whose LAN has a global IPv6 network, for the tests of Block Private-Address. */
trait FeedLocalNetworkTrait
{
	/** Forget the looked-up networks and every interface fixture. */
	private function clearLocalNetworks(): void
	{
		unset(
			$GLOBALS['pfb']['feed_local_networks'],
			$GLOBALS['pfb_test_interface_list_calls'],
			$GLOBALS['pfb_test_interfaces'],
			$GLOBALS['pfb_test_interfaces_with_gateway'],
			$GLOBALS['pfb_test_interfaces_with_gatewayv6'],
			$GLOBALS['pfb_test_interface_ip'],
			$GLOBALS['pfb_test_interface_subnet'],
			$GLOBALS['pfb_test_configured_ipv6'],
			$GLOBALS['pfb_test_interface_subnetv6'],
			$GLOBALS['pfb_test_gateway_interfaces'],
		);
	}

	/** LAN IPv6 is track6: only the runtime address, nothing static in config. */
	private function seedLan(): void
	{
		$this->clearLocalNetworks();
		$GLOBALS['pfb_test_interfaces'] = ['lan' => 'LAN'];
		$GLOBALS['pfb_test_interfaces_with_gateway'] = [];
		$GLOBALS['pfb_test_interfaces_with_gatewayv6'] = [];
		$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '2001:db8:100:1::1'];
		$GLOBALS['pfb_test_interface_subnetv6'] = ['lan' => '64'];
	}
}
