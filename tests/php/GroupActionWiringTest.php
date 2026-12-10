<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/** Group-action validation is shared by GUI and runtime consumers. */
final class GroupActionWiringTest extends TestCase
{
	public function testValidatorAcceptsOnlyActionsForTheirGroup(): void
	{
		foreach (['Disabled', 'Deny_Inbound', 'Permit_Both', 'Alias_Native'] as $action) {
			$this->assertTrue(pfb_group_action_valid($action, 'ipv4'), "valid IP action rejected: {$action}");
			$this->assertTrue(pfb_group_action_valid($action, 'geoip'), "valid GeoIP action rejected: {$action}");
		}
		$this->assertTrue(pfb_group_action_valid('unbound', 'dnsbl'));
		$this->assertFalse(pfb_group_action_valid('Deny_Inbound', 'dnsbl'));
		$this->assertFalse(pfb_group_action_valid('unbound', 'ipv4'));
		$this->assertFalse(pfb_group_action_valid('Deny_Inbound', 'unknown'));
		$this->assertFalse(pfb_group_action_valid(['Deny_Inbound'], 'ipv4'));
	}

	public function testDnsblIpBoundaryNormalizesInvalidPersistedActions(): void
	{
		$this->assertSame('Deny_Both', pfb_dnsblip_action_value('Deny_Both'));
		$this->assertSame('Disabled', pfb_dnsblip_action_value('unbound'));
		$this->assertSame('Disabled', pfb_dnsblip_action_value(NULL));
	}

	public function testReachablePagesUseTheSharedValidator(): void
	{
		$root = dirname(__DIR__, 2);
		$paths = [
			"{$root}/src/usr/local/www/pfblockerng/pfblockerng_category.php",
			"{$root}/src/usr/local/www/pfblockerng/pfblockerng_category_edit.php",
			"{$root}/src/usr/local/pkg/pfblockerng/pfblockerng_geoip.inc",
		];
		foreach ($paths as $path) {
			$source = php_strip_whitespace($path);
			$this->assertNotSame('', $source, "page source missing: {$path}");
			$this->assertStringContainsString('pfb_group_action_valid(', $source, "shared validator missing: {$path}");
		}
	}

	/**
	 * Alerts and cron are appliance-only entrypoints (one exits during dispatch). Keep their
	 * wiring pin executable-code-only; comments/docblocks cannot satisfy it.
	 */
	public function testOffApplianceEntrypointsUseTheSharedValidator(): void
	{
		$root = dirname(__DIR__, 2);
		foreach ([
			"{$root}/src/usr/local/www/pfblockerng/pfblockerng_alerts.php",
		] as $path) {
			$source = php_strip_whitespace($path);
			$this->assertNotSame('', $source, "entrypoint source missing: {$path}");
			$this->assertStringContainsString('pfb_group_action_valid(', $source, "shared validator missing: {$path}");
		}
	}
}
