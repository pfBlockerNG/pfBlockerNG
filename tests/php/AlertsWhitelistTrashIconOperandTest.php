<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The Permit-whitelist trash icon writes its host operand like every other action icon operand ('%' as %25, '|' as
 * %7C), so the page script's per-field decode returns the listed host exactly, a '%' in an IPv6 zone id included.
 */
#[CoversFunction('pfb_whitelist_trash_icon')]
final class AlertsWhitelistTrashIconOperandTest extends TestCase
{
	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	/** @return list<string> the icon id's operands, decoded as the page script decodes them */
	private static function operands(string $icon): array
	{
		$this_id = preg_match('/ id="DNSBLWT\|([^"]*)"/', $icon, $m) === 1 ? $m[1] : '';
		return array_map(static fn(string $field): string => strtr($field, ['%7C' => '|', '%25' => '%']),
			explode('|', html_entity_decode($this_id, ENT_QUOTES | ENT_HTML5, 'UTF-8')));
	}

	public function testListedHostComesBackExactly(): void
	{
		$host = 'fe80::1%25em0';
		$wlists = ['pfB_Permit_v6' => ['data' => [$host => "{$host}\r\n"]]];

		$icon = (string) pfb_whitelist_trash_icon($wlists, $host, 6, '');
		$this->assertSame(['delete_ipwhitelist', $host, 'pfB_Permit_v6'], self::operands($icon), $icon);
	}

	public function testPlainHostKeepsItsId(): void
	{
		$wlists = ['pfB_Permit_v4' => ['data' => ['192.0.2.7' => "192.0.2.7\r\n"]]];

		$icon = (string) pfb_whitelist_trash_icon($wlists, '192.0.2.7', 4, '');
		$this->assertStringContainsString(' id="DNSBLWT|delete_ipwhitelist|192.0.2.7|pfB_Permit_v4"', $icon);
	}
}
