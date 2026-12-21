<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Which IP lists join a De-Duplication family: the Deny lists, while De-Duplication is on, except a list with an
 * inverted source or destination, which loads as Alias Native outside De-Duplication. Only these lists load in
 * configuration order and keep the entries a refused table of their family does not hold yet.
 */
#[CoversFunction('pfb_ip_dedup_family_member')]
final class AliasDedupFamilyMemberTest extends TestCase
{
	/** @return array<string, array{bool, array<string, string>, bool}> */
	public static function memberProvider(): array
	{
		return [
			'Deny Both, De-Duplication on'      => [TRUE, ['action' => 'Deny_Both'], TRUE],
			'Deny Inbound, De-Duplication on'   => [TRUE, ['action' => 'Deny_Inbound'], TRUE],
			'Deny Outbound, De-Duplication on'  => [TRUE, ['action' => 'Deny_Outbound'], TRUE],
			'Alias Deny, De-Duplication on'     => [TRUE, ['action' => 'Alias_Deny'], TRUE],
			'Deny Both, De-Duplication off'     => [FALSE, ['action' => 'Deny_Both'], FALSE],
			'Permit Inbound'                    => [TRUE, ['action' => 'Permit_Inbound'], FALSE],
			'Match Both'                        => [TRUE, ['action' => 'Match_Both'], FALSE],
			'Alias Native'                      => [TRUE, ['action' => 'Alias_Native'], FALSE],
			'Deny Both, inverted source'        => [TRUE, ['action' => 'Deny_Both', 'autoaddrnot_in' => 'on'], FALSE],
			'Deny Both, inverted destination'   => [TRUE, ['action' => 'Deny_Both', 'autoaddrnot_out' => 'on'], FALSE],
			'no action'                         => [TRUE, [], FALSE],
		];
	}

	/** @param array<string, string> $list */
	#[DataProvider('memberProvider')]
	public function testOnlyDenyListsUnderDeDuplicationShareAFamily(bool $dupOn, array $list, bool $expected): void
	{
		$this->assertSame($expected, pfb_ip_dedup_family_member($dupOn, $list));
	}
}
