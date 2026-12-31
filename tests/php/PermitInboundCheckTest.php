<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * One check of an inbound permit for the group editor, the continent editor, the summary and Core's settings write
 * (issues #6534, #6547, #6548, #6549): pfb_permit_inbound_errors(). pfb_geoip_rule_errors() is the continent editor's save check.
 */
#[CoversFunction('pfb_permit_inbound_errors')]
#[CoversFunction('pfb_geoip_rule_errors')]
final class PermitInboundCheckTest extends TestCase
{
	protected function setUp(): void
	{
		$GLOBALS['config'] = ['aliases' => ['alias' => [['name' => 'Ports', 'type' => 'port'], ['name' => 'Hosts', 'type' => 'host']]]];
	}

	/** @return array<string, array{string, array<string, string>, bool}> the protocol, the target, whether the permit is refused */
	public static function targets(): array
	{
		$port = ['autoports_in' => 'on', 'aliasports_in' => 'Ports'];
		$host = ['autoaddr_in' => 'on', 'aliasaddr_in' => 'Hosts'];
		return [
			'TCP with a port alias' => ['tcp', $port, FALSE],
			'TCP/UDP with a port alias' => ['tcp/udp', $port, FALSE],
			'SCTP with a port alias' => ['sctp', $port, FALSE],
			'ICMP with a port alias: pfSense writes no port for it' => ['icmp', $port, TRUE],
			'ICMP with a destination alias' => ['icmp', $host, FALSE],
			'ICMP with both' => ['icmp', $port + $host, FALSE],
			// Issue #6588: "not in the alias" is every address of a family the alias has no entry of, and every address when it is empty
			'TCP with an inverted destination alias' => ['tcp', $host + ['autonot_in' => 'on'], TRUE],
			'TCP with a port alias and an inverted destination alias' => ['tcp', $port + $host + ['autonot_in' => 'on'], FALSE],
			'TCP with a destination alias, Invert off' => ['tcp', $host + ['autonot_in' => ''], FALSE],
		];
	}

	/** Issue #6547: a port alias is a target only for a protocol that has ports. */
	#[DataProvider('targets')]
	public function testAPortAliasCountsOnlyForAProtocolWithPorts(string $protocol, array $target, bool $refused): void
	{
		$errors = pfb_permit_inbound_errors('Permit_Inbound', ['autoproto_in' => $protocol] + $target);

		$this->assertSame($refused ? [pfb_text('group.error.permit_target'), pfb_text('rules.permit_wan.error.impact')] : [], $errors);
	}

	/** A missing protocol has its own text, so a port alias in use is no second fault. */
	public function testAPortAliasWithoutAProtocolGetsTheProtocolTextAlone(): void
	{
		foreach (['', 'any'] as $protocol) {
			$this->assertSame([pfb_text('group.error.permit_protocol'), pfb_text('rules.permit_wan.error.impact')],
				pfb_permit_inbound_errors('Permit_Inbound', ['autoproto_in' => $protocol, 'autoports_in' => 'on', 'aliasports_in' => 'Ports']));
		}
	}

	/** Issue #6534: the continent editor makes the check of the group editor, with its texts, and counts an alias only while its box is on. */
	public function testTheContinentEditorRefusesAnOpenInboundPermitWithTheSharedCheck(): void
	{
		$post = ['action' => 'Permit_Inbound', 'countries4' => ['DZ'], 'autoproto_in' => 'tcp', 'autoproto_out' => 'any'];
		$open = [pfb_text('group.error.permit_target'), pfb_text('rules.permit_wan.error.impact')];

		$this->assertSame($open, pfb_geoip_rule_errors($post));
		$this->assertSame($open, pfb_geoip_rule_errors(['aliasports_in' => 'Ports'] + $post), 'an alias whose box is off');
		$this->assertSame([], pfb_geoip_rule_errors(['autoports_in' => 'on', 'aliasports_in' => 'Ports'] + $post));
		$this->assertSame([], pfb_geoip_rule_errors(['autoaddr_in' => 'on', 'aliasaddr_in' => 'Hosts'] + $post));
		$this->assertSame($open, pfb_geoip_rule_errors(['autoaddr_in' => 'on', 'aliasaddr_in' => 'Hosts', 'autonot_in' => 'on'] + $post), 'issue #6588: an inverted destination');
		$this->assertSame([pfb_text('group.error.permit_protocol'), ...$open], pfb_geoip_rule_errors(['autoproto_in' => 'any'] + $post));
	}

	/** The other checks of the continent editor: a country for every action but Disabled, a protocol with a custom port or address, aliases that exist. */
	public function testTheContinentEditorKeepsItsOtherChecks(): void
	{
		$post = ['action' => 'Deny_Both', 'autoproto_in' => 'any', 'autoproto_out' => 'any'];

		$this->assertSame([pfb_text('geoip.error.no_countries')], pfb_geoip_rule_errors($post));
		$this->assertSame([], pfb_geoip_rule_errors(['action' => 'Disabled'] + $post));
		$this->assertSame([], pfb_geoip_rule_errors(['countries6' => ['DZ']] + $post));
		$this->assertSame([pfb_text('rules.advanced.in.error.protocol')], pfb_geoip_rule_errors(['countries4' => ['DZ'], 'autoports_in' => 'on'] + $post));
		$this->assertSame([pfb_text('rules.advanced.in.error.protocol')], pfb_geoip_rule_errors(['countries4' => ['DZ'], 'autoports_in' => 'on', 'autoproto_in' => ''] + $post));
		$this->assertSame([pfb_text('rules.advanced.out.error.protocol')], pfb_geoip_rule_errors(['countries4' => ['DZ'], 'autoaddr_out' => 'on'] + $post));
		$this->assertSame([pfb_text('rules.alias.error.missing', ['field' => pfb_text('rules.alias.port_in')])],
			pfb_geoip_rule_errors(['countries4' => ['DZ'], 'aliasports_in' => 'Gone'] + $post));
	}
}
