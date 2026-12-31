<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6588: Custom Destination and Custom Source take an alias, and Invert means "every address not in it". pf writes one rule per
 * IP family, so an inverted alias without an address of a family matches every address of that family, and a plain one matches none.
 * pfBlockerNG does not control what an alias holds, so nothing is refused and no rule is left out: the editors warn.
 */
#[CoversFunction('pfb_alias_families')]
#[CoversFunction('pfb_custom_alias_warnings')]
#[CoversFunction('pfb_firewall_rule')]
#[CoversFunction('pfb_group_rule_errors')]
#[CoversFunction('pfb_geoip_rule_errors')]
final class InvertedAliasFamilyTest extends TestCase
{
	/** @var array<string, mixed> */
	private array $pfb = [];
	private string $log = '';

	protected function setUp(): void
	{
		$alias = static fn(string $name, string $type, string $address): array => ['name' => $name, 'type' => $type, 'address' => $address];
		$GLOBALS['config'] = ['aliases' => ['alias' => [
			$alias('V4', 'host', '192.0.2.1 198.51.100.0/24'),
			$alias('V6', 'network', '2001:db8::/32'),
			$alias('Both', 'network', '192.0.2.0/24 2001:db8::1'),
			$alias('None', 'host', ''),
			$alias('Nested', 'host', 'V6 192.0.2.1'),
			$alias('Range', 'network', '192.0.2.1-192.0.2.9'),
			$alias('Named', 'host', '192.0.2.1 example.org'),
			$alias('NestedNamed', 'host', 'Named 2001:db8::1'),
			$alias('Table', 'urltable', 'https://lists.example/a.txt'),
			$alias('Ports', 'port', '443'),
			['name' => 'pfB_List_v6', 'type' => 'urltable', 'url' => 'https://127.0.0.1/list', 'address' => ''],
			$alias('NestedTable', 'network', 'pfB_List_v6 192.0.2.1'),
			$alias('Hyphen', 'host', '192.0.2.1-edge.example.org'),
			$alias('Fetched', 'url', '192.0.2.1'),
		]]];
		$this->pfb = $GLOBALS['pfb'] ?? [];
		$this->log = (string) tempnam(sys_get_temp_dir(), 'pfb6588');
		$GLOBALS['pfb'] = array_fill_keys(['deny_outbound', 'deny_inbound', 'permit_outbound', 'permit_inbound', 'match_outbound', 'match_inbound',
			'deny_self', 'permit_self', 'match_self'], []) + ['base_rule' => ['ipprotocol' => 'inet'], 'base_rule_float' => ['quick' => 'yes', 'floating' => 'yes', 'ipprotocol' => 'inet'],
			'deny_action_inbound' => 'block', 'deny_action_outbound' => 'reject', 'float' => 'off', 'fw_self' => PfbToggle::On, 'suffix' => ' Auto Rule',
			'global_log' => 'off', 'log' => $this->log];
	}

	protected function tearDown(): void
	{
		@unlink($this->log);
		$GLOBALS['pfb'] = $this->pfb;
	}

	/** @return array<string, array{string, list<string>|null}> */
	public static function aliases(): array
	{
		return [
			'addresses of IPv4 only' => ['V4', ['_v4']],
			'a network of IPv6 only' => ['V6', ['_v6']],
			'both families' => ['Both', ['_v4', '_v6']],
			'an empty alias holds none' => ['None', []],
			'an alias in an alias' => ['Nested', ['_v4', '_v6']],
			'a range, which pfSense stores as its addresses or networks' => ['Range', NULL],
			'a host name is known only once it resolves' => ['Named', NULL],
			'a host name in a nested alias' => ['NestedNamed', NULL],
			'a URL table is known only once it loads' => ['Table', NULL],
			'a URL table in an alias, which stores no address' => ['NestedTable', NULL],
			'a host name that starts like a range' => ['Hyphen', NULL],
			'a URL alias, whatever it holds now' => ['Fetched', NULL],
			'a port alias holds no address to know' => ['Ports', NULL],
			'no such alias' => ['Gone', NULL],
		];
	}

	/** @param list<string>|null $families */
	#[DataProvider('aliases')]
	public function testTheFamiliesOfAnAliasAreReadFromItsStoredContent(string $alias, ?array $families): void
	{
		$found = pfb_alias_families($alias);
		if ($found !== NULL) {
			sort($found);
		}

		$this->assertSame($families, $found);
	}

	/** The arguments of pfb_firewall_rule() after the log flag, with a custom destination (inbound) and a custom source (outbound). */
	private function build(string $action, string $vtype, string $dest_in, string $not_in, string $src_out = '', string $not_out = ''): void
	{
		pfb_firewall_rule($action, 'pfB_List' . $vtype, $vtype, 'off', 'default', 'default', '', $dest_in, '', 'tcp', $not_in, '', $src_out, '', 'tcp', $not_out);
	}

	/** @return array<string, array{string, string, string}> the action, the alias, Invert */
	public static function rules(): array
	{
		$rules = [];
		foreach (['Permit_Inbound', 'Deny_Inbound', 'Match_Inbound'] as $action) {
			foreach (['V4', 'None', 'Both', 'Named', 'Table'] as $alias) {
				foreach (['on', ''] as $not) {
					$rules["{$action} {$alias} " . ($not === 'on' ? 'inverted' : 'plain')] = [$action, $alias, $not];
				}
			}
		}
		return $rules;
	}

	/** What an alias holds changes no rule: pfSense can change the alias at any time. */
	#[DataProvider('rules')]
	public function testTheUpdateWritesEveryRuleWhateverTheAliasHolds(string $action, string $alias, string $not): void
	{
		$this->build($action, '_v6', $alias, $not);

		$rule = $GLOBALS['pfb'][strtolower(explode('_', $action)[0]) . '_inbound'][0] ?? NULL;
		$this->assertSame(['address' => $alias] + ($not === 'on' ? ['not' => ''] : []), $rule['destination'] ?? NULL);
		$this->assertSame('inet6', $rule['ipprotocol']);
		$log = (string) file_get_contents($this->log);
		if (!in_array($alias, ['V4', 'None'], TRUE)) {
			$this->assertSame('', $log, 'an alias with an IPv6 address, or one that cannot be read, is not logged');
			return;
		}
		$kind = explode('_', $action)[0];
		$this->assertStringContainsString("[ pfB_List_v6 ] Custom Destination Address alias [ {$alias} ] has no IPv6 address: "
			. ($not === 'on' ? "the {$kind} rule applies to every IPv6 address" : 'the IPv6 rule has no effect'), $log);
		$this->assertSame(1, substr_count($log, 'has no IPv6 address'), 'one line for each finding');
	}

	/** The line names the field of its side, and a side the action writes no rule for is not logged. */
	public function testTheUpdateLogNamesTheFieldOfEachSide(): void
	{
		$this->build('Deny_Both', '_v4', 'None', 'on', 'None', '');
		$log = (string) file_get_contents($this->log);
		$this->assertStringContainsString('[ pfB_List_v4 ] Custom Destination Address alias [ None ] has no IPv4 address: the Deny rule applies to every IPv4 address', $log);
		$this->assertStringContainsString('[ pfB_List_v4 ] Custom Source Address alias [ None ] has no IPv4 address: the IPv4 rule has no effect', $log);

		file_put_contents($this->log, '');
		$this->build('Permit_Outbound', '_v4', 'None', 'on');
		$this->assertSame('', (string) file_get_contents($this->log), 'no inbound rule, no line for its alias');
		$this->build('Permit_Inbound', '_v4', '', '', 'None', 'on');
		$this->assertSame('', (string) file_get_contents($this->log), 'no outbound rule, no line for its alias');
	}

	/** What an alias holds refuses no save: the check of the rule settings is that of issue #6549. */
	public function testASaveRefusesNothingForWhatAnAliasHolds(): void
	{
		$in = ['autoproto_in' => 'tcp', 'autoports_in' => 'on', 'aliasports_in' => 'Ports', 'autoaddr_in' => 'on', 'autonot_in' => 'on'];
		$out = ['autoproto_out' => 'tcp', 'autoaddr_out' => 'on', 'aliasaddr_out' => 'None', 'autonot_out' => 'on'];

		foreach (['V4', 'None', 'Both'] as $alias) {
			$this->assertSame([], pfb_group_rule_errors(['action' => 'Permit_Both', 'aliasaddr_in' => $alias] + $in + $out), $alias);
			$this->assertSame([], pfb_geoip_rule_errors(['action' => 'Permit_Both', 'aliasaddr_in' => $alias, 'countries4' => 'DZ', 'countries6' => 'DZ'] + $in + $out), $alias);
		}
	}

	private static function text(string $key, string $alias, string $dir, string $family): string
	{
		return pfb_text($key, ['alias' => $alias, 'field' => pfb_text("rules.advanced.{$dir}.address.label"), 'family' => $family]);
	}

	/** The warning of the settings alone: a Permit or a Match with an inverted alias applies to every address of a family once pfSense takes the last address of that family out of the alias. */
	public function testAnInvertedPermitOrMatchIsWarnedAboutWhateverTheAliasHolds(): void
	{
		$standing = self::text('rules.custom_alias.warning.standing', 'ALIAS', 'in', 'IPv6');
		foreach (['Permit_Inbound', 'Permit_Both', 'Match_Inbound', 'Match_Both'] as $action) {
			foreach (['Both', 'V4', 'None', 'Named', 'Table', 'Gone'] as $alias) {
				$warnings = array_column(pfb_custom_alias_warnings($action, ['autoaddr_in' => 'on', 'aliasaddr_in' => $alias, 'autonot_in' => 'on'], ['_v6']), 'text');
				$this->assertSame(str_replace('ALIAS', $alias, $standing), $warnings[0] ?? NULL, "{$action} {$alias}");
			}
		}
		$this->assertStringContainsString('ALIAS', $standing, 'the text exists and names the alias');
		$this->assertStringContainsString('IPv6', $standing, 'and the family');
	}

	/** @return array<string, array{string, array<string, string>, list<string>, list<array{string, string, string, string}>}> the action, the settings, the families, the texts */
	public static function warnings(): array
	{
		$in = static fn(string $alias, string $not): array => ['autoaddr_in' => 'on', 'aliasaddr_in' => $alias, 'autonot_in' => $not];
		$out = static fn(string $alias, string $not): array => ['autoaddr_out' => 'on', 'aliasaddr_out' => $alias, 'autonot_out' => $not];
		$standing = 'rules.custom_alias.warning.standing';
		return [
			'a Deny with an inverted alias that holds the family' => ['Deny_Inbound', $in('V4', 'on'), ['_v4'], []],
			'a Deny with an inverted alias that lacks the family' => ['Deny_Inbound', $in('V4', 'on'), ['_v6'], [['rules.custom_alias.warning.inverted_deny', 'V4', 'in', 'IPv6']]],
			'a Permit with an inverted alias that lacks one family' => ['Permit_Inbound', $in('V4', 'on'), ['_v4', '_v6'],
				[[$standing, 'V4', 'in', 'IPv4'], [$standing, 'V4', 'in', 'IPv6'], ['rules.custom_alias.warning.inverted_permit', 'V4', 'in', 'IPv6']]],
			'a Match with an inverted empty alias' => ['Match_Outbound', $out('None', 'on'), ['_v4'],
				[[$standing, 'None', 'out', 'IPv4'], ['rules.custom_alias.warning.inverted_match', 'None', 'out', 'IPv4']]],
			'a plain alias that lacks the family never matches, for every action' => ['Permit_Inbound', $in('V4', ''), ['_v6'], [['rules.custom_alias.warning.never_matches', 'V4', 'in', 'IPv6']]],
			'a plain empty alias under a Deny' => ['Deny_Outbound', $out('None', ''), ['_v4'], [['rules.custom_alias.warning.never_matches', 'None', 'out', 'IPv4']]],
			'a plain alias under a Match' => ['Match_Inbound', $in('V6', ''), ['_v4'], [['rules.custom_alias.warning.never_matches', 'V6', 'in', 'IPv4']]],
			'a plain alias that holds the family' => ['Permit_Inbound', $in('Both', ''), ['_v4', '_v6'], []],
			'Both: each direction has its own alias' => ['Deny_Both', $in('V4', 'on') + $out('V6', ''), ['_v6'], [['rules.custom_alias.warning.inverted_deny', 'V4', 'in', 'IPv6']]],
			'the inbound alias is no part of an outbound rule' => ['Permit_Outbound', $in('V4', 'on'), ['_v6'], []],
			'an alias whose box is off is not used' => ['Permit_Inbound', ['autoaddr_in' => ''] + $in('V4', 'on'), ['_v6'], []],
			'an alias that cannot be read gets the standing warning alone' => ['Permit_Inbound', $in('Table', 'on'), ['_v6'], [[$standing, 'Table', 'in', 'IPv6']]],
			'a plain alias that cannot be read' => ['Deny_Inbound', $in('Named', ''), ['_v6'], []],
		];
	}

	/**
	 * @param array<string, string> $group
	 * @param list<string> $families
	 * @param list<array{string, string, string, string}> $texts
	 */
	#[DataProvider('warnings')]
	public function testTheEditorWarnsAboutWhatTheRulesDo(string $action, array $group, array $families, array $texts): void
	{
		$this->assertSame(array_map(static fn(array $text): string => self::text(...$text), $texts), array_column(pfb_custom_alias_warnings($action, $group, $families), 'text'));
	}

	public function testAnActionThatWritesNoRuleGetsNoWarning(): void
	{
		$group = ['autoaddr_in' => 'on', 'aliasaddr_in' => 'V4', 'autonot_in' => 'on', 'autoaddr_out' => 'on', 'aliasaddr_out' => 'None', 'autonot_out' => 'on'];
		foreach (['Disabled', 'Alias_Deny', 'Alias_Permit', 'Alias_Match', 'Alias_Native', 'Exempt', 'unbound', ''] as $action) {
			$this->assertSame([], pfb_custom_alias_warnings($action, $group, ['_v4', '_v6']), $action);
		}
		$this->assertSame([], pfb_custom_alias_warnings('Permit_Both', ['aliasaddr_in' => '', 'aliasaddr_out' => ''] + $group, ['_v4', '_v6']), 'no alias named');
	}

	/** Each text is its own sentence and names the alias, the field and the family. */
	public function testTheTextsExist(): void
	{
		$texts = array_map(static fn(string $key): string => self::text("rules.custom_alias.warning.{$key}", 'ALIAS', 'in', 'IPv6'),
			['standing', 'inverted_deny', 'inverted_permit', 'inverted_match', 'never_matches']);

		$this->assertCount(5, array_unique($texts));
		foreach ($texts as $text) {
			$this->assertStringContainsString('ALIAS', $text);
			$this->assertStringContainsString('IPv6', $text);
			$this->assertStringContainsString(pfb_text('rules.advanced.in.address.label'), $text);
		}
	}

	/** What is open now is a danger and comes first in its own box; the rest is one warning box; each line leads to its field. */
	public function testAPermitThatIsOpenNowIsADangerAndEachLineLeadsToItsField(): void
	{
		$group = ['autoaddr_in' => 'on', 'aliasaddr_in' => 'V4', 'autonot_in' => 'on', 'autoaddr_out' => 'on', 'aliasaddr_out' => 'V4', 'autonot_out' => ''];
		$rows = pfb_custom_alias_warnings('Permit_Both', $group, ['_v4', '_v6']);
		$this->assertSame([['warning', 'in'], ['warning', 'in'], ['danger', 'in'], ['info', 'out']], array_map(static fn(array $row): array => [$row['level'], $row['dir']], $rows));
		$this->assertSame(['warning', 'info'], array_column(pfb_custom_alias_warnings('Deny_Both', $group, ['_v4', '_v6']), 'level'), 'a Deny blocks more, it opens nothing; a rule without effect is a note');
		$this->assertSame(['warning', 'info'], array_values(array_unique(array_column(pfb_custom_alias_warnings('Match_Both', $group, ['_v4', '_v6']), 'level'))), 'a Match passes nothing');

		$plain = ['autoaddr_out' => 'on', 'autonot_out' => ''];
		$level = static fn(string $alias, array $families): array => array_column(pfb_custom_alias_warnings('Deny_Outbound', ['aliasaddr_out' => $alias] + $plain, $families), 'level');
		$this->assertSame(['info'], $level('V4', ['_v4', '_v6']), 'the entry still has its IPv4 rule: a note');
		$this->assertSame(['warning'], $level('V4', ['_v6']), 'the only rule of the entry has no effect: a warning');
		$this->assertSame(['warning', 'warning'], $level('None', ['_v4', '_v6']), 'no rule of the entry has an effect: a warning');

		$boxes = pfb_custom_alias_boxes(pfb_custom_alias_warnings('Permit_Both', ['aliasaddr_in' => '<b>V4'] + $group, ['_v6']));
		$this->assertSame(['warning'], array_keys($boxes), 'an alias that is not known is no finding');
		$this->assertStringContainsString('&lt;b&gt;V4', $boxes['warning']);
		$this->assertStringNotContainsString('<b>V4', $boxes['warning']);

		$boxes = pfb_custom_alias_boxes($rows);
		$this->assertSame(['danger', 'warning', 'info'], array_keys($boxes), 'the danger first, the note last');
		$this->assertSame(1, substr_count($boxes['danger'], 'href="#aliasaddr_in"'));
		$this->assertSame(2, substr_count($boxes['warning'], 'href="#aliasaddr_in"'));
		$this->assertSame(1, substr_count($boxes['info'], 'href="#aliasaddr_out"'));
		$this->assertMatchesRegularExpression('~href="#aliasaddr_out">[^<]*' . preg_quote(pfb_text_html('rules.advanced.out.address.label'), '~') . '~', $boxes['info'], 'the link names its own field');
		$this->assertSame(1, substr_count($boxes['warning'], '<br />'), 'one line for each text');
		$this->assertSame([], pfb_custom_alias_boxes([]));
	}

	/** A continent writes rules for the families it has a country of. */
	public function testAContinentsFamiliesAreThoseItHasACountryOf(): void
	{
		$this->assertSame(['_v4'], pfb_geoip_families(['countries4' => 'DZ', 'countries6' => '']));
		$this->assertSame(['_v6'], pfb_geoip_families(['countries6' => 'DZ']));
		$this->assertSame(['_v4', '_v6'], pfb_geoip_families(['countries4' => 'DZ', 'countries6' => 'DZ,EG']));
		$this->assertSame([], pfb_geoip_families([]));
	}

	/** The warning beside the field is always there and names each family the entry writes a rule for, one sentence each. */
	public function testTheFieldWarningNamesEachFamily(): void
	{
		$one = pfb_custom_alias_field_warning(['_v6']);
		$this->assertSame(1, substr_count($one, 'class="text-danger"'));
		$this->assertStringContainsString('no IPv6 address', $one);
		$this->assertStringNotContainsString('IPv4 rule', $one);

		$both = pfb_custom_alias_field_warning(['_v4', '_v6']);
		$this->assertSame(2, substr_count($both, 'class="text-danger"'));
		$this->assertStringContainsString('no IPv4 address', $both);
		$this->assertStringContainsString('no IPv6 address', $both);
		$this->assertStringNotContainsString('{family}', $both);
		$this->assertSame(1, substr_count($both, 'cannot check the addresses'), 'what is not checked is said once');
	}
}
