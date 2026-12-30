<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #5806 -- the pickers of DNS > User Groups and DNS > Group Policies select the names that an entry stores and no other. */
#[CoversNothing]
final class PolicyPickersTest extends TestCase
{
	private const GROUPS = 'src/usr/local/www/pfblockerng/pfblockerng_user_groups.php';
	private const POLICIES = 'src/usr/local/www/pfblockerng/pfblockerng_group_policies.php';

	/** Names of equal value to PHP's loose comparison: 1 and 01, 10 and 1e1. */
	private const NAMES = ['1', '01', '10', '1e1', 'bob'];

	private array $priorConfig;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [
			'aliases'   => ['alias' => array_map(static fn(string $name): array => ['name' => $name, 'type' => 'host'], self::NAMES)],
			'schedules' => ['schedule' => array_map(static fn(string $name): array => ['name' => $name], self::NAMES)],
		];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
	}

	/** @return array<string, array{0: list<string>}> the names that an entry stores */
	public static function choices(): array
	{
		return ['none' => [[]], 'a name' => [['bob']], 'a number' => [['1']], 'an equal number' => [['01']], 'an equal number, exponent' => [['1e1']],
			'both of two equal numbers' => [['1', '01']], 'a name that is gone' => [['001']]];
	}

	#[DataProvider('choices')]
	public function testAUserGroupSelectsTheUsersAndAliasesItStoresAlone(array $stored): void
	{
		$entry = ['users' => self::rows('user', $stored), 'aliases' => self::rows('alias', $stored)];
		$html = $this->html(pfb_test_page_region(self::GROUPS, '$picked = static fn(', "\$section->addInput(new Form_Textarea('networks'")
			. pfb_test_page_region(self::GROUPS, "\$aliases = \$picked('aliases'", "\$section->addInput(new Form_Checkbox('confirm_empty'"),
			['posted' => NULL, 'entry' => $entry, 'clients' => ['users' => self::rows('name', self::NAMES)]]);
		$this->assertPicker('users[]', $stored, $html);
		$this->assertPicker('aliases[]', $stored, $html);
	}

	#[DataProvider('choices')]
	public function testAGroupPolicySelectsTheGroupsItStoresAlone(array $stored): void
	{
		$html = $this->policy(['userGroups' => self::rows('group', $stored), 'dnsblGroups' => self::rows('group', $stored)]);
		$this->assertPicker('userGroups[]', $stored, $html);
		$this->assertPicker('dnsblGroups[]', $stored, $html);
	}

	/** A stored group that is gone stays selected, and is not taken for one that is off. */
	public function testAGroupPolicySaysWhichOfItsGroupsAreGoneOrOff(): void
	{
		$html = $this->policy(['dnsblGroups' => self::rows('group', ['Gone', 'Off'])], ['Off' => FALSE]);
		$this->assertStringContainsString('Gone (does not exist)', $html);
		$this->assertStringContainsString('Off (disabled)', $html);
	}

	/** A browser posts the last selected option of this picker, so a second one would move the policy to another Schedule. */
	#[DataProvider('choices')]
	public function testAGroupPolicySelectsItsScheduleAlone(array $stored): void
	{
		$schedule = $stored[0] ?? '';
		$this->assertPicker('schedule', [$schedule], $this->policy(['schedule' => $schedule]), ['', ...self::NAMES]);
	}

	#[DataProvider('choices')]
	public function testBaselineSelectsTheGroupsItDoesNotLeaveOutAlone(array $stored): void
	{
		config_set_path('installedpackages/pfblockernggroupsdnsbl/config', array_map(static fn(string $n): array => ['aliasname' => $n, 'action' => 'unbound'], self::NAMES));
		$html = $this->html($this->helpers() . pfb_test_page_region(self::POLICIES, "\$selected = \$posted !== NULL", '$section = new Form_Section(')
			. pfb_test_page_statement(self::POLICIES, '/\$section->addInput\(pfb_name_select\(\'dnsblGroups\', pfb_text/'),
			['posted' => NULL, 'baseline' => pfb_policy_baseline_groups(['policyOnlyGroups' => self::rows('group', $stored)]), 'dnsbl_groups' => array_fill_keys(self::NAMES, TRUE)]);
		$this->assertPicker('dnsblGroups[]', array_values(array_diff(self::NAMES, $stored)), $html);
	}

	/** Issue #6300: Baseline can leave out a group before it is enabled, so its picker has those that are off too and says so. */
	public function testBaselineOffersTheDisabledGroups(): void
	{
		config_set_path('installedpackages/pfblockernggroupsdnsbl/config', [['aliasname' => 'bob', 'action' => 'unbound'], ['aliasname' => 'Later', 'action' => 'Disabled'], ['aliasname' => 'Off', 'action' => 'Disabled']]);
		$html = $this->html($this->helpers() . pfb_test_page_region(self::POLICIES, "\$selected = \$posted !== NULL", '$section = new Form_Section(')
			. pfb_test_page_statement(self::POLICIES, '/\$section->addInput\(pfb_name_select\(\'dnsblGroups\', pfb_text/'),
			['posted' => NULL, 'baseline' => pfb_policy_baseline_groups(['policyOnlyGroups' => self::rows('group', ['Later'])]), 'dnsbl_groups' => pfb_policy_dnsbl_groups()]);
		$this->assertPicker('dnsblGroups[]', ['bob', 'Off'], $html, ['bob', 'Later', 'Off']);
		$this->assertStringContainsString('Later (disabled)', $html);
	}

	/** @return list<array<string, string>> */
	private static function rows(string $key, array $names): array
	{
		return array_map(static fn(string $name): array => [$key => $name], $names);
	}

	private function helpers(): string
	{
		return pfb_test_page_region(self::POLICIES, '$picked = static fn(', '// which version of the stored settings');
	}

	/** The pickers of the page for the stored policy $entry. */
	private function policy(array $entry, array $groups = []): string
	{
		return $this->html($this->helpers()
			. pfb_test_page_region(self::POLICIES, '$stored = $entry ??', '$on = static fn(')
			. pfb_test_page_region(self::POLICIES, '$labels = pfb_policy_labels()', '$check = static fn(')
			. pfb_test_page_region(self::POLICIES, "\$selected = \$picked('userGroups'", "\$section->addInput(\$check('bypassAll'")
			. pfb_test_page_region(self::POLICIES, "\$selected = \$picked('dnsblGroups'", '$form->add($section);'),
			['posted' => NULL, 'entry' => $entry, 'features' => [], 'group_names' => array_combine(self::NAMES, self::NAMES),
				'dnsbl_groups' => $groups ?: array_fill_keys(self::NAMES, TRUE)]);
	}

	/** What the page's own code $code adds to its form, as HTML. */
	private function html(string $code, array $vars): string
	{
		$section = new class {
			/** @var list<Form_Input> */
			public array $inputs = [];
			public function addInput(Form_Input $input): Form_Input
			{
				$this->inputs[] = $input;
				return $input;
			}
		};
		pfb_test_page_eval($code, $vars + ['section' => $section]);
		return implode(array_map(static fn(Form_Input $i): string => "{$i}{$i->help}", $section->inputs));
	}

	/** The picker $name of $html offers every name as it is, and selects $want alone. */
	private function assertPicker(string $name, array $want, string $html, array $offered = self::NAMES): void
	{
		$this->assertSame(1, preg_match('~<select name="' . preg_quote($name) . '">(.*?)</select>~', $html, $picker), "the picker {$name}");
		preg_match_all('/<option value="([^"]*)"( selected)?>/', $picker[1], $options);
		$this->assertSame(array_values(array_unique([...$offered, ...$want])), $options[1], "the names {$name} offers");
		$this->assertSame($want, array_values(array_intersect_key($options[1], array_filter($options[2]))), "the names {$name} selects");
	}
}
