<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4111: a group's name is its identifier within its type. Core gets the first of two groups of one name alone, so
 * the lists of the other are not used, and nothing says so. The group editor refuses a name that another group of the
 * type has. It refuses it for a group that is already stored under such a name too, until one of the two is renamed.
 *
 * The page runs at top level and cannot be require()d off-appliance, so its last checks before a save are eval-extracted
 * from the real source, as CategoryEditCustomListHeaderTest does.
 */
final class CategoryEditUniqueGroupNameTest extends TestCase
{
	private const CONF = ['ipv4' => 'pfblockernglistsv4', 'ipv6' => 'pfblockernglistsv6', 'dnsbl' => 'pfblockerngdnsbl'];

	private array $savedPost = [];
	private mixed $savedConfig = null;

	public static function setUpBeforeClass(): void
	{
		if (function_exists('pfb_category_oracle_unique_name_region')) {
			return;
		}
		$edit = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_category_edit.php');
		if (!preg_match('/if \(!\$input_errors\) \{\s*(\$pfb_loaded_name = .*?)\}\s*(?=if \(!\$input_errors\) \{)/s', $edit, $m)) {
			throw new RuntimeException('test bootstrap: category edit validation region not found');
		}
		eval('function pfb_category_oracle_unique_name_region(string $gtype, string $conf_type, int $rowid): array {'
			. ' $input_errors = array();' . $m[1] . ' return $input_errors; }');
		if (!preg_match('/(\$pfb_old_aliasname = .*?;\s*)(?=config_set_path\()/s', $edit, $old)
		    || !preg_match('/if \([^{]*\{\s*pfb_policy_dnsbl_group_renamed\(.*?\}/s', $edit, $rename)) {
			throw new RuntimeException('test bootstrap: category edit rename regions not found');
		}
		eval('function pfb_category_oracle_rename_region(string $gtype, string $conf_type, int $rowid): string {'
			. $old[1] . $rename[0] . ' return $pfb_old_aliasname; }');
	}

	protected function setUp(): void
	{
		$this->savedPost   = $_POST;
		$this->savedConfig = $GLOBALS['config'] ?? null;
	}

	protected function tearDown(): void
	{
		$_POST = $this->savedPost;
		$GLOBALS['config'] = $this->savedConfig;
	}

	/**
	 * The errors of saving the group at $rowid as $name while groups named $stored are stored in the type $in.
	 *
	 * @param list<string> $stored
	 * @return list<string>
	 */
	private function saveErrors(array $stored, int $rowid, string $name, string $gtype = 'ipv4', ?string $in = null, ?string $loaded = null): array
	{
		$groups = array_map(static fn(string $n): array => ['aliasname' => $n, 'action' => 'Disabled'], $stored);
		$GLOBALS['config'] = ['installedpackages' => [self::CONF[$in ?? $gtype] => ['config' => $groups]]];
		$_POST = ['aliasname' => $name, 'aliasname_loaded' => $loaded ?? $stored[$rowid] ?? '', 'action' => 'Disabled', 'custom' => ''];
		return array_values(pfb_category_oracle_unique_name_region($gtype, self::CONF[$gtype], $rowid));
	}

	/** @param list<string> $errors */
	private function assertRefused(array $errors, string $name): void
	{
		$this->assertSame(["Info: Name field [ {$name} ] is already used by another group of this type. Names must be unique."], $errors);
	}

	/** @return array<string, array{string}> */
	public static function types(): array
	{
		return ['ipv4' => ['ipv4'], 'ipv6' => ['ipv6'], 'dnsbl' => ['dnsbl']];
	}

	#[DataProvider('types')]
	public function testANewGroupWithTheNameOfAnotherIsRefused(string $gtype): void
	{
		$this->assertRefused($this->saveErrors(['Threats', 'Ads'], 2, 'Threats', $gtype), 'Threats');
		$this->assertSame([], $this->saveErrors(['Threats', 'Ads'], 2, 'Other', $gtype), 'a free name');
	}

	#[DataProvider('types')]
	public function testARenameToTheNameOfAnotherGroupIsRefused(string $gtype): void
	{
		$this->assertRefused($this->saveErrors(['Threats', 'Ads'], 0, 'Ads', $gtype), 'Ads');
		$this->assertSame([], $this->saveErrors(['Threats', 'Ads'], 0, 'Other', $gtype), 'a free name');
	}

	#[DataProvider('types')]
	public function testAGroupKeepsItsOwnName(string $gtype): void
	{
		$this->assertSame([], $this->saveErrors(['Threats', 'Ads'], 0, 'Threats', $gtype), 'the first');
		$this->assertSame([], $this->saveErrors(['Threats', 'Ads'], 1, 'Ads', $gtype), 'and a later one');
	}

	/** Two groups that share a name already, from an earlier version or a restored backup: a rename of either is the way out. */
	public function testAStoredPairSavesOnceOneIsRenamed(): void
	{
		foreach ([0, 1] as $rowid) {
			$this->assertRefused($this->saveErrors(['Threats', 'Threats'], $rowid, 'Threats'), 'Threats');
			$this->assertSame([], $this->saveErrors(['Threats', 'Threats'], $rowid, 'Other'), 'the way out');
		}
	}

	/**
	 * Policies refer to a group by name, and mean the one that Core uses, the first. They follow its rename, and stay when the
	 * other one is renamed. The same holds for the open failures of the name, which the page closes for the name returned here.
	 */
	public function testARenameOfTheUnusedGroupOfAPairLeavesThePoliciesAlone(): void
	{
		foreach (['the first' => [0, 'Other'], 'the second' => [2, 'Ads']] as $which => [$rowid, $expected]) {
			$this->saveErrors(['Ads', 'Third', 'Ads'], $rowid, 'Other', 'dnsbl');
			$now = pfb_core_policy_clients_settings();
			pfb_policy_clients_put($now, ['policyOnlyGroups' => [['group' => 'Ads']]] + $now);
			$old = pfb_category_oracle_rename_region('dnsbl', self::CONF['dnsbl'], $rowid);
			$this->assertSame([['group' => $expected]], pfb_core_policy_clients_settings()['policyOnlyGroups'], $which);
			$this->assertSame($rowid === 0 ? 'Ads' : '', $old, $which);
		}
	}

	/** Each type has its own aliases, and a pf alias name is case-sensitive. */
	public function testTheNameOfAGroupOfAnotherTypeOrInAnotherCaseIsFree(): void
	{
		$this->assertSame([], $this->saveErrors(['Threats'], 0, 'Threats', 'ipv6', 'ipv4', ''), 'another type');
		$this->assertSame([], $this->saveErrors(['Threats'], 1, 'threats'), 'another case');
	}

	/** Core strips special characters from a stored name when it loads the settings (issue #3977). */
	public function testAStoredNameIsComparedAsCoreReadsIt(): void
	{
		$this->assertRefused($this->saveErrors(['Thr eats'], 1, 'Threats'), 'Threats');
	}

	/** The row of a form can hold another group by now: the form is told to reload, not of a name (issue #3955). */
	public function testAFormThatIsOutOfDateIsToldToReload(): void
	{
		$errors = $this->saveErrors(['Ads', 'Threats'], 0, 'Threats', 'ipv4', null, 'Threats');
		$this->assertCount(1, $errors);
		$this->assertStringContainsString('Reload the Groups page', $errors[0]);
	}
}
