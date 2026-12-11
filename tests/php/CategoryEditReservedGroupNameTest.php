<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4593: an IPv4 or IPv6 group named DNSBLIP, or after a GeoIP continent (Top, Africa, ..., PS), would own the
 * alias pfB_<name>_v4/_v6 that pfBlockerNG builds itself for DNSBL-IP or that continent, and share its alias file. The
 * group editor refuses such a name for a new group or a rename; a group already stored under it still saves, as devel's
 * settings schema admits it. A DNSBL group's name becomes DNSBL_<name> and stays free. The Feeds catalog's links only
 * pre-fill this editor, so its save is the one gate.
 *
 * The page runs at top level and cannot be require()d off-appliance, so its save region is eval-extracted from the real
 * source, as CategoryEditPostGuardTest does.
 */
final class CategoryEditReservedGroupNameTest extends TestCase
{
	private const CONF = ['ipv4' => 'pfblockernglistsv4', 'ipv6' => 'pfblockernglistsv6', 'dnsbl' => 'pfblockerngdnsbl'];

	private array $savedPost = [];
	private mixed $savedConfig = null;

	public static function setUpBeforeClass(): void
	{
		$continents = $GLOBALS['pfb']['continents'] ?? null;
		if (!is_array($continents) || count($continents) !== 9) {
			throw new RuntimeException('$pfb[continents] must have exactly 9 entries; got: ' . var_export($continents, TRUE));
		}

		$edit = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_category_edit.php');
		if (!function_exists('pfb_category_oracle_group_name_region')) {
			if (!preg_match(
				'/\$_POST\[\$s_option\] = \$s_default;\s*\}\s*\}\s*(.*?)(?=foreach \(\$_POST as \$key => \$value\) \{)/s',
				$edit,
				$m
			)) {
				throw new RuntimeException('test bootstrap: category edit group name region not found');
			}
			eval('function pfb_category_oracle_group_name_region(string $gtype, string $conf_type, int $rowid): array {'
				. ' $input_errors = array();' . $m[1] . ' return $input_errors; }');
		}
	}

	protected function setUp(): void
	{
		$this->savedPost   = $_POST;
		$this->savedConfig = $GLOBALS['config'] ?? null;
		$_POST = [];
	}

	protected function tearDown(): void
	{
		$_POST = $this->savedPost;
		$GLOBALS['config'] = $this->savedConfig;
	}

	/** @return iterable<string, array{string, string}> */
	public static function reservedNames(): iterable
	{
		foreach (['DNSBLIP', 'Top', 'Africa', 'Antarctica', 'Asia', 'Europe', 'NAmerica', 'Oceania', 'SAmerica', 'PS'] as $name) {
			yield "ipv4 {$name}" => ['ipv4', $name];
		}
		yield 'ipv6 DNSBLIP' => ['ipv6', 'DNSBLIP'];
		yield 'ipv6 Asia' => ['ipv6', 'Asia'];
	}

	/** @param array<int, string> $errors */
	private static function reservedErrors(array $errors): array
	{
		return array_values(array_filter($errors, static fn(string $e): bool => str_contains($e, 'is reserved by pfBlockerNG')));
	}

	/**
	 * The save's errors for $name at $rowid, the group stored as $stored ($stored[$rowid] absent for a new group). The form
	 * posts the name it loaded, $loaded, which is the stored name unless another save changed the row meanwhile.
	 */
	private function editorErrors(string $gtype, string $name, array $stored = [], int $rowid = 0, ?string $loaded = NULL): array
	{
		$conf = self::CONF[$gtype];
		$GLOBALS['config'] = ['installedpackages' => [$conf => ['config' => array_map(static fn(string $n): array => ['aliasname' => $n], $stored)]]];
		$_POST = ['aliasname' => $name, 'aliasname_loaded' => $loaded ?? $stored[$rowid] ?? '', 'suppression_cidr' => 'Disabled'];
		return pfb_category_oracle_group_name_region($gtype, $conf, $rowid);
	}

	#[DataProvider('reservedNames')]
	public function testTheEditorRefusesAReservedNameForANewIpGroup(string $gtype, string $name): void
	{
		$errors = $this->editorErrors($gtype, $name);
		$this->assertCount(1, self::reservedErrors($errors), "a new {$gtype} group '{$name}' must be refused; got: " . implode(' | ', $errors));
	}

	public function testTheEditorRefusesRenamingAGroupToAReservedName(): void
	{
		$this->assertCount(1, self::reservedErrors($this->editorErrors('ipv4', 'DNSBLIP', ['Abuse'])));
	}

	public function testTheEditorStillSavesAGroupStoredUnderAReservedName(): void
	{
		$this->assertSame([], $this->editorErrors('ipv4', 'Asia', ['Asia']), 'a group saved before the rule keeps being editable');
	}

	public function testTheEditorRefusesASecondGroupUnderAStoredReservedName(): void
	{
		$this->assertCount(1, self::reservedErrors($this->editorErrors('ipv4', 'Asia', ['Asia'], 1)), 'only the row that holds the name is exempt');
	}

	/** Another session moved a stored Asia group to this row after this form loaded Abuse there: renaming Abuse to Asia is refused. */
	public function testTheEditorRefusesARenameToTheReservedNameAnotherSaveMovedIntoTheRow(): void
	{
		$this->assertCount(1, self::reservedErrors($this->editorErrors('ipv4', 'Asia', ['Asia'], 0, 'Abuse')), 'the exemption is the loaded group\'s, not the row\'s');
	}

	public function testTheEditorAcceptsAnOrdinaryIpGroupName(): void
	{
		$this->assertSame([], $this->editorErrors('ipv4', 'Abuse'));
	}

	public function testTheEditorMatchesTheReservedNamesExactly(): void
	{
		$this->assertSame([], $this->editorErrors('ipv4', 'dnsblip'), 'alias names are case-sensitive: pfB_dnsblip_v4 is not pfB_DNSBLIP_v4');
		$this->assertSame([], $this->editorErrors('ipv4', 'asia'), 'pfB_asia_v4 is not the continent alias pfB_Asia_v4');
	}

	public function testTheEditorAcceptsDnsblipAsADnsblGroupName(): void
	{
		$this->assertSame([], self::reservedErrors($this->editorErrors('dnsbl', 'DNSBLIP')), 'a DNSBL group builds DNSBL_<name>, not pfB_<name>');
	}
}
