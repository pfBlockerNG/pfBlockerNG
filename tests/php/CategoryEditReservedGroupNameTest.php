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
 * Issue #5414: a group's auto rule is described pfB_<name>_v4 or _v6, so a name that starts with DoT_Block or
 * DNS_Redirect as a whole word would give it the marker of the DoT/DoQ Block or DNS Redirect rules. Refused the same way.
 *
 * Issue #4602: a group named <Type>_Aggregated would own the aggregate alias of that type, which pfBlockerNG builds or
 * removes itself. Refused the same way.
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
		foreach (['DoT_Block', 'DoT_Block_lan', 'DoT_Block_Floating', 'DoT_Block_', 'DNS_Redirect', 'DNS_Redirect_lan'] as $name) {
			yield "ipv4 {$name}" => ['ipv4', $name];
		}
		yield 'ipv6 DoT_Block' => ['ipv6', 'DoT_Block'];
		yield 'ipv6 DNS_Redirect' => ['ipv6', 'DNS_Redirect'];
		foreach (['Deny', 'Permit', 'Match', 'Native'] as $type) {
			yield "ipv4 {$type}_Aggregated" => ['ipv4', "{$type}_Aggregated"];
			yield "ipv6 {$type}_Aggregated" => ['ipv6', "{$type}_Aggregated"];
		}
	}

	/** @param array<int, string> $errors */
	private static function reservedErrors(array $errors): array
	{
		return array_values(array_filter($errors, static fn(string $e): bool => str_contains($e, 'is reserved by pfBlockerNG')));
	}

	/** The save's errors for $name at $rowid, the group stored as $stored ($stored[$rowid] absent for a new group). */
	private function editorErrors(string $gtype, string $name, array $stored = [], int $rowid = 0): array
	{
		$conf = self::CONF[$gtype];
		$GLOBALS['config'] = ['installedpackages' => [$conf => ['config' => array_map(static fn(string $n): array => ['aliasname' => $n], $stored)]]];
		$_POST = ['aliasname' => $name, 'suppression_cidr' => 'Disabled'];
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
		$this->assertSame([], $this->editorErrors('ipv4', 'Deny_Aggregated', ['Deny_Aggregated']), 'an aggregate name too');
	}

	public function testTheEditorRefusesASecondGroupUnderAStoredReservedName(): void
	{
		$this->assertCount(1, self::reservedErrors($this->editorErrors('ipv4', 'Asia', ['Asia'], 1)), 'only the row that holds the name is exempt');
	}

	public function testTheEditorAcceptsAnOrdinaryIpGroupName(): void
	{
		$this->assertSame([], $this->editorErrors('ipv4', 'Abuse'));
	}

	public function testTheEditorMatchesTheReservedNamesExactly(): void
	{
		$this->assertSame([], $this->editorErrors('ipv4', 'dnsblip'), 'alias names are case-sensitive: pfB_dnsblip_v4 is not pfB_DNSBLIP_v4');
	}

	public function testTheEditorAcceptsNamesNextToAnAggregateAlias(): void
	{
		foreach (['Aggregated', 'My_Deny_Aggregated', 'Deny_Aggregated_2', 'deny_aggregated', 'Block_Aggregated'] as $name) {
			$this->assertSame([], $this->editorErrors('ipv4', $name), $name);
		}
		$this->assertSame([], self::reservedErrors($this->editorErrors('dnsbl', 'Deny_Aggregated')), 'a DNSBL group builds DNSBL_<name>');
	}

	/** @return iterable<string, array{string}> */
	public static function namesNextToARuleMarker(): iterable
	{
		foreach (['DoT_Blocked', 'DoT_Blocklist', 'My_DoT_Block', 'dot_block', 'DNS_Redirects', 'dns_redirect', 'DNS'] as $name) {
			yield $name => [$name];
		}
	}

	#[DataProvider('namesNextToARuleMarker')]
	public function testTheEditorAcceptsANameWhoseRuleHasNoMarker(string $name): void
	{
		$this->assertSame([], $this->editorErrors('ipv4', $name));
	}

	public function testTheEditorStillSavesAGroupStoredUnderAMarkerName(): void
	{
		$this->assertSame([], $this->editorErrors('ipv4', 'DoT_Block', ['DoT_Block']), 'a group saved before the rule keeps being editable');
		$this->assertCount(1, self::reservedErrors($this->editorErrors('ipv4', 'DoT_Block_2', ['DoT_Block'])), 'it cannot be renamed to another such name');
		$this->assertSame([], $this->editorErrors('ipv4', 'DoT_Servers', ['DoT_Block']), 'it can be renamed to a free one');
	}

	public function testTheEditorAcceptsAMarkerNameForADnsblGroup(): void
	{
		$this->assertSame([], self::reservedErrors($this->editorErrors('dnsbl', 'DoT_Block')), 'a DNSBL group has no firewall rule');
	}

	public function testTheEditorAcceptsDnsblipAsADnsblGroupName(): void
	{
		$this->assertSame([], self::reservedErrors($this->editorErrors('dnsbl', 'DNSBLIP')), 'a DNSBL group builds DNSBL_<name>, not pfB_<name>');
	}
}
