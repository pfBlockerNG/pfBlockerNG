<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5237: a group's Custom List is stored and parsed under the name '<group>_custom'. A source with that Header, in
 * any group of the same type, would use the same files, and the two lists would overwrite each other. The group editor
 * refuses a save that would create such a pair, from the side of the Header, of the Custom List or of the group's name.
 * A pair that is already stored does not stop an unrelated save.
 *
 * The page runs at top level and cannot be require()d off-appliance, so its last checks before a save are eval-extracted
 * from the real source, as CategoryEditReservedGroupNameTest does.
 */
final class CategoryEditCustomListHeaderTest extends TestCase
{
	private const CONF = ['ipv4' => 'pfblockernglistsv4', 'ipv6' => 'pfblockernglistsv6', 'dnsbl' => 'pfblockerngdnsbl'];

	private array $savedPost = [];
	private mixed $savedConfig = null;

	public static function setUpBeforeClass(): void
	{
		if (function_exists('pfb_category_oracle_custom_header_region')) {
			return;
		}
		$edit = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_category_edit.php');
		if (!preg_match('/if \(!\$input_errors\) \{\s*(\$pfb_loaded_name = .*?)\}\s*(?=if \(!\$input_errors\) \{)/s', $edit, $m)) {
			throw new RuntimeException('test bootstrap: category edit validation region not found');
		}
		eval('function pfb_category_oracle_custom_header_region(string $gtype, string $conf_type, int $rowid): array {'
			. ' $input_errors = array();' . $m[1] . ' return $input_errors; }');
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

	/** @param list<string> $headers @return array<string,mixed> a stored group */
	private static function group(string $name, array $headers = [], string $custom = ''): array
	{
		return [
			'aliasname' => $name,
			'custom'    => base64_encode($custom),
			'row'       => array_map(static fn(string $h): array => ['header' => $h, 'url' => '/x', 'state' => 'Enabled'], $headers),
		];
	}

	/**
	 * The errors of saving a group at $rowid while $stored holds the groups of that type.
	 *
	 * @param list<array<string,mixed>> $stored
	 * @param list<string> $headers
	 * @return list<string>
	 */
	private function saveErrors(array $stored, int $rowid, string $name, array $headers = [], string $custom = '', string $gtype = 'ipv4', string $state = 'Enabled', ?string $loaded = null): array
	{
		$conf = self::CONF[$gtype];
		$GLOBALS['config'] = ['installedpackages' => [$conf => ['config' => $stored]]];
		$_POST = ['aliasname' => $name, 'aliasname_loaded' => $loaded ?? $stored[$rowid]['aliasname'] ?? '', 'action' => 'Disabled', 'custom' => $custom];
		foreach ($headers as $i => $header) {
			$_POST += ["state-{$i}" => $state, "url-{$i}" => '/x', "header-{$i}" => $header];
		}
		return array_values(pfb_category_oracle_custom_header_region($gtype, $conf, $rowid));
	}

	/** @param list<string> $errors */
	private function assertRefused(array $errors, string $header, string $source, string $owner): void
	{
		$this->assertCount(1, $errors, implode(' | ', $errors));
		$this->assertStringContainsString("Header '{$header}' of the group '{$source}'", $errors[0], 'the message names the source');
		$this->assertStringContainsString("Custom List of the group '{$owner}'", $errors[0], 'and the Custom List');
		$this->assertStringContainsString("Change that Header, or rename the group '{$owner}' or remove its Custom List.", $errors[0], 'and every way out');
	}

	/** @return array<string, array{string}> */
	public static function types(): array
	{
		return ['ipv4' => ['ipv4'], 'ipv6' => ['ipv6'], 'dnsbl' => ['dnsbl']];
	}

	#[DataProvider('types')]
	public function testANewHeaderThatMeetsAnotherGroupsCustomListIsRefused(string $gtype): void
	{
		$stored = [self::group('Ads', ['Ads_feed'], 'own')];
		$this->assertSame([], $this->saveErrors($stored, 1, 'Other', ['Ads_feed2'], '', $gtype), 'before: another Header is accepted');
		$this->assertRefused($this->saveErrors($stored, 1, 'Other', ['Ok', 'Ads_custom'], '', $gtype), 'Ads_custom', 'Other', 'Ads');
	}

	#[DataProvider('types')]
	public function testANewCustomListThatMeetsAnotherGroupsHeaderIsRefused(string $gtype): void
	{
		$stored = [self::group('Other', ['Ads_custom']), self::group('Ads', ['Ads_feed'])];
		$this->assertSame([], $this->saveErrors($stored, 1, 'Ads', ['Ads_feed'], '', $gtype), 'before: without a Custom List nothing meets');
		$this->assertRefused($this->saveErrors($stored, 1, 'Ads', ['Ads_feed'], 'own', $gtype), 'Ads_custom', 'Other', 'Ads');
	}

	#[DataProvider('types')]
	public function testAGroupNameThatMeetsAnotherGroupsHeaderIsRefused(string $gtype): void
	{
		$stored = [self::group('Other', ['Ads_custom']), self::group('Old', ['Old_feed'], 'own')];
		$this->assertSame([], $this->saveErrors($stored, 1, 'New', ['Old_feed'], 'own', $gtype), 'before: a rename to a free name is accepted');
		$this->assertRefused($this->saveErrors($stored, 1, 'Ads', ['Old_feed'], 'own', $gtype), 'Ads_custom', 'Other', 'Ads');
	}

	public function testAHeaderThatMeetsTheGroupsOwnCustomListIsRefused(): void
	{
		$this->assertRefused($this->saveErrors([], 0, 'Ads', ['Ads_custom'], 'own'), 'Ads_custom', 'Ads', 'Ads');
	}

	/** A row that is off or on Hold is stored too, and turning it on later would no longer be a new pair. */
	public function testASourceThatIsOffOrOnHoldIsRefusedAsWell(): void
	{
		$stored = [self::group('Ads', [], 'own')];
		foreach (['Disabled', 'Hold'] as $state) {
			$this->assertRefused($this->saveErrors($stored, 1, 'Other', ['Ads_custom'], '', 'ipv4', $state), 'Ads_custom', 'Other', 'Ads');
		}
	}

	public function testAStoredPairStillSavesFromEitherGroup(): void
	{
		$stored = [self::group('Ads', ['Ads_feed'], 'own'), self::group('Other', ['Ads_custom'])];
		$this->assertSame([], $this->saveErrors($stored, 0, 'Ads', ['Ads_feed', 'New_feed'], 'changed'), 'the group of the Custom List');
		$this->assertSame([], $this->saveErrors($stored, 1, 'Other', ['Ads_custom', 'New_feed']), 'the group of the source');
		$this->assertSame([], $this->saveErrors($stored, 2, 'Third', ['Third_feed'], 'own'), 'a group that has no part in it');
	}

	public function testAStoredPairDoesNotExcuseANewOne(): void
	{
		$stored = [self::group('Ads', ['Ads_feed'], 'own'), self::group('Other', ['Ads_custom'])];
		$this->assertRefused($this->saveErrors($stored, 2, 'Third', ['Ads_custom']), 'Ads_custom', 'Third', 'Ads');
	}

	/** The group that a form was opened for can be another one by now: the form is told to reload, not of a Header (issue #3955). */
	public function testAFormThatIsOutOfDateIsToldToReload(): void
	{
		$stored = [self::group('Renamed', ['Ads_custom']), self::group('Ads', [], 'own')];
		$errors = $this->saveErrors($stored, 0, 'Other', ['Ads_custom'], '', 'ipv4', 'Enabled', 'Other');
		$this->assertCount(1, $errors);
		$this->assertStringContainsString('Reload the Groups page', $errors[0]);
	}

	/** @return array<string, array{list<string>, string}> */
	public static function harmless(): array
	{
		return [
			'a _custom Header of no group'       => [['Nobody_custom'], ''],
			'a group without a Custom List'      => [['Plain_custom'], ''],
			'the name in another case'           => [['ads_custom'], ''],
			'the name inside a longer one'       => [['Ads_custom2', 'My_Ads_custom'], ''],
			'its own Custom List, other Headers' => [['Other_feed'], 'own'],
		];
	}

	/** Only a Header that is exactly the name of an existing Custom List is refused. */
	#[DataProvider('harmless')]
	public function testAHeaderThatMeetsNoCustomListIsAccepted(array $headers, string $custom): void
	{
		$stored = [self::group('Ads', ['Ads_feed'], 'own'), self::group('Plain', ['Plain_feed'])];
		$this->assertSame([], $this->saveErrors($stored, 2, 'Other', $headers, $custom));
	}

	/** An update strips special characters from a stored name, and the files carry the stripped one. */
	public function testAStoredNameIsComparedAsAnUpdateWritesIt(): void
	{
		$stored = [self::group('Ad s', ['Ads_feed'], 'own')];
		$this->assertRefused($this->saveErrors($stored, 1, 'Other', ['Ads_custom']), 'Ads_custom', 'Other', 'Ads');

		$stored = [self::group('Other', ['Ad s_custom'])];
		$this->assertRefused($this->saveErrors($stored, 1, 'Ads', [], 'own'), 'Ads_custom', 'Other', 'Ads');
	}

	/** A stored name of special characters only is stripped to nothing, and its Custom List is written as '_custom'. */
	public function testAStoredNameOfSpecialCharactersOnlyIsCompared(): void
	{
		$stored = [self::group('***', ['Ads_feed'], 'own')];
		$this->assertRefused($this->saveErrors($stored, 1, 'Other', ['_custom']), '_custom', 'Other', '');
	}
}
