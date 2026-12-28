<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #6253: two groups can each hold a source with the same Header and a different URL or Format.
 * DNSBL writes that list to dnsdir/<Header>.txt. An IP list is <folder>/<Header>_<family>.txt, and the folder
 * follows the group's action, unless invert source/destination forces the native folder. One list then replaces
 * the other. The same URL and Format stay allowed. A pair that is already stored does not stop an unrelated save.
 * The message names both groups.
 *
 * The page runs at top level, so this extracts the same validation region as the Custom List check.
 */
final class CategoryEditSameHeaderTest extends TestCase
{
	private const CONF = ['ipv4' => 'pfblockernglistsv4', 'ipv6' => 'pfblockernglistsv6', 'dnsbl' => 'pfblockerngdnsbl'];

	private array $savedPost = [];
	private mixed $savedConfig = null;

	public static function setUpBeforeClass(): void
	{
		if (function_exists('pfb_category_oracle_same_header_region')) {
			return;
		}
		$edit = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_category_edit.php');
		if (!preg_match('/\$_POST\[\$s_option\] = \$s_default;\s*\}\s*\}\s*(.*?)(?=foreach \(\$_POST as \$key => \$value\) \{)/s', $edit, $m)) {
			throw new RuntimeException('test bootstrap: category edit validation region not found');
		}
		// The region keeps a posted action only when it is one of the page's options. Those arrays live above the region.
		eval('function pfb_category_oracle_same_header_region(string $gtype, string $conf_type, int $rowid): array {'
			. ' $input_errors = array();'
			. ' $options_action = array("Disabled" => "Disabled", "unbound" => "Enable", "Deny_Both" => "Deny Both",'
			. ' "Deny_Inbound" => "Deny Inbound", "Permit_Both" => "Permit Both", "Alias_Native" => "Alias Native");'
			. ' $options_suppression_cidr = array("Disabled" => "Disabled");'
			. $m[1] . ' return $input_errors; }');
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

	/** @param list<array<string,string>> $rows */
	private static function group(string $name, string $action, array $rows, string $invert = ''): array
	{
		return [
			'aliasname'      => $name,
			'action'         => $action,
			'custom'         => '',
			'autoaddrnot_in' => $invert,
			'row'            => $rows,
		];
	}

	/** @return array<string,string> */
	private static function source(string $header, string $url, string $format = 'auto'): array
	{
		return ['header' => $header, 'url' => $url, 'format' => $format, 'state' => 'Enabled'];
	}

	/**
	 * @param list<array<string,mixed>> $stored
	 * @param list<array<string,string>> $rows
	 * @return list<string>
	 */
	private function saveErrors(array $stored, int $rowid, string $name, string $action, array $rows, string $gtype = 'dnsbl', string $invert = ''): array
	{
		$conf = self::CONF[$gtype];
		$GLOBALS['config'] = ['installedpackages' => [$conf => ['config' => $stored]]];
		$_POST = [
			'aliasname'        => $name,
			'action'           => $action,
			'suppression_cidr' => 'Disabled',
			'custom'           => '',
			'autoaddrnot_in'   => $invert,
		];
		foreach ($rows as $i => $row) {
			$_POST['header-' . $i] = $row['header'];
			$_POST['url-' . $i]    = $row['url'];
			$_POST['format-' . $i] = $row['format'];
			$_POST['state-' . $i]  = $row['state'];
		}
		return array_values(pfb_category_oracle_same_header_region($gtype, $conf, $rowid));
	}

	/** @param list<string> $errors */
	private function assertNamesBoth(array $errors, string $header, string $one, string $other): void
	{
		$this->assertCount(1, $errors, implode(' | ', $errors));
		$this->assertStringContainsString("Header '{$header}'", $errors[0]);
		$this->assertStringContainsString("group '{$one}'", $errors[0]);
		$this->assertStringContainsString("group '{$other}'", $errors[0]);
	}

	public function testDnsblRefusesTheSameHeaderWithADifferentUrl(): void
	{
		$stored = [self::group('Ads', 'unbound', [self::source('Trackers', 'https://a.example/list')])];
		$this->assertSame([], $this->saveErrors($stored, 1, 'Other', 'unbound', [self::source('Otherlist', 'https://b.example/list')]), 'before: a different Header is saved');

		$errors = $this->saveErrors($stored, 1, 'Other', 'unbound', [self::source('Trackers', 'https://b.example/list')]);

		$this->assertNamesBoth($errors, 'Trackers', 'Ads', 'Other');
	}

	public function testDnsblRefusesTheSameHeaderWithADifferentFormat(): void
	{
		$stored = [self::group('Ads', 'unbound', [self::source('Trackers', 'https://a.example/list', 'auto')])];

		$errors = $this->saveErrors($stored, 1, 'Other', 'unbound', [self::source('Trackers', 'https://a.example/list', 'rsync')]);

		$this->assertNamesBoth($errors, 'Trackers', 'Ads', 'Other');
	}

	public function testDnsblAllowsTheSameHeaderWithTheSameSource(): void
	{
		$stored = [self::group('Ads', 'unbound', [self::source('Trackers', 'https://a.example/list', 'auto')])];

		$this->assertSame([], $this->saveErrors($stored, 1, 'Other', 'unbound', [self::source('Trackers', 'https://a.example/list', 'auto')]));
	}

	public function testAStoredPairDoesNotStopAnUnrelatedSave(): void
	{
		$stored = [
			self::group('Ads', 'unbound', [self::source('Trackers', 'https://a.example/list')]),
			self::group('Other', 'unbound', [self::source('Trackers', 'https://b.example/list')]),
		];

		$this->assertSame([], $this->saveErrors($stored, 0, 'Ads', 'unbound', [
			self::source('Trackers', 'https://a.example/list'),
			self::source('Added', 'https://c.example/list'),
		]), 'the group that already holds the pair');
		$this->assertSame([], $this->saveErrors($stored, 2, 'Third', 'unbound', [self::source('Thirdlist', 'https://d.example/list')]), 'a group that has no part in it');
	}

	public function testADisabledDnsblActionDoesNotShareTheFileUntilItIsEnabled(): void
	{
		$stored = [self::group('Ads', 'unbound', [self::source('Trackers', 'https://a.example/list')])];
		$this->assertSame([], $this->saveErrors($stored, 1, 'Other', 'Disabled', [self::source('Trackers', 'https://b.example/list')]), 'before: a disabled group writes no file');

		$errors = $this->saveErrors($stored, 1, 'Other', 'unbound', [self::source('Trackers', 'https://b.example/list')]);

		$this->assertNamesBoth($errors, 'Trackers', 'Ads', 'Other');
	}

	public function testIpRefusesTheSameHeaderInTheSameFolder(): void
	{
		$stored = [self::group('Block', 'Deny_Both', [self::source('BadNets', 'https://a.example/v4')])];
		$this->assertSame([], $this->saveErrors($stored, 1, 'Also', 'Deny_Inbound', [self::source('Othernets', 'https://b.example/v4')], 'ipv4'), 'before: a different Header in the same folder');

		$errors = $this->saveErrors($stored, 1, 'Also', 'Deny_Inbound', [self::source('BadNets', 'https://b.example/v4')], 'ipv4');

		$this->assertNamesBoth($errors, 'BadNets', 'Block', 'Also');
	}

	public function testIpAllowsTheSameHeaderInADifferentFolder(): void
	{
		$stored = [self::group('Block', 'Deny_Both', [self::source('BadNets', 'https://a.example/v4')])];

		$this->assertSame([], $this->saveErrors($stored, 1, 'Pass', 'Permit_Both', [self::source('BadNets', 'https://b.example/v4')], 'ipv4'));
	}

	public function testIpInvertSharesTheNativeFolder(): void
	{
		$stored = [self::group('Local', 'Alias_Native', [self::source('HomeNets', 'https://a.example/v4')])];
		$this->assertSame([], $this->saveErrors($stored, 1, 'Block', 'Deny_Both', [self::source('HomeNets', 'https://b.example/v4')], 'ipv4'), 'before: deny and native are different folders');

		$errors = $this->saveErrors($stored, 1, 'Block', 'Deny_Both', [self::source('HomeNets', 'https://b.example/v4')], 'ipv4', 'on');

		$this->assertNamesBoth($errors, 'HomeNets', 'Local', 'Block');
	}

	public function testAnIpv6PairInTheSameFolderIsRefusedToo(): void
	{
		$stored = [self::group('Block', 'Deny_Both', [self::source('BadNets', 'https://a.example/v6')])];

		$errors = $this->saveErrors($stored, 1, 'Also', 'Deny_Both', [self::source('BadNets', 'https://b.example/v6')], 'ipv6');

		$this->assertNamesBoth($errors, 'BadNets', 'Block', 'Also');
	}

	public function testAPunctuatedHeaderIsTheFileName(): void
	{
		$stored = [self::group('Ads', 'unbound', [self::source('Ad s', 'https://a.example/list')])];

		$errors = $this->saveErrors($stored, 1, 'Other', 'unbound', [self::source('Ads', 'https://b.example/list')]);

		$this->assertNamesBoth($errors, 'Ads', 'Ads', 'Other');
	}

	public function testTheSameAsnIsTheSameSource(): void
	{
		// The page stores the text of an ASN source encoded.
		$stored = [self::group('Block', 'Deny_Both', [self::source('Carrier', htmlentities('AS7018 [ AT&T "Services" ]'), 'asn')])];

		$this->assertSame([], $this->saveErrors($stored, 1, 'Also', 'Deny_Both', [self::source('Carrier', 'AS7018 [ AT&T "Services" ]', 'asn')], 'ipv4'));

		$errors = $this->saveErrors($stored, 1, 'Also', 'Deny_Both', [self::source('Carrier', 'AS7019 [ AT&T "Services" ]', 'asn')], 'ipv4');
		$this->assertNamesBoth($errors, 'Carrier', 'Block', 'Also');
	}

	public function testASourceThatIsSwitchedOffWritesNoFile(): void
	{
		$stored = [self::group('Ads', 'unbound', [self::source('Trackers', 'https://a.example/list')])];
		$off    = ['state' => 'Disabled'] + self::source('Trackers', 'https://b.example/list');

		$this->assertSame([], $this->saveErrors($stored, 1, 'Other', 'unbound', [$off]), 'the submitted source is off');
		$this->assertSame([], $this->saveErrors([self::group('Ads', 'unbound', [$off])], 1, 'Other', 'unbound', [self::source('Trackers', 'https://a.example/list')]), 'the stored source is off');

		$stored[1] = self::group('Other', 'unbound', [$off]);
		$errors = $this->saveErrors($stored, 1, 'Other', 'unbound', [self::source('Trackers', 'https://b.example/list')]);
		$this->assertNamesBoth($errors, 'Trackers', 'Ads', 'Other');
	}
}
