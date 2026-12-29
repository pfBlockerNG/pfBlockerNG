<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #6253: two groups of one type can each hold a source with the same Header and a different URL or Format. Both are
 * downloaded and parsed under that Header, whatever the List Action is, so one list replaces the other. The same source
 * stays allowed, and a pair that is already stored does not stop an unrelated save.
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

	/** @param list<string> $errors */
	private function assertOneGroup(array $errors, string $header, string $name): void
	{
		$this->assertCount(1, $errors, implode(' | ', $errors));
		$this->assertStringContainsString("Header '{$header}'", $errors[0]);
		$this->assertStringContainsString("group '{$name}'", $errors[0]);
		$this->assertStringContainsString('same files', $errors[0]);
		$this->assertStringContainsString('more than one source', $errors[0]);
		$this->assertStringContainsString('same URL and Format', $errors[0]);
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

	public function testIpRefusesTheSameHeaderWithAnotherListAction(): void
	{
		// The lists are in two folders, but both sources are downloaded to original/<Header>_v4.orig.
		$stored = [self::group('Block', 'Deny_Both', [self::source('BadNets', 'https://a.example/v4')])];

		$errors = $this->saveErrors($stored, 1, 'Pass', 'Permit_Both', [self::source('BadNets', 'https://b.example/v4')], 'ipv4');
		$this->assertNamesBoth($errors, 'BadNets', 'Block', 'Pass');

		$this->assertSame([], $this->saveErrors($stored, 1, 'Pass', 'Permit_Both', [self::source('BadNets', 'https://a.example/v4')], 'ipv4'));
	}

	/** @return array<string, array{string, string, string}> format, stored text, submitted text */
	public static function labelledSourceProvider(): array
	{
		return [
			'an ASN is stored encoded'  => ['asn', htmlentities('AS7018 [ AT&T "Services" ]'), 'AS7018 [ AT&T "Services" ]'],
			'an ASN with another name'  => ['asn', 'AS7018 [ Old Name ]', 'AS7018 [ New Name ]'],
			'a country in two languages' => ['geoip', 'US [ United States ]', 'US [ Vereinigte Staaten ]'],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('labelledSourceProvider')]
	public function testOnlyTheCodeOfALabelledSourceCounts(string $format, string $was, string $now): void
	{
		$stored = [self::group('Block', 'Deny_Both', [self::source('Carrier', $was, $format)])];

		$this->assertSame([], $this->saveErrors($stored, 1, 'Also', 'Deny_Both', [self::source('Carrier', $now, $format)], 'ipv4'));

		$errors = $this->saveErrors($stored, 1, 'Also', 'Deny_Both', [self::source('Carrier', 'X' . $now, $format)], 'ipv4');
		$this->assertNamesBoth($errors, 'Carrier', 'Block', 'Also');
	}

	public function testAStoredRowWithoutAUrlOrAFormat(): void
	{
		$url = 'https://a.example/list';
		$this->assertSame([], $this->saveErrors([self::group('Ads', 'unbound', [self::source('Trackers', '')])], 1, 'Other', 'unbound',
			[self::source('Trackers', $url)]), 'a row without a URL is not downloaded');

		$row = self::source('Trackers', $url);
		unset($row['format']);
		$this->assertSame([], $this->saveErrors([self::group('Ads', 'unbound', [$row])], 1, 'Other', 'unbound',
			[self::source('Trackers', $url)]), 'no format is auto');
	}

	/**
	 * Issue #6283: two enabled rows of one group, same Header, different URLs.
	 */
	public function testDnsblRefusesTheSameHeaderOnTwoRows(): void
	{
		$rows = [self::source('Trackers', 'https://a.example/list'), self::source('Trackers', 'https://b.example/list')];
		$this->assertSame([], $this->saveErrors([], 0, 'Ads', 'unbound', [
			self::source('Trackers', 'https://a.example/list'),
			self::source('Otherlist', 'https://b.example/list'),
		]), 'before: two rows with different Headers are saved');

		$this->assertOneGroup($this->saveErrors([], 0, 'Ads', 'unbound', $rows), 'Trackers', 'Ads');
	}

	/** Issue #6283: one message for a Header, however many rows have it, and one for each Header. */
	public function testEachSharedHeaderOfAGroupIsNamedOnce(): void
	{
		$three = [self::source('Trackers', 'https://a.example/1'), self::source('Trackers', 'https://a.example/2'), self::source('Trackers', 'https://a.example/3')];
		$this->assertOneGroup($this->saveErrors([], 0, 'Ads', 'unbound', $three), 'Trackers', 'Ads');

		$two  = [self::source('Banners', 'https://a.example/4'), self::source('Banners', 'https://a.example/5')];
		$both = $this->saveErrors([], 0, 'Ads', 'unbound', [...$three, ...$two]);
		$this->assertCount(2, $both, implode(' | ', $both));

		$stored = [self::group('Ads', 'unbound', $three)];
		$this->assertOneGroup($this->saveErrors($stored, 0, 'Ads', 'unbound', [...$three, ...$two]), 'Banners', 'Ads');
	}

	/** Issue #6283: an IPv4 group is refused the same way. */
	public function testIpRefusesTheSameHeaderOnTwoRows(): void
	{
		$errors = $this->saveErrors([], 0, 'Block', 'Deny_Both', [
			self::source('BadNets', 'https://a.example/v4'),
			self::source('BadNets', 'https://b.example/v4'),
		], 'ipv4');

		$this->assertOneGroup($errors, 'BadNets', 'Block');
	}

	/** Issue #6283: an IPv6 group is refused the same way. */
	public function testIpv6RefusesTheSameHeaderOnTwoRows(): void
	{
		$errors = $this->saveErrors([], 0, 'Block', 'Deny_Both', [
			self::source('BadNets', 'https://a.example/v6'),
			self::source('BadNets', 'https://b.example/v6'),
		], 'ipv6');

		$this->assertOneGroup($errors, 'BadNets', 'Block');
	}

	/** Issue #6283: the same URL and Format on two rows is one source. */
	public function testTwoRowsWithTheSameSourceAreSaved(): void
	{
		$this->assertSame([], $this->saveErrors([], 0, 'Ads', 'unbound', [
			self::source('Trackers', 'https://a.example/list', 'auto'),
			self::source('Trackers', 'https://a.example/list', 'auto'),
		]));
	}

	/** Issue #6283: the same URL with a different Format is not one source. */
	public function testTwoRowsWithADifferentFormatAreRefused(): void
	{
		$errors = $this->saveErrors([], 0, 'Ads', 'unbound', [
			self::source('Trackers', 'https://a.example/list', 'auto'),
			self::source('Trackers', 'https://a.example/list', 'rsync'),
		]);

		$this->assertOneGroup($errors, 'Trackers', 'Ads');
	}

	/** Issue #6283: a disabled row writes no file, same as a row in another group. */
	public function testADisabledRowInTheSameGroupDoesNotShareTheFile(): void
	{
		$off = ['state' => 'Disabled'] + self::source('Trackers', 'https://b.example/list');

		$this->assertSame([], $this->saveErrors([], 0, 'Ads', 'unbound', [
			self::source('Trackers', 'https://a.example/list'),
			$off,
		]));
	}

	/** Issue #6283: a disabled group writes no file. */
	public function testADisabledGroupDoesNotRefuseTwoRows(): void
	{
		$this->assertSame([], $this->saveErrors([], 0, 'Ads', 'Disabled', [
			self::source('Trackers', 'https://a.example/list'),
			self::source('Trackers', 'https://b.example/list'),
		]));
	}

	/** Issue #6283: punctuation is stripped, so the two Headers are one file name. */
	public function testAPunctuatedHeaderOnTwoRowsIsOneFile(): void
	{
		$errors = $this->saveErrors([], 0, 'Ads', 'unbound', [
			self::source('Ad s', 'https://a.example/list'),
			self::source('Ads', 'https://b.example/list'),
		]);

		$this->assertOneGroup($errors, 'Ads', 'Ads');
	}

	/**
	 * Issue #6283: a configuration that already has the pair still saves,
	 * and so does a group that has no part in it.
	 */
	public function testAStoredPairInOneGroupDoesNotStopASave(): void
	{
		$rows = [self::source('Trackers', 'https://a.example/list'), self::source('Trackers', 'https://b.example/list')];
		$stored = [self::group('Ads', 'unbound', $rows)];

		$this->assertSame([], $this->saveErrors($stored, 0, 'Ads', 'unbound', $rows), 'saving the group that already has the pair');
		$this->assertSame([], $this->saveErrors($stored, 1, 'Other', 'unbound', [
			self::source('Otherlist', 'https://c.example/list'),
		]), 'a group that has no part in it');
	}
}
