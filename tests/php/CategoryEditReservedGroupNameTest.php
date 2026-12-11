<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4593: an IPv4 or IPv6 group named DNSBLIP, or after a GeoIP continent (Top, Africa, ...,
 * PS), would own the alias pfB_<name>_v4/_v6 that pfBlockerNG builds itself for DNSBL-IP or that
 * continent, and share its alias file. The group editor and the Feeds page's alternate alias name
 * refuse such a name; a DNSBL group's name becomes DNSBL_<name> and stays free.
 *
 * Both pages run at top level and cannot be require()d off-appliance, so each save region is
 * eval-extracted from the real source, as CategoryEditPostGuardTest does.
 */
final class CategoryEditReservedGroupNameTest extends TestCase
{
	private array $savedPost = [];
	private mixed $savedPfb = null;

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
			eval('function pfb_category_oracle_group_name_region(string $gtype): array {'
				. ' $input_errors = array();' . $m[1] . ' return $input_errors; }');
		}

		$feeds = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_feeds.php');
		if (!function_exists('pfb_feeds_oracle_alternate_name_region')) {
			if (!preg_match('/(foreach \(\$type_data as \$o_aliasname => \$aliasname\) \{.*?)(?=if \(isset\(\$_POST\[\x27alt_selected\x27\]\)\))/s', $feeds, $m)) {
				throw new RuntimeException('test bootstrap: feeds alternate alias name region not found');
			}
			eval('function pfb_feeds_oracle_alternate_name_region(array $type_data, array $feeds_list, string $gtype): array {'
				. ' $input_errors = array(); $pconfig = array(); $fconfig = array(); $config_mod = FALSE;' . $m[1]
				. ' return $input_errors; }');
		}
	}

	protected function setUp(): void
	{
		$this->savedPost = $_POST;
		$this->savedPfb  = $GLOBALS['pfb'] ?? null;
		$_POST = [];
	}

	protected function tearDown(): void
	{
		$_POST = $this->savedPost;
		$GLOBALS['pfb'] = $this->savedPfb;
		config_del_path('installedpackages/pfblockerngglobal');
	}

	/** @return iterable<string, array{string}> */
	public static function reservedNames(): iterable
	{
		foreach (['DNSBLIP', 'Top', 'Africa', 'Antarctica', 'Asia', 'Europe', 'NAmerica', 'Oceania', 'SAmerica', 'PS'] as $name) {
			yield $name => [$name];
		}
	}

	/** @param array<int, string> $errors */
	private static function reservedErrors(array $errors): array
	{
		return array_values(array_filter($errors, static fn(string $e): bool => str_contains($e, 'is reserved by pfBlockerNG')));
	}

	private function editorErrors(string $gtype, string $name): array
	{
		$_POST = ['aliasname' => $name, 'suppression_cidr' => 'Disabled'];
		return pfb_category_oracle_group_name_region($gtype);
	}

	#[DataProvider('reservedNames')]
	public function testTheEditorRefusesAReservedNameForAnIpv4Group(string $name): void
	{
		$errors = $this->editorErrors('ipv4', $name);
		$this->assertCount(1, self::reservedErrors($errors), "IPv4 group '{$name}' must be refused; got: " . implode(' | ', $errors));
	}

	#[DataProvider('reservedNames')]
	public function testTheEditorRefusesAReservedNameForAnIpv6Group(string $name): void
	{
		$errors = $this->editorErrors('ipv6', $name);
		$this->assertCount(1, self::reservedErrors($errors), "IPv6 group '{$name}' must be refused; got: " . implode(' | ', $errors));
	}

	public function testTheEditorAcceptsAnOrdinaryIpGroupName(): void
	{
		$this->assertSame([], $this->editorErrors('ipv4', 'Abuse'));
	}

	public function testTheEditorAcceptsDnsblipAsADnsblGroupName(): void
	{
		$this->assertSame([], self::reservedErrors($this->editorErrors('dnsbl', 'DNSBLIP')), 'a DNSBL group builds DNSBL_<name>, not pfB_<name>');
	}

	private function feedsErrors(string $type, string $alternate): array
	{
		$feeds_list = ['ipv4' => ['PRI1' => 'PRI1'], 'dnsbl' => $type === 'dnsbl' ? ['ADs' => 'ADs'] : []];
		$alias = $type === 'dnsbl' ? 'ADs' : 'PRI1';
		$_POST = ['feed_' . strtolower($alias) => $alternate];
		return pfb_feeds_oracle_alternate_name_region($feeds_list[$type], $feeds_list, $type);
	}

	#[DataProvider('reservedNames')]
	public function testTheFeedsPageRefusesAReservedAlternateNameForAnIpGroup(string $name): void
	{
		$errors = $this->feedsErrors('ipv4', $name);
		$this->assertCount(1, self::reservedErrors($errors), "alternate name '{$name}' must be refused; got: " . implode(' | ', $errors));
	}

	public function testTheFeedsPageAcceptsAnOrdinaryAlternateName(): void
	{
		$this->assertSame([], $this->feedsErrors('ipv4', 'PRI1renamed'));
	}

	public function testTheFeedsPageAcceptsDnsblipAsADnsblGroupsAlternateName(): void
	{
		$this->assertSame([], self::reservedErrors($this->feedsErrors('dnsbl', 'DNSBLIP')));
	}
}
