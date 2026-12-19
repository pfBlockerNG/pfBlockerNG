<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Scenario: an IP feed downloads but yields no IP entries (an IPv6-only list on an IPv4 row, a
 * domain list).
 *
 * Given the feed's parse produced nothing to stage
 * When the IP loop stages the row
 * Then it writes an empty placeholder list (an IPv6 row gets the IPv6 placeholder address, which the
 *      empty-file filler would otherwise replace with the IPv4 one), so the row counts as staged: a
 *      later scheduled pass reuses it until the feed is due instead of fetching it again on every pass.
 * An alias whose last applied list (its alias file, restored at boot on a RAM-disk install) still
 * holds entries keeps them: the placeholder would replace that last good list with nothing.
 * A list already staged is the feed's last good list: a download that parses to no entries (an
 * HTML error page, a domain list) leaves it as it is.
 * A Custom_List with no entries is rebuilt from the configuration, fetches nothing, and stays
 * unstaged as before.
 *
 * The staging region of the IP loop lives inside sync_package_pfblockerng() and is eval-extracted
 * verbatim from the real source (house precedent: DnsblFeedLineRoutingTest).
 */
final class IpFeedNoEntriesPlaceholderTest extends TestCase
{
	private static string $region;

	private string $dir = '';
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		if ($src === FALSE) {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_apply.inc');
		}
		if (!preg_match('/(\t+if \(!empty\(\$ip_data\)\) \{\n\t+\/\/ Save List to \'\.txt\'.*?\n)\t+unset\(\$ip_data\);/s', $src, $m)) {
			throw new RuntimeException('test bootstrap: IP staging region not found');
		}
		self::$region = $m[1];
	}

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_ip_no_entries_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0755, TRUE);
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['ip_ph'] = '127.1.7.7';
		$GLOBALS['pfb']['aliasdir'] = "{$this->dir}/aliastables";
		mkdir($GLOBALS['pfb']['aliasdir']);
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/** @return array{0: bool, 1: string} whether the row is staged, and the staged content */
	private function stage(bool $custom, ?string $staged = NULL, string $vtype = '_v4', ?string $applied = NULL): array
	{
		global $pfb;
		$alias = "pfB_Test{$vtype}";
		$header = $custom ? "pfB_Test_custom{$vtype}" : "Feed{$vtype}";
		$pfbfolder = $this->dir;
		if ($staged !== NULL) {
			file_put_contents("{$pfbfolder}/{$header}.txt", $staged);
		}
		if ($applied !== NULL) {
			file_put_contents("{$pfb['aliasdir']}/{$alias}.txt", $applied);
		}
		$pfbadv = TRUE;
		$list = ['vtype' => $vtype];
		$ip_data = '';
		eval(self::$region);
		$txt = "{$pfbfolder}/{$header}.txt";
		return [file_exists($txt), (string) @file_get_contents($txt)];
	}

	/** @return array<string, array{bool, ?string, string, ?string, array{0: bool, 1: string}}> */
	public static function rowProvider(): array
	{
		$good = "198.51.100.9\n198.51.100.10\n";
		return [
			'a feed with no entries is staged empty'                 => [FALSE, NULL, '_v4', NULL, [TRUE, '']],
			'an IPv6 feed with no entries gets the IPv6 placeholder' => [FALSE, NULL, '_v6', NULL, [TRUE, "::127.1.7.7\n"]],
			'a feed with no entries keeps its last good list'        => [FALSE, $good, '_v4', NULL, [TRUE, $good]],
			'a feed with no entries keeps its alias\'s applied list' => [FALSE, NULL, '_v4', $good, [FALSE, '']],
			'an empty applied alias file holds nothing to keep'      => [FALSE, NULL, '_v4', '', [TRUE, '']],
			'a Custom_List with no entries stays unstaged'           => [TRUE, NULL, '_v4', NULL, [FALSE, '']],
		];
	}

	#[DataProvider('rowProvider')]
	public function testARowWithNoEntries(bool $custom, ?string $staged, string $vtype, ?string $applied, array $expected): void
	{
		$this->assertSame($expected, $this->stage($custom, $staged, $vtype, $applied));
		$this->assertStringContainsString('No IPs found!', (string) @file_get_contents($GLOBALS['pfb']['log']), 'the row still logs that it found no IPs');
	}
}
