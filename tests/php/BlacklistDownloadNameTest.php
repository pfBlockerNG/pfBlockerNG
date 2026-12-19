<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A Blacklist provider's download names the category folder and its files in /var/db/pfblockerng.
 * The name is the provider id (as it already is for UT1), must be a word, and must not be the
 * name of a folder or file pfBlockerNG keeps there. A refused download is removed before it is
 * renamed into place, so a refused name never overwrites a file of the package.
 */
#[CoversFunction('pfb_blacklist_category_name')]
final class BlacklistDownloadNameTest extends TestCase
{
	/** @return list<array{string,?string}> */
	public static function names(): array
	{
		return [
			['ut1.tar.gz', 'ut1'],
			['ut1.tar', 'ut1'],
			['My_Provider2.tar.gz', 'My_Provider2'],
			['geoip.txt', null],
			['geoip.tar.gz', null],
			['deny.tar', null],
			['DENY.tar.gz', null],
			['Permit.tar.gz', null],
			['match.tar.gz', null],
			['native.tar.gz', null],
			['dnsbl.tar.gz', null],
			['dnsblorig.tar', null],
			['ET.tar.gz', null],
			['original.tar.gz', null],
			['Snapshot.tar.gz', null],
			['masterfile.tar.gz', null],
			['mastercat.tar', null],
			['pfb_filter_reload_owed.tar.gz', null],
			['ip_unlock.tar.gz', null],
			['dnsbl_unlock.tar', null],
			['DNSBL_Unlock.tar.gz', null],
			['dnsbl_unlock.data.tar.gz', null],
			['pfb_debug.tar.gz', null],
			['pfb_continent.tar.gz', null],
			['pfb_states.tar', null],
			['ut1.tar.tar.gz', null],
			['ut1', null],
			['/var/db/pfblockerng/../../tmp/ut1.tar.gz', 'ut1'],
			['.pfb_cron_disable', null],
			['a<img src=x>.tar.gz', null],
			['a b.tar.gz', null],
			['', null],
			['.tar.gz', null],
		];
	}

	#[DataProvider('names')]
	public function testCategoryName(string $download, ?string $expected): void
	{
		$this->assertSame($expected, pfb_blacklist_category_name($download));
	}

	private static function source(string $path): string
	{
		$src = file_get_contents(dirname(__DIR__, 2) . $path);
		if ($src === false) {
			throw new RuntimeException("failed to read {$path}");
		}
		return $src;
	}

	public function testBothBlacklistArmsCheckTheNameBeforeTheRename(): void
	{
		$src = self::source('/src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$arms = 0;
		$offset = 0;
		while (($pos = strpos($src, "@rename(\"{\$file_download}\", strstr(\"{\$file_download}\", '.raw', TRUE));", $offset)) !== false) {
			$check = strrpos(substr($src, 0, $pos), 'pfb_blacklist_category_name(');
			$this->assertNotFalse($check, 'the name check must run before the rename into place');
			$refusal = substr($src, $check, $pos - $check);
			$this->assertStringContainsString('unlink_if_exists($file_download)', $refusal, 'a refused name removes the download, between the check and the rename');
			$offset = $pos + 10;
			$arms++;
		}
		$this->assertSame(2, $arms, 'the gzip and the uncompressed arms each rename the download');
	}

	/**
	 * The work files kept in the database folder under fixed names are one list: the legacy /tmp
	 * sweep and the category check read the same constant, so a name added to one is refused by both.
	 */
	public function testTheCategoryCheckAndTheLegacySweepShareOneWorkFileList(): void
	{
		$src = self::source('/src/usr/local/pkg/pfblockerng/pfblockerng.inc');

		$this->assertMatchesRegularExpression('/^const PFB_DBDIR_WORK_FILES = array\(/m', $src);
		$this->assertStringContainsString('foreach (PFB_DBDIR_WORK_FILES as $name) {', $src, 'the legacy sweep reads the shared list');
		$this->assertSame(1, substr_count($src, "'ip_unlock', 'dnsbl_unlock', 'dnsbl_unlock.data'"), 'no second hand-kept copy of the list');
		$start = strpos($src, 'function pfb_blacklist_category_name(');
		$this->assertNotFalse($start);
		$end = strpos($src, "\n}\n", $start);
		$this->assertNotFalse($end);
		$this->assertStringContainsString('PFB_DBDIR_WORK_FILES', substr($src, $start, $end - $start), 'the category check refuses the shared list');
	}

	public function testDownloadIsNamedAfterTheProviderIdForEveryProvider(): void
	{
		$src = self::source('/src/usr/local/www/pfblockerng/pfblockerng.php');

		$this->assertStringContainsString("\$pfb['extras'][\$next_key]['file_dwn'] = \$pfb['extras'][\$next_key]['file'] = \"{\$item['xml']}.tar.gz\";", $src);
		$this->assertStringNotContainsString("pathinfo(\$item['feed'], PATHINFO_BASENAME)", $src, 'no provider is named after its feed URL');
	}

	public function testGeoipGroupEditorPrintsTheIsoListAsAScriptString(): void
	{
		$src = self::source('/src/usr/local/www/pfblockerng/pfblockerng_category_edit.php');

		$this->assertDoesNotMatchRegularExpression('/var geoip = "<\?=\$geoip_isos\?>";/', $src);
		$this->assertStringContainsString('var geoip = <?=pfb_js_string($geoip_isos)?>;', $src);
	}
}
