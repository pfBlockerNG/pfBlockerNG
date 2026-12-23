<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PfbNoPhpWarningTrait.php';

/**
 * Which alias name an Alerts IP row takes when its logged entry has left its feed file.
 *
 * Feature: the row's current alias is looked up only in pfBlockerNG's own alias files
 *
 *   The Alerts page finds the entry that now covers a moved address and looks that entry up
 *   in the alias table files under $pfb['aliasdir'] (/var/db/aliastables). That folder also
 *   holds urltable aliases made by the admin or by other packages. The row's Rule column and
 *   its action icons use the name found, and the actions only accept a pfBlockerNG alias, so
 *   the lookup reads only the pfB_*.txt files. The per-row lookup
 *   (pfb_ip_render_attribution()) and the batched one (pfb_ip_prefetch()) must agree.
 *
 *   Scenario: a pfB_ alias file and another file both hold the entry -> the pfB_ alias is named
 *   Scenario: only a file that is not pfBlockerNG's holds the entry -> no alias name is taken
 *   Scenario: the alias folder holds no file at all -> no alias name is taken, no warning
 */
#[CoversFunction('pfb_ip_render_attribution')]
#[CoversFunction('pfb_ip_prefetch')]
final class AlertsIpRowAliasFilesTest extends TestCase
{
	use PfbNoPhpWarningTrait;

	private string $tmpDir;
	private string $aliasdir;

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (['pfb', 'continents'] as $g) {
			$this->savedGlobals[$g] = $GLOBALS[$g] ?? null;
		}

		$this->tmpDir   = sys_get_temp_dir() . '/pfb_ip_row_alias_' . bin2hex(random_bytes(6));
		$this->aliasdir = "{$this->tmpDir}/alias";
		foreach (['deny', 'native', 'alias'] as $d) {
			mkdir("{$this->tmpDir}/{$d}", 0777, TRUE);
		}
		// The logged feed (OldFeed) is gone; the address is now in NewFeed.
		file_put_contents("{$this->tmpDir}/deny/NewFeed.txt", "192.0.2.77\n");
		file_put_contents("{$this->tmpDir}/native/NativePlaceholder.txt", "placeholder\n");

		$GLOBALS['pfb'] = [
			'grep'        => '/usr/bin/grep',
			'denydir'     => "{$this->tmpDir}/deny",
			'nativedir'   => "{$this->tmpDir}/native",
			'permitdir'   => "{$this->tmpDir}/deny",
			'matchdir'    => "{$this->tmpDir}/deny",
			'matchgendir' => "{$this->tmpDir}/deny",
			'etdir'       => "{$this->tmpDir}/deny",
			'ccdir'       => "{$this->tmpDir}/deny",
			'aliasdir'    => $this->aliasdir,
		];
		$GLOBALS['continents'] = array_flip(['pfB_Top']);

		pfb_ip_render_memos_reset();
	}

	protected function tearDown(): void
	{
		pfb_ip_render_memos_reset();
		rmdir_recursive($this->tmpDir);

		foreach ($this->savedGlobals as $g => $v) {
			if ($v === null) {
				unset($GLOBALS[$g]);
			} else {
				$GLOBALS[$g] = $v;
			}
		}
	}

	/** A Block row after convert_ip_log()'s timestamp reorder, logged under pfB_OldAlias_v4 / OldFeed. */
	private function rowFields(): array
	{
		return [
			0  => 'rule1',
			1  => 'em0',
			2  => 'WAN',
			3  => 'block',
			4  => 4,
			5  => 'tcp',
			6  => 'TCP',
			7  => '192.0.2.77',	// SRC IP (direction 'in')
			8  => '198.51.100.1',
			9  => '12345',
			10 => '443',
			11 => 'in',
			12 => 'US',
			13 => 'pfB_OldAlias_v4',	// IP Alias Name as logged
			14 => '192.0.2.77',		// IP evaluated as logged
			15 => 'OldFeed',		// Feed Name as logged
			16 => '',
			17 => '',
			18 => 'Unknown',
		];
	}

	/** The alias name the row takes, by the per-row lookup or after the batched pass seeded it. */
	private function aliasNameFor(string $path): string
	{
		$fields = $this->rowFields();
		pfb_ip_render_memos_reset();

		if ($path === 'batched') {
			$rq = pfb_ip_render_query($fields);
			pfb_ip_prefetch([[
				'host'              => $rq['host'],
				'folder'            => $rq['folder'],
				'validate_file_cmd' => $rq['validate_file_cmd'],
				'validate_cmd'      => $rq['validate_cmd'],
				'eval_ip_raw'       => $fields[14],
			]]);
			$memos = &pfb_ip_render_memos();
			$this->assertArrayHasKey("{$rq['host']}|{$rq['folder']}", $memos['miss'],
				'the batched pass must answer this row itself, or the per-row lookup would be tested twice');
		}

		return $this->assertNoPhpWarning(fn () => pfb_ip_render_attribution($fields)['alias_new']);
	}

	public static function lookupPaths(): array
	{
		return ['per-row lookup' => ['per-row'], 'batched lookup' => ['batched']];
	}

	#[DataProvider('lookupPaths')]
	public function test_a_pfb_alias_is_named_even_when_another_file_listed_later_holds_the_entry(string $path): void
	{
		// Given: the entry is in a pfBlockerNG alias file and in an admin's own urltable file
		// that sorts after it (the lookup keeps the last file that holds the entry).
		file_put_contents("{$this->aliasdir}/pfB_NewAlias_v4.txt", "192.0.2.77\n");
		file_put_contents("{$this->aliasdir}/zz_admin_list.txt", "192.0.2.77\n");

		// Then: the row names the pfBlockerNG alias.
		$this->assertSame('pfB_NewAlias_v4', $this->aliasNameFor($path));
	}

	#[DataProvider('lookupPaths')]
	public function test_no_alias_is_named_when_only_a_file_that_is_not_pfblockerngs_holds_the_entry(string $path): void
	{
		// Given: only the admin's own urltable file holds the entry; a pfB_ alias file exists
		// but does not hold it.
		file_put_contents("{$this->aliasdir}/AdminList.txt", "192.0.2.77\n");
		file_put_contents("{$this->aliasdir}/pfB_Other_v4.txt", "203.0.113.9\n");

		// Then: the row keeps its logged alias (no new alias name is taken).
		$this->assertSame('', $this->aliasNameFor($path));
	}

	#[DataProvider('lookupPaths')]
	public function test_no_alias_is_named_when_the_alias_folder_has_no_pfblockerng_file(string $path): void
	{
		// Given: the alias folder holds only a file that is not pfBlockerNG's, so the pfB_ file
		// pattern matches nothing at all.
		file_put_contents("{$this->aliasdir}/AdminList.txt", "192.0.2.77\n");

		// Then: no name is taken, and no command error text is read as one.
		$this->assertSame('', $this->aliasNameFor($path));
	}
}
