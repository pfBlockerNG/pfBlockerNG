<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Log Browser "Alias Files" (issue #5229).
 *
 * The Alias Files folder is pfSense's own: it holds the table of every URL Table
 * alias, not only pfBlockerNG's pfB_ ones. pfSense shows the other tables on
 * Diagnostics > Tables, behind "WebCfg - Diagnostics: pf Table IP addresses". Intent pinned here:
 *
 *  - pfBlockerNG's own pfB_*.txt files are listed and open for every user of the page;
 *  - any other file there is listed, loaded and downloaded only when the user may
 *    also open diag_tables.php (admins and page-all users: the list is unchanged);
 *  - the list and the load/download check agree, and other log types are unchanged.
 *
 * The page runs code at load, so the real $pfb_logtypes table and the real getlogs()
 * are extracted from the source and run against a temporary folder.
 */
final class LogAliasFilesTest extends TestCase
{
	private const OWN = 'pfB_Feed_v4.txt';
	private const OTHER = 'Partner_Sites.txt';
	// Not the package's: the pfB_ prefix is case-sensitive, like the alias names pfSense keeps.
	private const OTHER_CASE = 'PFB_Other.txt';

	private string $tmp;
	private bool $hadAllowedPages = FALSE;
	private mixed $savedAllowedPages = NULL;

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/LogPageLoader.php';
		pfb_test_load_log_page_functions();

		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_log.php');
		if ($src === false) {
			throw new RuntimeException('failed to read pfblockerng_log.php');
		}

		// The page's own getlogs(), renamed: LogPageLoader keeps a fixed double under the real name.
		if (!function_exists('pfb_test_page_getlogs')) {
			$start = strpos($src, "\nfunction getlogs(");
			$end = $start === false ? false : strpos($src, "\n}\n", $start);
			if ($start === false || $end === false) {
				throw new RuntimeException('could not locate getlogs() in pfblockerng_log.php');
			}
			$fn = substr($src, $start + 1, $end + 2 - $start - 1);
			eval(preg_replace('/^function getlogs\(/', 'function pfb_test_page_getlogs(', $fn, 1));
		}

		// The page's own log type table.
		if (!function_exists('pfb_test_page_logtypes')) {
			$start = strpos($src, '$pfb_logtypes = array(');
			$end = $start === false ? false : strpos($src, "\n\t\t);\n", $start);
			if ($start === false || $end === false) {
				throw new RuntimeException('could not locate $pfb_logtypes in pfblockerng_log.php');
			}
			eval('function pfb_test_page_logtypes(array $pfb): array { '
				. substr($src, $start, $end + strlen("\n\t\t);\n") - $start)
				. ' return $pfb_logtypes; }');
		}
	}

	protected function setUp(): void
	{
		$this->hadAllowedPages = array_key_exists('pfb_test_allowed_pages', $GLOBALS);
		$this->savedAllowedPages = $GLOBALS['pfb_test_allowed_pages'] ?? NULL;

		$this->tmp = sys_get_temp_dir() . '/pfb_log_alias_' . getmypid() . '_' . bin2hex(random_bytes(6));
		foreach (['aliastables', 'deny'] as $dir) {
			$this->assertTrue(mkdir("{$this->tmp}/{$dir}", 0700, TRUE), "could not create {$this->tmp}/{$dir}");
		}
		foreach ([self::OWN, self::OTHER, self::OTHER_CASE, 'notes.log'] as $name) {
			file_put_contents("{$this->tmp}/aliastables/{$name}", "192.0.2.1\n");
		}
		file_put_contents("{$this->tmp}/deny/Partner_deny.txt", "192.0.2.2\n");
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->tmp);
		if ($this->hadAllowedPages) {
			$GLOBALS['pfb_test_allowed_pages'] = $this->savedAllowedPages;
		} else {
			unset($GLOBALS['pfb_test_allowed_pages']);
		}
	}

	private function logtypes(): array
	{
		$pfb = [];
		foreach (['logdir', 'dbdir', 'origdir', 'dnsorigdir', 'dnsdir', 'permitdir', 'matchdir', 'matchgendir',
			'nativedir', 'etdir', 'ccdir', 'dnsbldir'] as $key) {
			$pfb[$key] = "{$this->tmp}/unused-{$key}";
		}
		$pfb['aliasdir'] = "{$this->tmp}/aliastables";
		$pfb['denydir'] = "{$this->tmp}/deny";
		return pfb_test_page_logtypes($pfb);
	}

	private function mayOpenDiagnosticsTables(bool $allowed): void
	{
		// Only this page is set: any other page the code might ask about stays allowed,
		// so a check against the wrong page shows up as the other file still being offered.
		$GLOBALS['pfb_test_allowed_pages'] = ['diag_tables.php' => $allowed];
	}

	/** @return list<string> */
	private function listed(string $logtype): array
	{
		$type = $this->logtypes()[$logtype];
		return array_values(pfb_test_page_getlogs($type['logdir'], $type['ext'], $type));
	}

	private function opens(string $logtype, string $name, string $action): bool
	{
		$types = $this->logtypes();
		return pfb_validate_filepath($types[$logtype]['logdir'] . $name, $types, $action);
	}

	public function testAUserWhoMayOpenDiagnosticsTablesIsOfferedEveryAliasFileAsBefore(): void
	{
		$this->mayOpenDiagnosticsTables(TRUE);

		$this->assertSame([self::OTHER_CASE, self::OTHER, self::OWN], $this->listed('aliaslogs'),
			'an admin or page-all user must see every *txt file in the folder, as before');
		foreach (['load', 'download'] as $action) {
			$this->assertTrue($this->opens('aliaslogs', self::OWN, $action), "{$action} of the pfB_ file");
			$this->assertTrue($this->opens('aliaslogs', self::OTHER, $action), "{$action} of the other alias file");
		}
	}

	public function testAUserWithOnlyThePfblockerngPagesIsOfferedOnlyThePfbAliasFiles(): void
	{
		$this->mayOpenDiagnosticsTables(TRUE);
		$this->assertContains(self::OTHER, $this->listed('aliaslogs'), 'before: the other alias file is listed');

		$this->mayOpenDiagnosticsTables(FALSE);
		$this->assertSame([self::OWN], $this->listed('aliaslogs'),
			'without Diagnostics: Tables only pfBlockerNG\'s own pfB_ files may be listed');
	}

	public function testAUserWithOnlyThePfblockerngPagesCanOpenOnlyThePfbAliasFiles(): void
	{
		$this->mayOpenDiagnosticsTables(FALSE);

		foreach (['load', 'download'] as $action) {
			$this->assertTrue($this->opens('aliaslogs', self::OWN, $action),
				"{$action} of pfBlockerNG's own pfB_ file must stay open to every page user");
			$this->assertFalse($this->opens('aliaslogs', self::OTHER, $action),
				"{$action} of another alias file must need Diagnostics: Tables");
			$this->assertFalse($this->opens('aliaslogs', self::OTHER_CASE, $action),
				"{$action} of an alias file whose name starts PFB_ in other case must need Diagnostics: Tables");
		}
		$this->assertFalse($this->opens('aliaslogs', 'xpfB_Feed.txt', 'load'),
			'the pfB_ prefix must start the name, not appear inside it');
	}

	public function testOtherLogTypesStillOfferEveryMatchingNameWithoutDiagnosticsTables(): void
	{
		$this->mayOpenDiagnosticsTables(FALSE);

		$this->assertSame(['Partner_deny.txt'], $this->listed('denylogs'));
		$this->assertTrue($this->opens('denylogs', 'Partner_deny.txt', 'load'));
		$this->assertTrue($this->opens('denylogs', 'Partner_deny.txt', 'clear'));
	}
}
