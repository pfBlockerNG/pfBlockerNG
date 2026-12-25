<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6001 -- a replication target may be an IPv6 address. The Sync page stores it without brackets, also when it was
 * typed with them; the sync adds the brackets the URL needs, and shows them in its log and status.
 *
 * The page's Save region is evaluated from the shipped source, as in SyncPageStoredPasswordTest. The live leg is
 * tests/smoke/ui/test_sync.py.
 */
final class SyncPageIpv6TargetTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_sync.php';
	private const SECTION = 'installedpackages/pfblockerngsync/config/0';
	private const EXIT_LINE = "header('Location: /pfblockerng/pfblockerng_sync.php');\n\t\t\texit;";

	private mixed $savedConfig;
	private string $dbdir = '';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		config_set_path(self::SECTION, ['varsynconchanges' => 'manual', 'varsynctimeout' => '150', 'syncscope' => 'all', 'row' => []]);
		$this->dbdir = sys_get_temp_dir() . '/pfb_sync_v6_' . bin2hex(random_bytes(4));
		mkdir($this->dbdir);
		$GLOBALS['pfb_test_allowed_pages'] = ['system_hasync.php' => TRUE];
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_xmlrpc_connection']);
	}

	protected function tearDown(): void
	{
		$_POST = [];
		unset($GLOBALS['pfb_test_allowed_pages'], $GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_xmlrpc_connection']);
		$GLOBALS['config'] = $this->savedConfig;
		foreach (glob($this->dbdir . '/*') ?: [] as $file) {
			unlink($file);
		}
		@rmdir($this->dbdir);
	}

	/** @return list<string> the page's input errors after a Save of one target */
	private function saveTarget(string $address, string $password = 'secret'): array
	{
		$region = pfb_test_page_region(self::PAGE, '// Select field options', '$pgtitle = array(');
		$this->assertSame(1, substr_count($region, self::EXIT_LINE), 'the Save region ends a save with one redirect and exit');
		$region = str_replace(self::EXIT_LINE, '$pfb_test_redirected = TRUE;', $region);

		$_POST = [
			'save' => 'Save', 'varsynconchanges' => 'manual', 'varsynctimeout' => '150', 'syncscope' => 'all',
			'varsyncdestinenable-0' => 'on', 'varsyncprotocol-0' => 'https', 'varsyncipaddress-0' => $address,
			'varsyncport-0' => '443', 'varsyncusername-0' => 'syncer', 'varsyncpassword-0' => $password,
		];
		$scope = pfb_test_page_eval($region, [
			'pfb' => ['sconfig' => PfbConfig::readSection(self::SECTION), 'dbdir' => $this->dbdir],
			'pfb_test_redirected' => FALSE,
		]);
		$this->assertSame($scope['input_errors'] === [], $scope['pfb_test_redirected'], 'only an accepted Save completes');
		return $scope['input_errors'];
	}

	/** @return array<string, array{string, string}> typed, stored */
	public static function ipv6Targets(): array
	{
		return [
			'an address'                 => ['2001:db8::1', '2001:db8::1'],
			'in brackets'                => ['[2001:db8::1]', '2001:db8::1'],
			'with spaces around it'      => [' [2001:db8::1] ', '2001:db8::1'],
			'link-local with interface'  => ['fe80::1%em0', 'fe80::1%em0'],
			'the same in brackets'       => ['[fe80::1%em0]', 'fe80::1%em0'],
			'upper-case digits'          => ['2001:DB8::1', '2001:DB8::1'],
			'link-local on a VLAN'       => ['fe80::1%em0.10', 'fe80::1%em0.10'],
			'an embedded IPv4 address'   => ['::ffff:192.0.2.1', '::ffff:192.0.2.1'],
		];
	}

	/**
	 * Given  a Sync page without targets
	 * When   an IPv6 address is saved as a target, and the sync runs
	 * Then   the address is stored without brackets, and the sync connects to it with one pair of brackets
	 */
	#[DataProvider('ipv6Targets')]
	public function testAnIpv6TargetIsStoredBareAndDialledInBrackets(string $typed, string $stored): void
	{
		$this->assertSame([], $this->saveTarget($typed), 'the Save is accepted');
		$this->assertSame($stored, config_get_path(self::SECTION . '/row/0/varsyncipaddress'));

		pfblockerng_sync_on_changes();
		$this->assertSame("[{$stored}]", $GLOBALS['pfb_test_xmlrpc_connection']['ip'] ?? NULL);
	}

	/** @return array<string, array{string}> */
	public static function refusedTargets(): array
	{
		return [
			'two ::'                        => ['2001:db8::1::2'],
			'an address with a port'        => ['[2001:db8::1]:443'],
			'a prefix'                      => ['2001:db8::/64'],
			'one bracket'                   => ['[2001:db8::1'],
			'the other bracket'             => ['2001:db8::1]'],
			'two pairs of brackets'         => ['[[2001:db8::1]]'],
			'empty brackets'                => ['[]'],
			'a hostname in brackets'        => ['[peer.example]'],
			'an IPv4 address in brackets'   => ['[192.0.2.1]'],
			'an interface on a global one'  => ['2001:db8::1%em0'],
			'no interface after the %'      => ['fe80::1%'],
			'text after the interface'      => ['fe80::1%em0/x?y'],
			'a character no interface has'  => ['fe80::1%em0?y'],
			'a space after the interface'   => ['[fe80::1%em0 ]'],
			'a space before the bracket'    => ['[2001:db8::1 ]'],
			'a sign in a group'             => ['2001:db8::+1'],
			'a URL'                         => ['https://[2001:db8::1]'],
		];
	}

	#[DataProvider('refusedTargets')]
	public function testAValueThatIsNoAddressAndNoHostnameIsRefused(string $typed): void
	{
		$this->assertSame(['The Target IP Address is invalid.'], $this->saveTarget($typed));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'nothing is written');
	}

	/** @return array<string, array{string}> */
	public static function otherTargets(): array
	{
		return ['a hostname' => ['peer.example'], 'an IPv4 address' => ['192.0.2.10'], 'a Unicode name' => ['bücher.example']];
	}

	#[DataProvider('otherTargets')]
	public function testAHostnameOrIpv4TargetIsStoredAsTyped(string $typed): void
	{
		$this->assertSame([], $this->saveTarget($typed), 'the Save is accepted');
		$this->assertSame($typed, config_get_path(self::SECTION . '/row/0/varsyncipaddress'));
	}

	/**
	 * Given  a stored IPv6 target with a password
	 * When   the same address is typed in brackets with the password left blank
	 * Then   it is the same target, so it keeps its password
	 */
	public function testTheSameAddressInBracketsKeepsTheStoredPassword(): void
	{
		$this->assertSame([], $this->saveTarget('2001:db8::1'));
		$this->assertSame([], $this->saveTarget('[2001:db8::1]', ''));
		$this->assertSame('secret', config_get_path(self::SECTION . '/row/0/varsyncpassword'));
	}

	/**
	 * Given  an IPv6 target
	 * When   the sync runs
	 * Then   its log line names the target as a URL shows it, so the port is not read as part of the address
	 */
	public function testTheSyncLogShowsTheAddressInBrackets(): void
	{
		global $pfb;
		config_set_path(self::SECTION . '/row/0', [
			'varsyncdestinenable' => 'on', 'varsyncprotocol' => 'https', 'varsyncipaddress' => '2001:db8::1',
			'varsyncport' => '443', 'varsyncusername' => 'syncer', 'varsyncpassword' => 'secret',
		]);
		@mkdir($pfb['logdir'], 0777, TRUE);
		file_put_contents($pfb['log'], '');

		pfblockerng_sync_on_changes();

		$this->assertStringContainsString('Sync with [ https://[2001:db8::1]:443 ]', (string) file_get_contents($pfb['log']));
	}
}
