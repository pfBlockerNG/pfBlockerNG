<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issue #5692 -- a feeds catalog that Core downloaded: the setting of the Feeds page, the notice for one that waits, its acceptance, and
 * pages whose request meets another catalog than the one they were drawn from.
 */
#[CoversFunction('pfb_cfg_feeds_catalog_updates')]
#[CoversFunction('pfb_feeds_catalog')]
#[CoversFunction('pfb_feeds_catalog_accept')]
#[CoversFunction('pfb_feeds_catalog_notice')]
#[CoversFunction('pfb_feeds_catalog_status')]
#[CoversFunction('pfb_feeds_catalog_updates_save')]
final class FeedsCatalogUpdatesTest extends TestCase
{
	private const OLD = 'v2026-12-23.2.1115aa8';
	private const NEW = 'v2026-12-24.1.bbbbbbb';

	private array $prior;
	private string $dir;
	/** @var list<array{0: string, 1: array<string, mixed>}> */
	private array $calls = [];

	protected function setUp(): void
	{
		$this->prior = [$GLOBALS['config'] ?? [], $GLOBALS['pfb'], $_POST];
		$this->dir = sys_get_temp_dir() . '/pfb_catalog_' . bin2hex(random_bytes(8));
		mkdir($this->dir, 0700);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = $GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb'] = ['feeds_catalog' => [], 'outpostdir' => $this->dir, 'log' => "{$this->dir}/log", 'errlog' => "{$this->dir}/err", 'runlog' => '',
			'core_settings_failed' => "{$this->dir}/failed"] + $this->prior[1];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb'], $_POST] = $this->prior;
		unset($GLOBALS['pfb_test_core_call'], $GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_write_config_return']);
		rmdir_recursive($this->dir);
	}

	/** Core answers every call with $body, or with the error $code. */
	private function core(array $body, string $code = ''): callable
	{
		return $GLOBALS['pfb_test_core_call'] = function (string $method, array $params) use ($body, $code): array {
			$this->calls[] = [$method, $params];
			return $code === '' ? ['status' => 200, 'body' => $body, 'error' => NULL]
				: ['status' => 409, 'body' => ['error' => ['code' => $code, 'message' => 'no']], 'error' => NULL];
		};
	}

	private function catalog(?string $waiting): callable
	{
		return $this->core(['version' => self::OLD, 'catalog' => ['ipv4' => []], 'texts' => [], 'categories' => []] + ($waiting === NULL ? [] : ['waiting' => $waiting]));
	}

	/** @return array<string, array{0: mixed, 1: string}> */
	public static function stored(): array
	{
		return ['absent' => [NULL, 'notify'], 'empty' => ['', 'notify'], 'auto' => ['auto', 'auto'], 'off' => ['off', 'off'],
			'another word' => ['on', 'notify'], 'a list' => [['auto'], 'notify']];
	}

	/** Nothing but the administrator's own choice has a new catalog used without being asked. */
	#[DataProvider('stored')]
	public function testTheSettingReadsAsNotifyUnlessItIsAnother(mixed $stored, string $want): void
	{
		if ($stored !== NULL) {
			config_set_path('installedpackages/pfblockerng/config/0/pfb_feeds_catalog_updates', $stored);
		}
		$this->assertSame($want, PfbConfig::read('gen/pfb_feeds_catalog_updates'));
		$this->assertSame($want, pfb_core_maintenance_settings()['feedCatalogUpdates']);
	}

	public function testASavedSettingIsStoredAndCoreIsToldAtOnce(): void
	{
		$this->core([]);
		$this->assertNull(pfb_feeds_catalog_updates_save('off'));
		$this->assertSame('off', config_get_path('installedpackages/pfblockerng/config/0/pfb_feeds_catalog_updates'));
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		$this->assertSame(['SettingsChanged'], array_column($this->calls, 0));
		foreach (['on', '', ['off'], NULL] as $posted) {
			$this->assertNotNull(pfb_feeds_catalog_updates_save($posted));
		}
		$this->assertSame('off', PfbConfig::read('gen/pfb_feeds_catalog_updates'));
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
	}

	public function testAVersionIsAcceptedByNameAndARefusalIsTold(): void
	{
		$this->core(['version' => self::NEW]);
		$this->assertNull(pfb_feeds_catalog_accept(self::NEW));
		[$method, $params] = $this->calls[0];
		$this->assertSame(['AcceptFeedCatalog', self::NEW], [$method, $params['version']]);
		$this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $params['requestId']);
		$this->core([], 'conflict');
		$this->assertStringContainsString('conflict: no', (string) pfb_feeds_catalog_accept(self::NEW));
		$this->assertNotNull(pfb_feeds_catalog_accept(['x']));
	}

	/** Accepting writes no config.xml, so pfSense refuses it to no one: the package does. */
	public function testAUserWhoMayNotWriteTheConfigurationAcceptsNothing(): void
	{
		$session = $_SESSION ?? [];
		$_SESSION['Username'] = 'auditor';
		config_set_path('system/user', [['name' => 'auditor', 'uid' => '2000', 'priv' => ['page-firewall-pfblockerng', 'user-config-readonly']]]);
		$this->core(['version' => self::NEW]);
		try {
			$this->assertStringContainsString('Deny Config Write', (string) pfb_feeds_catalog_accept(self::NEW));
			$this->assertSame([], $this->calls);
		} finally {
			$_SESSION = $session;
		}
	}

	/** Core may use a newer one than the package's, which is all the page can read while Core serves none. */
	public function testThePageSaysWhenItsCatalogIsThePackages(): void
	{
		$this->core([], 'unavailable');
		pfb_feeds_catalog($state);
		$this->assertStringContainsString('came with the package', pfb_feeds_catalog_status($state));
	}

	/** One notice for each version, also when it was dismissed. */
	public function testACatalogThatWaitsIsNoticedOnce(): void
	{
		$notices = static fn(): array => array_map(static fn(array $n): string => (string) $n['notice'], $GLOBALS['pfb_test_file_notices']);
		pfb_feeds_catalog_notice($this->catalog(NULL));
		$this->assertSame([], $notices());
		pfb_feeds_catalog_notice($this->catalog(self::OLD));
		pfb_feeds_catalog_notice($this->catalog(self::OLD));
		$this->assertCount(1, $notices());
		pfb_feeds_catalog_notice($this->core([], 'unavailable'));
		pfb_feeds_catalog_notice($this->catalog(self::NEW));
		$this->assertCount(2, $notices());
		$this->assertStringContainsString(self::NEW, $notices()[1]);

		$this->calls = [];
		PfbConfig::write('gen/pfb_feeds_catalog_updates', 'off');
		pfb_feeds_catalog_notice($this->catalog(self::NEW . 'x'));
		$this->assertSame([], $this->calls, 'without notify nothing waits, and Core is not asked');
	}

	/** The page shows what is in use and what waits, with what changed between them. */
	public function testThePageOffersTheVersionThatWaits(): void
	{
		$this->catalog(self::NEW);
		$state = [];
		pfb_feeds_catalog($state);
		$this->assertSame(['version' => self::OLD, 'waiting' => self::NEW, 'core' => TRUE, 'categories' => []], $state);
		$again = [];
		pfb_feeds_catalog($again);
		$this->assertSame($state, $again, 'the second read of a request, which asks Core nothing');
		$this->assertCount(1, $this->calls);

		$html = pfb_feeds_catalog_status($state);
		$this->assertStringContainsString(self::OLD, $html);
		$this->assertStringContainsString('https://github.com/pfBlockerNG/feeds/compare/' . self::OLD . '...' . self::NEW, $html);
		$this->assertStringContainsString('name="accept_catalog"', $html);
		$this->assertStringContainsString('value="' . self::NEW . '"', $html);
		$html = pfb_feeds_catalog_status(['version' => self::OLD, 'waiting' => '', 'core' => TRUE]);
		$this->assertStringNotContainsString('accept_catalog', $html);
		$this->assertStringNotContainsString('compare', $html);
		$this->assertStringNotContainsString('came with the package', $html);
	}
}
