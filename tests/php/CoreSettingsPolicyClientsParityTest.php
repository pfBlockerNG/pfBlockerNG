<?php

declare(strict_types=1);

require_once __DIR__ . '/ConfigXmlDiskTrait.php';
require_once __DIR__ . '/PfbNoPhpWarningTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #1621: Core's `policy/clients` projection (Users, User Groups and the DNS policies in their order), one JSON
 * document stored base64 in dnsbl/pfb_client_policies. tests/core/fixtures/settings_policy_clients_parity.json is the parity
 * fixture; go/pfb_core/settings passes the same file. The adapter holds a value to its shape; Core holds it to the rest of the rules.
 */
#[CoversFunction('pfb_core_settings')]
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_request_refusal')]
final class CoreSettingsPolicyClientsParityTest extends TestCase
{
	use ConfigXmlDiskTrait;
	use PfbNoPhpWarningTrait;

	private const PATH = 'installedpackages/pfblockerngdnsblsettings/config/0/pfb_client_policies';

	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_core_policy_clients_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pending";
		$GLOBALS['pfb']['metrics_lock'] = "{$this->dir}/metrics.lock";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog'] = '';
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_lock_events'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		foreach (['write_config_calls', 'write_config_args', 'write_config_result', 'write_config_hook', 'config_read_hook', 'config_read_calls',
			'config_read_lock_held', 'lock_events', 'lock_held', 'try_lock_fail'] as $global) {
			unset($GLOBALS["pfb_test_{$global}"]);
		}
		rmdir_recursive($this->dir);
	}

	/** @return array<string, mixed> */
	private static function fixture(): array
	{
		return json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_policy_clients_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR);
	}

	/** @return array<string, array{0: array<string, mixed>}> */
	public static function cases(): array
	{
		return array_map(static fn(array $case): array => [$case], array_column(self::fixture()['cases'], NULL, 'id'));
	}

	/** @return array<string, array{0: array<string, mixed>}> */
	public static function refused(): array
	{
		return array_map(static fn(array $row): array => [$row], array_column(self::fixture()['refused'], NULL, 'id'));
	}

	/** @return array<string, mixed> */
	private function backend(array $request): array
	{
		return pfb_core_settings_backend($request, $this->dir, static fn(): array => []);
	}

	/** @return array<string, mixed> the adapter's read */
	private function read(): array
	{
		$reply = $this->backend(['version' => 1, 'op' => 'read']);
		$this->assertArrayHasKey('settings', $reply, 'the read answered ' . json_encode($reply));
		$this->assertArrayHasKey('policy/clients', $reply['settings']);
		return $reply;
	}

	/** @param array<string, mixed> $clients */
	private function write(array $clients): array
	{
		$read = $this->read();
		$settings = ['policy/clients' => $clients] + $read['settings'];
		return $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings]);
	}

	#[DataProvider('cases')]
	public function testTheReadAnswersTheStoredDocument(array $case): void
	{
		if (($case['stored'] ?? NULL) !== NULL) {
			config_set_path(self::PATH, base64_encode((string) json_encode($case['stored'])));
		} elseif (isset($case['raw'])) {
			config_set_path(self::PATH, $case['raw']);
		}
		$this->assertSame(array_replace(self::fixture()['defaults'], $case['policyClients']), $this->read()['settings']['policy/clients'], $case['description']);
		$log = is_file($GLOBALS['pfb']['log']) ? (string) file_get_contents($GLOBALS['pfb']['log']) : '';
		$this->assertSame($case['unreadable'] ?? FALSE, str_contains($log, 'client policies'), 'the log says when nothing can be read');
	}

	#[DataProvider('cases')]
	public function testAWriteStoresTheDocumentAndReadsItBack(array $case): void
	{
		$wanted = array_replace(self::fixture()['defaults'], $case['policyClients']);
		$reply = $this->write($wanted);
		$this->assertArrayHasKey('revision', $reply, json_encode($reply));
		$this->assertSame($wanted, $this->read()['settings']['policy/clients']);
		$this->assertSame($wanted === self::fixture()['defaults'] ? 0 : 1, count($GLOBALS['pfb_test_write_config_calls']));
	}

	/** Core sends an object's fields in its own order: the order is no change, and what is stored does not depend on it. */
	public function testTheOrderOfFieldsIsNoChange(): void
	{
		$wanted = self::cases()['every-field'][0]['policyClients'];
		$this->write($wanted);
		$stored = config_get_path(self::PATH);
		$sort = static function (array $value) use (&$sort): array {
			if (!array_is_list($value)) {
				ksort($value);
			}
			return array_map(static fn(mixed $v): mixed => is_array($v) ? $sort($v) : $v, $value);
		};
		$this->assertNotSame($wanted, $sort($wanted));
		$reply = $this->write($sort($wanted));
		$this->assertArrayHasKey('revision', $reply, json_encode($reply));
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'the second write changed nothing');
		$this->assertSame($stored, config_get_path(self::PATH));
	}

	public function testAWriteOfNothingClearsTheKey(): void
	{
		$this->write(self::cases()['every-field'][0]['policyClients']);
		$this->assertNotSame('', config_get_path(self::PATH));
		$this->write(self::fixture()['defaults']);
		$this->assertSame('', config_get_path(self::PATH));
	}

	#[DataProvider('refused')]
	public function testAWriteOfAnotherShapeIsRefusedAndChangesNothing(array $row): void
	{
		$reply = $this->write(array_replace(self::fixture()['defaults'], $row['policyClients']));
		if (!$row['adapter']) {
			$this->assertArrayHasKey('revision', $reply, "Core alone refuses {$row['id']}: " . json_encode($reply));
			return;
		}
		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertContains("policy/clients.{$row['field']}", array_column($reply['error']['fieldErrors'], 'field'));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	public function testTheKeySyncsToTheOtherNode(): void
	{
		$this->assertSame('policy', pfb_cfg_registry()['dnsbl/pfb_client_policies']['sync']);
	}
}
