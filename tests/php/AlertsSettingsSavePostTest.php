<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/** Alerts tab save: the numeric settings store the parsed integer, never the POST string. */
final class AlertsSettingsSavePostTest extends TestCase
{
	private const ROOT = __DIR__ . '/../..';
	private const PAGE = self::ROOT . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const KEYS = ['pfbunicnt', 'pfbdenycnt', 'pfbpermitcnt', 'pfbmatchcnt', 'pfbdnscnt',
		'pfbdnsreplycnt', 'ipfilterlimitentries', 'dnsblfilterlimitentries', 'dnsfilterlimitentries'];

	/** @var list<string> stripped-page temp files to sweep, recorded before creation */
	private array $temps = [];

	protected function tearDown(): void
	{
		foreach ($this->temps as $temp) {
			@unlink($temp);
		}
		$this->temps = [];
		parent::tearDown();
	}

	public function testNumericSettingsStoreTheCanonicalInteger(): void
	{
		$result = $this->runSave([
			'pfbunicnt' => str_repeat('0', 4096) . '300',
			'pfbdnsreplycnt' => '0200',
			'ipfilterlimitentries' => str_repeat('0', 64) . '2000',
		]);
		$this->assertSame(0, $result['status'], $result['stderr']);
		foreach (['pfbunicnt' => '300', 'pfbdnsreplycnt' => '200', 'ipfilterlimitentries' => '2000'] as $key => $want) {
			$this->assertSame($want, $result['state'][$key] ?? NULL, "{$key} must store the canonical integer");
		}
	}

	public function testZeroAndUpperBoundAreAccepted(): void
	{
		$zero = $this->runSave(array_fill_keys(self::KEYS, '0'));
		foreach (self::KEYS as $key) {
			$this->assertSame('0', $zero['state'][$key] ?? NULL, "{$key}: 0 means disable and must be kept");
		}
		$max = $this->runSave(['pfbunicnt' => '5000']);
		$this->assertSame('5000', $max['state']['pfbunicnt'] ?? NULL);
	}

	/** @return array<string,array{0:mixed}> */
	public static function rejectedValues(): array
	{
		return [
			'above range' => ['5001'], 'exponent' => ['1e2'], 'leading space' => [' 15'],
			'negative' => ['-1'], 'plus sign' => ['+5'], 'array' => [['25']],
			'401 digits' => ['1' . str_repeat('0', 400)],
		];
	}

	/** @param mixed $value */
	#[\PHPUnit\Framework\Attributes\DataProvider('rejectedValues')]
	public function testRejectedValueStoresThePageDefault($value): void
	{
		$result = $this->runSave(['pfbunicnt' => $value]);
		$this->assertSame(0, $result['status'], $result['stderr']);
		$this->assertEquals(200, $result['state']['pfbunicnt'] ?? NULL);
		$this->assertStringNotContainsString('ctype_digit', $result['stderr']);
	}

	/** @return array<string,mixed> */
	private function fullPost(array $overrides): array
	{
		return $overrides + array_fill_keys(self::KEYS, '25') + [
			'save' => 'Save', 'pageview' => 'alert', 'pfbpageload' => 'unified', 'pfbmaxtable' => '1000',
			'pfbextdns' => '8.8.8.8', 'pfbchartcnt' => '24', 'pfbchartstyle' => 'twotone',
		];
	}

	/**
	 * @param array<string,mixed> $overrides
	 * @param array<string,mixed>|null $post
	 * @return array{status:int,stderr:string,state:array<string,mixed>}
	 */
	private function runSave(array $overrides, ?array $post = NULL): array
	{
		$post ??= $this->fullPost($overrides);
		$src = file_get_contents(self::PAGE);
		$this->assertIsString($src);
		// The page's host-absolute requires are stripped, as AlertsPageLoader does.
		$src = preg_replace('/^\s*require_once\(.*\);\s*$/m', '', $src);
		$temp = sys_get_temp_dir() . '/pfb_alerts_page_' . getmypid() . '_' . bin2hex(random_bytes(8)) . '.php';
		$this->temps[] = $temp;
		file_put_contents($temp, $src);
		$root = var_export(self::ROOT, TRUE);
		$postCode = var_export($post, TRUE);
		$tempCode = var_export($temp, TRUE);
		$script = <<<PHP
require {$root} . '/tests/php/bootstrap.php';
\$_POST = {$postCode};
set_error_handler(static function (int \$severity, string \$message): bool {
	fwrite(STDERR, \$severity . ': ' . \$message . "\\n");
	return TRUE;
});
register_shutdown_function(static function (): void {
	echo "\\n__PFB_STATE__" . json_encode(\$GLOBALS['pfb']['aglobal'] ?? []);
});
require {$tempCode};
PHP;
		$process = proc_open([PHP_BINARY, '-r', $script], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
		$this->assertIsResource($process);
		$stdout = (string) stream_get_contents($pipes[1]);
		$stderr = (string) stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		$status = proc_close($process);
		$marker = strrpos($stdout, '__PFB_STATE__');
		$this->assertIsInt($marker, $stdout . $stderr);
		$state = json_decode(substr($stdout, $marker + strlen('__PFB_STATE__')), TRUE, 512, JSON_THROW_ON_ERROR);
		$this->assertIsArray($state);
		return ['status' => $status, 'stderr' => $stderr, 'state' => $state];
	}
}
