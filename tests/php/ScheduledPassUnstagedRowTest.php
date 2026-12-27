<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A scheduled pass rebuilds the due feeds and reuses every other row as staged. A row with nothing
 * staged (a RAM-disk boot restores no staging files; a removed DNSBL list clears the DNSBL staging
 * folder) has nothing to reuse: the pass must rebuild it, never drop it from the published state.
 *
 * The row-selection regions of the DNSBL and IP loops live inside sync_package_pfblockerng() and are
 * eval-extracted verbatim from the real source (house precedent: DnsblFeedLineRoutingTest).
 */
final class ScheduledPassUnstagedRowTest extends TestCase
{
	/** @var array<string, string> loop => region */
	private static array $regions = [];

	private string $dir = '';
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		if ($src === FALSE) {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_apply.inc');
		}
		$patterns = [
			'dnsbl' => '/(\t+\$txt_exists\t= file_exists\("\{\$pfbfolder\}\/\{\$header\}\.txt"\);\n.*?\$staging_current_generation = TRUE;\n\t+\}\n)/s',
			'ip'    => '/(\t+\$scheduled_family = .*?\$pfb_script_pre = \$pfb_script_post = FALSE;\n\t+\}\n)/s',
		];
		foreach ($patterns as $loop => $pattern) {
			if (!preg_match($pattern, $src, $m)) {
				throw new RuntimeException("test bootstrap: {$loop} row-selection region not found");
			}
			self::$regions[$loop] = "foreach ([0] as \$pfb_test_iter) {\n{$m[1]}\n\$reached = TRUE;\n}\n";
		}
	}

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_sched_unstaged_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0755, TRUE);
		// A limited scheduled pass on which only the feed "due" is due.
		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		$GLOBALS['pfb']['scheduled_selected_ids'] = ['dnsbl:due' => TRUE, 'ipv4:due_v4' => TRUE];
		$GLOBALS['pfb']['snapdir'] = "{$this->dir}/snapshot";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/** @return array{reached: bool, rebuilt: bool, script: bool} what the pass does with one row */
	private function selectRow(string $loop, string $header, bool $staged, string $pfbreuse = ''): array
	{
		$pfbfolder = $pfborig = $GLOBALS['pfb']['dbdir'] = $this->dir;
		$pfb = $GLOBALS['pfb'];
		$alias = 'pfB_Test_v4';
		if ($staged) {
			file_put_contents("{$pfbfolder}/{$header}.txt", "example.com\n");
		}
		$pfb_row_script_pre = $pfb_script_pre = '/usr/local/pkg/pfblockerng/list_scripts/pre.sh';
		$pfb_row_script_post = $pfb_script_post = FALSE;
		$list = ['vtype' => '_v4'];
		$reached = FALSE;
		$scheduled_selected = NULL;
		eval(self::$regions[$loop]);
		$script = $loop === 'dnsbl' ? $pfb_row_script_pre : $pfb_script_pre;
		return ['reached' => $reached, 'rebuilt' => $reached && $scheduled_selected === TRUE, 'script' => $script !== FALSE];
	}

	/** @return array<string, array{string, string, bool, array{reached: bool, rebuilt: bool, script: bool}}> */
	public static function rowProvider(): array
	{
		$rebuilt = ['reached' => TRUE, 'rebuilt' => TRUE, 'script' => TRUE];
		$reused = ['reached' => TRUE, 'rebuilt' => FALSE, 'script' => FALSE];
		return [
			'DNSBL due feed, staged'           => ['dnsbl', 'due', TRUE, $rebuilt],
			'DNSBL feed not due, staged'       => ['dnsbl', 'later', TRUE, $reused],
			'DNSBL feed not due, unstaged'     => ['dnsbl', 'later', FALSE, $rebuilt],
			'DNSBL Custom_List, staged'        => ['dnsbl', 'pfB_Test_custom', TRUE, $reused],
			'DNSBL Custom_List, unstaged'      => ['dnsbl', 'pfB_Test_custom', FALSE, $rebuilt],
			'IPv4 due feed, staged'            => ['ip', 'due_v4', TRUE, $rebuilt],
			'IPv4 feed not due, staged'        => ['ip', 'later_v4', TRUE, $reused],
			'IPv4 feed not due, unstaged'      => ['ip', 'later_v4', FALSE, $rebuilt],
			'IPv4 Custom_List, staged'         => ['ip', 'pfB_Test_custom_v4', TRUE, $reused],
			'IPv4 Custom_List, unstaged'       => ['ip', 'pfB_Test_custom_v4', FALSE, $rebuilt],
		];
	}

	#[DataProvider('rowProvider')]
	public function testLimitedPassRebuildsEveryRowWithNothingStaged(string $loop, string $header, bool $staged, array $expected): void
	{
		$this->assertSame($expected, $this->selectRow($loop, $header, $staged));
	}

	/** When the pass builds all DNSBL lists again, it parses the feeds that are not due too, and with their scripts. */
	public function testARebuildOfAllListsRunsTheScriptsOfAFeedThatIsNotDue(): void
	{
		$this->assertSame(['reached' => TRUE, 'rebuilt' => FALSE, 'script' => FALSE], $this->selectRow('dnsbl', 'later', TRUE), 'given: reused as staged');
		$this->assertSame(['reached' => TRUE, 'rebuilt' => FALSE, 'script' => TRUE], $this->selectRow('dnsbl', 'later', TRUE, 'on'));
	}

	public function testFullPassRebuildsEveryRow(): void
	{
		$GLOBALS['pfb']['scheduled_runtime_cron'] = FALSE;
		$this->assertSame(['reached' => TRUE, 'rebuilt' => TRUE, 'script' => TRUE], $this->selectRow('dnsbl', 'later', TRUE));
		$this->assertSame(['reached' => TRUE, 'rebuilt' => TRUE, 'script' => TRUE], $this->selectRow('ip', 'later_v4', TRUE));
	}
}
