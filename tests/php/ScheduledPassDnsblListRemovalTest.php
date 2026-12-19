<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Scenario: a scheduled pass finds a removed DNSBL list.
 * Given the DNSBL staging folder holds a list no longer configured, and a feed that is not due,
 * when the pass removes the un-associated list, it clears the whole staging folder and reloads every
 * DNSBL row from its kept '.orig';
 * then the limited pass must rebuild the not-due feed from that '.orig', not drop it.
 *
 * Both regions live inside sync_package_pfblockerng() and are eval-extracted verbatim from the real
 * source (house precedent: DnsblFeedLineRoutingTest).
 */
final class ScheduledPassDnsblListRemovalTest extends TestCase
{
	private static string $removeRegion;
	private static string $selectRegion;

	private string $dir = '';
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		if ($src === FALSE) {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_apply.inc');
		}
		if (!preg_match('/(\t+case \'dnsbl\':\n\t+foreach \(\$results as \$pfb_result\) \{.*?\t+break;\n)/s', $src, $m)) {
			throw new RuntimeException('test bootstrap: un-associated DNSBL list removal not found');
		}
		self::$removeRegion = "switch (\$pftype) {\n{$m[1]}\n}\n";
		if (!preg_match('/(\t+\$txt_exists\t= file_exists\("\{\$pfbfolder\}\/\{\$header\}\.txt"\);\n.*?\$staging_current_generation = TRUE;\n\t+\}\n)/s', $src, $m)) {
			throw new RuntimeException('test bootstrap: DNSBL row-selection region not found');
		}
		self::$selectRegion = "foreach ([0] as \$pfb_test_iter) {\n{$m[1]}\n\$reached = TRUE;\n}\n";
	}

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_sched_dnsbl_rm_' . getmypid() . '_' . uniqid();
		mkdir("{$this->dir}/dnsbl", 0755, TRUE);
		mkdir("{$this->dir}/dnsblorig", 0755, TRUE);
		$GLOBALS['pfb']['dnsdir'] = "{$this->dir}/dnsbl";
		$GLOBALS['pfb']['dnsorigdir'] = "{$this->dir}/dnsblorig";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['reuse_dnsbl'] = '';
		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		$GLOBALS['pfb']['scheduled_selected_ids'] = ['dnsbl:due' => TRUE];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	public function testLimitedPassRebuildsANotDueFeedAfterAListRemoval(): void
	{
		global $pfb;
		foreach (['removed', 'later'] as $header) {
			file_put_contents("{$pfb['dnsdir']}/{$header}.txt", "example.com\n");
			file_put_contents("{$pfb['dnsorigdir']}/{$header}.orig", "example.com\n");
		}

		$pftype = 'dnsbl';
		$results = ['removed'];
		eval(self::$removeRegion);
		$this->assertFileDoesNotExist("{$pfb['dnsdir']}/later.txt", 'the removal clears the whole DNSBL staging folder');
		$this->assertFileExists("{$pfb['dnsorigdir']}/later.orig", 'the not-due feed keeps its download');
		$this->assertSame('on', $pfb['reuse_dnsbl'], 'the pass reloads DNSBL rows from their downloads');

		$pfbfolder = $pfb['dnsdir'];
		$pfbreuse = $pfb['reuse_dnsbl'];
		$header = 'later';
		$pfb_row_script_pre = $pfb_row_script_post = FALSE;
		$reached = FALSE;
		$scheduled_selected = NULL;
		eval(self::$selectRegion);
		$this->assertTrue($reached, 'the not-due feed must not drop out of the limited pass');
		$this->assertTrue($scheduled_selected, 'the not-due feed must be rebuilt (reloaded), not reused');
	}
}
