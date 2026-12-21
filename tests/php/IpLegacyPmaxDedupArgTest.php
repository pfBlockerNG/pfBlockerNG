<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * With dMAX and pMAX both on, the update runs the pMAX pass of pfblockerng.sh after the recompute. That pass
 * keeps a Custom List row that is already the collapsed /24 as the only copy only with De-Duplication on, so
 * the update must tell it the De-Duplication setting.
 *
 * Runs the real call site, extracted from pfblockerng_apply.inc, against a script that records its arguments.
 */
final class IpLegacyPmaxDedupArgTest extends TestCase
{
	private static string $region = '';
	private string $tmp = '';

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		self::assertIsString($src);
		$start = strpos($src, "if (\$pfb_rec_matrix['legacy_pmax_followup']) {");
		self::assertNotFalse($start, 'the pMAX pass call site was not found');
		$end = strpos($src, "\n\t}\n", $start);
		self::assertNotFalse($end, 'the end of the pMAX pass call site was not found');
		self::$region = substr($src, $start, $end - $start) . "\n\t}\n";
	}

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_legacy_pmax_' . uniqid('', TRUE);
		mkdir($this->tmp, 0700, TRUE);
		file_put_contents("{$this->tmp}/script", "#!/bin/sh\nprintf '%s\\n' \"\$@\" > \"" . $this->tmp . "/args\"\n");
		chmod("{$this->tmp}/script", 0700);
	}

	protected function tearDown(): void
	{
		@unlink("{$this->tmp}/script");
		@unlink("{$this->tmp}/args");
		@rmdir($this->tmp);
	}

	/** @return array<string, array{PfbToggle, string}> */
	public static function dedupProvider(): array
	{
		return [
			'De-Duplication on'  => [PfbToggle::On, 'on'],
			'De-Duplication off' => [PfbToggle::Off, 'off'],
		];
	}

	#[DataProvider('dedupProvider')]
	public function testThePmaxPassIsToldWhetherDeDuplicationIsOn(PfbToggle $dup, string $expected): void
	{
		$pfb = ['script' => "{$this->tmp}/script", 'pmax' => '50', 'dup' => $dup];
		$pfb_rec_matrix = ['legacy_pmax_followup' => TRUE];
		$elog = '';
		eval(self::$region);

		$this->assertSame(['pmax', 'x', '50', $expected], file("{$this->tmp}/args", FILE_IGNORE_NEW_LINES),
		    'the pMAX pass gets the verb, the unused alias slot, the limit and the De-Duplication setting');
	}
}
