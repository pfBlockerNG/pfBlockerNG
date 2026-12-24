<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * With dRep and pRep on, the IPv4 recompute is followed by the pMax pass (reputation_pmax). The recompute writes
 * the follow-up's pMax value into every list's stamp, so turning pMax off, on or changing it republishes every
 * list's result; the follow-up keeps a copy of each result (.res), which goes with a removed list. The shell side
 * is in tests/shell/pfblockerng_pmax_passes_spec.sh.
 */
#[CoversFunction('pfb_ip_recompute_followup')]
#[CoversFunction('pfb_ip_recompute_forget_header')]
final class IpPmaxFollowupStateTest extends TestCase
{
	private string $root;

	protected function setUp(): void
	{
		$this->root = sys_get_temp_dir() . '/pfb_pmax_state_' . getmypid() . '_' . uniqid();
		$this->assertTrue(@mkdir("{$this->root}/snapshot", 0777, true));
		$this->assertTrue(@mkdir("{$this->root}/original", 0777, true));
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->root);
	}

	/** @return array<string, array{string, bool, bool, string}> */
	public static function followupCases(): array
	{
		return [
			'IPv4 with the follow-up'    => ['v4', TRUE, TRUE, '20'],
			'IPv4, pRep alone'           => ['v4', FALSE, TRUE, '0'],
			'IPv4, dRep alone'           => ['v4', TRUE, FALSE, '0'],
			'IPv6 never has a follow-up' => ['v6', TRUE, TRUE, '0'],
		];
	}

	#[DataProvider('followupCases')]
	public function testTheStampValueIsThePmaxOfAFollowupThatRuns(string $family, bool $drep, bool $prep, string $want): void
	{
		$matrix = pfb_ip_recompute_matrix(FALSE, TRUE, $drep, $prep);
		$this->assertSame($want, pfb_ip_recompute_followup($family, $matrix, '20'));
	}

	public function testRemovingAListDropsTheCopyOfItsResult(): void
	{
		$snap = "{$this->root}/snapshot";
		file_put_contents("{$snap}/Feed_v4.res", "192.0.2.1\n");
		file_put_contents("{$snap}/Other_v4.res", "192.0.2.2\n");
		pfb_ip_recompute_forget_header('Feed_v4', $snap, "{$this->root}/original");
		$this->assertFileDoesNotExist("{$snap}/Feed_v4.res");
		$this->assertFileExists("{$snap}/Other_v4.res");
	}

	public function testTheUpdatePassesTheValueAndTheDeDuplicationSetting(): void
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$this->assertStringContainsString(
			'$pfb_rec_followup = pfb_ip_recompute_followup($pfb_rec_family, $pfb_rec_matrix, (string) $pfb[\'pmax\']);',
			$source
		);
		$this->assertStringContainsString('{$pfb[\'ccblack\']} {$pfb_rec_followup} {$elog}', $source, 'the recompute gets the value as its last argument');
		$this->assertStringContainsString('pmax x {$pfb[\'pmax\']} {$pfb_rec_matrix[\'dedup\']} {$elog}', $source, 'the follow-up knows whether the masterfile is kept');
	}
}
