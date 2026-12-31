<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Enable DNSBL infoblock: v4 evaluation order from evaluate_domain().
 *
 * The v3 text lived on pfb_py_block and must not be pasted: null-blocking is
 * not a stage property, and CNAME Validation / No AAAA are not pipeline stages.
 */
final class DnsblEvalOrderHelpTest extends TestCase
{
	private static function source(): string
	{
		return pfb_test_with_texts((string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php'));
	}

	private static function pfbDnsblHelp(string $source): string
	{
		self::assertSame(
			1,
			preg_match(
				"/new Form_Checkbox\(\s*'pfb_dnsbl'.*?->setHelp\((.*?)\);\s*\n/s",
				$source,
				$m
			),
			'pfb_dnsbl Form_Checkbox setHelp() must exist'
		);
		return $m[1];
	}

	private static function evalOrderBlock(string $source): string
	{
		self::assertSame(
			1,
			preg_match(
				'/<div id="dnsbl_eval_order">(.*?)<\/div>/s',
				$source,
				$m
			),
			'Enable DNSBL must carry #dnsbl_eval_order infoblock'
		);
		return $m[1];
	}

	public function testEvalOrderInfoblockLivesOnEnableDnsblHelp(): void
	{
		$source = self::source();
		$help = self::pfbDnsblHelp($source);
		$this->assertStringContainsString('. $dnsbl_text', $help);
		$this->assertStringNotContainsString(
			'class="infoblock"',
			$help,
			'Enable DNSBL setHelp must not stack a second infoblock beside $dnsbl_text'
		);
		$this->assertStringContainsString('id="dnsbl_eval_order"', $source);
	}

	public function testEvalOrderListsFiveDiscoveryStagesInEvaluateDomainOrder(): void
	{
		$block = self::evalOrderBlock(self::source());
		$stages = [
			'Feed lists, exact name',
			'Feed lists, wildcard/zone',
			'TLD Allow',
			'IDN Blocking',
			'Regular expressions',
		];
		$last = -1;
		foreach ($stages as $stage) {
			$pos = strpos($block, $stage);
			$this->assertNotFalse($pos, "evaluation-order infoblock must name stage '{$stage}'");
			$this->assertGreaterThan($last, $pos, "'{$stage}' must follow the previous evaluate_domain() stage");
			$last = $pos;
		}
		$this->assertStringContainsString('<ol>', $block);
	}

	public function testEvalOrderDoesNotPasteV3NullBlockOrPythonTitle(): void
	{
		$block = self::evalOrderBlock(self::source());
		$this->assertStringNotContainsStringIgnoringCase('python blocking order', $block);
		$this->assertStringNotContainsString('Blocked events (#2-4)', $block);
		$this->assertStringNotContainsString('will be Null Blocked', $block);
		$this->assertStringNotContainsString('does not decide the reply', $block);	// a feed's block answers as its group is set, a setting's as the global mode is
	}

	public function testCnameAndNoAaaaAreNamedAsSeparateFeaturesNotOlStages(): void
	{
		$block = self::evalOrderBlock(self::source());
		$this->assertSame(
			1,
			preg_match('/<ol>(.*?)<\/ol>/s', $block, $ol),
			'evaluation-order infoblock must use an <ol> for discovery stages'
		);
		$this->assertStringNotContainsString('CNAME Validation', $ol[1]);
		$this->assertStringNotContainsString('No AAAA', $ol[1]);
		$this->assertStringContainsString('CNAME Validation', $block);
		$this->assertStringContainsString('No AAAA', $block);
		$this->assertStringContainsString('separate features', $block);
	}

	public function testTcpdumpExampleMatchesTheNullAnswer(): void
	{
		$source = self::source();
		$this->assertStringNotContainsString("A &lt;VIP&gt;", $source, 'issue #4053: there is no VIP to grep for');
		$this->assertStringContainsString("grep -B1 \\'A 0.0.0.0\\'", $source);
	}
}
