<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Enable DNSBL infoblock: v4 evaluation order from evaluate_domain().
 *
 * The v3 text lived on pfb_py_block and must not be pasted: null-blocking is
 * not a stage property, and CNAME Validation / no-AAAA are not pipeline stages.
 */
final class DnsblEvalOrderHelpTest extends TestCase
{
	private static function source(): string
	{
		$source = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		if ($source === FALSE) {
			throw new RuntimeException('failed to read DNSBL page');
		}
		return $source;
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
		$this->assertStringContainsString('{$dnsbl_text}', $help);
		$this->assertStringNotContainsString(
			'class="infoblock"',
			$help,
			'Enable DNSBL setHelp must not stack a second infoblock beside {$dnsbl_text}'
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
			'Regex Blocking',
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
		$this->assertStringContainsString('not a property of which stage matched', $block);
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
		$this->assertStringNotContainsString('no-AAAA', $ol[1]);
		$this->assertStringContainsString('CNAME Validation', $block);
		$this->assertStringContainsString('no-AAAA', $block);
		$this->assertStringContainsString('separate features', $block);
	}

	public function testTcpdumpExampleUsesAutoVipPattern(): void
	{
		$source = self::source();
		$this->assertStringNotContainsString("A 10.10.10.1", $source);
		$this->assertStringNotContainsString("A 10.10.0.53", $source);
		$this->assertStringNotContainsString('10.10.x.53', $source);
		$this->assertStringContainsString('DNSBL Webserver Configuration', $source);
		$this->assertStringContainsString("A &lt;VIP&gt;", $source);
	}

	public function testWhichRuleWinsListsFourLevelsStrongestFirst(): void
	{
		$block = self::evalOrderBlock(self::source());
		$this->assertSame(2, preg_match_all('/<ol>(.*?)<\/ol>/s', $block, $lists), 'the block keeps the discovery list and adds which rule wins');
		$this->assertStringContainsString('Feed lists, exact name', $lists[1][0]);
		$levels = [
			'Your <strong>DNSBL Whitelist</strong> always opens a site. So do a temporary unlock on the <strong>Alerts</strong> tab and your own <code>@@</code> line in a <strong>Custom List</strong>.',
			'Your own blocks: <strong>Custom List</strong>, <strong>Regex List</strong>, <strong>TLD Blacklist</strong>, <strong>Allow Only Selected Domain Suffixes</strong>, and <strong>IDN Blocking</strong> (<strong>Always</strong>, and the names <strong>Confusable</strong> blocks).',
			'Exceptions of a feed (<code>@@</code>), and the domains of a source set to <strong>Permit</strong>.',
			'Blocks of a feed.',
		];
		$winning = $lists[1][1];
		$last = -1;
		foreach ($levels as $level) {
			$pos = strpos($winning, $level);
			$this->assertNotFalse($pos, "which-rule-wins list must name '{$level}'");
			$this->assertGreaterThan($last, $pos, 'the four levels stay strongest first');
			$last = $pos;
		}
		$this->assertStringContainsString('<strong>Which rule wins, strongest first:</strong>', $block);
		$this->assertStringNotContainsString('If a block is found, a whitelist entry, an ABP allow rule', $block);
	}

	public function testWhichRuleWinsGivesTheBlacklistExampleAndTheConfusableSentence(): void
	{
		$block = self::evalOrderBlock(self::source());
		$this->assertStringContainsString(
			'Example: <code>xyz</code> is on the <strong>TLD Blacklist</strong>, and a feed has an exception for <code>shop.xyz</code>. The site stays blocked; add it to the <strong>DNSBL Whitelist</strong> to open it.',
			$block
		);
		$this->assertStringContainsString(
			'<strong>IDN Blocking</strong> set to <strong>Confusable</strong> judges a name by its look and can be wrong. An exception of a feed does not open a name it blocks; add the name to the <strong>DNSBL Whitelist</strong> to open it.',
			$block
		);
		$this->assertStringContainsString('Between feeds, a rule marked <code>$important</code> counts more than one without.', $block);
		$this->assertStringContainsString('When several rules match, the strongest one decides whether the site opens.', $block);
	}
}
