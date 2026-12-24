<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * IP tab round-one layout: checkbox IP Configuration,
 * Interface second, ASN and MaxMind above IPv4 Suppression, Advanced Settings collapsed,
 * and delta-batch hidden in Replace mode.
 */
final class IpTabLayoutUiTest extends TestCase
{
	private static function source(): string
	{
		$source = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_ip.php');
		if ($source === FALSE) {
			throw new RuntimeException('failed to read IP page');
		}
		return $source;
	}

	public function testSectionOrderPutsInterfaceSecondAndSuppressionWithItsToggle(): void
	{
		$source = self::source();
		$positions = [];
		foreach ([
			'ip.section.general',
			'ip.section.rules',
			'ip.section.asn',
			'ip.section.maxmind',
			'ip.suppression_list.ipv4.label',
			'ip.suppression_list.ipv6.label',
			'ip.section.advanced',
		] as $title) {
			$pos = strpos($source, "new Form_Section(pfb_text('{$title}')");
			$this->assertNotFalse($pos, "the section {$title} is missing");
			$positions[$title] = $pos;
		}
		$order = array_keys($positions);
		$this->assertSame(
			[
				'ip.section.general',
				'ip.section.rules',
				'ip.section.asn',
				'ip.section.maxmind',
				'ip.suppression_list.ipv4.label',
				'ip.suppression_list.ipv6.label',
				'ip.section.advanced',
			],
			$order
		);
		foreach (array_keys($positions) as $i => $title) {
			if ($i === 0) {
				continue;
			}
			$prev = array_keys($positions)[$i - 1];
			$this->assertGreaterThan(
				$positions[$prev],
				$positions[$title],
				"'{$title}' must follow '{$prev}'"
			);
		}
	}

	public function testKillStatesLivesInIpConfigurationNotInterface(): void
	{
		$source = self::source();
		$kill = strpos($source, "new Form_Checkbox(\n\t'killstates'");
		$iface = strpos($source, "new Form_Section(pfb_text('ip.section.rules'))");
		$adv = strpos($source, "new Form_Section(pfb_text('ip.section.advanced')");
		$this->assertNotFalse($kill, 'Kill States checkbox missing');
		$this->assertNotFalse($iface);
		$this->assertNotFalse($adv);
		$this->assertLessThan($iface, $kill, 'Kill States must sit in IP Configuration, before Interface/Rules');
		$this->assertLessThan($adv, $kill, 'Kill States must not move into Advanced Settings');
	}

	public function testNonCheckboxControlsLiveInCollapsedAdvanced(): void
	{
		$source = self::source();
		$this->assertMatchesRegularExpression(
			"/new Form_Section\(\s*pfb_text\('ip\.section\.advanced'\)\s*,\s*'ip_advanced'\s*,\s*COLLAPSIBLE\s*\|\s*SEC_CLOSED\s*\)/",
			$source
		);
		$adv = strpos($source, "new Form_Section(pfb_text('ip.section.advanced')");
		foreach ([
			'pfb_agg_types' => 'Form_Select',
			'pfb_alias_delta_mode' => 'Form_Select',
			'pfb_alias_delta_batch' => 'Form_Input',
			'ip_placeholder' => 'Form_Input',
		] as $id => $widget) {
			$this->assertSame(
				1,
				preg_match("/new {$widget}\(\s*'{$id}'/", $source, $m, PREG_OFFSET_CAPTURE),
				"{$widget}('{$id}') missing"
			);
			$this->assertGreaterThan(
				$adv,
				$m[0][1],
				"{$id} widget must be added after the Advanced section opens"
			);
		}
	}

	public function testDeltaBatchIsHiddenWhenApplyModeIsReplace(): void
	{
		$source = self::source();
		$this->assertMatchesRegularExpression(
			"/function enable_delta_batch\(\)\s*\{.*?hideInput\('pfb_alias_delta_batch'/s",
			$source
		);
		$this->assertStringContainsString("$('#pfb_alias_delta_mode').val() == 'replace'", $source);
		$this->assertStringContainsString("enable_delta_batch();", $source);
	}
}
