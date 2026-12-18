<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Alerts whitelist and Unlock POSTs act only on a single domain. PFB_FILTER_DOMAIN alone admits a leading '.'
 * (the customlist wildcard form, so '.com' passes) and a leading '-', which every other caller relies on, so the
 * handlers refuse those shapes themselves: a posted '.com' never whitelists or unlocks a whole public suffix. The
 * wildcard whitelist stays available through its own dnsbl_wildcard flag. The Lock/Unlock handler applies the gate by
 * direction (AlertsUnlockPostDomainTest).
 *
 * The page dispatch is top-level with no callable seam, so the handler wiring is pinned on php_strip_whitespace() output.
 */
#[CoversFunction('pfb_alerts_post_domain')]
final class AlertsPostDomainOperandTest extends TestCase
{
	/** @return array<string, array{string}> */
	public static function refusedOperands(): array
	{
		return [
			'bare public suffix'   => ['.com'],
			'leading-dot wildcard' => ['.example.com'],
			'leading hyphen'       => ['-x.example'],
			'field separator'      => ['a|b.example'],
			'no dot'               => ['com'],
			'empty'                => [''],
		];
	}

	#[DataProvider('refusedOperands')]
	public function testOperandIsRefused(string $posted): void
	{
		$this->assertSame('', pfb_alerts_post_domain($posted, 'test'), "posted [{$posted}] must not reach the handler");
	}

	/** @return array<string, array{string}> */
	public static function acceptedOperands(): array
	{
		return [
			'apex'          => ['example.com'],
			'sub-domain'    => ['www.bad.example'],
			'inner hyphen'  => ['a-b.example'],
			'underscore'    => ['_dmarc.example.com'],
		];
	}

	#[DataProvider('acceptedOperands')]
	public function testDomainIsAccepted(string $posted): void
	{
		$this->assertSame($posted, pfb_alerts_post_domain($posted, 'test'));
	}

	/** @return array<string, array{string, string}> */
	public static function handlers(): array
	{
		return [
			'whitelist' => ['addwhitelistdom', 'entry_delete'],
		];
	}

	#[DataProvider('handlers')]
	public function testHandlerTakesItsDomainThroughTheOperandGate(string $post, string $next): void
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		$start = strpos($source, "elseif (isset(\$_POST['{$post}'])");
		$end = strpos($source, "elseif (isset(\$_POST['{$next}'])", $start === FALSE ? 0 : $start);
		$this->assertNotFalse($start, "{$post} handler");
		$this->assertNotFalse($end, "{$next} follows {$post}");
		$region = substr($source, $start, $end - $start);

		$this->assertStringContainsString("\$domain = pfb_alerts_post_domain(\$_POST['domain'], 'alerts {$post}')", $region,
			"{$post} must refuse a leading '.' or '-' domain");
		$this->assertStringNotContainsString("pfb_filter(\$_POST['domain']", $region,
			"{$post} must not read the posted domain past the operand gate");
	}
}
