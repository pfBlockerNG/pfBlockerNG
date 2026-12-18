<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The DNSBL Lock/Unlock POST refuses a leading '.' or '-' domain only when it adds to the set of temporary unlocks
 * (unlock, relock). Lock and reunlock remove an entry, so they still take any domain PFB_FILTER_DOMAIN accepts: an
 * entry with such a name, already in the set, stays removable from its Alerts row.
 *
 * The page dispatch is top-level with no callable seam, so the handler wiring is pinned on php_strip_whitespace() output.
 */
#[CoversFunction('pfb_alerts_unlock_post_domain')]
final class AlertsUnlockPostDomainTest extends TestCase
{
	/** @return array<string, array{string, string, string}> action, posted domain, domain the handler acts on */
	public static function operands(): array
	{
		return [
			'unlock refuses a bare public suffix'     => ['unlock', '.com', ''],
			'unlock refuses a leading hyphen'         => ['unlock', '-x.example.com', ''],
			'relock refuses a leading-dot wildcard'   => ['relock', '.example.com', ''],
			'unlock takes a domain'                   => ['unlock', 'x.example.com', 'x.example.com'],
			'lock takes a leading-hyphen entry'       => ['lock', '-x.example.com', '-x.example.com'],
			'reunlock takes a leading-hyphen entry'   => ['reunlock', '-x.example.com', '-x.example.com'],
			'lock takes a leading-dot entry'          => ['lock', '.com', '.com'],
			'lock takes a domain'                     => ['lock', 'x.example.com', 'x.example.com'],
			'lock still refuses a field separator'    => ['lock', 'a|b.example', ''],
			'unknown action refuses a leading hyphen' => ['bogus', '-x.example.com', ''],
		];
	}

	#[DataProvider('operands')]
	public function testDomainTheHandlerActsOn(string $action, string $posted, string $expected): void
	{
		$mode = pfb_dnsbl_unlock_action($action)['mode'];
		$this->assertSame($expected, pfb_alerts_unlock_post_domain($posted, $mode, 'test'), "{$action} [{$posted}]");
	}

	public function testHandlerTakesItsDomainThroughTheDirectionalGate(): void
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		$start = strpos($source, "elseif (isset(\$_POST['dnsbl_remove'])");
		$end = strpos($source, "elseif (isset(\$_POST['ip_remove'])", $start === FALSE ? 0 : $start);
		$this->assertNotFalse($start, 'dnsbl_remove handler');
		$this->assertNotFalse($end, 'ip_remove follows dnsbl_remove');
		$region = substr($source, $start, $end - $start);

		$action = strpos($region, '$ua = pfb_dnsbl_unlock_action($action);');
		$gate = strpos($region, "\$domain = pfb_alerts_unlock_post_domain(\$_POST['domain'], \$ua['mode'], 'alerts dnsbl_remove');");
		$this->assertNotFalse($action, 'dnsbl_remove resolves its action');
		$this->assertNotFalse($gate, 'dnsbl_remove gates its domain by direction');
		$this->assertLessThan($gate, $action, 'the direction is known before the domain is read');
		$rest = str_replace([
			"\$domain = pfb_alerts_unlock_post_domain(\$_POST['domain'], \$ua['mode'], 'alerts dnsbl_remove');",
			"pfb_alerts_domain_error('Lock/Unlock', \$_POST['domain'] ?? '', (string) \$domain,",
		], '', $region);
		$this->assertStringNotContainsString("\$_POST['domain']", $rest,
			'dnsbl_remove acts on the posted domain only through the gate (the refusal message only names it)');
	}
}
