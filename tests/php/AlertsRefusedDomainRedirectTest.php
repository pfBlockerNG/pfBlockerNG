<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The refused-domain message of the Alerts whitelist and Lock/Unlock POST names the posted value as posted (the page
 * escapes it once when it shows it), so it can carry '&', '#', '<' or spaces. The redirect that shows it encodes
 * it with pfb_savemsg_query(): a raw value in the query string would end the savemsg parameter at its first '&' or '#'.
 *
 * The page dispatch is top-level with no callable seam, so the handler wiring is pinned on php_strip_whitespace() output.
 */
#[CoversNothing]
final class AlertsRefusedDomainRedirectTest extends TestCase
{
	/** @return array<string, array{string, string, string}> */
	public static function handlers(): array
	{
		return [
			'whitelist'   => ['addwhitelistdom', 'entry_delete', "pfb_alerts_domain_error('Whitelist',"],
			'lock/unlock' => ['dnsbl_remove', 'ip_remove', "pfb_alerts_domain_error('Lock/Unlock',"],
		];
	}

	#[DataProvider('handlers')]
	public function testRefusedDomainRedirectEncodesTheMessage(string $post, string $next, string $call): void
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		$start = strpos($source, "elseif (isset(\$_POST['{$post}'])");
		$end = strpos($source, "elseif (isset(\$_POST['{$next}'])", $start === FALSE ? 0 : $start);
		$this->assertNotFalse($start, "{$post} handler");
		$this->assertNotFalse($end, "{$next} follows {$post}");
		$region = substr($source, $start, $end - $start);

		$at = strpos($region, $call);
		$this->assertNotFalse($at, "{$post} builds its refusal message with pfb_alerts_domain_error()");
		$this->assertStringStartsWith(
			"header(\"Location: /pfblockerng/pfblockerng_alerts.php?\" . pfb_savemsg_query(\$savemsg)); exit;",
			substr($region, strpos($region, ';', $at) + 2),
			"{$post} redirects with the message URL-encoded"
		);
	}
}
