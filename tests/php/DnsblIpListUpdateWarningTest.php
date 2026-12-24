<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * issue #5605: an Update with DNSBL IPs on (real passes on a temp tree, UpdatePassTrait) adds the DNSBL IP list to the
 * IPv4 and IPv6 groups. Each place that builds that list must give it every key the group loops read, so the pass
 * raises no PHP warning. The list is still applied: its alias file is written.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class DnsblIpListUpdateWarningTest extends TestCase
{
	use UpdatePassTrait;

	public function testAnUpdateWithDnsblIpsOnRaisesNoPhpWarning(): void
	{
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';
		config_set_path("{$dnsbl}/pfb_dnsbl", 'on');
		config_set_path("{$dnsbl}/action", 'Deny_Both');
		config_set_path("{$dnsbl}/dnsbl_allow_int", '');
		config_set_path("{$dnsbl}/aliaslog", 'enabled');
		$this->assertNotFalse(file_put_contents("{$GLOBALS['pfb']['dbdir']}/DNSBLIP_v4.txt", "192.0.2.9\n"), 'the DNSBL IPv4 feed holds one address');
		$this->assertNotFalse(file_put_contents("{$GLOBALS['pfb']['dbdir']}/DNSBLIP_v6.txt", "2001:db8::9\n"), 'the DNSBL IPv6 feed holds one address');

		$warnings = $this->warningsDuring(function (): void {
			$this->updatePass(TRUE);
		});

		$this->assertFileExists("{$GLOBALS['pfb']['aliasdir']}/pfB_DNSBLIP_v4.txt", 'before: the DNSBL IPv4 list was applied');
		$this->assertSame([], $warnings, 'expected no PHP warnings, actual: ' . implode(' | ', $warnings));
	}

	/**
	 * Unsuppressed PHP warnings raised while $body runs (as DisabledIpv4GroupAndDnsblIpRuleTest counts them).
	 *
	 * @param callable(): void $body
	 * @return list<string>
	 */
	private function warningsDuring(callable $body): array
	{
		$warnings = [];
		$insuppressible = E_ERROR | E_PARSE | E_CORE_ERROR | E_COMPILE_ERROR | E_USER_ERROR | E_RECOVERABLE_ERROR;
		set_error_handler(static function (int $errno, string $message, string $file, int $line) use (&$warnings, $insuppressible): bool {
			if ((error_reporting() & ~$insuppressible) === 0) {
				return FALSE;
			}
			$warnings[] = "{$message} ({$file}:{$line})";
			return TRUE;
		}, E_WARNING);
		try {
			$body();
		} finally {
			restore_error_handler();
		}
		return $warnings;
	}
}
