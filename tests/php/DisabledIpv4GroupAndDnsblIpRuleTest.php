<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * Two update-pass outcomes (real passes on a temp tree, UpdatePassTrait):
 *
 * - issue #5477: a Disabled IPv4 group raises no PHP warning, and the pass still removes that group's alias file.
 * - issue #5476: every DNSBL IP action that makes a rule (the same Deny/Match/Permit list an IP group uses) places
 *   `pfB_DNSBLIP_v4 auto rule` in filter/rule. Alias_Deny makes no such rule.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class DisabledIpv4GroupAndDnsblIpRuleTest extends TestCase
{
	use UpdatePassTrait;

	private const DNSBL_RULE = 'pfB_DNSBLIP_v4 auto rule';

	/**
	 * The six Permit/Match actions, Deny_Outbound (already places the rule), and Alias_Deny (places none).
	 *
	 * @return array<string, array{string, bool}>
	 */
	public static function dnsblIpActionProvider(): array
	{
		$rows = [];
		foreach (['Permit_Inbound', 'Permit_Outbound', 'Permit_Both', 'Match_Inbound', 'Match_Outbound', 'Match_Both', 'Deny_Outbound'] as $action) {
			$rows["{$action} places the IPv4 rule"] = [$action, TRUE];
		}
		$rows['Alias_Deny places no IPv4 rule'] = ['Alias_Deny', FALSE];
		return $rows;
	}

	public function testAnEnabledIpv4GroupUpdateRaisesNoPhpWarning(): void
	{
		$warnings = $this->warningsDuring(function (): void {
			$this->updatePass(TRUE, self::group('Watch', 'Deny_Outbound'));
		});

		$this->assertFileExists("{$GLOBALS['pfb']['aliasdir']}/pfB_Watch_v4.txt", 'before: the enabled group was applied');
		$this->assertSame([], $warnings, 'expected no PHP warnings, actual: ' . implode(' | ', $warnings));
	}

	public function testADisabledIpv4GroupUpdateRaisesNoPhpWarningAndRemovesItsAliasFile(): void
	{
		$aliasFile = "{$GLOBALS['pfb']['aliasdir']}/pfB_Off_v4.txt";
		$this->assertNotFalse(file_put_contents($aliasFile, "192.0.2.1\n"));
		$this->assertFileExists($aliasFile, 'before: the Disabled group\'s alias file is planted');

		$warnings = $this->warningsDuring(function (): void {
			$this->updatePass(TRUE, self::group('Off', 'Disabled'));
		});

		$this->assertFileDoesNotExist($aliasFile, "expected the Disabled group's alias file removed, still present: {$aliasFile}");
		$this->assertSame([], $warnings, 'expected no PHP warnings, actual: ' . implode(' | ', $warnings));
	}

	#[DataProvider('dnsblIpActionProvider')]
	public function testADnsblIpActionPlacesTheIpv4RuleWhenThatActionMakesARule(string $action, bool $places): void
	{
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';
		config_set_path("{$dnsbl}/pfb_dnsbl", 'on');
		config_set_path("{$dnsbl}/action", $action);
		config_set_path("{$dnsbl}/dnsbl_allow_int", '');
		config_set_path("{$dnsbl}/aliaslog", 'enabled');
		$this->assertNotFalse(file_put_contents("{$GLOBALS['pfb']['dbdir']}/DNSBLIP_v4.txt", "192.0.2.9\n"), 'the DNSBL IP feed holds one address');

		// No IP group and no GeoIP continent with a rule action, and no DNSBL permit interface: only the DNSBL IP action can turn auto rules on.
		// The synthetic DNSBLIP list also warns on keys it does not carry. Those are not this defect; consuming them
		// keeps the Deny_Outbound and Alias_Deny controls from being reported as warnings.
		$this->warningsDuring(function (): void {
			$this->updatePass(TRUE);
		});

		$rules = array_column(config_get_path('filter/rule', []), 'descr');
		$found = in_array(self::DNSBL_RULE, $rules, TRUE);
		$this->assertSame(
			$places,
			$found,
			'expected ' . ($places ? '[' . self::DNSBL_RULE . ']' : 'no [' . self::DNSBL_RULE . ']') . ', actual [' . implode(', ', $rules) . ']'
		);
	}

	/**
	 * Unsuppressed PHP warnings raised while $body runs.
	 *
	 * PHPUnit narrows error_reporting() to levels PHP cannot handle, so a plain
	 * (error_reporting() & E_WARNING) test treats a real warning as silenced. The @
	 * operator leaves only the levels that cannot be suppressed — the same test
	 * PHPUnit uses. A silenced warning is left to PHP.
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
