<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #1349: DNSBL statistics must use in-memory counts without rebuilding
 * redundant plaintext group summaries or retaining the old TLD-analysis seam.
 */
final class DnsblPlaintextSummaryRetirementTest extends TestCase
{
	private const INC = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc';
	private const APPLY = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc';
	private const INSTALL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_install.inc';

	private string $source;
	private string $installSource;

	protected function setUp(): void
	{
		$umbrella = php_strip_whitespace(self::INC);
		$apply = php_strip_whitespace(self::APPLY);
		$installSource = php_strip_whitespace(self::INSTALL);
		$this->assertNotSame('', $umbrella, 'failed to read pfblockerng.inc');
		$this->assertNotSame('', $installSource, 'failed to read pfblockerng_install.inc');
		$source = $umbrella . "\n" . $apply;
		$this->assertNotSame('', trim($source), 'pfblockerng.inc + pfblockerng_apply.inc must be nonempty');
		$this->assertStringContainsString('function dnsbl_save_stats(', $source);
		$this->assertStringContainsString('function pfb_update_unbound(', $source);
		$this->source = $source;
		$this->installSource = $installSource;
	}

	public function testLegacySummaryAndAnalysisSurfaceIsFullyRetired(): void
	{
		$allProduction = $this->source . "\n" . $this->installSource;
		foreach ([
			'function tld_analysis(',
			'function dnsbl_alias_update(',
			"\$pfb['tld_update']",
			"\$pfb['dnsalias']",
			'failed to open master alias file',
		] as $legacyToken) {
			$this->assertStringNotContainsString($legacyToken, $allProduction, "retired token survived: {$legacyToken}");
		}

		$cleanup = 'rmdir_recursive("{$pfb[\'dbdir\']}/dnsblalias");';
		$this->assertSame(1, substr_count($this->source, $cleanup), 'full clear must remove the exact legacy directory once');
		$this->assertSame(1, substr_count($this->installSource, $cleanup), 'install/upgrade must remove the exact legacy directory once');
		$this->assertStringNotContainsString('dnsblalias', str_replace($cleanup, '', $allProduction));
	}
}
