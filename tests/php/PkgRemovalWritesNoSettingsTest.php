<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6778: pfSense 26.10 runs the package's removal step twice within one `pkg delete` (the package's deinstall script,
 * then a pkg trigger). After a first pass with Keep Settings off removed every setting, the second pass took the box for a new
 * install and wrote a fresh DNSBL settings section, which its Keep Settings default (on) then kept.
 */
#[CoversFunction('pfb_dnsbl_policy_upgrade')]
final class PkgRemovalWritesNoSettingsTest extends TestCase
{
	private mixed $saved_config;
	private array $saved_pfb;

	protected function setUp(): void
	{
		$this->saved_config = $GLOBALS['config'] ?? NULL;
		$this->saved_pfb = $GLOBALS['pfb'];
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->saved_config;
		$GLOBALS['pfb'] = $this->saved_pfb;
	}

	private function packageSections(): array
	{
		return array_values(array_filter(array_keys((array) ($GLOBALS['config']['installedpackages'] ?? [])),
		    fn($section): bool => str_starts_with((string) $section, 'pfblockerng')));
	}

	public function testARemovalWritesNoSettingsSection(): void
	{
		$GLOBALS['pfb']['hook_lifecycle'] = 'uninstall';
		@pfb_dnsbl_policy_upgrade();
		$this->assertSame([], $this->packageSections());
	}

	public function testAKeepOnRemovalWritesNoDnsblSectionItDidNotHave(): void
	{
		$GLOBALS['config'] = ['installedpackages' => ['pfblockerng' => ['config' => [['enable_cb' => 'on', 'pfb_keep' => 'on']]]]];
		$GLOBALS['pfb']['hook_lifecycle'] = 'uninstall';
		@pfb_dnsbl_policy_upgrade();
		$this->assertSame(['pfblockerng'], $this->packageSections());
	}

	public function testAnInstallStillWritesTheDnsblSection(): void
	{
		$GLOBALS['pfb']['hook_lifecycle'] = 'install';
		@pfb_dnsbl_policy_upgrade();
		$this->assertSame(['pfblockerngdnsblsettings'], $this->packageSections());
	}
}
