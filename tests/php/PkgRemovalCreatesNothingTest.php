<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5288: pfSense 26.10 runs the package's removal step twice within one `pkg delete` (the package's deinstall
 * script, then a pkg trigger). After a keep=off first pass removed everything, the second pass's disable pass created
 * the package's folders and wrote a fresh DNSBL settings section, which its Keep Settings default (on) then kept. A
 * removal tolerates the absence of what it removes and creates neither of them, so a second pass brings nothing back.
 */
#[CoversFunction('pfb_global')]
#[CoversFunction('pfb_dnsbl_policy_upgrade')]
final class PkgRemovalCreatesNothingTest extends TestCase
{
	private mixed $saved_config;
	private array $saved_pfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->saved_config = $GLOBALS['config'] ?? NULL;
		$this->saved_pfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb5288_' . bin2hex(random_bytes(6));
		$GLOBALS['pfb']['folder_array'] = ["{$this->dir}/log/pfblockerng", "{$this->dir}/db/pfblockerng"];
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->saved_config;
		$GLOBALS['pfb'] = $this->saved_pfb;
		if (is_dir($this->dir)) {
			rmdir_recursive($this->dir);
		}
	}

	private function packageSections(): array
	{
		return array_values(array_filter(array_keys((array) ($GLOBALS['config']['installedpackages'] ?? [])),
		    fn($section): bool => str_starts_with((string) $section, 'pfblockerng')));
	}

	public function testARemovalCreatesNoFolder(): void
	{
		$GLOBALS['pfb']['hook_lifecycle'] = 'uninstall';
		@pfb_global();
		foreach ($GLOBALS['pfb']['folder_array'] as $folder) {
			$this->assertDirectoryDoesNotExist($folder);
		}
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

	public function testOutsideARemovalTheFoldersAndTheDnsblPolicyAreStillSetUp(): void
	{
		$GLOBALS['pfb']['hook_lifecycle'] = 'install';
		@pfb_global();
		foreach ($GLOBALS['pfb']['folder_array'] as $folder) {
			$this->assertDirectoryExists($folder);
		}
		@pfb_dnsbl_policy_upgrade();
		$this->assertSame(['pfblockerngdnsblsettings'], $this->packageSections());
	}
}
