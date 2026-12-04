<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The list scripts pfBlockerNG ships moved from list_scripts/ to list_scripts/builtin/, where they win over a same-named
 * script in list_scripts/. A copy left in list_scripts/ (deploy.sh boxes: pkg(8) removes its own old files) is dead: the
 * installer removes an unchanged one and keeps an edited one under a free name.
 */
#[CoversFunction('pfb_list_scripts_builtin_migrate')]
final class ListScriptBuiltinMigrateTest extends TestCase
{
	private string $dir = '';

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_builtin_migrate_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir . '/builtin', 0755, TRUE));
	}

	protected function tearDown(): void
	{
		array_map('unlink', array_merge(glob($this->dir . '/builtin/*') ?: [], glob($this->dir . '/*.*') ?: []));
		@rmdir($this->dir . '/builtin');
		@rmdir($this->dir);
	}

	private function put(array $files): void
	{
		foreach ($files as $name => $body) {
			file_put_contents("{$this->dir}/{$name}", $body);
		}
	}

	/**
	 * Scenario: an upgrade on a box that still holds the previous release's copies in list_scripts/.
	 * Given an unchanged copy, two edited ones (one whose _local name is taken) and an admin's own script,
	 * When the migration runs,
	 * Then the unchanged copy is gone, each edited one survives under a free _local name, and nothing else changes.
	 */
	public function testAnUnchangedCopyIsRemovedAndAnEditedOneKeptUnderALocalName(): void
	{
		$this->put(['builtin/ip_pre_AWS_EU.star' => "eu\n", 'builtin/ip_pre_AWS_US.star' => "us\n",
			'builtin/aws_region_prefixes.star' => "lib\n"]);
		$this->put(['ip_pre_AWS_EU.star' => "eu\n", 'ip_pre_AWS_US.star' => "us edited\n", 'ip_pre_AWS_US_local.star' => "taken\n",
			'aws_region_prefixes.star' => "lib edited\n", 'ip_pre_mine.star' => "mine\n"]);

		$this->assertSame(['aws_region_prefixes.star' => 'aws_region_prefixes_local.star',
			'ip_pre_AWS_US.star' => 'ip_pre_AWS_US_local_2.star'], pfb_list_scripts_builtin_migrate($this->dir));

		$left = array_map('basename', glob($this->dir . '/*.*') ?: []);
		sort($left);
		$this->assertSame(['aws_region_prefixes_local.star', 'ip_pre_AWS_US_local.star', 'ip_pre_AWS_US_local_2.star', 'ip_pre_mine.star'], $left);
		$this->assertSame("lib edited\n", file_get_contents($this->dir . '/aws_region_prefixes_local.star'));
		$this->assertSame("us edited\n", file_get_contents($this->dir . '/ip_pre_AWS_US_local_2.star'));
		$this->assertSame("taken\n", file_get_contents($this->dir . '/ip_pre_AWS_US_local.star'));
		$this->assertSame("eu\n", file_get_contents($this->dir . '/builtin/ip_pre_AWS_EU.star'));
		$this->assertSame([], pfb_list_scripts_builtin_migrate($this->dir), 'a second run finds nothing to move');
	}

	/** A copy an admin replaced with a symlink is the admin's: it is neither removed nor renamed, even when its target matches. */
	public function testASymlinkedCopyIsLeftAlone(): void
	{
		$this->put(['builtin/ip_pre_AWS_EU.star' => "eu\n", 'mine.txt' => "eu\n"]);
		$this->assertTrue(symlink($this->dir . '/mine.txt', $this->dir . '/ip_pre_AWS_EU.star'));
		$this->assertSame([], pfb_list_scripts_builtin_migrate($this->dir));
		$this->assertTrue(is_link($this->dir . '/ip_pre_AWS_EU.star'));
		$this->assertFileDoesNotExist($this->dir . '/ip_pre_AWS_EU_local.star');
	}

	public function testWithoutABuiltinFolderNothingChanges(): void
	{
		rmdir($this->dir . '/builtin');
		$this->put(['ip_pre_AWS_EU.star' => "eu\n"]);
		$this->assertSame([], pfb_list_scripts_builtin_migrate($this->dir));
		$this->assertFileExists($this->dir . '/ip_pre_AWS_EU.star');
	}

	/** The installer runs the migration on the package's folder and reports each rename. */
	public function testTheInstallerRunsTheMigration(): void
	{
		$install = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$this->assertStringContainsString('pfb_list_scripts_builtin_migrate($pfb_listdir)', $install);
	}
}
