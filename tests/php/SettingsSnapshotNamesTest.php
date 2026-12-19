<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The settings snapshot ('settings-<major>.<minor>.xml') holds every pfBlockerNG section, keys
 * included, and lives in the database folder, which local-file Sources may name. So every
 * snapshot name (any family, a later line's included) is refused as a Source, by the canonical
 * name of the file a Source resolves to. An operator's own list whose name merely starts with
 * 'settings-' stays a valid Source.
 *
 * Scenario: snapshot file names in the database folder.
 *   Given the database folder is $pfb['dbdir'] (a fresh temporary directory)
 */
#[CoversFunction('pfb_filter')]
#[CoversFunction('pfb_settings_family_save')]
final class SettingsSnapshotNamesTest extends TestCase
{
	private string $root;

	/** @var array<string,mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $saved = [];

	/** @var array<mixed>|null saved $GLOBALS['config'] */
	private ?array $savedConfig = NULL;

	protected function setUp(): void
	{
		$this->root = sys_get_temp_dir() . '/pfb_snapname_' . bin2hex(random_bytes(5));
		$this->assertTrue(mkdir($this->root, 0755, TRUE));
		foreach (['dbdir', 'log', 'runlog', 'runlog_active'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['pfb']['dbdir'] = $this->root;
		$GLOBALS['pfb']['log']   = "{$this->root}/pfblockerng.log";
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->savedConfig;
		foreach ($this->saved as $k => $prev) {
			if ($prev === FALSE) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		exec('rm -rf ' . escapeshellarg($this->root));
	}

	private function accepted(string $name): bool
	{
		$this->assertNotFalse(file_put_contents("{$this->root}/{$name}", "192.0.2.1\n"));
		return (bool) pfb_filter("{$this->root}/{$name}", PFB_FILTER_URL, 'test');
	}

	/** @return array<string, array{string}> */
	public static function operatorListProvider(): array
	{
		return [
			'a list named settings-' => ['settings-blocklist.xml'],
			'a word after a version' => ['settings-4.0-extra.xml'],
			'a prefix before settings' => ['my-settings-4.0.xml'],
			'three version parts'      => ['settings-4.0.1.xml'],
			'no dot in the version'    => ['settings-4x0.xml'],
		];
	}

	/** R1. An operator's list whose name starts with 'settings-' is still a valid Source. */
	#[DataProvider('operatorListProvider')]
	public function test_R1_an_operator_list_named_settings_is_accepted(string $name): void
	{
		$this->assertTrue($this->accepted($name));
	}

	/** @return array<string, array{string}> */
	public static function snapshotProvider(): array
	{
		$rows = [];
		foreach (['3.3', '4.0', '4.1', '4.2', '10.0'] as $family) {
			$rows["family {$family}"] = ["settings-{$family}.xml"];
		}
		return $rows;
	}

	/**
	 * C1. Every snapshot name is refused: the families this package writes, and a later line's
	 * (which a downgrade leaves in the database folder, where this package does not adopt it).
	 */
	#[DataProvider('snapshotProvider')]
	public function test_C1_a_snapshot_name_is_refused(string $name): void
	{
		$this->assertFalse($this->accepted($name));
	}

	/** R2. The snapshot the package saves sits in the database folder and is refused as a Source there. */
	public function test_R2_the_saved_snapshot_is_not_a_source(): void
	{
		$GLOBALS['config']['installedpackages']['pfblockerng']['config'][0]['maxmind_key'] = 'KEY-IN-THE-SNAPSHOT';
		$this->assertTrue(pfb_settings_family_save('4.0'), 'the package saves its snapshot');
		$this->assertFileExists("{$this->root}/settings-4.0.xml", 'the snapshot is saved in the database folder itself');

		$this->assertFalse((bool) pfb_filter("{$this->root}/settings-4.0.xml", PFB_FILTER_URL, 'test'),
			'a local-file Source must not name the snapshot');
	}

	/**
	 * R3. A link named like a list that points at a snapshot is refused: the check reads the name of
	 * the file the Source resolves to, not the name the Source was given.
	 */
	public function test_R3_a_list_named_link_to_a_snapshot_is_refused(): void
	{
		$this->assertNotFalse(file_put_contents("{$this->root}/settings-4.0.xml", 'snapshot'));
		$this->assertTrue(symlink("{$this->root}/settings-4.0.xml", "{$this->root}/list.txt"));

		$this->assertFalse((bool) pfb_filter("{$this->root}/list.txt", PFB_FILTER_URL, 'test'),
			'a link to the snapshot must not make it a Source');
	}

	/** C2. Control: a link named like a list that points at an ordinary list stays a Source. */
	public function test_C2_a_link_to_an_ordinary_list_is_accepted(): void
	{
		$this->assertNotFalse(file_put_contents("{$this->root}/feed-source.txt", "192.0.2.1\n"));
		$this->assertTrue(symlink("{$this->root}/feed-source.txt", "{$this->root}/list.txt"));

		$this->assertTrue((bool) pfb_filter("{$this->root}/list.txt", PFB_FILTER_URL, 'test'));
	}
}
