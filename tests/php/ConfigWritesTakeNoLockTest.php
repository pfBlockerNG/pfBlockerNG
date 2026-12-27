<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5330 -- pfSense writes config.xml as last writer wins, with the whole file: a GUI request reads config.xml once at its start,
 * and write_config() writes that whole copy. pfBlockerNG's writers do as pfSense's own pages do: they read, change and call
 * write_config(), with no lock, no second read and no retry. A save made after another writer changed config.xml is written all the
 * same, from the copy the request read, and nothing is refused for it.
 */
#[CoversFunction('pfb_category_settings_save')]
final class ConfigWritesTakeNoLockTest extends TestCase
{
	private const DOUBLES = ['pfb_test_write_config_calls', 'pfb_test_write_config_hook', 'pfb_test_write_config_result', 'pfb_test_config_read_hook', 'pfb_test_core_call'];

	public function testAPageSaveAfterAnotherWriterChangedConfigXmlWritesTheCopyItReadWithThePostedChange(): void
	{
		$prior = array_intersect_key($GLOBALS, array_flip(['pfb', 'config', ...self::DOUBLES]));
		$dir = sys_get_temp_dir() . '/pfb_config_writes_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($dir, 0700));
		try {
			// Given Core changing the category schedule to Weekly after this request read config.xml
			$path = 'installedpackages/pfblockerngblacklist';
			$GLOBALS['config'] = [];
			config_set_path($path, ['blacklist_enable' => 'Disable', 'blacklist_lang' => 'EN', 'blacklist_selected' => '', 'blacklist_freq' => 'Never', 'kept' => 'as read']);
			$disk = $GLOBALS['config'];
			$disk['installedpackages']['pfblockerngblacklist']['blacklist_freq'] = 'Weekly';
			$disk['system']['hostname'] = 'changed';
			$reads = 0;
			$GLOBALS['pfb_test_config_read_hook'] = static function () use (&$disk, &$reads): void {
				$reads++;
				$GLOBALS['config'] = $disk;
			};
			$GLOBALS['pfb_test_write_config_calls'] = [];
			$GLOBALS['pfb_test_write_config_hook'] = static function () use (&$disk): void {
				$disk = $GLOBALS['config'];
			};
			$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 200, 'body' => [], 'error' => NULL];
			$GLOBALS['pfb'] = ['outpostdir' => $dir, 'pending_marker' => "{$dir}/pending", 'core_settings_failed' => "{$dir}/failed"] + $GLOBALS['pfb'];

			$errors = pfb_category_settings_save(['blacklist_enable' => 'Enable', 'blacklist_lang' => 'EN', 'blacklist_freq' => 'Never', 'blacklist_selected' => []]);

			// Then the save is written once, nothing is refused, and config.xml holds the request's copy with the posted change: the last writer wins
			$this->assertSame([], $errors, 'nothing is refused');
			$this->assertSame(['[ pfBlockerNG ] save DNSBL Category settings'], $GLOBALS['pfb_test_write_config_calls'], 'config.xml is written once');
			$this->assertSame(0, $reads, 'and not read again');
			$saved = $disk['installedpackages']['pfblockerngblacklist'];
			$this->assertSame(['Enable', 'Never', 'as read'], [$saved['blacklist_enable'], $saved['blacklist_freq'], $saved['kept']]);
			$this->assertArrayNotHasKey('system', $disk, "the request's copy is written whole");
			$this->assertFileExists("{$dir}/pending", 'the Update is pending');
		} finally {
			foreach (self::DOUBLES as $name) {
				unset($GLOBALS[$name]);
			}
			foreach ($prior as $name => $value) {
				$GLOBALS[$name] = $value;
			}
			rmdir_recursive($dir);
		}
	}
}
