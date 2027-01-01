<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6691 -- pfSense loads pfblockerng.priv.inc on every page of the firewall, so the file holds its four texts itself in place of
 * loading pfblockerng_extra.inc and the language files. They have to be the texts that pfb_text() finds.
 */
#[CoversNothing]
final class PrivilegeTextsTest extends TestCase
{
	private const ROOT = __DIR__ . '/../../src/';
	/** The privileges by the names that config.xml stores for a user: a renamed one is taken from everyone who has it. */
	private const PRIVILEGES = ['page-firewall-pfblockerng' => 'privilege.pages', 'page-dashboard-pfblockerng' => 'privilege.widget'];

	/** @var array<string, mixed> */
	private array $prior;

	protected function setUp(): void
	{
		$this->prior = ['config' => $GLOBALS['config'] ?? NULL, 'priv_list' => $GLOBALS['priv_list'] ?? NULL];
	}

	protected function tearDown(): void
	{
		foreach ($this->prior as $name => $value) {
			$GLOBALS[$name] = $value;
		}
	}

	/** @return array<string, array{string}> what pfSense stores for a language, one without a file, a broken one, and each file's own name */
	public static function languages(): array
	{
		$files = array_map(static fn(string $file): string => basename($file, '.json'), (array) glob(self::ROOT . 'usr/local/pkg/pfblockerng/i18n/*.json'));
		$all = array_unique(['', 'en_US', 'fr_FR', 'pt_BR', 'pt_PT', 'de_DE', 'zh_Hans_CN', '../en', ...$files]);
		return array_combine(array_map(static fn(string $language): string => "'{$language}'", $all), array_map(static fn(string $language): array => [$language], $all));
	}

	#[DataProvider('languages')]
	public function testThePrivilegesHaveTheTextsOfTheLanguageFiles(string $locale): void
	{
		$GLOBALS['config'] = [];
		config_set_path('system/language', $locale);
		$before = array_keys(get_defined_vars());
		$GLOBALS['priv_list'] = ['page-all' => ['name' => 'WebCfg - All pages']];	// what pfSense has by then
		$this->expectOutputString('');
		require self::ROOT . 'etc/inc/priv/pfblockerng.priv.inc';
		$this->assertSame(['before', 'priv_list'], array_values(array_diff(array_keys(get_defined_vars()), $before)), 'the file leaves no variable behind in pfSense');

		$this->assertSame(['page-all', ...array_keys(self::PRIVILEGES)], array_keys($GLOBALS['priv_list']), 'the privileges of pfSense stay');
		foreach (self::PRIVILEGES as $privilege => $key) {
			foreach (['name', 'descr'] as $part) {
				$text = pfb_text("{$key}.{$part}");
				$this->assertNotSame("{$key}.{$part}", $text, 'a key without a text');
				$this->assertSame($text, $GLOBALS['priv_list'][$privilege][$part], "{$privilege}: {$part}: put the text of the language file into src/etc/inc/priv/pfblockerng.priv.inc too");
			}
		}
	}

	/** One text of each language, so that the test above cannot pass with English everywhere. */
	public function testTheLanguageOfPfsenseDecides(): void
	{
		$names = [];
		foreach (['en_US', 'fr_FR', 'pt_BR', 'de_DE'] as $language) {
			$GLOBALS['config'] = [];
			config_set_path('system/language', $language);
			$GLOBALS['priv_list'] = [];
			require self::ROOT . 'etc/inc/priv/pfblockerng.priv.inc';
			$names[$language] = $GLOBALS['priv_list']['page-dashboard-pfblockerng']['name'];
		}
		$this->assertSame(['en_US' => 'WebCfg - Dashboard Widget (pfBlockerNG)', 'fr_FR' => 'WebCfg - Widget du tableau de bord (pfBlockerNG)',
			'pt_BR' => 'WebCfg - Widget do painel (pfBlockerNG)', 'de_DE' => 'WebCfg - Dashboard Widget (pfBlockerNG)'], $names);
	}
}
