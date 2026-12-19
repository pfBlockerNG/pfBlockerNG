<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * The SafeSearch page stores each select as one known option. A value posted as a list or a nested list is refused with
 * an input error and nothing is written; an unknown option or a missing value stores the default 'Disable'.
 * Drives the page's REAL save block, then reads what config.xml holds.
 */
#[CoversNothing]
final class SafeSearchSaveSelectTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_safesearch.php';
	private const SS = 'installedpackages/pfblockerngsafesearch';

	private string $dir = '';
	private array $priorPfb = [];
	private array $priorConfig = [];

	protected function setUp(): void
	{
		$this->priorPfb = $GLOBALS['pfb'] ?? [];
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->dir = sys_get_temp_dir() . '/pfb_ss_select_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
	}

	protected function tearDown(): void
	{
		foreach (glob("{$this->dir}/*") ?: [] as $f) {
			@unlink($f);
		}
		@rmdir($this->dir);
		$_POST = [];
		$GLOBALS['pfb'] = $this->priorPfb;
		$GLOBALS['config'] = $this->priorConfig;
	}

	/**
	 * Run the page's save with $post over a stored section of 'Enable' / 'Strict'.
	 *
	 * @param array<string, mixed> $post
	 * @return array{mixed, mixed, array<int, string>} the stored safesearch_enable and safesearch_youtube, and the input errors
	 */
	private function save(array $post): array
	{
		global $pfb;
		$GLOBALS['config'] = [];
		config_set_path(self::SS, ['safesearch_enable' => 'Enable', 'safesearch_youtube' => 'Strict']);
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$pfb['core_socket'] = "{$this->dir}/core.sock";
		$pfb['core_settings_failed'] = "{$this->dir}/core_settings_failed";
		$pfb['pending_marker'] = "{$this->dir}/pending";
		$pfb['bconfig'] = PfbConfig::readSection(self::SS);
		$_POST = ['save' => 'Save'] + $post;
		$scope = pfb_test_page_eval(
			pfb_test_page_region(self::PAGE, '// Select field options', '// $input_errors is read')
			. '$input_errors = array(); global $pfb;'
			. pfb_test_page_region(self::PAGE, "if (isset(\$_POST['save'])) {", '$pgtitle = '),
			[]
		);
		return [
			config_get_path(self::SS . '/safesearch_enable'),
			config_get_path(self::SS . '/safesearch_youtube'),
			$scope['input_errors'],
		];
	}

	/**
	 * @return array<string, array{array<string, mixed>, string, string}> POST, stored enable, stored youtube
	 */
	public static function postProvider(): array
	{
		return [
			'known options are stored'           => [['safesearch_enable' => 'Disable', 'safesearch_youtube' => 'Moderate'], 'Disable', 'Moderate'],
			'an unknown option'                  => [['safesearch_enable' => 'Enable', 'safesearch_youtube' => 'Bogus'], 'Enable', 'Disable'],
			'a select missing from the POST'     => [['safesearch_enable' => 'Enable'], 'Enable', 'Disable'],
		];
	}

	/**
	 * Given: a stored section of 'Enable' / 'Strict'.
	 * When:  the page saves a POST whose selects are strings or missing.
	 * Then:  each select holds one known option, or 'Disable', with no input error.
	 *
	 * @param array<string, mixed> $post
	 */
	#[DataProvider('postProvider')]
	public function testEachSelectStoresOneKnownOptionOrTheDefault(array $post, string $enable, string $youtube): void
	{
		$this->assertSame([$enable, $youtube, []], $this->save($post));
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
	}

	/**
	 * @return array<string, array{array<string, mixed>}> POST
	 */
	public static function listProvider(): array
	{
		// The two lists of known options are also refused by PfbConfig::writeSection() (#4924), so they pass on the
		// old select loop too; the lists holding an unknown option, and the nested lists, fail on it (it stored the
		// default, or stopped with a TypeError).
		return [
			'enable posted as a list'            => [['safesearch_enable' => ['Enable'], 'safesearch_youtube' => 'Strict']],
			'youtube posted as a list'           => [['safesearch_enable' => 'Enable', 'safesearch_youtube' => ['Strict', 'Moderate']]],
			'enable list with an unknown option' => [['safesearch_enable' => ['Enable', 'Bogus'], 'safesearch_youtube' => 'Strict']],
			'youtube list with an unknown option' => [['safesearch_enable' => 'Enable', 'safesearch_youtube' => ['Bogus']]],
			'enable posted as a nested list'     => [['safesearch_enable' => [['Enable']], 'safesearch_youtube' => 'Strict']],
			'youtube posted as a nested list'    => [['safesearch_enable' => 'Enable', 'safesearch_youtube' => [['Strict']]]],
		];
	}

	/**
	 * Given: a stored section of 'Enable' / 'Strict'.
	 * When:  the page saves a POST with a select posted as a list or a nested list.
	 * Then:  one input error, write_config() does not run and the section is unchanged.
	 *
	 * @param array<string, mixed> $post
	 */
	#[DataProvider('listProvider')]
	public function testASelectPostedAsAListIsAnInputErrorAndWritesNothing(array $post): void
	{
		$this->assertSame(
			['Enable', 'Strict', ['Invalid value submitted; settings were not saved.']],
			$this->save($post)
		);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'write_config() must not run');
	}
}
