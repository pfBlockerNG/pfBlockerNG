<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issues #5692, #5717 -- where pfSense's pages get the feeds catalog: from Core, in the language of the interface, or from the
 * bundle the package ships while Core does not answer; its texts are then plain text, as the pages show them.
 */
#[CoversFunction('pfb_feeds_catalog')]
#[CoversFunction('pfb_feeds_catalog_texts')]
#[CoversFunction('pfb_core_credentials_settings')]
#[CoversFunction('convert_feeds_json')]
final class FeedsCatalogTest extends TestCase
{
	private const CATALOG = ['credentials' => ['paid' => ['label' => ['i18n' => 'paid'], 'fields' => ['token' => ['label' => ['i18n' => 'token'], 'was' => ['key']]]]],
		'ipv4' => ['PRI1' => ['description' => ['i18n' => 'pri1'], 'action' => 'block', 'cron' => 'EveryDay',
			'info' => [['i18n' => 'pri1'], ['i18n' => 'many', 'warning' => TRUE]],
			'feeds' => [['feed' => 'A', 'header' => 'A', 'url' => 'https://a.example/', 'info' => [['i18n' => 'many', 'warning' => TRUE]]],
				['feed' => 'B', 'header' => 'B', 'url' => 'https://b.example/'],
				['feed' => 'C', 'header' => 'C', 'url' => 'https://c.example/', 'info' => []]]]]];
	private const TEXTS = ['en' => ['paid' => 'Paid', 'token' => 'Token', 'pri1' => 'PRI1 lists', 'many' => 'Many entries'],
		'pt' => ['many' => 'Muitas entradas', 'token' => 'Chave'], 'pt_BR' => ['token' => 'Senha'], 'zh_Hans' => ['token' => 'Token (Hans)']];

	private array $prior;
	private string $bundle;
	/** @var list<array{0: string, 1: array<string, mixed>}> */
	private array $calls = [];

	protected function setUp(): void
	{
		$this->prior = [$GLOBALS['config'] ?? [], $GLOBALS['pfb']];
		$this->bundle = (string) tempnam(sys_get_temp_dir(), 'pfb_bundle');
		file_put_contents($this->bundle, pfb_test_feeds_bundle(self::CATALOG, self::TEXTS));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb'] = ['feeds' => $this->bundle] + $this->prior[1];
		$this->core(['status' => 0, 'body' => NULL, 'error' => 'no service']);
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb']] = $this->prior;
		unset($GLOBALS['pfb_test_core_call']);
		unlink($this->bundle);
	}

	private function core(array $answer): void
	{
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params, int $timeout) use ($answer): array {
			$this->assertSame(PFB_CORE_PAGE_TIMEOUT, $timeout, 'a Core that hangs holds a page no longer than any other call');
			$this->calls[] = [$method, $params];
			return $answer;
		};
	}

	public function testThePagesShowTheCatalogThatCoreServesAndAskForItOnce(): void
	{
		config_set_path('system/language', 'pt_BR');
		$this->core(['status' => 200, 'error' => NULL, 'body' => ['version' => 'v2026-12-24.1.aaaaaaa',
			'catalog' => ['ipv4' => ['New' => ['description' => ['i18n' => 'new'], 'feeds' => []]]], 'texts' => ['new' => 'Novo']]]);
		$this->assertSame(['ipv4' => ['New' => ['description' => 'Novo', 'feeds' => []]]], pfb_feeds_catalog());
		$this->assertSame('Novo', convert_feeds_json()['ipv4']['New']['description']);
		$this->assertSame([['GetFeedCatalog', ['locale' => 'pt_BR']]], $this->calls);
	}

	/** During an upgrade the Core that runs may still be the former one, with the former catalog: the upgrade steps need the new package's. */
	public function testAnInstallationReadsTheCatalogOfItsPackageAndNotOfARunningCore(): void
	{
		$this->core(['status' => 200, 'error' => NULL, 'body' => ['catalog' => ['ipv4' => []], 'texts' => []]]);
		$prior = $GLOBALS['g'] ?? NULL;
		$GLOBALS['g']['pfblockerng_install'] = TRUE;
		try {
			$this->assertArrayHasKey('PRI1', pfb_feeds_catalog()['ipv4']);
			$this->assertSame([], $this->calls);
		} finally {
			$GLOBALS['g'] = $prior;
		}
		$this->assertSame(['ipv4' => []], pfb_feeds_catalog(), 'the pages ask Core again');
	}

	/** @return array<string, array{0: array<string, mixed>}> */
	public static function noCatalog(): array
	{
		return [
			'no service' => [['status' => 0, 'body' => NULL, 'error' => 'no service']],
			'a Core without the method' => [['status' => 404, 'error' => NULL, 'body' => ['error' => ['code' => 'not_found', 'message' => 'x']]]],
			'a Core without a valid bundle' => [['status' => 503, 'error' => NULL, 'body' => ['error' => ['code' => 'unavailable', 'message' => 'x']]]],
		];
	}

	#[DataProvider('noCatalog')]
	public function testWithoutAnAnswerOfCoreThePagesShowTheCatalogOfThePackage(array $answer): void
	{
		$this->core($answer);
		$group = pfb_feeds_catalog()['ipv4']['PRI1'];
		$this->assertSame('PRI1 lists', $group['description']);
		$this->assertSame("PRI1 lists\n\u{2003}\u{25CF}\u{2003}Many entries", $group['info']);
		$this->assertSame('Many entries', $group['feeds'][0]['info']);
		$this->assertArrayNotHasKey('info', $group['feeds'][1]);
		$this->assertSame('', $group['feeds'][2]['info'], 'no note is an empty text, which the page prints');
		$this->assertSame('EveryDay', $group['cron']);
		pfb_feeds_catalog();
		$this->assertCount(1, $this->calls, 'a Core that does not answer is asked once too');
	}

	/** @return array<string, array{0: string, 1: array{0: string, 1: string, 2: string}}> the interface's language, a text of each locale */
	public static function languages(): array
	{
		return [
			'none set'             => ['', ['Token', 'Many entries', 'Paid']],
			'a region'             => ['pt_BR', ['Senha', 'Muitas entradas', 'Paid']],
			'a script and a region' => ['zh_Hans_CN', ['Token (Hans)', 'Many entries', 'Paid']],
			'a region after a hyphen' => ['pt-BR', ['Senha', 'Muitas entradas', 'Paid']],
			'a language'           => ['pt', ['Chave', 'Muitas entradas', 'Paid']],
			'one without a text'   => ['de_DE', ['Token', 'Many entries', 'Paid']],
			'no language at all'   => ['../en', ['Token', 'Many entries', 'Paid']],
		];
	}

	#[DataProvider('languages')]
	public function testATextOfThePackagesCatalogIsInTheLanguageOfTheInterface(string $language, array $want): void
	{
		config_set_path('system/language', $language);
		$catalog = pfb_feeds_catalog();
		$paid = $catalog['credentials']['paid'];
		$this->assertSame($want, [$paid['fields']['token']['label'], $catalog['ipv4']['PRI1']['feeds'][0]['info'], $paid['label']]);
	}

	/** An alias name of the user's own takes the place of the catalog's in the group's texts, as before the texts had keys. */
	public function testARenamedGroupIsNamedSoInItsTexts(): void
	{
		config_set_path('installedpackages/pfblockerngglobal/feed_pri1', 'Mine');
		$group = convert_feeds_json()['ipv4']['Mine'];
		$this->assertSame(['Mine lists', "Mine lists\n\u{2003}\u{25CF}\u{2003}Many entries"], [$group['description'], $group['info']]);
	}

	/** Core runs the settings program and waits for it, so that program never asks Core. */
	public function testTheSettingsThatCoreReadsNeverAskCore(): void
	{
		config_set_path('installedpackages/pfblockerngcredentials/config', [['id' => 'paid', 'item' => [['name' => 'key', 'value' => 'k']]]]);
		$this->assertSame(['key' => 'k'], array_column(pfb_core_credentials_settings()['sets'][0]['values'], 'value', 'name'),
			'as stored: Core applies a renamed field itself, from the catalog it uses');
		$this->assertSame([], $this->calls);
	}

	/** The upgrade of the former EasyList page takes the sources of its enabled lists from the catalog (it once met only plain texts there). */
	public function testTheEasyListUpgradeTakesTheSourcesFromTheCatalog(): void
	{
		file_put_contents($this->bundle, pfb_test_feeds_bundle(['dnsbl' => ['EasyList' => ['description' => ['i18n' => 'e'], 'info' => [['i18n' => 'e']], 'action' => 'unbound',
			'feeds' => [['header' => 'On', 'url' => 'https://on.example/'], ['header' => 'Off', 'url' => 'https://off.example/']]]]], ['en' => ['e' => 'E']]));
		$scope = pfb_test_page_eval(pfb_test_page_region('src/usr/local/pkg/pfblockerng/pfblockerng_install.inc', "	// Load all pfBlockerNG Feeds\n", "	if (\$ufound) {"),
			['enabled' => ['On' => ''], 'ex_easylists' => ['aliasname' => 'EasyList', 'description' => 'E'], 'ufound' => FALSE]);
		$this->assertTrue($scope['ufound']);
		$this->assertSame([['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://on.example/', 'header' => 'On']], $scope['add']['row']);
	}

	public function testWithoutAnyCatalogThereIsNone(): void
	{
		file_put_contents($this->bundle, "broken\nbroken");
		$this->assertSame([], pfb_feeds_catalog());
		$GLOBALS['pfb']['feeds'] = '/nonexistent/feeds.bundle';
		$this->assertSame([], pfb_feeds_catalog());
	}

	/** Every text of the catalog the package ships is there in plain text: none is left as a key. */
	public function testTheShippedCatalogHasAllItsTexts(): void
	{
		$GLOBALS['pfb']['feeds'] = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/core/share/feeds.bundle';
		$catalog = pfb_feeds_catalog();
		$this->assertStringNotContainsString('"i18n"', (string) json_encode($catalog));
		$this->assertSame('Q-Feeds', $catalog['credentials']['qfeeds']['label']);
		foreach (['ipv4', 'ipv6', 'dnsbl'] as $type) {
			foreach ($catalog[$type] as $name => $group) {
				$this->assertNotSame('', $group['description'], $name);
				$this->assertNotSame('', $group['info'], $name);
			}
		}
	}
}
