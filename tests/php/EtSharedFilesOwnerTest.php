<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5403 -- the ET IQRisk category files and the generated Match list exist once. The feed named in the
 * Reputation page's Header/Label Name owns them; without such a feed every iprepdata.txt feed writes them, and
 * the log says so when there is more than one.
 */
#[CoversFunction('pfb_et_scope')]
final class EtSharedFilesOwnerTest extends TestCase
{
	private const ET = 'https://rules.example.com/reputation/iprepdata.txt.gz';

	private string $log;
	private array $savedPfb = [];
	private mixed $savedConfig;

	protected function setUp(): void
	{
		$this->log = tempnam(sys_get_temp_dir(), 'pfbet');
		foreach (['log', 'errlog', 'pnow', 'et_scope_logged'] as $key) {
			$this->savedPfb[$key] = $GLOBALS['pfb'][$key] ?? NULL;
		}
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['pfb']['log'] = $GLOBALS['pfb']['errlog'] = $this->log;
		$GLOBALS['pfb']['pnow'] = 'now';
		unset($GLOBALS['pfb']['et_scope_logged']);
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		foreach ($this->savedPfb as $key => $value) {
			$GLOBALS['pfb'][$key] = $value;
		}
		$GLOBALS['config'] = $this->savedConfig;
		unlink($this->log);
	}

	private static function row(string $header, string $url = self::ET, string $state = 'Enabled'): array
	{
		return ['format' => 'auto', 'state' => $state, 'url' => $url, 'header' => $header];
	}

	/** @param array<string, list<array>> $groups action => rows */
	private function configure(string $owner, array $groups, array $v6 = []): void
	{
		config_set_path('installedpackages/pfblockerngreputation/config/0/et_header', $owner);
		foreach (['v4' => $groups, 'v6' => $v6] as $family => $lists) {
			$config = [];
			foreach ($lists as $action => $rows) {
				$config[] = ['aliasname' => "Alias{$action}{$family}", 'action' => $action, 'row' => $rows];
			}
			config_set_path("installedpackages/pfblockernglists{$family}/config", $config);
		}
	}

	private function logged(): string
	{
		return (string) file_get_contents($this->log);
	}

	public function testOnlyTheNamedFeedWritesTheSharedFiles(): void
	{
		$this->configure('ET', ['Deny_Both' => [self::row('ET'), self::row('Partner')]], ['Deny_Both' => [self::row('ET')]]);

		$this->assertSame('shared', pfb_et_scope('ET_v4'));
		$this->assertSame('feed', pfb_et_scope('Partner_v4'));
		$this->assertSame('feed', pfb_et_scope('ET_v6'), 'the setting names the IPv4 feed');
		$this->assertSame('feed', pfb_et_scope('ET'), 'a DNSBL feed of the same name');
		$this->assertSame('', $this->logged(), 'nothing to say when the owner is known');
	}

	/** @return array<string, array{string, array<string, list<array>>}> */
	public static function noOwner(): array
	{
		$two = [self::row('One'), self::row('Two')];
		return [
			'no name set' => ['', ['Deny_Both' => $two]],
			'a name no feed has' => ['Gone', ['Deny_Both' => $two]],
			'part of a name' => ['On', ['Deny_Both' => $two]],
			'a disabled feed' => ['ET', ['Deny_Both' => [...$two, self::row('ET', self::ET, 'Disabled')]]],
			'a feed of a disabled group' => ['ET', ['Deny_Both' => $two, 'Disabled' => [self::row('ET')]]],
			'no name set, and a feed without one' => ['', ['Deny_Both' => [...$two, self::row('')]]],
			'a feed of a group the update skips' => ['ET', ['Deny_Both' => $two, 'Deny_Inbound' => [self::row('None', '', 'Disabled'), self::row('ET')]]],
			'a feed that is no ET list' => ['ET', ['Deny_Both' => [...$two, self::row('ET', 'https://example.com/list.txt')]]],
		];
	}

	#[DataProvider('noOwner')]
	public function testWithoutAnOwnerEveryFeedWritesThemAndTheLogNamesTheFeedsOnce(string $owner, array $groups): void
	{
		$this->configure($owner, $groups);

		$this->assertSame('shared', pfb_et_scope('One_v4'));
		$this->assertSame('shared', pfb_et_scope('Two_v4'));

		$this->assertSame(1, substr_count($this->logged(), 'One_v4, Two_v4'), 'one line that names both: ' . $this->logged());
		$this->assertStringNotContainsString('ET_v4', $this->logged());
	}

	public function testTheLogNamesFeedsOfBothFamiliesAndTheNameThatFitsNone(): void
	{
		$this->configure('ET_v4', ['Deny_Both' => [self::row('ET')]], ['Deny_Both' => [self::row('ET')]]);

		$this->assertSame('shared', pfb_et_scope('ET_v4'));
		$this->assertSame('shared', pfb_et_scope('ET_v6'));
		$this->assertStringContainsString('[ ET_v4, ET_v6 ]', $this->logged());
		$this->assertStringContainsString('No enabled IPv4 ET feed is named [ ET_v4 ]', $this->logged());
	}

	#[TestWith(['Flex'])]
	#[TestWith(['Hold'])]
	public function testAnOwnerIsAnyFeedThatIsNotDisabled(string $state): void
	{
		$this->configure('ET', ['Deny_Both' => [self::row('ET', self::ET, $state), self::row('Partner')]]);

		$this->assertSame('feed', pfb_et_scope('Partner_v4'));
	}

	public function testOneFeedWithoutAnOwnerIsNotWorthALine(): void
	{
		$this->configure('', ['Deny_Both' => [self::row('One'), self::row('Other', 'https://example.com/list.txt')]]);

		$this->assertSame('shared', pfb_et_scope('One_v4'));
		$this->assertSame('', $this->logged());
	}

	public function testTheReputationPageSaysThatTheNamedFeedOwnsTheFiles(): void
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_geoip.inc');
		$this->assertMatchesRegularExpression("/'et_header',.*?setHelp\\('[^']*category files and the Match list/s", $source);
	}
}
