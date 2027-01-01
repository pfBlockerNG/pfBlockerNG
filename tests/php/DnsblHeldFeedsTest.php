<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #6019: when the new DNSBL lists do not fit in RAM together, only the feeds that are too large wait: the ones that
 * grew the most since their last published list, until the rest fits. A feed that waits keeps its last published list, or is
 * left out when it has none. Custom Lists, removed feeds and the other feeds go out. When the lists do not fit even so, the
 * whole publication is refused, as before.
 */
#[CoversFunction('pfb_unbound_python_sources')]
#[CoversFunction('pfb_unbound_py_feeds_to_hold')]
#[CoversFunction('pfb_dnsbl_publish_notice')]
final class DnsblHeldFeedsTest extends TestCase
{
	private const BYTES_PER_ENTRY = 320;
	private const HEADROOM = 64 * 1024 * 1024;

	private string $tmp;
	private bool $hadPfb = FALSE;
	private bool $hadConfig = FALSE;
	/** @var array<string,mixed> */
	private array $savedPfb = [];
	private mixed $savedConfig = NULL;
	private mixed $savedSysctl = NULL;

	protected function setUp(): void
	{
		$this->hadPfb = array_key_exists('pfb', $GLOBALS);
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->savedSysctl = $GLOBALS['pfb_test_sysctl'] ?? NULL;
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$this->tmp = sys_get_temp_dir() . '/pfb_held_' . getmypid() . '_' . uniqid();
		mkdir("{$this->tmp}/dnsbl", 0777, TRUE);
		mkdir("{$this->tmp}/db", 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->savedPfb, [
			'log'                => "{$this->tmp}/pfblockerng.log",
			'errlog'             => "{$this->tmp}/error.log",
			'dnsbldir'           => $this->tmp,
			'unbound_py_rawdir'  => "{$this->tmp}/pfb_py_raw",
			'dnsdir'             => "{$this->tmp}/dnsbl",
			'dbdir'              => "{$this->tmp}/db",
			'unbound_py_sources' => "{$this->tmp}/pfb_py_sources.json",
			'unbound_py_top1m'   => "{$this->tmp}/pfb_py_top1m.txt",
			'unbound_py_conf'    => "{$this->tmp}/pfb_unbound.ini",
			'unbound_py_hsts'    => "{$this->tmp}/pfb_py_hsts.txt",
			'unbound_py_psl'     => "{$this->tmp}/dnsbl_psl",
			'unbound_py_hsts_src' => "{$this->tmp}/pkg/pfb_py_hsts.txt",
			'unbound_py_psl_src' => "{$this->tmp}/pkg/dnsbl_psl",
			'dnsbl_top1m'        => PfbToggle::Off,
			'dnsbl_unlock'       => "{$this->tmp}/dnsbl_unlock",
			'dnsbl_tld_wildcard' => '',
			'dnsbl_publish_for'  => 'one configuration',
			'dnsbl_publish_retry' => FALSE,
			'dnsblconfig'        => ['tld_wildcard_blacklist' => '', 'tld_wildcard_exclusion' => '', 'whitelist' => ''],
		]);
		unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
	}

	protected function tearDown(): void
	{
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->savedPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
		if ($this->savedSysctl === NULL) {
			unset($GLOBALS['pfb_test_sysctl']);
		} else {
			$GLOBALS['pfb_test_sysctl'] = $this->savedSysctl;
		}
		unset($GLOBALS['pfb_test_file_notices']);
		rmdir_recursive($this->tmp);
	}

	private function ramFor(int $entries): void
	{
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (self::HEADROOM + $entries * self::BYTES_PER_ENTRY);
	}

	/** @return list<string> */
	private static function names(int $count, string $prefix): array
	{
		return array_map(static fn (int $i): string => "{$prefix}{$i}.example.com", $count === 0 ? [] : range(0, $count - 1));
	}

	/**
	 * Publish lists of the given sizes. A name that starts with 'custom' is a Custom List, any other one a feed.
	 *
	 * @param array<string,int|list<string>> $lists   header => how many names of its own, or its Adblock rules
	 * @param array<string,array<string,mixed>> $rows header => what its row has besides
	 */
	private function publish(array $lists, array $rows = []): array|false
	{
		$feeds = [];
		foreach ($lists as $header => $list) {
			$header = (string) $header;
			$ndjson = '';
			foreach (is_int($list) ? self::names($list, $header) : $list as $line) {
				$ndjson .= pfb_dnsbl_ndjson_emit_row(is_int($list) ? PfbDnsblRowKind::Domain : PfbDnsblRowKind::Abp, $line);
			}
			file_put_contents("{$this->tmp}/dnsbl/{$header}.txt", $ndjson);
			$feeds[] = ($rows[$header] ?? []) + ['header' => $header, 'group' => 'Group', 'log' => '1',
				'provenance' => str_starts_with($header, 'custom') ? 'user' : 'feed'];
		}
		return pfb_unbound_python_sources($feeds);
	}

	/** @return array<string,int> header => lines of its list, as the manifest on disk names them */
	private function published(): array
	{
		$manifest = json_decode((string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE, 512, JSON_THROW_ON_ERROR);
		$lines = [];
		foreach ($manifest['feeds'] as $feed) {
			$lines[$feed['feed']] = count(file("{$this->tmp}/{$feed['raw']}"));
		}
		return $lines;
	}

	/** @return list<string> the messages of the open publish entries */
	private function ledger(): array
	{
		return array_column(array_filter(pfb_sync_status_list_open($GLOBALS['pfb']['dbdir'], 'dnsbl'),
			static fn (array $e): bool => $e['stage'] === 'publish'), 'message');
	}

	/** @return list<string> */
	private function notices(): array
	{
		return array_column($GLOBALS['pfb_test_file_notices'], 'notice');
	}

	public function testAFeedThatGrewTooLargeKeepsItsLastListAndTheRestGoesOut(): void
	{
		$this->publish(['big' => 10, 'small' => 5, 'custom' => 2, 'gone' => 4]);
		$this->assertSame(['big' => 10, 'small' => 5, 'custom' => 2, 'gone' => 4], $this->published(), 'before-state');
		$this->ramFor(100);

		$this->assertIsArray($this->publish(['big' => 1000, 'small' => 6, 'custom' => 3]));

		$this->assertSame(['big' => 10, 'small' => 6, 'custom' => 3], $this->published());
		$this->assertFalse($GLOBALS['pfb']['dnsbl_publish_refused'], 'the whitelist and the module settings of this pass go out');
		$this->assertCount(1, $this->notices());
		$this->assertStringContainsString('big', $this->notices()[0]);
		$this->assertStringNotContainsString('small', $this->notices()[0]);
		$this->assertStringContainsString('last list', $this->notices()[0]);
		$this->assertSame($this->notices(), $this->ledger(), 'the open entry says the same');
		$this->assertStringContainsString('big', (string) file_get_contents($GLOBALS['pfb']['errlog']));
		$this->assertFileExists("{$this->tmp}/db/pfb_dnsbl_held");
	}

	public function testATooLargeFeedWithoutALastListIsLeftOut(): void
	{
		$this->publish(['small' => 5]);
		$this->ramFor(100);

		$this->assertIsArray($this->publish(['new' => 1000, 'small' => 6]));

		$this->assertSame(['small' => 6], $this->published());
		$this->assertSame([], glob("{$this->tmp}/pfb_py_raw*/new.raw"), 'its list takes no room there either');
		$this->assertMatchesRegularExpression('/new.*no earlier list/', $this->notices()[0]);
	}

	public function testAFeedThatDidNotChangeIsNeverHeld(): void
	{
		$this->publish(['largest' => 90, 'grown' => 5]);
		$this->ramFor(100);

		$this->assertIsArray($this->publish(['largest' => 90, 'grown' => 20]));

		$this->assertSame(['largest' => 90, 'grown' => 5], $this->published());
		$this->assertStringNotContainsString('largest', $this->notices()[0]);
	}

	public function testAFeedThatBecameSmallerIsNeverHeld(): void
	{
		$this->publish(['shrunk' => 90, 'grown' => 5]);
		$this->ramFor(90);

		$this->assertIsArray($this->publish(['shrunk' => 80, 'grown' => 20]));

		$this->assertSame(['shrunk' => 80, 'grown' => 5], $this->published());
	}

	/** Growth counts, not size, and no more feeds wait than have to. */
	public function testTheFeedsThatGrewTheMostWaitUntilTheRestFits(): void
	{
		$this->publish(['a' => 100, 'b' => 10, 'c' => 10, 'd' => 10]);
		$this->ramFor(200);

		$this->assertIsArray($this->publish(['a' => 120, 'b' => 400, 'c' => 300, 'd' => 40]));

		$this->assertSame(['a' => 120, 'b' => 10, 'c' => 10, 'd' => 40], $this->published());
	}

	/** An Adblock rule costs more than a name: fewer lines can be the larger growth. */
	public function testGrowthIsWhatTheListCosts(): void
	{
		$this->publish(['names' => 1, 'rules' => ['||r.example.com^']]);
		$this->ramFor(200);

		$this->assertIsArray($this->publish(['names' => 120, 'rules' => array_map(static fn (string $n): string => "||{$n}^", self::names(80, 'r'))]));

		$this->assertSame(['names' => 120, 'rules' => 1], $this->published());
	}

	/** The build holds an Adblock rule once for each feed that lists it: lists that fit only when counted once are held back. */
	public function testAFeedThatRepeatsTheAdblockRulesOfAnotherFeedIsHeldWhenTheCopiesDoNotFit(): void
	{
		$rules = array_map(static fn (string $n): string => "||{$n}^", self::names(100, 'r'));
		$this->publish(['a' => $rules, 'b' => [$rules[0]]]);
		// 100 rules cost as much as 259 names, and 100 further copies as much as 150 more.
		$this->ramFor(408);

		$this->assertIsArray($this->publish(['a' => $rules, 'b' => $rules]));
		$this->assertSame(['a' => 100, 'b' => 1], $this->published());

		$this->ramFor(409);

		$this->assertIsArray($this->publish(['a' => $rules, 'b' => $rules]));
		$this->assertSame(['a' => 100, 'b' => 100], $this->published());
	}

	/** An allow feed builds no Adblock rule, so those of its list are no growth. */
	public function testTheAdblockRulesOfAnAllowFeedAreNoGrowth(): void
	{
		$rules = static fn (int $n): array => array_map(static fn (string $name): string => "||{$name}^", self::names($n, 'r'));
		$permit = ['allow' => ['mode' => 'permit']];
		$this->publish(['allow' => $rules(1), 'names' => 10], $permit);
		$this->ramFor(100);

		$this->assertIsArray($this->publish(['allow' => $rules(500), 'names' => 200], $permit));

		$this->assertSame(['allow' => 500, 'names' => 10], $this->published());
	}

	public function testACustomListIsNeverHeld(): void
	{
		$this->publish(['custom' => 1, 'feed' => 10]);
		$this->ramFor(100);

		$this->assertIsArray($this->publish(['custom' => 80, 'feed' => 30]));

		$this->assertSame(['custom' => 80, 'feed' => 10], $this->published());
	}

	public function testListsThatDoNotFitWithTheLastListsAreRefusedAsBefore(): void
	{
		$this->publish(['custom' => 1, 'feed' => 10]);
		$manifest = file_get_contents($GLOBALS['pfb']['unbound_py_sources']);
		$generations = glob("{$this->tmp}/pfb_py_raw*");
		$this->ramFor(100);

		$this->assertFalse($this->publish(['custom' => 95, 'feed' => 30]));

		$this->assertTrue($GLOBALS['pfb']['dnsbl_publish_refused']);
		$this->assertSame($manifest, file_get_contents($GLOBALS['pfb']['unbound_py_sources']));
		$this->assertSame($generations, glob("{$this->tmp}/pfb_py_raw*"), 'nothing is left behind');
		$this->assertStringContainsString('do not fit in RAM even on their own', $this->notices()[0]);
	}

	/** The group, the mode and the action of a held feed are settings: those of this pass go out. */
	public function testAHeldFeedHasTheSettingsOfThisPass(): void
	{
		$this->publish(['big' => 10]);
		$this->ramFor(100);

		$this->publish(['big' => 1000], ['big' => ['group' => 'Moved', 'log' => '3', 'top1m' => TRUE]]);

		$feed = json_decode((string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE)['feeds'][0];
		$this->assertSame(['Moved', '3', TRUE], [$feed['group'], $feed['log_flag'], $feed['top1m'] ?? FALSE]);
		$this->assertSame(['big' => 10], $this->published());
	}

	/** Every Update tries it again: the same outcome is the same publication, so the resolver has nothing to load, and is told once. */
	public function testAFeedThatStaysTooLargeChangesNothingMore(): void
	{
		$this->publish(['big' => 10, 'small' => 5]);
		$first = glob("{$this->tmp}/pfb_py_raw.*") ?: [];
		$this->ramFor(100);
		$lists = ['big' => 1000, 'small' => 6];
		$this->publish($lists);
		$manifest = file_get_contents($GLOBALS['pfb']['unbound_py_sources']);
		array_map(rmdir_recursive(...), $first);	// collected, once the resolver has loaded the new publication
		$left = scandir($this->tmp);
		$GLOBALS['pfb']['dnsbl_publish_retry'] = TRUE;

		for ($i = 0; $i < 3; $i++) {
			$this->assertIsArray($this->publish($lists));
		}

		$this->assertSame(['big' => 10, 'small' => 6], $this->published());
		$this->assertSame($manifest, file_get_contents($GLOBALS['pfb']['unbound_py_sources']));
		$this->assertSame($left, scandir($this->tmp));
		$this->assertCount(1, $this->notices());
		$this->assertCount(1, $this->ledger());
	}

	/** The same for a feed that has no list to keep: it is left out in the same way each time. */
	public function testALeftOutFeedThatStaysTooLargeChangesNothingMore(): void
	{
		$this->ramFor(100);
		$lists = ['new' => 1000, 'small' => 6];
		$this->publish($lists);
		$manifest = file_get_contents($GLOBALS['pfb']['unbound_py_sources']);
		$left = scandir($this->tmp);

		for ($i = 0; $i < 2; $i++) {
			$this->assertIsArray($this->publish($lists));
		}

		$this->assertSame($manifest, file_get_contents($GLOBALS['pfb']['unbound_py_sources']));
		$this->assertSame($left, scandir($this->tmp));
		$this->assertCount(1, $this->notices());
	}

	/** A header of digits is an integer as an array key: such an allow feed is charged as one, and such a feed can wait. */
	public function testAFeedNamedWithDigitsIsTreatedAsAnyOther(): void
	{
		$rules = array_map(static fn (string $n): string => "||{$n}^", self::names(500, 'r'));
		$this->ramFor(100);

		$this->assertIsArray($this->publish(['123' => $rules, '456' => 1000, 'small' => 5], ['123' => ['mode' => 'permit']]));

		$this->assertSame([123 => 500, 'small' => 5], $this->published());
		$this->assertStringContainsString('456', $this->notices()[0]);
	}

	/** A big list is charged from a sample: both lists of a feed use the same one, so a small change is not lost in it. */
	public function testASmallChangeOfABigListIsReadTheRightWay(): void
	{
		$names = array_map(static fn (string $n): string => "{$n}\n", self::names(60060, 'bigfeed'));
		$row = [['feed' => 'big', 'provenance' => 'feed']];
		mkdir("{$this->tmp}/last");
		mkdir("{$this->tmp}/stage");
		$last = "{$this->tmp}/last/big.raw";
		$staged = "{$this->tmp}/stage/big.raw";
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], json_encode(['feeds' => [['feed' => 'big', 'raw' => 'last/big.raw']]]));
		$hold = static fn (): ?array => pfb_unbound_py_feeds_to_hold($row, ['big' => ['bytes' => filesize($staged), 'hash' => hash_file('xxh128', $staged)]],
			dirname($staged), static fn (array $held): bool => $held !== []);

		foreach (['grown' => [60000, 60060, ['big' => $last]], 'smaller' => [60060, 60000, NULL]] as $case => [$had, $has, $want]) {
			file_put_contents($last, array_slice($names, 0, $had));
			file_put_contents($staged, array_slice($names, 0, $has));
			$this->assertGreaterThan(4 * 262144, filesize($staged), 'fixture: a sample is taken');
			clearstatcache();
			for ($i = 0; $i < 12; $i++) {
				$this->assertSame($want, $hold(), $case);
			}
		}
	}

	public function testAHeldFeedGoesOutOnceItFits(): void
	{
		$this->publish(['big' => 10]);
		$this->ramFor(100);
		$this->publish(['big' => 1000]);
		$this->assertSame(['big' => 10], $this->published(), 'before-state: held');
		$this->ramFor(1000);

		$this->publish(['big' => 1000]);

		$this->assertSame(['big' => 1000], $this->published());
		$this->assertSame([], $this->ledger());
		$this->assertFileDoesNotExist("{$this->tmp}/db/pfb_dnsbl_held");
	}

	/** A last list that is gone from the disk is no last list. */
	public function testAFeedWhoseLastListIsGoneIsLeftOut(): void
	{
		$this->publish(['big' => 10, 'small' => 5]);
		array_map(unlink(...), glob("{$this->tmp}/pfb_py_raw.*/big.raw") ?: []);
		$this->ramFor(100);

		$this->assertIsArray($this->publish(['big' => 1000, 'small' => 5]));

		$this->assertSame(['small' => 5], $this->published());
	}

	/** RAM is read once per check: one check when everything fits, few when many feeds changed. */
	public function testManyChangedFeedsTakeFewChecks(): void
	{
		$GLOBALS['pfb_test_sysctl'] = new class((string) (self::HEADROOM + 330 * self::BYTES_PER_ENTRY)) implements ArrayAccess {
			public int $reads = 0;
			public function __construct(private string $ram) {}
			public function offsetExists(mixed $o): bool { return $o === 'hw.usermem'; }
			public function offsetGet(mixed $o): mixed { $this->reads++; return $this->ram; }
			public function offsetSet(mixed $o, mixed $v): void {}
			public function offsetUnset(mixed $o): void {}
		};
		$this->publish(['f1' => 10]);
		$this->assertSame(1, $GLOBALS['pfb_test_sysctl']->reads);
		$lists = [];
		for ($i = 1; $i <= 32; $i++) {
			$lists["f{$i}"] = 10 + $i;
		}

		$this->publish($lists);

		$this->assertLessThanOrEqual(1 + 1 + 1 + 5, $GLOBALS['pfb_test_sysctl']->reads);
		$this->assertLessThanOrEqual(330, array_sum($this->published()));
		$this->assertGreaterThan(330 - 42, array_sum($this->published()), 'no more feeds wait than have to');
	}
}
