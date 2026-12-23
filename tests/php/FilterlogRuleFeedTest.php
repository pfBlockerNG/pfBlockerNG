<?php

declare(strict_types=1);

require_once __DIR__ . '/FilterlogDaemonTrait.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** A logged packet names a feed of the group whose rule matched, and that feed's entry. */
final class FilterlogRuleFeedTest extends TestCase
{
	use FilterlogDaemonTrait;

	/**
	 * @return array<string, array{0: array<string, mixed>}>
	 */
	public static function overlappingFeeds(): array
	{
		$both = "198.51.100.10\n";
		$cases = [
			'a Threats rule names Abuse_v4 when Trackers sorts after it' => self::spec(
				'an address in both groups names Abuse_v4, the Threats feed',
				[self::rule('5417001', 'block', 'pfB_Threats_v4')],
				[
					'pfB_Threats_v4' => ['Abuse_v4', 'Threats_custom_v4'],
					'pfB_Ads_v4' => ['Trackers_v4'],
				],
				[
					'deny/Abuse_v4.txt' => $both,
					'deny/Threats_custom_v4.txt' => "192.0.2.10\n",
					'deny/Trackers_v4.txt' => $both,
				],
				[self::packet('5417001', '198.51.100.10', '80')],
				'block',
				[self::hit('pfB_Threats_v4', 'Abuse_v4', '198.51.100.10')]
			),
			'a Ads rule names Trackers_v4 when its file sorts last' => self::spec(
				'an address in both groups names Trackers_v4, the Ads feed',
				[self::rule('5417002', 'block', 'pfB_Ads_v4')],
				[
					'pfB_Threats_v4' => ['Abuse_v4', 'Threats_custom_v4'],
					'pfB_Ads_v4' => ['Trackers_v4'],
				],
				[
					'deny/Abuse_v4.txt' => $both,
					'deny/Threats_custom_v4.txt' => "192.0.2.10\n",
					'deny/Trackers_v4.txt' => $both,
				],
				[self::packet('5417002', '198.51.100.10', '80')],
				'block',
				[self::hit('pfB_Ads_v4', 'Trackers_v4', '198.51.100.10')]
			),
			'b Abuse network wins over the Tracker host inside it' => self::spec(
				'a host inside Abuse /24 that Trackers lists itself is Abuse_v4 and the /24',
				[self::rule('5417003', 'block', 'pfB_Threats_v4')],
				[
					'pfB_Threats_v4' => ['Abuse_v4', 'Threats_custom_v4'],
					'pfB_Ads_v4' => ['Trackers_v4'],
				],
				[
					'deny/Abuse_v4.txt' => "203.0.113.0/24\n",
					'deny/Threats_custom_v4.txt' => "192.0.2.10\n",
					'deny/Trackers_v4.txt' => "203.0.113.10\n",
				],
				[self::packet('5417003', '203.0.113.10', '80')],
				'block',
				[self::hit('pfB_Threats_v4', 'Abuse_v4', '203.0.113.0/24')]
			),
			'c own network wins when another group wider net sorts first' => self::spec(
				'Ads keeps Trackers /25 when Abuse /24 sorts first and also contains the host',
				[self::rule('5417004', 'block', 'pfB_Ads_v4')],
				[
					'pfB_Threats_v4' => ['Abuse_v4', 'Threats_custom_v4'],
					'pfB_Ads_v4' => ['Trackers_v4'],
				],
				[
					'deny/Abuse_v4.txt' => "192.0.2.0/24\n",
					'deny/Threats_custom_v4.txt' => "203.0.113.0/24\n",
					'deny/Trackers_v4.txt' => "192.0.2.128/25\n",
				],
				[self::packet('5417004', '192.0.2.200', '80')],
				'block',
				[self::hit('pfB_Ads_v4', 'Trackers_v4', '192.0.2.128/25')]
			),
			'd custom list names its network' => self::spec(
				'Threats_custom_v4 holds the network, so the row names that list and network',
				[self::rule('5417005', 'block', 'pfB_Threats_v4')],
				['pfB_Threats_v4' => ['Abuse_v4', 'Threats_custom_v4']],
				[
					'deny/Abuse_v4.txt' => "192.0.2.0/24\n",
					'deny/Threats_custom_v4.txt' => "203.0.113.0/24\n",
					'deny/Zebra_v4.txt' => "203.0.113.40\n",
				],
				[self::packet('5417005', '203.0.113.40', '80')],
				'block',
				[self::hit('pfB_Threats_v4', 'Threats_custom_v4', '203.0.113.0/24')]
			),
			'e IPv6 Abuse network wins over the Tracker host inside it' => self::spec(
				'an IPv6 host inside Abuse /64 that Trackers lists itself is Abuse_v6 and the /64',
				[self::rule('5417006', 'block', 'pfB_Threats_v6')],
				[
					'pfB_Threats_v6' => ['Abuse_v6', 'Threats_custom_v6'],
					'pfB_Ads_v6' => ['Trackers_v6'],
				],
				[
					'deny/Abuse_v6.txt' => "2001:db8:ab::/64\n",
					'deny/Threats_custom_v6.txt' => "2001:db8:ff::/64\n",
					'deny/Trackers_v6.txt' => "2001:db8:ab::10\n",
				],
				[self::packet('5417006', '2001:db8:ab::10', '80', '6')],
				'block',
				[self::hit('pfB_Threats_v6', 'Abuse_v6', '2001:db8:ab::/64')]
			),
			'e2 a temp file beside a list is not a feed' => self::spec(
				'a host only a leftover <member>.txt.pfbv6.<hex> file holds is not named after that file (issue #5655)',
				[self::rule('5417007', 'block', 'pfB_Threats_v6')],
				['pfB_Threats_v6' => ['Abuse_v6']],
				[
					'deny/Abuse_v6.txt' => "2001:db8:ff::/64\n",
					'deny/Abuse_v6.txt.pfbv6.0123456789abcdef' => "2001:db8:ab::10\n",
				],
				[self::packet('5417007', '2001:db8:ab::10', '80', '6')],
				'block',
				[self::hit('pfB_Threats_v6', 'Unknown', 'Unknown')]
			),
			'e3 a list wins over a temp file that sorts after it' => self::spec(
				'a host that another list and a leftover temp file of that list both hold names the list (issue #5655)',
				[self::rule('5417008', 'block', 'pfB_Threats_v6')],
				['pfB_Threats_v6' => ['Abuse_v6']],
				[
					'deny/Abuse_v6.txt' => "2001:db8:ff::/64\n",
					'deny/Other_v6.txt' => "2001:db8:ab::10\n",
					'deny/Other_v6.txt.pfbv6.0123456789abcdef' => "2001:db8:ab::10\n",
				],
				[self::packet('5417008', '2001:db8:ab::10', '80', '6')],
				'block',
				[self::hit('pfB_Threats_v6', 'Other_v6', '2001:db8:ab::10')]
			),
			'e4 a temp file in the Permit folder is not a feed' => self::spec(
				'a permitted host only a leftover temp file in the Permit folder holds names no feed (issue #5655)',
				[self::rule('5417009', 'pass', 'pfB_Allow_v6')],
				['pfB_Allow_v6' => ['Allow_v6']],
				[
					'permit/Allow_v6.txt' => "2001:db8:ff::/64\n",
					'permit/Allow_v6.txt.pfbv6.0123456789abcdef' => "2001:db8:ab::10\n",
				],
				[self::packet('5417009', '2001:db8:ab::10', '80', '6')],
				'permit',
				[self::hit('pfB_Allow_v6', 'Unknown', 'Unknown')]
			),
			'e5 a temp file in the native folder is not a feed for a Block rule' => self::spec(
				'a blocked host only a leftover temp file in the native folder holds names no feed (issue #5655)',
				[self::rule('5417010', 'block', 'pfB_Threats_v6')],
				['pfB_Threats_v6' => ['Abuse_v6']],
				[
					'deny/Abuse_v6.txt' => "2001:db8:ff::/64\n",
					'native/Native_v6.txt.pfbv6.0123456789abcdef' => "2001:db8:ab::10\n",
				],
				[self::packet('5417010', '2001:db8:ab::10', '80', '6')],
				'block',
				[self::hit('pfB_Threats_v6', 'Unknown', 'Unknown')]
			),
			'e6 a temp file in the native folder is not a feed for a Match rule' => self::spec(
				'a matched host only a leftover temp file in the native folder holds names no feed (issue #5655)',
				[self::rule('5417011', 'match', 'pfB_Watch_v6')],
				['pfB_Watch_v6' => ['Watch_v6']],
				[
					'match/Watch_v6.txt' => "2001:db8:ff::/64\n",
					'native/Native_v6.txt.pfbv6.0123456789abcdef' => "2001:db8:ab::10\n",
				],
				[self::packet('5417011', '2001:db8:ab::10', '80', '6')],
				'match',
				[self::hit('pfB_Watch_v6', 'Unknown', 'Unknown')]
			),
			'f permit rule of the group whose file sorts first' => self::spec(
				'a permit rule of Alpha names Alpha_v4 when Zulu lists the same host',
				[self::rule('5417101', 'pass', 'pfB_Alpha_v4')],
				[
					'pfB_Alpha_v4' => ['Alpha_v4'],
					'pfB_Zulu_v4' => ['Zulu_v4'],
				],
				[
					'permit/Alpha_v4.txt' => "198.51.100.30\n",
					'permit/Zulu_v4.txt' => "198.51.100.30\n",
				],
				[self::packet('5417101', '198.51.100.30', '80')],
				'permit',
				[self::hit('pfB_Alpha_v4', 'Alpha_v4', '198.51.100.30')]
			),
			'f permit rule of the group whose file sorts last' => self::spec(
				'a permit rule of Zulu names Zulu_v4 when Alpha lists the same host',
				[self::rule('5417102', 'pass', 'pfB_Zulu_v4')],
				[
					'pfB_Alpha_v4' => ['Alpha_v4'],
					'pfB_Zulu_v4' => ['Zulu_v4'],
				],
				[
					'permit/Alpha_v4.txt' => "198.51.100.30\n",
					'permit/Zulu_v4.txt' => "198.51.100.30\n",
				],
				[self::packet('5417102', '198.51.100.30', '80')],
				'permit',
				[self::hit('pfB_Zulu_v4', 'Zulu_v4', '198.51.100.30')]
			),
			'f match rule of the group whose file sorts first' => self::spec(
				'a match rule of Early names Early_v4 when Late lists the same host',
				[self::rule('5417103', 'match', 'pfB_Early_v4')],
				[
					'pfB_Early_v4' => ['Early_v4'],
					'pfB_Late_v4' => ['Late_v4'],
				],
				[
					'match/Early_v4.txt' => "198.51.100.31\n",
					'match/Late_v4.txt' => "198.51.100.31\n",
				],
				[self::packet('5417103', '198.51.100.31', '80')],
				'match',
				[self::hit('pfB_Early_v4', 'Early_v4', '198.51.100.31')]
			),
			'f match rule of the group whose file sorts last' => self::spec(
				'a match rule of Late names Late_v4 when Early lists the same host',
				[self::rule('5417104', 'match', 'pfB_Late_v4')],
				[
					'pfB_Early_v4' => ['Early_v4'],
					'pfB_Late_v4' => ['Late_v4'],
				],
				[
					'match/Early_v4.txt' => "198.51.100.31\n",
					'match/Late_v4.txt' => "198.51.100.31\n",
				],
				[self::packet('5417104', '198.51.100.31', '80')],
				'match',
				[self::hit('pfB_Late_v4', 'Late_v4', '198.51.100.31')]
			),
			'g pass rule on a deny alias names the deny feed' => self::spec(
				'an administrator pass rule on pfB_Threats_v4 names Abuse_v4 from the deny folder',
				[self::rule('5417201', 'pass', 'pfB_Threats_v4', 'USER_RULE: pfB_Threats_v4')],
				['pfB_Threats_v4' => ['Abuse_v4', 'Threats_custom_v4']],
				[
					'deny/Abuse_v4.txt' => "192.0.2.10\n",
					'deny/Threats_custom_v4.txt' => "203.0.113.0/24\n",
				],
				[self::packet('5417201', '192.0.2.10', '80')],
				'permit',
				[self::hit('pfB_Threats_v4', 'Abuse_v4', '192.0.2.10')]
			),
			'g block rule on a native alias names the native feed' => self::spec(
				'an administrator block rule on an Alias Native group names its feed, not the deny feed that lists the host',
				[self::rule('5417202', 'block', 'pfB_Own_v4', 'USER_RULE: pfB_Own_v4')],
				['pfB_Own_v4' => ['Own_v4']],
				[
					'native/Own_v4.txt' => "192.0.2.0/24\n",
					'deny/Abuse_v4.txt' => "192.0.2.10\n",
				],
				[self::packet('5417202', '192.0.2.10', '80')],
				'block',
				[self::hit('pfB_Own_v4', 'Own_v4', '192.0.2.0/24')]
			),
			'h Europe alias names the country network' => self::spec(
				'pfB_Europe_v4 names the country list and its network, not the deny feed that lists the host',
				[self::rule('5417301', 'block', 'pfB_Europe_v4')],
				[],
				[
					'deny/Listed_v4.txt' => "203.0.113.50\n",
					'cc/Germany.txt' => "203.0.113.0/24\n",
				],
				[self::packet('5417301', '203.0.113.50', '80')],
				'block',
				[self::hit('pfB_Europe_v4', 'Germany', '203.0.113.0/24')]
			),
			'i Proxy and Satellite names its own network' => self::spec(
				'pfB_PS_v4 names its own network when another deny feed lists the host and no member record exists',
				[self::rule('5417401', 'block', 'pfB_PS_v4')],
				[],
				[
					'deny/pfB_PS_v4.txt' => "198.51.100.0/24\n",
					'deny/Listed_v4.txt' => "198.51.100.20\n",
				],
				[self::packet('5417401', '198.51.100.20', '80')],
				'block',
				[self::hit('pfB_PS_v4', 'pfB_PS_v4', '198.51.100.0/24')]
			),
			'k group lists miss and another deny list holds the host' => self::spec(
				'when the group lists do not hold the host, the other deny list that does is named',
				[self::rule('5417601', 'block', 'pfB_Threats_v4')],
				['pfB_Threats_v4' => ['Abuse_v4', 'Threats_custom_v4']],
				[
					'deny/Abuse_v4.txt' => "192.0.2.0/24\n",
					'deny/Threats_custom_v4.txt' => "203.0.113.0/24\n",
					'deny/Other_v4.txt' => "198.51.100.50\n",
				],
				[self::packet('5417601', '198.51.100.50', '80')],
				'block',
				[self::hit('pfB_Threats_v4', 'Other_v4', '198.51.100.50')]
			),
			'k alias with no member record uses the action search' => self::spec(
				'an alias absent from the member record names the list the action search finds',
				[self::rule('5417602', 'block', 'pfB_Norecord_v4')],
				['pfB_Threats_v4' => ['Abuse_v4']],
				[
					'deny/Abuse_v4.txt' => "203.0.113.0/24\n",
					'deny/Found_v4.txt' => "192.0.2.50\n",
				],
				[self::packet('5417602', '192.0.2.50', '80')],
				'block',
				[self::hit('pfB_Norecord_v4', 'Found_v4', '192.0.2.50')]
			),
			'k no list holds the host' => self::spec(
				'a host in no list is Unknown/Unknown',
				[self::rule('5417603', 'block', 'pfB_Threats_v4')],
				['pfB_Threats_v4' => ['Abuse_v4', 'Threats_custom_v4']],
				[
					'deny/Abuse_v4.txt' => "192.0.2.0/24\n",
					'deny/Threats_custom_v4.txt' => "198.51.100.10\n",
				],
				[self::packet('5417603', '203.0.113.60', '80')],
				'block',
				[self::hit('pfB_Threats_v4', 'Unknown', 'Unknown')]
			),
		];
		$out = [];
		foreach ($cases as $name => $spec) {
			$out[$name] = [$spec];
		}
		return $out;
	}

	/** @param array<string, mixed> $spec */
	#[DataProvider('overlappingFeeds')]
	public function testMatchedRuleNamesAFeedOfItsGroup(array $spec): void
	{
		$run = $this->drive($spec);
		$actual = $this->parseIpLog($run['logs'][$spec['log']]);
		$got = $this->projectRows($actual, ['alias', 'feed', 'entry']);
		$this->assertSame($spec['expect'], $got, $this->feedMessage($spec['intent'], $spec['expect'], $actual, $run));
	}

	/** The same host, three rules, one run: each row keeps its group, and the cache stores two rows. */
	public function testCacheKeepsOneRowPerGroupForOneHost(): void
	{
		$host = '198.51.100.10';
		$spec = self::spec(
			'Threats, then Ads, then Threats again each name their own feed, and ipcache holds two rows',
			[
				self::rule('5417501', 'block', 'pfB_Threats_v4'),
				self::rule('5417502', 'block', 'pfB_Ads_v4'),
			],
			[
				'pfB_Threats_v4' => ['Abuse_v4', 'Threats_custom_v4'],
				'pfB_Ads_v4' => ['Trackers_v4'],
			],
			[
				'deny/Abuse_v4.txt' => $host . "\n",
				'deny/Threats_custom_v4.txt' => "192.0.2.10\n",
				'deny/Trackers_v4.txt' => $host . "\n",
			],
			[
				self::packet('5417501', $host, '80'),
				self::packet('5417502', $host, '81'),
				self::packet('5417501', $host, '82'),
			],
			'block',
			[
				self::hit('pfB_Threats_v4', 'Abuse_v4', $host),
				self::hit('pfB_Ads_v4', 'Trackers_v4', $host),
				self::hit('pfB_Threats_v4', 'Abuse_v4', $host),
			]
		);
		$run = $this->drive($spec);
		$actual = $this->parseIpLog($run['logs']['block']);
		$got = $this->projectRows($actual, ['alias', 'feed', 'entry']);
		$cache = $this->ipcacheFor($run['cache'], $host);
		usort($cache, static fn (array $a, array $b): int => $a['feed'] <=> $b['feed']);
		$expectCache = [
			['host' => $host, 'feed' => 'Abuse_v4', 'entry' => $host],
			['host' => $host, 'feed' => 'Trackers_v4', 'entry' => $host],
		];
		$message = $this->feedMessage($spec['intent'], $spec['expect'], $actual, $run)
			. "\nexpected cache:\n" . $this->formatRows($expectCache)
			. "\nactual cache:\n" . $this->formatRows($cache);
		$this->assertSame(['rows' => $spec['expect'], 'cache' => $expectCache], ['rows' => $got, 'cache' => $cache], $message);
	}

	/**
	 * An ET IQRisk hit looks up its category in the ET folder's .txt lists only (issue #5655): a leftover file there
	 * that holds the host names no category, and the row keeps the ET feed and its entry.
	 */
	public function testAnEtCategoryIsNotTakenFromAFileThatIsNotAList(): void
	{
		$host = '198.51.100.20';
		$packet = self::packet('5417012', $host, '80');
		$run = $this->runFilterlogLines(
			[self::rule('5417012', 'block', 'pfB_ET_v4')],
			[$this->filterlogLine($packet, 'block')],
			[
				'deny/ET_IQRisk_v4.txt' => $host . "\n",
				'et/ET_Botnet.txt' => "192.0.2.20\n",
				'et/ET_Botnet.txt.bk' => $host . "\n",
			],
			['pfB_ET_v4' => ['ET_IQRisk_v4']],
			NULL,
			NULL,
			[],
			['installedpackages' => ['pfblockerngreputation' => ['config' => [['et_header' => 'ET_IQRisk']]]]]
		);
		$got = $this->projectRows($this->parseIpLog($run['logs']['block']), ['alias', 'feed', 'entry']);
		$this->assertSame([self::hit('pfB_ET_v4', 'ET_IQRisk_v4', $host)], $got, $run['logs']['block'] . $run['stderr']);
	}

	/** @return array<string, array{0: bool, 1: string, 2: bool}> /var on a RAM disk, the member list a pass records, whether the cache stays */
	public static function recordedMembers(): array
	{
		return [
			'a changed record, /var on disk' => [FALSE, 'Abuse_v4,Extra_v4,', FALSE],
			'a changed record, /var on a RAM disk' => [TRUE, 'Abuse_v4,Extra_v4,', FALSE],
			'the same record' => [FALSE, 'Abuse_v4,', TRUE],
		];
	}

	/** Cached answers were looked up with the earlier member record, so they go when a pass records another one. */
	#[DataProvider('recordedMembers')]
	public function testTheLookupCacheGoesWhenTheMemberRecordChanges(bool $ramDisk, string $members, bool $kept): void
	{
		$saved = array_intersect_key($GLOBALS['pfb'], array_flip(['dbdir', 'ip_cache', 'aliasarchive', 'script', 'aliasdir', 'dnsbl_file']));
		$hadConfig = array_key_exists('config', $GLOBALS);
		$savedConfig = $GLOBALS['config'] ?? NULL;
		$root = sys_get_temp_dir() . '/pfb_filterlog_' . bin2hex(random_bytes(8));
		$this->filterlogRoots[] = $root;
		$this->assertTrue(mkdir($root));
		try {
			$GLOBALS['pfb'] = ['dbdir' => $root, 'ip_cache' => "{$root}/ip_cache.sqlite", 'aliasarchive' => "{$root}/archive.tar",
				'script' => '/bin/true', 'aliasdir' => $root, 'dnsbl_file' => "{$root}/dnsbl"] + $GLOBALS['pfb'];
			$GLOBALS['config'] = $ramDisk ? ['system' => ['use_mfs_tmpvar' => '']] : [];
			$this->assertTrue(pfb_alias_members_settle(['pfB_Threats_v4' => 'Abuse_v4,'], TRUE));
			$before = (string) file_get_contents(pfb_alias_members_record_path());
			file_put_contents($GLOBALS['pfb']['ip_cache'], 'cached');

			pfb_alias_members_settle(['pfB_Threats_v4' => $members], TRUE);
			pfb_alias_members_archive_changed($before);

			$this->assertSame($kept, is_file($GLOBALS['pfb']['ip_cache']), $kept ? 'the cache must stay' : 'the cache must be deleted');
		} finally {
			$GLOBALS['pfb'] = $saved + $GLOBALS['pfb'];
			if ($hadConfig) {
				$GLOBALS['config'] = $savedConfig;
			} else {
				unset($GLOBALS['config']);
			}
		}
	}

	/**
	 * @param list<array<string, string>> $rules
	 * @param array<string, list<string>> $members
	 * @param array<string, string> $files
	 * @param list<array<string, string>> $packets
	 * @param list<array<string, string>> $expect
	 * @return array<string, mixed>
	 */
	private static function spec(string $intent, array $rules, array $members, array $files, array $packets, string $log, array $expect): array
	{
		return [
			'intent' => $intent,
			'rules' => $rules,
			'members' => $members,
			'files' => $files,
			'packets' => $packets,
			'log' => $log,
			'expect' => $expect,
		];
	}

	/** @return array<string, string> */
	private static function rule(string $tracker, string $action, string $alias, ?string $label = NULL): array
	{
		$rule = ['tracker' => $tracker, 'action' => $action, 'alias' => $alias];
		if ($label !== NULL) {
			$rule['label'] = $label;
		}
		return $rule;
	}

	/** @return array<string, string> */
	private static function packet(string $tracker, string $src, string $dport, string $ipver = '4'): array
	{
		return ['tracker' => $tracker, 'src' => $src, 'dport' => $dport, 'ipver' => $ipver, 'stamp' => 'Dec 15 12:00:00'];
	}

	/** @return array<string, string> */
	private static function hit(string $alias, string $feed, string $entry): array
	{
		return ['alias' => $alias, 'feed' => $feed, 'entry' => $entry];
	}

	/**
	 * @param array<string, mixed> $spec
	 * @return array{logs: array<string, string>, cache: string, stderr: string, root: string}
	 */
	private function drive(array $spec): array
	{
		$byTracker = [];
		foreach ($spec['rules'] as $rule) {
			$byTracker[$rule['tracker']] = $rule['action'];
		}
		$lines = [];
		foreach ($spec['packets'] as $packet) {
			$lines[] = $this->filterlogLine($packet, $byTracker[$packet['tracker']]);
		}
		return $this->runFilterlogLines($spec['rules'], $lines, $spec['files'], $spec['members']);
	}

	/**
	 * @param list<array<string, string>> $expect
	 * @param list<array<string, string>> $actual
	 * @param array{logs: array<string, string>, stderr: string} $run
	 */
	private function feedMessage(string $intent, array $expect, array $actual, array $run): string
	{
		return $intent
			. "\nexpected rows:\n" . $this->formatRows($expect)
			. "\nactual rows:\n" . $this->formatRows($actual)
			. "\nblock log:\n" . ($run['logs']['block'] === '' ? '(none)' : $run['logs']['block'])
			. "\npermit log:\n" . ($run['logs']['permit'] === '' ? '(none)' : $run['logs']['permit'])
			. "\nmatch log:\n" . ($run['logs']['match'] === '' ? '(none)' : $run['logs']['match'])
			. ($run['stderr'] !== '' ? "\nchild stderr:\n" . $run['stderr'] : '');
	}
}
