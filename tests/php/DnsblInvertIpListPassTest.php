<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/DnsblUpdatePassTrait.php';

/**
 * Whole Updates with DNSBL IPs = Deny Both and a feed that holds IPv4 and IPv6 addresses (issue #4091). With "Invert Source" or
 * "Invert Destination" ticked, the DNSBL IP lists are Alias Native in every step of the Update: they are in the native folder
 * only, and an Update without a change leaves them alone. Unticking the box brings the whole current list back.
 *
 * The package's own shell script runs, with its paths on the temp tree. pf is one file per table.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class DnsblInvertIpListPassTest extends TestCase
{
	use DnsblUpdatePassTrait {
		setUp as private dnsblSetUp;
	}

	private const FIRST = ['v4' => ['198.51.100.10'], 'v6' => ['2001:db8::10']];

	private const SECOND = ['v4' => ['198.51.100.10', '198.51.100.20'], 'v6' => ['2001:db8::10', '2001:db8::20']];

	protected function setUp(): void
	{
		$this->dnsblSetUp();
		$d = escapeshellarg($this->dir);
		mkdir("{$this->dir}/kernel");
		file_put_contents("{$this->dir}/bin/pfctl.sh", <<<SH
			#!/bin/sh
			T={$d}/kernel
			table=''; op=''; file=''
			while [ "\$#" -gt 0 ]; do
			    case "\$1" in
			        -t) table="\$2"; shift 2 ;;
			        -T) op="\$2"; shift 2 ;;
			        -f) file="\$2"; shift 2 ;;
			        -s) op="s\$2"; shift 2 ;;
			        *)  shift ;;
			    esac
			done
			case "\$op" in
			    sTables) ls "\$T"; exit 0 ;;
			    show) cat "\$T/\$table"; exit ;;
			    kill|add|delete|replace) echo "\$op \$table" >> {$d}/loads.log ;;
			    *) exit 0 ;;
			esac
			if [ "\$op" != kill ] && [ "\$table" = "\$(cat {$d}/refuse 2>/dev/null)" ]; then
			    echo 'pfctl: Cannot allocate memory.' >&2; exit 1
			fi
			touch "\$T/\$table"
			case "\$op" in
			    kill)    rm "\$T/\$table"; exit 0 ;;
			    add)     sort -u "\$T/\$table" "\$file" > {$d}/new ;;
			    delete)  grep -vxF -f "\$file" "\$T/\$table" > {$d}/new ;;
			    replace) grep -v '^\$' "\$file" | sort -u > {$d}/new ;;
			esac
			mv {$d}/new "\$T/\$table"
			SH);
		$script = strtr((string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.sh'), [
			'/var/db/pfblockerng/original' => "{$this->dir}/orig",
			'/var/db/pfblockerng/snapshot' => "{$this->dir}/snap",
			'/var/db/pfblockerng'          => $this->dir,
			'/var/db/aliastables'          => "{$this->dir}/aliastables",
			'/var/log/pfblockerng'         => $this->dir,
			'/usr/local/bin/grepcidr'      => "{$this->dir}/bin/grepcidr.sh",
			'/sbin/pfctl'                  => "{$this->dir}/bin/pfctl.sh",
		]);
		// grepcidr -vf <list> <file>: the lists here hold single addresses, so a whole-row match is the same.
		file_put_contents("{$this->dir}/bin/grepcidr.sh", "#!/bin/sh\nexec grep -vxFf \"\$2\" \"\$3\"\n");
		chmod("{$this->dir}/bin/grepcidr.sh", 0755);
		// The filter reload loads every alias file into its table.
		file_put_contents("{$this->dir}/bin/reload.sh", "#!/bin/sh\ncd {$d} || exit 1\nfor f in aliastables/*.txt; do grep -v '^\$' \"\$f\" | sort -u > "
			. "\"kernel/\$(basename \"\$f\" .txt)\"; done\necho launched >> reload.log\n");
		file_put_contents("{$this->dir}/bin/pfblockerng.sh", $script);
		chmod("{$this->dir}/bin/pfblockerng.sh", 0755);
		$GLOBALS['pfb']['script'] = "{$this->dir}/bin/pfblockerng.sh";
		PfbConfig::write('dnsbl/action', 'Deny_Both');
		foreach (['aliaslog' => 'enabled', 'agateway_in' => 'default', 'agateway_out' => 'default'] as $key => $value) {
			config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", $value);
		}
		foreach (['agateway_in', 'agateway_out', 'autoproto_in', 'autoproto_out', 'autoports_in', 'autoports_out', 'aliasports_in', 'aliasports_out',
			'autoaddr_in', 'autoaddr_out', 'aliasaddr_in', 'aliasaddr_out', 'autonot_in', 'autonot_out'] as $key) {
			if (config_get_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}") === NULL) {
				config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", '');
			}
		}
	}

	/** One Update, and the filter reload it started, which runs detached. @return string its log */
	private function update(): string
	{
		@unlink("{$this->dir}/reload.log");
		$log = $this->pass();
		if (str_contains($log, 'applying Filter Reload')) {
			for ($i = 0; $i < 3000 && !is_file("{$this->dir}/reload.log"); $i++) {
				usleep(10000);
			}
			$this->assertFileExists("{$this->dir}/reload.log", 'STUCK/ENVIRONMENT: the filter reload did not end in 30 s');
		}
		$this->assertStringNotContainsString('Cannot proceed', $log, 'given: the shell script has its tools');
		return $log;
	}

	/** @param array{v4: list<string>, v6: list<string>} $addresses the feed has a new version with these */
	private function feed(array $addresses): void
	{
		file_put_contents("{$this->dir}/Feed.source", implode("\n", ['old.feed.example', ...$addresses['v4'], ...$addresses['v6']]) . "\n");
		touch("{$GLOBALS['pfb']['dnsdir']}/Feed.update");
	}

	/** @param ?list<string> $boxes the ticked ones; NULL: the stored configuration does not have the two keys */
	private function tick(?array $boxes): void
	{
		foreach (['autoaddrnot_in', 'autoaddrnot_out'] as $box) {
			if ($boxes === NULL) {
				config_del_path("installedpackages/pfblockerngdnsblsettings/config/0/{$box}");
				continue;
			}
			PfbConfig::write("dnsbl/{$box}", in_array($box, $boxes, TRUE) ? 'on' : '');
		}
	}

	/** @return array{v4: list<string>, v6: list<string>} the addresses in the list files of the folder */
	private function lists(string $folder): array
	{
		return $this->rows(static fn (string $family): string => "{$GLOBALS['pfb'][$folder]}/DNSBLIP_{$family}.txt");
	}

	/** @return array{v4: list<string>, v6: list<string>} the addresses pf has */
	private function tables(): array
	{
		return $this->rows(fn (string $family): string => "{$this->dir}/kernel/pfB_DNSBLIP_{$family}");
	}

	/** @param callable(string): string $path @return array{v4: list<string>, v6: list<string>} */
	private function rows(callable $path): array
	{
		$all = [];
		foreach (['v4', 'v6'] as $family) {
			$rows = @file($path($family), FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
			sort($rows);
			$all[$family] = $rows;
		}
		return $all;
	}

	/** What an Update without a change must leave as it is. @return array<string, array{int, int}> */
	private function files(): array
	{
		clearstatcache();
		$files = [];
		foreach (['deny', 'native', 'orig', 'aliastables', 'kernel'] as $folder) {
			foreach (glob("{$this->dir}/{$folder}/*DNSBLIP*") ?: [] as $path) {
				$files["{$folder}/" . basename($path)] = [fileinode($path), filemtime($path)];
			}
		}
		return $files;
	}

	private const NONE = ['v4' => [], 'v6' => []];

	/** @return array<string, array{list<string>, string}> the ticked boxes, De-Duplication */
	public static function boxes(): array
	{
		$sets = ['Source' => ['autoaddrnot_in'], 'Destination' => ['autoaddrnot_out'], 'both' => ['autoaddrnot_in', 'autoaddrnot_out']];
		$cases = [];
		foreach ($sets as $name => $boxes) {
			$cases["Invert {$name}"] = [$boxes, ''];
			$cases["Invert {$name}, De-Duplication on"] = [$boxes, 'on'];
		}
		return $cases;
	}

	private function loadWithTheBoxesOff(string $dedup): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_dup', $dedup);
		$this->tick([]);
		$this->loadFeeds('Feed');
		$this->feed(self::FIRST);
		$log = $this->update();
		$this->assertSame([self::FIRST, self::NONE], [$this->lists('denydir'), $this->lists('nativedir')], "given: the lists are Deny lists\n{$log}");
		$this->assertSame(self::FIRST, $this->tables(), $log);
	}

	/** @param list<string> $boxes */
	#[DataProvider('boxes')]
	public function testTheListsMoveToTheNativeFolderAndBack(array $boxes, string $dedup): void
	{
		$this->loadWithTheBoxesOff($dedup);

		$this->tick($boxes);
		$this->feed(self::SECOND);
		$log = $this->update();
		$this->assertSame([self::NONE, self::SECOND], [$this->lists('denydir'), $this->lists('nativedir')], "one copy, in the native folder\n{$log}");
		$this->assertSame(self::SECOND, $this->tables(), $log);

		for ($i = 0; $i < 2; $i++) {
			$before = $this->files();
			@unlink("{$this->dir}/loads.log");
			$log = $this->update();
			$this->assertStringNotContainsString('applying Filter Reload', $log);
			$this->assertStringNotContainsString('Removing', $log);
			$this->assertMatchesRegularExpression('/\[ DNSBLIP_v4 \]\s+exists\..*\[ DNSBLIP_v6 \]\s+exists\./s', $log);
			$this->assertSame($before, $this->files(), "an Update without a change writes nothing\n{$log}");
			$this->assertFileDoesNotExist("{$this->dir}/loads.log", "and loads nothing\n{$log}");
		}

		$this->tick([]);
		$log = $this->update();
		$this->assertSame([self::SECOND, self::NONE], [$this->lists('denydir'), $this->lists('nativedir')], "the whole current list is back\n{$log}");
		$this->assertSame(self::SECOND, $this->tables(), $log);
	}

	/**
	 * Earlier versions left the old Deny copy beside the native one while a box was ticked.
	 *
	 * @param list<string> $boxes
	 */
	#[DataProvider('boxes')]
	public function testAnOldDenyCopyIsNotLoadedWhenTheBoxIsUnticked(array $boxes, string $dedup): void
	{
		$this->loadWithTheBoxesOff($dedup);
		$old = [];
		foreach (glob("{$GLOBALS['pfb']['denydir']}/DNSBLIP_*.txt") ?: [] as $path) {
			$old[$path] = (string) file_get_contents($path);
		}
		$this->tick($boxes);
		$this->feed(self::SECOND);
		$this->update();
		foreach ($old as $path => $content) {
			file_put_contents($path, $content);
		}
		$this->assertSame([self::FIRST, self::SECOND], [$this->lists('denydir'), $this->lists('nativedir')], 'given: the old copy is still there');

		$this->tick([]);
		$log = $this->update();

		$this->assertSame([self::SECOND, self::NONE], [$this->lists('denydir'), $this->lists('nativedir')], $log);
		$this->assertSame(self::SECOND, $this->tables(), $log);
		$this->assertSame([], glob("{$GLOBALS['pfb']['denydir']}/DNSBLIP_*.update") ?: [], 'nothing waits');
	}

	/** De-Duplication shares rows between Deny lists only: an inverted list is none, so its rows stay in the other list too. */
	public function testDeDuplicationLeavesAnInvertedListAndTheOtherListsAlone(): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_dup', 'on');
		$group = self::group('Other', 'Deny_Both', '198.51.100.10');
		config_set_path('installedpackages/pfblockernglistsv4/config', [$group]);
		$this->tick(['autoaddrnot_out']);
		$this->loadFeeds('Feed');
		$this->feed(self::FIRST);

		$log = $this->update();
		$this->update();

		$this->assertSame(self::FIRST, $this->tables(), $log);
		$this->assertSame("198.51.100.10\n", (string) file_get_contents("{$this->dir}/kernel/pfB_Other_v4"), $log);
	}

	/** A configuration from before the two boxes existed. */
	public function testWithoutStoredBoxesTheListsFollowTheListAction(): void
	{
		$this->loadWithTheBoxesOff('');
		$this->tick(NULL);
		$this->feed(self::SECOND);

		for ($i = 0; $i < 2; $i++) {
			$log = $this->update();
			$this->assertSame([self::SECOND, self::NONE], [$this->lists('denydir'), $this->lists('nativedir')], $log);
			$this->assertStringNotContainsString('Removing', $log);
		}
		$this->assertSame(self::SECOND, $this->tables());
		$this->assertSame($GLOBALS['pfb']['denydir'], pfb_determine_list_detail('Deny_Both', 'Any_v4')['folder'], 'also for a caller that names no settings');
	}

	/** @return array<string, array{?list<string>, list<string>}> the ticked boxes => what the DNSBL IP table holds then */
	public static function keptRows(): array
	{
		return [
			'both boxes off'     => [[], self::SECOND['v4']],
			'no stored boxes'    => [NULL, self::SECOND['v4']],
			'Invert Source'      => [['autoaddrnot_in'], self::FIRST['v4']],
			'Invert Destination' => [['autoaddrnot_out'], self::FIRST['v4']],
		];
	}

	/**
	 * An address moves from the DNSBL IPs to another Deny list whose table pf refuses to grow. With De-Duplication a Deny list
	 * keeps such an address for the other one. An inverted list must not: its rule applies to all addresses outside the list.
	 *
	 * @param ?list<string> $boxes
	 * @param list<string>  $kept
	 */
	#[DataProvider('keptRows')]
	public function testAnInvertedListKeepsNoRowForARefusedDenyList(?array $boxes, array $kept): void
	{
		config_set_path('installedpackages/pfblockernglistsv4/config', [self::group('Other', 'Deny_Both', '203.0.113.1')]);
		$this->loadWithTheBoxesOff('on');
		$this->tick($boxes);
		$this->feed(self::SECOND);
		$this->update();
		$this->update();
		$this->assertSame(self::SECOND, $this->tables(), 'given');

		config_set_path('installedpackages/pfblockernglistsv4/config', [self::group('Other', 'Deny_Both', "203.0.113.1\n198.51.100.20")]);
		touch("{$GLOBALS['pfb']['denydir']}/Other_custom_v4.update");
		$this->feed(self::FIRST);
		file_put_contents("{$this->dir}/refuse", 'pfB_Other_v4');
		$log = $this->update();

		$this->assertSame("203.0.113.1\n", (string) file_get_contents("{$this->dir}/kernel/pfB_Other_v4"), "given: pf refused the new rows\n{$log}");
		$this->assertSame($kept, $this->tables()['v4'], $log);
	}
}
