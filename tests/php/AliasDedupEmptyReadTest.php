<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * With De-Duplication on, an empty or missing read of a pf table must not replace the last alias file of a family table.
 *
 * Real passes on a temp tree (UpdatePassTrait). Deny groups of one family, FeedA before FeedB. pf is a double that
 * counts every table's entries against one limit and refuses a load past it, as pf's table-entries limit does. A missing
 * table reads as no table; a flushed table reads as zero entries. The De-Duplication step is a double that writes the
 * member file each Update gives FeedB.
 *
 * Scenario A (a refused keeper, then its table removed): FeedA is refused and keeps its old host. FeedB's own reload is
 * refused by a tighter limit, so its apply entry stays open with the moved address in its table and its alias file.
 * FeedB's table is then removed. The limit is raised so FeedB's next load fits. That Update must still block the address.
 *
 * Scenario B (a flushed keeper whose reload is refused): FeedB's table is flushed, with no apply entry, so the pass
 * records the last alias file. The same pass refuses FeedB's reload. The moved address must stay in the alias file.
 *
 * The other way: an address removed from FeedB since that file, and a table whose file holds only the placeholder, must
 * not gain an address a short table is not missing.
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_ip_dedup_family_walk')]
final class AliasDedupEmptyReadTest extends TestCase
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
	}

	private const PLACEHOLDER = '127.1.7.7';

	/** @var array<string, string> */
	private array $lastRows = [];

	/** @var list<string> */
	private array $aliasNames = [];

	protected function setUp(): void
	{
		$this->updatePassSetUp();
		mkdir("{$this->dir}/kernel");
		$d = escapeshellarg($this->dir);
		// pf: one file per table; a load that would take every table's entries together past the limit is refused whole.
		file_put_contents("{$this->dir}/bin/pfctl.sh", <<<SH
			#!/bin/sh
			T={$d}/kernel
			echo "\$*" >> {$d}/pfctl.log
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
			    show) [ -f "\$T/\$table" ] || { echo 'pfctl: Table does not exist.' >&2; exit 1; }; sed 's/^/   /' "\$T/\$table"; exit 0 ;;
			    kill) rm -f "\$T/\$table"; exit 0 ;;
			    add|delete|replace) ;;
			    *) exit 0 ;;
			esac
			touch "\$T/\$table"
			case "\$op" in
			    add)     sort -u "\$T/\$table" "\$file" > "\$T/.new" ;;
			    delete)  grep -vxF -f "\$file" "\$T/\$table" > "\$T/.new" ;;
			    replace) grep -v '^\$' "\$file" | sort -u > "\$T/.new" ;;
			esac
			if [ "\$op" != delete ]; then
			    others=0
			    for f in "\$T"/*; do
			        [ "\$f" = "\$T/\$table" ] || others=\$((others + \$(wc -l < "\$f")))
			    done
			    peak=\$(sort -u "\$T/\$table" "\$T/.new" | wc -l)
			    if [ \$((others + peak)) -gt \$(cat {$d}/limit 2>/dev/null || echo 1000) ]; then
			        rm -f "\$T/.new"; echo 'pfctl: Cannot allocate memory.' >&2; exit 1
			    fi
			fi
			mv "\$T/.new" "\$T/\$table"
			exit 0
			SH);
		// The filter reload loads every alias file into its table.
		file_put_contents("{$this->dir}/bin/reload.sh", "#!/bin/sh\nd={$d}\nfor f in \"\$d\"/aliastables/*.txt; do grep -v '^\$' \"\$f\" | sort -u > "
			. "\"\$d/kernel/\$(basename \"\$f\" .txt)\"; done\necho launched >> \"\$d/reload.log\"\n");
		// De-Duplication: FeedB's member file becomes what {dir}/dedup.FeedB holds, when the test names the file.
		file_put_contents("{$this->dir}/bin/pfblockerng.sh", <<<SH
			#!/bin/sh
			[ "\$1" = recompute ] || exit 0
			[ -f {$d}/dedup.FeedB ] || exit 0
			dest=\$(cat {$d}/dedup.dest 2>/dev/null) || exit 0
			[ -n "\$dest" ] && cp {$d}/dedup.FeedB "\$dest"
			exit 0
			SH);
		chmod("{$this->dir}/bin/pfblockerng.sh", 0755);
		$GLOBALS['pfb']['script'] = "{$this->dir}/bin/pfblockerng.sh";
		$GLOBALS['pfb']['snapdir'] = "{$this->dir}/snap";
		mkdir($GLOBALS['pfb']['snapdir']);
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_dup', 'on');
	}

	/**
	 * @return array{section: string, suffix: string, old: string, own: string, moved: string, grown: list<string>}
	 */
	private static function familyV4(): array
	{
		return [
			'section' => 'pfblockernglistsv4',
			'suffix'  => '_v4',
			'old'     => '203.0.113.94',
			'own'     => '10.9.9.1',
			'moved'   => '198.51.100.9',
			'grown'   => ['198.51.100.0/24', '203.0.113.0', '203.0.113.10', '203.0.113.2', '203.0.113.4', '203.0.113.6', '203.0.113.8'],
		];
	}

	/**
	 * @return array{section: string, suffix: string, old: string, own: string, moved: string, grown: list<string>}
	 */
	private static function familyV6(): array
	{
		return [
			'section' => 'pfblockernglistsv6',
			'suffix'  => '_v6',
			'old'     => '2001:db8:94::1',
			'own'     => '2001:db8:9::1',
			'moved'   => '2001:db8:100::9',
			'grown'   => ['2001:db8:100::/64', '2001:db8:94::', '2001:db8:94::2', '2001:db8:94::4', '2001:db8:94::6', '2001:db8:94::8', '2001:db8:94::a'],
		];
	}

	/** @return array<string, array{array{section: string, suffix: string, old: string, own: string, moved: string, grown: list<string>}}> */
	public static function familyProvider(): array
	{
		return [
			'IPv4' => [self::familyV4()],
			'IPv6' => [self::familyV6()],
		];
	}

	/** @param array<string, string> $rows name => custom-list body */
	private function feedGroups(array $rows): array
	{
		$groups = [];
		foreach ($rows as $name => $body) {
			$group = self::group($name, 'Deny_Inbound');
			$group['custom'] = base64_encode($body);
			$groups[] = $group;
		}
		return $groups;
	}

	/**
	 * One Update. $rows whose text changed are due, as the group page marks them. $dedupFeedB replaces FeedB's member file.
	 *
	 * @param array{section: string, suffix: string, old: string, own: string, moved: string, grown: list<string>} $family
	 * @param array<string, string> $rows
	 */
	private function update(array $family, array $rows, ?string $dedupFeedB = NULL): void
	{
		$suffix = $family['suffix'];
		foreach ($rows as $name => $body) {
			if ($body !== ($this->lastRows[$name] ?? NULL)) {
				touch("{$GLOBALS['pfb']['denydir']}/{$name}_custom{$suffix}.update");
			}
			$this->lastRows[$name] = $body;
		}
		$dest = "{$GLOBALS['pfb']['denydir']}/FeedB_custom{$suffix}.txt";
		if ($dedupFeedB === NULL) {
			@unlink("{$this->dir}/dedup.FeedB");
			@unlink("{$this->dir}/dedup.dest");
		} else {
			file_put_contents("{$this->dir}/dedup.FeedB", $dedupFeedB);
			file_put_contents("{$this->dir}/dedup.dest", $dest);
		}
		$GLOBALS['pfb']['save'] = FALSE;
		config_set_path('installedpackages/pfblockernglistsv4/config', []);
		config_set_path('installedpackages/pfblockernglistsv6/config', []);
		config_set_path('installedpackages/' . $family['section'] . '/config', $this->feedGroups($rows));
		$GLOBALS['pfb']['filter_configure_sync'] = "{$this->dir}/bin/reload.sh";
		@unlink("{$this->dir}/reload.log");
		@unlink("{$this->dir}/pfctl.log");
		@unlink($GLOBALS['pfb']['log']);
		pfb_mark_pending_changes();
		sync_package_pfblockerng();
		$log = "{$this->dir}/reload.log";
		if (str_contains((string) @file_get_contents($GLOBALS['pfb']['log']), 'applying Filter Reload')) {
			for ($i = 0; $i < 300 && !is_file($log); $i++) {
				usleep(100000);
			}
		}
		$this->aliasNames = [];
		foreach (array_keys($rows) as $name) {
			$this->aliasNames[] = "pfB_{$name}{$suffix}";
		}
		$this->assertStringContainsString('UPDATE PROCESS ENDED', $this->log(), 'given: the Update ran to its end');
	}

	private function log(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	/** @return list<string> */
	private function table(string $alias): array
	{
		$rows = @file("{$this->dir}/kernel/{$alias}", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
		sort($rows);
		return $rows;
	}

	/** @return list<string> */
	private function aliasFile(string $alias): array
	{
		return pfb_canonical_alias_set((string) @file_get_contents("{$this->dir}/aliastables/{$alias}.txt"));
	}

	private function blockedBy(string $address): string
	{
		foreach ($this->aliasNames as $alias) {
			foreach ($this->table($alias) as $entry) {
				if ($entry === $address || pfb_ip_in_cidr($address, $entry)) {
					return $alias;
				}
			}
		}
		return 'NO TABLE';
	}

	/** @return list<string> */
	private function openApply(): array
	{
		$open = [];
		foreach (pfb_sync_status_list_open($this->dir, 'ip') as $entry) {
			if ($entry['stage'] === 'apply') {
				$open[] = $entry['item'];
			}
		}
		sort($open);
		return $open;
	}

	private function setLimit(int $limit): void
	{
		file_put_contents("{$this->dir}/limit", "{$limit}\n");
	}

	/** FeedA is refused and FeedB's reload is refused too, so FeedB's apply entry stays open with the moved address. */
	private function refuseBoth(array $family): void
	{
		$own = $family['own'] . "\n";
		$both = $own . $family['moved'] . "\n";
		$rows = ['FeedA' => $family['old'] . "\n", 'FeedB' => $both];
		$this->update($family, $rows);
		$this->update($family, $rows);
		$feedB = 'pfB_FeedB' . $family['suffix'];
		$loaded = [$family['own'], $family['moved']];
		sort($loaded);
		$this->assertSame($loaded, $this->table($feedB), 'given: FeedB is loaded; log: ' . $this->log());

		// FeedA's grown set does not fit, and FeedB's replace still counts the entries its table holds, so both are refused.
		$this->setLimit(2);
		$this->update($family, ['FeedA' => implode("\n", $family['grown']) . "\n", 'FeedB' => $both], $own);
		$feedA = 'pfB_FeedA' . $family['suffix'];
		$this->assertSame([$family['old']], $this->table($feedA), 'given: pf refuses the grown FeedA; log: ' . $this->log());
		$this->assertContains($feedB, $this->openApply(), 'given: FeedB\'s reload is refused, so its apply entry stays open; log: ' . $this->log());
		$this->assertSame($feedB, $this->blockedBy($family['moved']), 'given: the moved address is in FeedB\'s table; log: ' . $this->log());
		$this->assertContains($family['moved'], $this->aliasFile($feedB), 'given: and in its alias file');
	}

	#[DataProvider('familyProvider')]
	public function testARefusedKeeperWhoseTableIsKilledKeepsTheMovedAddress(array $family): void
	{
		$this->refuseBoth($family);
		$feedA = 'pfB_FeedA' . $family['suffix'];
		$feedB = 'pfB_FeedB' . $family['suffix'];
		$own = $family['own'] . "\n";
		$both = $own . $family['moved'] . "\n";
		unlink("{$this->dir}/kernel/{$feedB}");	// pfctl -T kill outside a pass

		$this->setLimit(3);	// FeedB's next load fits; FeedA's grown set still does not
		$this->update($family, ['FeedA' => implode("\n", $family['grown']) . "\n", 'FeedB' => $both], $own);

		$this->assertSame([$family['old']], $this->table($feedA), 'given: FeedA is still refused; log: ' . $this->log());
		$this->assertContains($family['own'], $this->table($feedB), 'given: FeedB\'s table is loaded again; log: ' . $this->log());
		$this->assertSame($feedB, $this->blockedBy($family['moved']), 'the address FeedB kept is in no table after its table was removed; log: ' . $this->log());
		$this->assertContains($family['moved'], $this->aliasFile($feedB));
	}

	public function testAFlushedKeeperWhoseReloadIsRefusedKeepsTheMovedAddress(): void
	{
		$family = self::familyV4();
		$own = $family['own'] . "\n";
		$both = $own . $family['moved'] . "\n";
		$rows = ['FeedA' => $family['old'] . "\n", 'FeedB' => $both];
		$this->update($family, $rows);
		$this->update($family, $rows);
		$feedB = 'pfB_FeedB_v4';
		$this->setLimit(8);
		$this->update($family, ['FeedA' => implode("\n", $family['grown']) . "\n", 'FeedB' => $both], $own);
		$this->assertSame(['203.0.113.94'], $this->table('pfB_FeedA_v4'), 'given: pf refuses the grown FeedA; log: ' . $this->log());
		$this->assertNotContains($feedB, $this->openApply(), 'given: FeedB\'s reload fits, so it has no apply entry; log: ' . $this->log());
		$this->assertContains($family['moved'], $this->aliasFile($feedB), 'given: FeedB\'s alias file holds the moved address');

		file_put_contents("{$this->dir}/kernel/{$feedB}", '');	// flushed: the table exists and holds nothing
		$this->setLimit(1);
		$this->update($family, ['FeedA' => implode("\n", $family['grown']) . "\n", 'FeedB' => $both], $own);

		$this->assertSame(['203.0.113.94'], $this->table('pfB_FeedA_v4'), 'given: FeedA is still refused; log: ' . $this->log());
		$this->assertContains($feedB, $this->openApply(), 'given: the flushed table\'s reload is refused; log: ' . $this->log());
		$this->assertSame([], $this->table($feedB), 'given: the refused reload leaves the flushed table empty');
		$this->assertContains($family['moved'], $this->aliasFile($feedB), 'the moved address is gone from the alias file of the flushed table; log: ' . $this->log());

		$this->setLimit(8);
		pfb_ip_apply_retry($feedB);
		$this->assertSame($feedB, $this->blockedBy($family['moved']), 'a retry of the alias file must block the moved address again');
	}

	public function testARemovedAddressDoesNotComeBackAndAnEmptyTableStaysEmpty(): void
	{
		$family = self::familyV4();
		$removed = '203.0.113.50';
		$own = $family['own'] . "\n";
		$full = $own . $family['moved'] . "\n" . $removed . "\n";
		$rows = ['FeedA' => $family['old'] . "\n", 'FeedB' => $full, 'Blank' => self::PLACEHOLDER . "\n"];
		$this->update($family, $rows);
		$this->update($family, $rows);
		$feedB = 'pfB_FeedB_v4';
		$blank = 'pfB_Blank_v4';
		$this->assertContains($removed, $this->aliasFile($feedB), 'given: the address later removed is in FeedB\'s alias file');
		$this->assertSame([self::PLACEHOLDER], $this->aliasFile($blank), 'given: Blank holds only the placeholder');

		file_put_contents("{$this->dir}/kernel/{$feedB}", '');
		file_put_contents("{$this->dir}/kernel/{$blank}", '');
		$this->setLimit(1);
		$this->update($family, [
			'FeedA' => implode("\n", $family['grown']) . "\n",
			'FeedB' => $full,
			'Blank' => self::PLACEHOLDER . "\n",
		], $own);

		$this->assertSame(['203.0.113.94'], $this->table('pfB_FeedA_v4'), 'given: pf refuses the grown FeedA; log: ' . $this->log());
		$this->assertContains($feedB, $this->openApply(), 'given: the flushed FeedB reload is refused; log: ' . $this->log());
		$this->assertNotContains($removed, $this->aliasFile($feedB), 'an address removed from the list must not come back from the last alias file');
		$this->assertNotContains($removed, $this->table($feedB));
		$this->assertSame([self::PLACEHOLDER], $this->aliasFile($blank), 'a table whose last file is only the placeholder stays empty of real addresses');
		$this->assertNotContains($family['moved'], $this->table($blank));
		$this->assertContains($family['moved'], $this->aliasFile($feedB), 'the moved address, which the refused FeedA does not hold, must stay; log: ' . $this->log());
	}
}
