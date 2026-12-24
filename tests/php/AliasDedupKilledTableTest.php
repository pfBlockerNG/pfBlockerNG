<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * With De-Duplication on, a table that is removed outside a pass, while another table of its family is refused, must get
 * back the addresses it kept for the refused table when the next Update loads it again.
 *
 * Real passes on a temp tree (UpdatePassTrait). Two Deny groups of one family, FeedA before FeedB. pf is a double that
 * counts every table's entries against one limit and refuses a load past it, as pf's table-entries limit does. The
 * De-Duplication step is a double that writes the member file each Update gives FeedB.
 *
 * Scenario (limit 8):
 *   Given FeedA held 203.0.113.94 and FeedB 10.9.9.1 and 198.51.100.9,
 *   And FeedA grows to 198.51.100.0/24 plus six hosts, so De-Duplication leaves FeedB 10.9.9.1,
 *   And pf refuses FeedA, so FeedB keeps 198.51.100.9 in its table and its alias file,
 *   When FeedB's table is removed outside a pass and the next Update loads it again,
 *   Then FeedB blocks 198.51.100.9 again while FeedA is refused.
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_ip_dedup_family_walk')]
final class AliasDedupKilledTableTest extends TestCase
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
	}

	private const FEEDA = 'pfB_FeedA_v4';
	private const FEEDB = 'pfB_FeedB_v4';
	private const MOVED = '198.51.100.9';
	private const FEEDA_GROWN = ['198.51.100.0/24', '203.0.113.0', '203.0.113.10', '203.0.113.2', '203.0.113.4', '203.0.113.6', '203.0.113.8'];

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
		// De-Duplication: FeedB's member file becomes what {dir}/dedup.FeedB holds, when it is there.
		$member = escapeshellarg("{$this->dir}/deny/FeedB_custom_v4.txt");
		file_put_contents("{$this->dir}/bin/pfblockerng.sh", "#!/bin/sh\n[ \"\$1\" = recompute ] && [ -f {$d}/dedup.FeedB ] && cp {$d}/dedup.FeedB {$member}\nexit 0\n");
		chmod("{$this->dir}/bin/pfblockerng.sh", 0755);
		$GLOBALS['pfb']['script'] = "{$this->dir}/bin/pfblockerng.sh";
		$GLOBALS['pfb']['snapdir'] = "{$this->dir}/snap";
		mkdir($GLOBALS['pfb']['snapdir']);
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_dup', 'on');
	}

	/** @return list<array<string, mixed>> FeedA and FeedB, Deny Inbound, in that order. */
	private function feedGroups(string $feedA, string $feedB): array
	{
		$groups = [];
		foreach (['FeedA' => $feedA, 'FeedB' => $feedB] as $name => $rows) {
			$group = self::group($name, 'Deny_Inbound');
			$group['custom'] = base64_encode($rows);
			$groups[] = $group;
		}
		return $groups;
	}

	/** One Update of FeedA and FeedB; Custom Lists that differ from the last pass are due, as the group page marks them. */
	private function update(string $feedA, string $feedB, ?string $dedupFeedB = NULL): void
	{
		foreach (['FeedA' => $feedA, 'FeedB' => $feedB] as $name => $rows) {
			if ($rows !== ($this->lastRows[$name] ?? NULL)) {
				touch("{$GLOBALS['pfb']['denydir']}/{$name}_custom_v4.update");
			}
			$this->lastRows[$name] = $rows;
		}
		if ($dedupFeedB === NULL) {
			@unlink("{$this->dir}/dedup.FeedB");
		} else {
			file_put_contents("{$this->dir}/dedup.FeedB", $dedupFeedB);
		}
		$GLOBALS['pfb']['save'] = FALSE;
		$this->updatePass(TRUE, ...$this->feedGroups($feedA, $feedB));
		$this->assertStringContainsString('UPDATE PROCESS ENDED', $this->log(), 'given: the Update ran to its end');
	}

	/** @var array<string, string> */
	private array $lastRows = [];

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
		foreach ([self::FEEDA, self::FEEDB] as $alias) {
			foreach ($this->table($alias) as $entry) {
				if ($entry === $address || pfb_ip_in_cidr($address, $entry)) {
					return $alias;
				}
			}
		}
		return 'NO TABLE';
	}

	/** FeedA is refused while it holds the address De-Duplication moved to it from FeedB, which FeedB keeps for it. */
	private function refuseGrownFeedA(): void
	{
		$this->update("203.0.113.94\n", "10.9.9.1\n" . self::MOVED . "\n");
		$this->update("203.0.113.94\n", "10.9.9.1\n" . self::MOVED . "\n");
		$this->assertSame(['10.9.9.1', self::MOVED], $this->table(self::FEEDB), 'given: FeedB is loaded; log: ' . $this->log());

		file_put_contents("{$this->dir}/limit", "8\n");
		$this->update(implode("\n", self::FEEDA_GROWN) . "\n", "10.9.9.1\n" . self::MOVED . "\n", "10.9.9.1\n");
		$this->assertSame(['203.0.113.94'], $this->table(self::FEEDA), 'given: pf refuses the grown FeedA; log: ' . $this->log());
		$this->assertSame(self::FEEDB, $this->blockedBy(self::MOVED), 'given: FeedB keeps the moved address; log: ' . $this->log());
		$this->assertContains(self::MOVED, $this->aliasFile(self::FEEDB), 'given: in its alias file too');
	}

	public function testATableKilledOutsideAPassGetsBackTheAddressItKeptForARefusedTable(): void
	{
		$this->refuseGrownFeedA();
		unlink("{$this->dir}/kernel/" . self::FEEDB);	// pfctl -T kill outside a pass

		$this->update(implode("\n", self::FEEDA_GROWN) . "\n", "10.9.9.1\n" . self::MOVED . "\n", "10.9.9.1\n");

		$this->assertSame(['203.0.113.94'], $this->table(self::FEEDA), 'given: FeedA is still refused; log: ' . $this->log());
		$this->assertContains('10.9.9.1', $this->table(self::FEEDB), 'given: FeedB\'s table is loaded again; log: ' . $this->log());
		$this->assertSame(self::FEEDB, $this->blockedBy(self::MOVED), 'the address FeedB kept for the refused FeedA is in no table; log: ' . $this->log());
		$this->assertContains(self::MOVED, $this->aliasFile(self::FEEDB));
	}
}
