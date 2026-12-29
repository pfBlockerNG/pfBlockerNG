<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * With De-Duplication on, a new Deny list placed before an older one must leave a shared
 * address in the older list's table until pf has loaded the new list's rule (issue #6280).
 *
 * pf is a double. A refused reload fills the tables the loaded rules already use from the
 * alias files, and does not load the new rule.
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_ip_dedup_family_walk')]
final class DenyOrderTakeoverTest extends TestCase
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
		tearDown as private updatePassTearDown;
	}

	private const ADDR = '198.51.100.1';

	/** @var array<string, array<string, string>> */
	private array $lastRows = [];

	private string $logSetting = 'enabled';

	/** @var array<mixed> */
	private array $originalPost = [];

	protected function setUp(): void
	{
		$this->originalPost = $_POST;
		$this->updatePassSetUp();
		$d = $this->dir;
		mkdir("{$d}/kernel");
		file_put_contents("{$d}/bin/snap.sh", str_replace('__DIR__', $d, <<<'SH'
			#!/bin/sh
			D=__DIR__
			T=$D/kernel
			label=$1
			held=
			uncovered=
			if [ -f "$D/watch" ]; then
			    while IFS= read -r addr; do
			        [ -n "$addr" ] || continue
			        found=
			        if [ -f "$D/ruled" ]; then
			            while IFS= read -r name; do
			                [ -n "$name" ] || continue
			                if [ -f "$T/$name" ] && grep -qxF "$addr" "$T/$name"; then
			                    found=$name
			                    break
			                fi
			            done < "$D/ruled"
			        fi
			        if [ -n "$found" ]; then
			            held="$held $addr@$found"
			        else
			            uncovered="$uncovered $addr"
			        fi
			    done < "$D/watch"
			fi
			echo "STEP $label held=${held:-none} uncovered=${uncovered:-none}" >> "$D/steps"
			exit 0
			SH));
		file_put_contents("{$d}/bin/pfctl.sh", str_replace('__DIR__', $d, <<<'SH'
			#!/bin/sh
			D=__DIR__
			T=$D/kernel
			echo "$*" >> "$D/pfctl.log"
			if [ "$1" = -vvsTables ]; then
			    if [ -f "$D/pf-unreadable" ]; then exit 1; fi
			    for f in "$T"/*; do
			        [ -f "$f" ] || continue
			        name=$(basename "$f")
			        n=$(wc -l < "$f" | tr -d ' ')
			        printf -- '-pa-\t%s\n' "$name"
			        printf '\tAddresses: %s\n' "$n"
			    done
			    exit 0
			fi
			if [ "$1" = -s ] && [ "$2" = memory ]; then
			    if [ -f "$D/pf-unreadable" ]; then exit 1; fi
			    if [ -f "$D/pf-memory-blank" ]; then exit 0; fi
			    if [ -f "$D/memory-limit" ]; then limit=$(cat "$D/memory-limit"); else limit=$(cat "$D/limit" 2>/dev/null || echo 1000); fi
			    echo "table-entries hard limit ${limit}"
			    exit 0
			fi
			if [ "$1" = -sr ]; then
			    n=0
			    if [ -f "$D/ruled" ]; then
			        while IFS= read -r name; do
			            [ -n "$name" ] || continue
			            n=$((n + 1))
			            verb=block
			            if [ -f "$D/verbs" ]; then
			                while read -r vname vverb; do
			                    if [ "$vname" = "$name" ]; then verb=$vverb; break; fi
			                done < "$D/verbs"
			            fi
			            if [ "$verb" = pass ]; then
			                printf '@%s(0) pass in quick on vtnet0 inet from <%s:1> to any label "USER_RULE: %s" ridentifier %s\n' "$n" "$name" "$name" "$n"
			            elif [ "$verb" = match ]; then
			                printf '@%s(0) match in quick on vtnet0 inet from <%s:1> to any label "USER_RULE: %s" ridentifier %s\n' "$n" "$name" "$name" "$n"
			            else
			                printf '@%s(0) block drop in log quick on vtnet0 inet from <%s:1> to any label "USER_RULE: %s" ridentifier %s\n' "$n" "$name" "$name" "$n"
			            fi
			        done < "$D/ruled"
			    fi
			    exit 0
			fi
			table= op= file=
			while [ $# -gt 0 ]; do
			    case $1 in
			        -t) table=$2; shift 2 ;;
			        -T) op=$2; shift 2 ;;
			        -f) file=$2; shift 2 ;;
			        -s) op=s$2; shift 2 ;;
			        *) shift ;;
			    esac
			done
			case $op in
			    sTables) ls "$T" 2>/dev/null; exit 0 ;;
			    show)
			        if [ ! -f "$T/$table" ]; then echo 'pfctl: Table does not exist.' >&2; exit 1; fi
			        sed 's/^/   /' "$T/$table"; exit 0 ;;
			    kill) rm -f "$T/$table"; "$D/bin/snap.sh" "kill $table"; exit 0 ;;
			    add|delete|replace) ;;
			    *) exit 0 ;;
			esac
			if [ "$op" = delete ]; then
			    if [ -f "$T/$table" ]; then grep -vxF -f "$file" "$T/$table" > "$T/.new" || true; else true > "$T/.new"; fi
			else
			    if [ "$op" = add ]; then
			        if [ -f "$T/$table" ]; then sort -u "$T/$table" "$file" > "$T/.new"; else sort -u "$file" > "$T/.new"; fi
			    else
			        grep -v '^$' "$file" | sort -u > "$T/.new"
			    fi
			    others=0
			    for f in "$T"/*; do
			        [ -f "$f" ] || continue
			        [ "$f" = "$T/$table" ] && continue
			        [ "$f" = "$T/.new" ] && continue
			        others=$((others + $(wc -l < "$f")))
			    done
			    if [ -f "$T/$table" ]; then peak=$(sort -u "$T/$table" "$T/.new" | wc -l); else peak=$(wc -l < "$T/.new"); fi
			    limit=$(cat "$D/limit" 2>/dev/null || echo 1000)
			    if [ $((others + peak)) -gt "$limit" ]; then
			        rm -f "$T/.new"
			        echo 'pfctl: Cannot allocate memory.' >&2
			        "$D/bin/snap.sh" "REFUSED $op $table"
			        exit 1
			    fi
			fi
			mv "$T/.new" "$T/$table"
			"$D/bin/snap.sh" "$op $table"
			exit 0
			SH));
		file_put_contents("{$d}/bin/reload.sh", str_replace('__DIR__', $d, <<<'SH'
			#!/bin/sh
			D=__DIR__
			T=$D/kernel
			A=$D/aliastables
			"$D/bin/snap.sh" "reload-begin"
			if [ -f "$D/refuse-reload" ]; then
			    if [ -f "$D/ruled" ]; then
			        while IFS= read -r name; do
			            [ -n "$name" ] || continue
			            if [ -f "$A/$name.txt" ]; then
			                grep -v '^$' "$A/$name.txt" | sort -u > "$T/$name"
			            fi
			        done < "$D/ruled"
			    fi
			    "$D/bin/snap.sh" "reload-REFUSED"
			    echo refused >> "$D/reload.log"
			    exit 0
			fi
			rm -rf "$D/reload-new"
			mkdir -p "$D/reload-new"
			for f in "$A"/*.txt; do
			    [ -f "$f" ] || continue
			    name=$(basename "$f" .txt)
			    grep -v '^$' "$f" | sort -u > "$D/reload-new/$name"
			done
			for f in "$D/reload-new"/*; do
			    [ -f "$f" ] || continue
			    cp "$f" "$T/$(basename "$f")"
			done
			true > "$D/ruled"
			for f in "$D/reload-new"/*; do
			    [ -f "$f" ] || continue
			    basename "$f" >> "$D/ruled"
			done
			rm -rf "$D/reload-new"
			"$D/bin/snap.sh" "reload-commit"
			echo launched >> "$D/reload.log"
			exit 0
			SH));
		file_put_contents("{$d}/bin/pfblockerng.sh", str_replace('__DIR__', $d, <<<'SH'
			#!/bin/sh
			D=__DIR__
			DENY=$D/deny
			if [ "$1" = pfb_compress ]; then
			    shift
			    shift
			    mkdir -p "$D/archive"
			    : > "$D/archive.list"
			    for f in "$@"; do
			        [ -f "$f" ] || continue
			        base=$(basename "$f")
			        cp "$f" "$D/archive/$base"
			        printf '%s\n' "$base" >> "$D/archive.list"
			    done
			    exit 0
			fi
			if [ "$1" = recompute ]; then
			    list=$3
			    seen=$D/dedup.seen
			    true > "$seen"
			    while read -r path scope; do
			        [ -n "$path" ] || continue
			        base=$(basename "$path")
			        header=${base%%.*}
			        tmp=$DENY/$header.txt.new
			        true > "$tmp"
			        if [ -f "$path" ]; then
			            while IFS= read -r row; do
			                [ -n "$row" ] || continue
			                if ! grep -qxF "$row" "$seen"; then
			                    printf '%s\n' "$row" >> "$tmp"
			                    printf '%s\n' "$row" >> "$seen"
			                fi
			            done < "$path"
			        fi
			        mv "$tmp" "$DENY/$header.txt"
			    done < "$list"
			    exit 0
			fi
			exit 0
			SH));
		foreach (['snap.sh', 'pfctl.sh', 'reload.sh', 'pfblockerng.sh'] as $bin) {
			chmod("{$d}/bin/{$bin}", 0755);
		}
		$GLOBALS['pfb']['script']       = "{$d}/bin/pfblockerng.sh";
		$GLOBALS['pfb']['snapdir']      = "{$d}/snap";
		$GLOBALS['pfb']['aliasarchive'] = "{$d}/aliastables.tar";
		$GLOBALS['pfb']['dnsbl_file']   = "{$d}/dnsbl";
		mkdir($GLOBALS['pfb']['snapdir']);
		PfbConfig::writeSystem('ip/enable_dup', 'on');
		config_set_path('system/maximumtableentries', '1000');
		file_put_contents("{$d}/limit", "1000\n");
	}

	protected function tearDown(): void
	{
		$this->updatePassTearDown();
		$_POST = $this->originalPost;
	}

	public function testASharedAddressStaysInTheOlderDenyTableUntilTheNewRuleIsLoaded(): void
	{
		$this->update(['Later' => self::ADDR . "\n203.0.113.1\n"]);
		$this->assertAddressBlocked(self::ADDR, 'pfB_Later_v4');
		$this->assertNotContains('pfB_First_v4', $this->ruled(), 'the new list is not loaded yet');

		file_put_contents("{$this->dir}/refuse-reload", "1\n");
		file_put_contents("{$this->dir}/watch", self::ADDR . "\n");
		file_put_contents("{$this->dir}/steps", '');
		exec(escapeshellarg("{$this->dir}/bin/snap.sh") . ' takeover');
		$this->update([
			'First' => self::ADDR . "\n192.0.2.10\n",
			'Later' => self::ADDR . "\n203.0.113.1\n",
		]);

		$steps = (string) file_get_contents("{$this->dir}/steps");
		$this->assertNotContains('pfB_First_v4', $this->ruled(), "the new rule was not loaded\n{$steps}");
		$this->assertContains('pfB_Later_v4', $this->ruled(), "the older rule is the one still loaded\n{$steps}");
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'),
			"198.51.100.1 left the older table before the new list's rule was loaded\n{$steps}");
		foreach (preg_split('/\n/', $steps) ?: [] as $line) {
			if ($line === '') {
				continue;
			}
			$this->assertStringContainsString('uncovered=none', $line, $steps);
		}
	}

	/**
	 * @param array<string, string> $rows    name => custom-list body
	 * @param array<string, string> $actions name => action, Deny_Inbound when omitted
	 */
	private function update(array $rows, bool $save = FALSE, string $family = 'v4', array $actions = []): void
	{
		$suffix = $family === 'v6' ? '_v6' : '_v4';
		$groups = [];
		foreach ($rows as $name => $body) {
			if ($body !== ($this->lastRows[$family][$name] ?? NULL)) {
				touch("{$GLOBALS['pfb']['denydir']}/{$name}_custom{$suffix}.update");
			}
			$this->lastRows[$family][$name] = $body;
			$group = self::group($name, $actions[$name] ?? 'Deny_Inbound');
			$group['aliaslog'] = $this->logSetting;
			$group['custom'] = base64_encode($body);
			$groups[] = $group;
		}
		$path = $family === 'v6' ? 'installedpackages/pfblockernglistsv6/config' : 'installedpackages/pfblockernglistsv4/config';
		config_set_path($path, $groups);
		$GLOBALS['pfb']['filter_configure_sync'] = "{$this->dir}/bin/reload.sh";
		$GLOBALS['pfb']['save'] = $save;
		@unlink("{$this->dir}/reload.log");
		@unlink("{$this->dir}/pfctl.log");
		@unlink($GLOBALS['pfb']['log']);
		pfb_mark_pending_changes();
		sync_package_pfblockerng();
		$log = "{$this->dir}/reload.log";
		if (!$save && str_contains((string) @file_get_contents($GLOBALS['pfb']['log']), 'applying Filter Reload')) {
			for ($i = 0; $i < 300 && !is_file($log); $i++) {
				usleep(100000);
			}
		}
	}

	/** The older list already blocks. A new list before it takes the shared address, and pf refuses the load. */
	private function takeOver(string $addr, string $also, string $family = 'v4'): void
	{
		$this->update(['Later' => $addr . "\n" . $also], FALSE, $family);
		file_put_contents("{$this->dir}/refuse-reload", "1\n");
		$this->update([
			'First' => $addr . "\n" . $also,
			'Later' => $addr . "\n" . $also,
		], FALSE, $family);
	}

	public function testTheOlderAliasFileKeepsTheAddressAndTheListsStayDeduplicated(): void
	{
		$this->takeOver(self::ADDR, "203.0.113.1\n");

		$this->assertStringContainsString(self::ADDR, $this->aliasText('pfB_Later_v4'), $this->aliasText('pfB_Later_v4'));
		$this->assertStringNotContainsString(self::ADDR, $this->denyText('Later_custom_v4'), $this->denyText('Later_custom_v4'));
		$this->assertStringContainsString(self::ADDR, $this->snapText('Later_custom_v4'), 'the snapshot is the list as entered, before de-duplication');
		$this->assertStringContainsString('pfB_Later_v4', (string) @file_get_contents("{$this->dir}/pfb_ip_unapplied"));
	}

	public function testAnIpv6AddressStaysInTheOlderDenyTable(): void
	{
		$addr = '2001:db8::1';
		$this->takeOver($addr, "2001:db8::2\n", 'v6');

		$this->assertContains('pfB_Later_v6', $this->ruled());
		$this->assertNotContains('pfB_First_v6', $this->ruled());
		$this->assertStringContainsString($addr, $this->kernel('pfB_Later_v6'), $this->kernel('pfB_Later_v6'));
		$this->assertStringContainsString($addr, $this->aliasText('pfB_Later_v6'));
		$this->assertStringNotContainsString($addr, $this->denyText('Later_custom_v6'));
	}

	/**
	 * An address or a smaller network is kept when a network in the other list holds it whole.
	 * Two adjacent networks are joined first, so they cover the network they make.
	 * A network is not kept when the other list holds only a piece of it, or a network that does not cover it.
	 */
	public function testACoveringNetworkKeepsTheAddressAndASmallerNetworkDoesNot(): void
	{
		// Only the older list has a loaded block rule.
		$this->update(['Later' => "203.0.113.1\n"]);
		$kept = function (array $files, array $gone, array $scopes = []): string {
			foreach (['pfB_Later_v4' => ['203.0.113.1']] + $files as $alias => $rows) {
				file_put_contents("{$GLOBALS['pfb']['aliasdir']}/{$alias}.txt", implode("\n", $rows) . "\n");
			}
			$families = array_fill_keys([...array_keys($files), 'pfB_Later_v4'], '_v4');
			pfb_ip_dedup_hold_publish($families, ['pfB_Later_v4' => $gone], $scopes, $GLOBALS['pfb']['aliasdir'], $GLOBALS['pfb']['pfctl'], '1000');
			return implode(' ', array_diff(explode("\n", trim($this->aliasText('pfB_Later_v4'))), ['203.0.113.1']));
		};

		$this->assertSame('198.51.100.0/24 198.51.100.1',
			$kept(['pfB_First_v4' => ['198.51.100.0/16'], 'pfB_Mid_v4' => ['198.51.100.0/24']], ['198.51.100.1', '198.51.100.0/24']));
		$this->assertSame('', $kept(['pfB_First_v4' => ['198.51.100.0/25']], ['198.51.100.0/24']), 'a /25 inside a /24 does not hold the /24');
		$this->assertSame('198.51.100.0/24', $kept(['pfB_First_v4' => ['198.51.100.0/25', '198.51.100.128/25']], ['198.51.100.0/24']));
		$this->assertSame('', $kept(['pfB_First_v4' => ['198.51.100.0/24']], ['198.51.100.1'], ['pfB_First_v4' => 'in', 'pfB_Later_v4' => 'out']),
			'inbound does not stand in for outbound');

		$this->update(['Later' => self::ADDR . "\n203.0.113.1\n"]);
		file_put_contents("{$this->dir}/refuse-reload", "1\n");
		$this->update([
			'First' => "198.51.100.0/24\n",
			'Later' => "203.0.113.1\n",
		]);
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->packageLog());
		$this->assertStringContainsString(self::ADDR, $this->aliasText('pfB_Later_v4'));
		$this->assertStringNotContainsString(self::ADDR, $this->denyText('Later_custom_v4'));
		$this->assertStringNotContainsString(self::ADDR, $this->snapText('Later_custom_v4'));

		$this->update([
			'First' => "203.0.113.0/24\n",
			'Later' => "203.0.113.1\n",
		]);
		$this->assertStringNotContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->kernel('pfB_Later_v4'));
	}

	public function testAChainOfThreeListsKeepsTheAddressInTheLoadedTable(): void
	{
		$this->update(['Later' => self::ADDR . "\n203.0.113.1\n"]);
		file_put_contents("{$this->dir}/refuse-reload", "1\n");
		$this->update([
			'First' => self::ADDR . "\n",
			'Mid'   => self::ADDR . "\n",
			'Later' => self::ADDR . "\n203.0.113.1\n",
		]);

		$this->assertNotContains('pfB_First_v4', $this->ruled());
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->kernel('pfB_Later_v4'));
		$this->assertStringContainsString(self::ADDR, $this->aliasText('pfB_Later_v4'));
		$this->assertStringNotContainsString(self::ADDR, $this->aliasText('pfB_Mid_v4'));
		$this->assertStringNotContainsString(self::ADDR, $this->denyText('Later_custom_v4'));
	}

	public function testRenamingTheOlderListLeavesTheAddressInTheLoadedTable(): void
	{
		$this->takeOver(self::ADDR, "203.0.113.1\n");
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'));

		$this->update([
			'First'  => self::ADDR . "\n203.0.113.1\n",
			'Later2' => self::ADDR . "\n203.0.113.1\n",
		]);

		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['aliasdir']}/pfB_Later_v4.txt");
		$this->assertContains('pfB_Later_v4', $this->ruled());
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->kernel('pfB_Later_v4'));
	}

	public function testALoadedPassRuleDoesNotKeepTheAddress(): void
	{
		$this->update(['Later' => self::ADDR . "\n203.0.113.1\n"]);
		file_put_contents("{$this->dir}/verbs", "pfB_Later_v4 pass\n");
		file_put_contents("{$this->dir}/refuse-reload", "1\n");
		$this->update([
			'First' => self::ADDR . "\n",
			'Later' => self::ADDR . "\n203.0.113.1\n",
		]);

		$this->assertStringNotContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->packageLog());
		$this->assertStringNotContainsString(self::ADDR, $this->aliasText('pfB_Later_v4'));
	}

	public function testADenyListThatBecomesPermitOrAliasMovesTheAddressToTheLoadedDenyList(): void
	{
		$body = self::ADDR . "\n203.0.113.1\n";
		$this->update(['Owner' => $body, 'Later' => $body]);
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Owner_v4'));
		$this->assertStringNotContainsString(self::ADDR, $this->kernel('pfB_Later_v4'));

		file_put_contents("{$this->dir}/refuse-reload", "1\n");
		$this->update(['Owner' => $body, 'Later' => $body], FALSE, 'v4', ['Owner' => 'Permit_Outbound']);
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->packageLog());

		$this->update(['Owner' => $body, 'Later' => $body], FALSE, 'v4', ['Owner' => 'Alias_Native']);
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->kernel('pfB_Later_v4'));
	}

	public function testTheFifteenMinuteRetryLeavesTheKeptAddress(): void
	{
		$this->takeOver(self::ADDR, "203.0.113.1\n");
		$open = array_filter(
			pfb_sync_status_list_open($this->dir, 'ip'),
			static fn (array $entry): bool => $entry['stage'] === 'apply' && $entry['item'] === 'pfB_Later_v4'
		);
		$this->assertSame([], array_values($open), (string) @file_get_contents("{$this->dir}/pfb_sync_status.json"));

		pfb_ip_apply_retry('pfB_Later_v4');
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->kernel('pfB_Later_v4'));
	}

	public function testASaveDoesNotDropTheKeptAddress(): void
	{
		$this->takeOver(self::ADDR, "203.0.113.1\n");
		$this->update([
			'First' => self::ADDR . "\n203.0.113.1\n",
			'Later' => self::ADDR . "\n203.0.113.1\n",
		], TRUE);

		$this->assertStringContainsString(self::ADDR, $this->aliasText('pfB_Later_v4'), $this->aliasText('pfB_Later_v4'));
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'));
		$this->assertStringNotContainsString(self::ADDR, $this->denyText('Later_custom_v4'));
		$this->assertStringContainsString('pfB_Later_v4', (string) @file_get_contents("{$this->dir}/pfb_ip_unapplied"));
	}

	public function testTheAddressStaysThroughEveryUpdateWhilePfRefusesTheRules(): void
	{
		$rows = ['First' => self::ADDR . "\n203.0.113.1\n", 'Later' => self::ADDR . "\n203.0.113.1\n"];
		$this->takeOver(self::ADDR, "203.0.113.1\n");
		for ($i = 0; $i < 2; $i++) {
			$this->update($rows);
			$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->packageLog());
			$this->assertStringContainsString(self::ADDR, $this->aliasText('pfB_Later_v4'));
		}
	}

	/** Feeds drop addresses all the time. With a loaded rule for every list, no other list is read for that. */
	public function testAnAddressAFeedDropsReadsNoOtherList(): void
	{
		$this->update(['First' => "192.0.2.10\n", 'Later' => self::ADDR . "\n203.0.113.1\n"]);
		$this->update(['First' => "192.0.2.10\n", 'Later' => "203.0.113.1\n"]);

		$this->assertStringNotContainsString('-s memory', $this->pfLog());
		$this->assertStringNotContainsString('De-Duplication', $this->packageLog());
		$this->assertStringNotContainsString(self::ADDR, $this->kernel('pfB_Later_v4'));
	}

	public function testTheRamDiskArchiveHoldsTheFileWithTheKeptAddress(): void
	{
		$GLOBALS['pfb']['dnsblarchive'] = "{$this->dir}/dnsbl.tar";
		config_set_path('system/earlyshellcmd', ['/bin/true']);
		config_set_path('system/use_mfs_tmpvar', 'on');
		$this->takeOver(self::ADDR, "203.0.113.1\n");

		$archived = (string) @file_get_contents("{$this->dir}/archive/pfB_Later_v4.txt");
		$this->assertStringContainsString(self::ADDR, $archived, $archived);
	}

	public function testNoRoomMovesTheAddressAndSaysSoOnce(): void
	{
		file_put_contents("{$this->dir}/memory-limit", "5\n");
		$this->takeOver(self::ADDR, "203.0.113.1\n");

		$this->assertStringNotContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->kernel('pfB_Later_v4'));
		$this->assertSame(1, substr_count($this->packageLog(), 'no room'), $this->packageLog());
	}

	public function testAnUnreadableTableCountMovesTheAddressAndSaysSoOnce(): void
	{
		file_put_contents("{$this->dir}/pf-unreadable", "1\n");
		$this->takeOver(self::ADDR, "203.0.113.1\n");

		$this->assertStringNotContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->packageLog());
		$this->assertSame(1, substr_count($this->packageLog(), 'could not be read'), $this->packageLog());
		$this->assertStringNotContainsString('-vvsTables', $this->pfLog());
	}

	public function testABlankMemoryReadUsesTheConfiguredLimit(): void
	{
		file_put_contents("{$this->dir}/pf-memory-blank", "1\n");
		$this->takeOver(self::ADDR, "203.0.113.1\n");

		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->packageLog());
	}

	public function testAnAddressNoListHoldsGoesAtOnce(): void
	{
		$this->update(['Later' => self::ADDR . "\n203.0.113.1\n"]);
		file_put_contents("{$this->dir}/refuse-reload", "1\n");
		$this->update(['Later' => "203.0.113.1\n"]);

		$this->assertStringNotContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->kernel('pfB_Later_v4'));
		$this->assertStringNotContainsString(self::ADDR, $this->aliasText('pfB_Later_v4'));
	}

	public function testTheNextUpdateAfterTheNewRuleLoadsDropsTheOlderTable(): void
	{
		// Later keeps one address of its own, so the list is not empty once the shared address has moved.
		$first = self::ADDR . "\n203.0.113.1\n";
		$later = $first . "192.0.2.20\n";
		$this->update(['Later' => $later]);
		file_put_contents("{$this->dir}/refuse-reload", "1\n");
		$this->update(['First' => $first, 'Later' => $later]);
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'));

		@unlink("{$this->dir}/refuse-reload");
		$this->logSetting = 'disabled';
		$this->update(['First' => $first, 'Later' => $later]);
		$this->assertContains('pfB_First_v4', $this->ruled(), $this->packageLog());
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->kernel('pfB_Later_v4'));
		$this->assertStringContainsString(self::ADDR, $this->aliasText('pfB_Later_v4'));

		$this->update(['First' => $first, 'Later' => $later], TRUE);
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), 'a Save loads no table');

		$this->update(['First' => $first, 'Later' => $later]);
		$this->assertStringNotContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->kernel('pfB_Later_v4'));
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_First_v4'), $this->kernel('pfB_First_v4'));
		$this->assertStringNotContainsString(self::ADDR, $this->aliasText('pfB_Later_v4'));
		$this->assertStringContainsString('192.0.2.20', $this->aliasText('pfB_Later_v4'));
		$this->assertFileDoesNotExist("{$this->dir}/pfb_ip_unapplied");

		$this->update(['First' => $first, 'Later' => $later]);
		$this->assertStringNotContainsString("\n-sr\n", "\n" . $this->pfLog() . "\n", $this->pfLog());
		$this->assertStringNotContainsString('-vvsTables', $this->pfLog());
		$this->assertStringNotContainsString('-s memory', $this->pfLog());
		$this->assertStringNotContainsString(self::ADDR, $this->kernel('pfB_Later_v4'));
		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_First_v4'));
	}

	public function testAnUpdateThatMovesNothingReadsNothingMoreFromPf(): void
	{
		$this->update(['Later' => "203.0.113.1\n"]);
		$this->update(['Later' => "203.0.113.1\n"]);

		$this->assertStringNotContainsString("\n-sr\n", "\n" . $this->pfLog() . "\n", $this->pfLog());
		$this->assertStringNotContainsString('-vvsTables', $this->pfLog());
		$this->assertStringNotContainsString('-s memory', $this->pfLog());
		$this->assertStringContainsString('203.0.113.1', $this->kernel('pfB_Later_v4'));
	}

	public function testTheEmptyFeedPlaceholderIsNotKept(): void
	{
		$before = $this->pfLog();
		$held = pfb_ip_dedup_hold_publish(
			['pfB_Later_v4' => '_v4', 'pfB_First_v4' => '_v4'],
			['pfB_Later_v4' => ['192.0.2.9']],
			['pfB_Later_v4' => 'in', 'pfB_First_v4' => 'in'],
			$GLOBALS['pfb']['aliasdir'],
			$GLOBALS['pfb']['pfctl'],
			'1000',
			['192.0.2.9']
		);
		$this->assertSame([], $held);
		$this->assertSame($before, $this->pfLog());
	}

	public function testALargeListKeepsOneMovedAddress(): void
	{
		config_set_path('system/maximumtableentries', '100000');
		file_put_contents("{$this->dir}/limit", "100000\n");
		$lines = [];
		for ($i = 0; $i < 2000; $i++) {
			$lines[] = '10.0.' . intdiv($i, 256) . '.' . ($i % 256);
		}
		$body = implode("\n", $lines) . "\n";
		$this->update(['Later' => self::ADDR . "\n" . $body]);
		file_put_contents("{$this->dir}/refuse-reload", "1\n");
		$this->update([
			'First' => self::ADDR . "\n",
			'Later' => $body,
		]);

		$this->assertStringContainsString(self::ADDR, $this->kernel('pfB_Later_v4'), $this->packageLog());
		$this->assertStringNotContainsString(self::ADDR, $this->denyText('Later_custom_v4'));
		$this->assertStringContainsString('10.0.0.1', $this->kernel('pfB_Later_v4'));
	}

	/** @return list<string> */
	private function ruled(): array
	{
		return @file("{$this->dir}/ruled", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
	}

	private function kernel(string $table): string
	{
		return (string) @file_get_contents("{$this->dir}/kernel/{$table}");
	}

	private function assertAddressBlocked(string $addr, string $table): void
	{
		$this->assertStringContainsString($addr, $this->kernel($table), $this->kernel($table));
		$this->assertContains($table, $this->ruled(), (string) @file_get_contents("{$this->dir}/ruled"));
	}

	private function aliasText(string $table): string
	{
		return (string) @file_get_contents("{$GLOBALS['pfb']['aliasdir']}/{$table}.txt");
	}

	private function denyText(string $header): string
	{
		return (string) @file_get_contents("{$GLOBALS['pfb']['denydir']}/{$header}.txt");
	}

	private function snapText(string $header): string
	{
		return (string) @file_get_contents("{$GLOBALS['pfb']['snapdir']}/{$header}.snap");
	}

	private function packageLog(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	private function pfLog(): string
	{
		return (string) @file_get_contents("{$this->dir}/pfctl.log");
	}
}
