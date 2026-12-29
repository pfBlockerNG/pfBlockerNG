<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * After a filter reload that pf refuses, the next Update that changes a rule must not kill a pfB table a loaded
 * block rule still uses (issue #5727). An address an enabled Deny list holds, and that was already blocked, stays
 * in such a table. A table no loaded block rule uses is still removed. When pf cannot be read, none is removed.
 * Switching the package off follows the same rule until the reload takes the rules away. Removing the package
 * then kills every pfB table.
 *
 * pf is a double. It answers `pfctl -sr` with the loaded rules, and a refused reload changes nothing.
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_loaded_block_tables')]
#[CoversFunction('pfb_ip_apply_retry')]
final class RefusedReloadAliasKeepTest extends TestCase
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
		tearDown as private updatePassTearDown;
	}

	/** @var array<string, string> */
	private array $lastRows = [];

	/** @var array<mixed> */
	private array $originalPost = [];

	protected function setUp(): void
	{
		$this->originalPost = $_POST;
		$this->updatePassSetUp();
		mkdir("{$this->dir}/kernel");
		$d = $this->dir;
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
			if [ "$1" = -sr ]; then
			    if [ -f "$D/pf-unreadable" ]; then
			        echo 'pfctl: DIOCGETRULES: Device not configured' >&2
			        exit 1
			    fi
			    if [ -f "$D/rules" ]; then
			        cat "$D/rules"
			        exit 0
			    fi
			fi
			if [ "$1" = -sr ] || [ "$1" = -vvsr ]; then
			    n=0
			    if [ -f "$D/ruled" ]; then
			        while IFS= read -r name; do
			            [ -n "$name" ] || continue
			            n=$((n + 1))
			            verb=block
			            if [ -f "$D/verbs" ]; then
			                while IFS=' ' read -r vname vverb; do
			                    if [ "$vname" = "$name" ]; then
			                        verb=$vverb
			                        break
			                    fi
			                done < "$D/verbs"
			            fi
			            case $verb in
			                pass) printf '@%s(0) pass in log quick on vtnet0 inet from any to <%s:1> flags S/SA keep state label "USER_RULE: %s" ridentifier %s\n' "$n" "$name" "$name" "$n" ;;
			                match) printf '@%s(0) match in log on vtnet0 inet from <%s:1> to any label "USER_RULE: %s" ridentifier %s\n' "$n" "$name" "$name" "$n" ;;
			                *) printf '@%s(0) block drop in log quick on vtnet0 inet from <%s:1> to any label "USER_RULE: %s" ridentifier %s\n' "$n" "$name" "$name" "$n" ;;
			            esac
			        done < "$D/ruled"
			    fi
			    exit 0
			fi
			if [ "$1" = -vvsTables ]; then
			    if [ -f "$D/pf-unreadable" ]; then
			        echo 'pfctl: DIOCGETTABLES: Device not configured' >&2
			        exit 1
			    fi
			    for f in "$T"/*; do
			        [ -f "$f" ] || continue
			        name=$(basename "$f")
			        addrs=$(wc -l < "$f")
			        addrs=$((addrs + 0))
			        rules=0
			        if [ -f "$D/ruled" ] && grep -qxF "$name" "$D/ruled"; then
			            rules=1
			        fi
			        printf '%s\t%s\n' '-pa-r--' "$name"
			        printf '\tAddresses:   %s\n' "$addrs"
			        printf '\tCleared:     Sun Aug 23 00:51:40 2026\n'
			        printf '\tReferences:  [ Anchors: 0                  Rules: %s                  ]\n' "$rules"
			        printf '\tEvaluations: [ NoMatch: 0                  Match: 0                  ]\n'
			        printf '\tIn/Block:    [ Packets: 0                  Bytes: 0                  ]\n'
			        printf '\tIn/Pass:     [ Packets: 0                  Bytes: 0                  ]\n'
			        printf '\tIn/XPass:    [ Packets: 0                  Bytes: 0                  ]\n'
			        printf '\tOut/Block:   [ Packets: 0                  Bytes: 0                  ]\n'
			        printf '\tOut/Pass:    [ Packets: 0                  Bytes: 0                  ]\n'
			        printf '\tOut/XPass:   [ Packets: 0                  Bytes: 0                  ]\n'
			    done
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
			    if [ -f "$T/$table" ]; then grep -vxF -f "$file" "$T/$table" > "$T/.new" || :; else true > "$T/.new"; fi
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
			limit=$(cat "$D/limit" 2>/dev/null || echo 1000)
			"$D/bin/snap.sh" "reload-begin"
			if [ -f "$D/refuse-reload" ]; then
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
			peak=0
			for f in "$T"/*; do
			    [ -f "$f" ] || continue
			    name=$(basename "$f")
			    [ -f "$D/reload-new/$name" ] && continue
			    peak=$((peak + $(wc -l < "$f")))
			done
			for f in "$D/reload-new"/*; do
			    [ -f "$f" ] || continue
			    name=$(basename "$f")
			    if [ -f "$T/$name" ]; then n=$(sort -u "$T/$name" "$f" | wc -l); else n=$(wc -l < "$f"); fi
			    peak=$((peak + n))
			done
			if [ "$peak" -gt "$limit" ]; then
			    rm -rf "$D/reload-new"
			    "$D/bin/snap.sh" "reload-REFUSED peak=$peak limit=$limit"
			    echo refused >> "$D/reload.log"
			    exit 0
			fi
			for f in "$D/reload-new"/*; do
			    [ -f "$f" ] || continue
			    cp "$f" "$T/$(basename "$f")"
			done
			true > "$D/ruled"
			for f in "$D/reload-new"/*; do
			    [ -f "$f" ] || continue
			    basename "$f" >> "$D/ruled"
			done
			"$D/bin/snap.sh" "reload-commit"
			for f in "$T"/*; do
			    [ -f "$f" ] || continue
			    name=$(basename "$f")
			    if [ ! -f "$D/reload-new/$name" ]; then
			        rm -f "$T/$name"
			        "$D/bin/snap.sh" "reload-kill $name"
			    fi
			done
			rm -rf "$D/reload-new"
			echo launched >> "$D/reload.log"
			exit 0
			SH));
		file_put_contents("{$d}/bin/pfblockerng.sh", str_replace('__DIR__', $d, <<<'SH'
			#!/bin/sh
			D=__DIR__
			DENY=$D/deny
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
			if [ "$1" = remove ]; then
			    IFS=,
			    for h in $5; do
			        rm -f "$DENY/$h.txt"
			    done
			    exit 0
			fi
			exit 0
			SH));
		foreach (['snap.sh', 'pfctl.sh', 'reload.sh', 'pfblockerng.sh'] as $bin) {
			chmod("{$d}/bin/{$bin}", 0755);
		}
		$GLOBALS['pfb']['script']  = "{$d}/bin/pfblockerng.sh";
		$GLOBALS['pfb']['snapdir'] = "{$d}/snap";
		mkdir($GLOBALS['pfb']['snapdir']);
		PfbConfig::writeSystem('ip/enable_dup', 'on');
		$this->setLimit(1000);
	}

	protected function tearDown(): void
	{
		$this->updatePassTearDown();
		$_POST = $this->originalPost;
	}

	/** @return array{shared: list<string>, later: list<string>, gone: list<string>, only: string, extra: string, suffix: string} */
	private function scenario(string $family): array
	{
		if ($family === 'v6') {
			return [
				'shared' => ['2001:db8:1::1', '2001:db8:1::2'],
				'later'  => ['2001:db8:2::1', '2001:db8:2::2'],
				'gone'   => ['2001:db8:3::1', '2001:db8:3::2'],
				'only'   => '2001:db8:4::8',
				'extra'  => '2001:db8:5::77',
				'suffix' => '_v6',
			];
		}
		return [
			'shared' => ['198.51.100.1', '198.51.100.2'],
			'later'  => ['203.0.113.1', '203.0.113.2'],
			'gone'   => ['10.1.0.1', '10.1.0.2'],
			'only'   => '192.0.2.8',
			'extra'  => '192.0.2.77',
			'suffix' => '_v4',
		];
	}

	/** @return list<string> */
	private function watched(string $family): array
	{
		$one = $this->scenario($family);
		return [...$one['shared'], ...$one['later'], ...$one['gone']];
	}

	/** @return array<string, string> */
	private function rows(string $family, bool $changed, bool $extra = FALSE): array
	{
		$one = $this->scenario($family);
		if (!$changed) {
			return [
				'Owner' => implode("\n", [...$one['shared'], $one['only']]) . "\n",
				'Later' => implode("\n", [...$one['shared'], ...$one['later']]) . "\n",
				'Gone'  => implode("\n", $one['gone']) . "\n",
			];
		}
		$rows = [
			'Later' => implode("\n", [...$one['shared'], ...$one['later']]) . "\n",
			'Gone2' => implode("\n", $one['gone']) . "\n",
		];
		if ($extra) {
			$rows['Extra'] = $one['extra'] . "\n";
		}
		return $rows;
	}

	private function setLimit(int $limit): void
	{
		config_set_path('system/maximumtableentries', (string) $limit);
		file_put_contents("{$this->dir}/limit", "{$limit}\n");
	}

	/** @param list<string> $addrs */
	private function watch(array $addrs): void
	{
		file_put_contents("{$this->dir}/watch", implode("\n", $addrs) . "\n");
	}

	private function begin(string $label): void
	{
		file_put_contents("{$this->dir}/steps", '');
		exec(escapeshellarg("{$this->dir}/bin/snap.sh") . ' ' . escapeshellarg($label));
	}

	private function steps(): string
	{
		return (string) file_get_contents("{$this->dir}/steps");
	}

	private function assertCovered(): void
	{
		$steps = $this->steps();
		$this->assertNotSame('', trim($steps), 'no pf step was recorded');
		foreach (preg_split('/\n/', $steps) ?: [] as $line) {
			if ($line === '') {
				continue;
			}
			$this->assertStringContainsString('uncovered=none', $line, $steps);
		}
	}

	private function linesOf(string $path): string
	{
		$rows = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
		sort($rows);
		return implode(',', $rows);
	}

	private function logText(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	private function pfctlLog(): string
	{
		return (string) @file_get_contents("{$this->dir}/pfctl.log");
	}

	private function pfctlCalls(string $arg): int
	{
		$n = 0;
		foreach (preg_split('/\n/', $this->pfctlLog()) ?: [] as $line) {
			if ($line === $arg) {
				$n++;
			}
		}
		return $n;
	}

	/** @return list<string> */
	private function kernelTables(): array
	{
		$names = [];
		foreach (glob("{$this->dir}/kernel/*") ?: [] as $file) {
			if (is_file($file)) {
				$names[] = basename($file);
			}
		}
		sort($names);
		return $names;
	}

	private function plant(string $table, string $body): void
	{
		file_put_contents("{$this->dir}/kernel/{$table}", $body);
	}

	private function kernel(string $table): string
	{
		return (string) @file_get_contents("{$this->dir}/kernel/{$table}");
	}

	/** @param array<string, string> $verbs */
	private function verbs(array $verbs): void
	{
		$lines = '';
		foreach ($verbs as $table => $verb) {
			$lines .= "{$table} {$verb}\n";
		}
		file_put_contents("{$this->dir}/verbs", $lines);
	}

	private function rules(string $text): void
	{
		file_put_contents("{$this->dir}/rules", $text);
	}

	private function refuseReload(): void
	{
		file_put_contents("{$this->dir}/refuse-reload", "1\n");
	}

	private function keepLine(string $table): string
	{
		return "{$table} stays: the loaded firewall rules still block with it, as the last Filter Reload did not load. "
			. 'If pf had no memory for the tables, raise Firewall Maximum Table Entries.';
	}

	private function assertKilled(string $table): void
	{
		$steps = $this->steps();
		$this->assertStringContainsString("STEP kill {$table} held=", $steps, $steps);
		$this->assertFileDoesNotExist("{$this->dir}/kernel/{$table}");
	}

	private function assertNotKilled(string $table): void
	{
		$steps = $this->steps();
		$this->assertFileExists("{$this->dir}/kernel/{$table}");
		$this->assertStringNotContainsString("STEP kill {$table} held=", $steps, $steps);
	}

	private function assertReloadKilled(string $table): void
	{
		$steps = $this->steps();
		$this->assertStringContainsString("STEP reload-kill {$table} held=", $steps, $steps);
		$this->assertStringNotContainsString("STEP kill {$table} held=", $steps, $steps);
		$this->assertFileDoesNotExist("{$this->dir}/kernel/{$table}");
	}

	private function assertAddressBlocked(string $addr, string $table): void
	{
		$this->assertStringContainsString($addr, $this->kernel($table), $this->kernel($table));
		$ruled = @file("{$this->dir}/ruled", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
		$this->assertContains($table, $ruled, (string) @file_get_contents("{$this->dir}/ruled"));
	}

	/** @param array<string, string> $rows @param array<string, string> $actions */
	private function update(array $rows, string $family = 'v4', bool $uninstall = FALSE, array $actions = []): void
	{
		$groups = [];
		foreach ($rows as $name => $body) {
			$key = "{$family}:{$name}";
			$action = $actions[$name] ?? 'Deny_Inbound';
			if ($body !== ($this->lastRows[$key] ?? NULL)) {
				touch("{$this->listFolder($action)}/{$name}_custom_{$family}.update");
			}
			$this->lastRows[$key] = $body;
			$group = self::group($name, $action);
			$group['custom'] = base64_encode($body);
			$groups[] = $group;
		}
		$this->apply($family === 'v6' ? [] : $groups, $family === 'v6' ? $groups : [], $uninstall);
	}

	private function listFolder(string $action): string
	{
		if (str_contains($action, 'Permit')) {
			return $GLOBALS['pfb']['permitdir'];
		}
		if (str_contains($action, 'Match')) {
			return $GLOBALS['pfb']['matchdir'];
		}
		if (str_contains($action, 'Native')) {
			return $GLOBALS['pfb']['nativedir'];
		}
		return $GLOBALS['pfb']['denydir'];
	}

	/** @param list<array<string, mixed>> $v4 @param list<array<string, mixed>> $v6 */
	private function apply(array $v4, array $v6, bool $uninstall): void
	{
		config_set_path('installedpackages/pfblockernglistsv4/config', $v4);
		config_set_path('installedpackages/pfblockernglistsv6/config', $v6);
		$GLOBALS['pfb']['filter_configure_sync'] = "{$this->dir}/bin/reload.sh";
		$level = ob_get_level();
		if ($uninstall) {
			$GLOBALS['pfb']['save'] = $GLOBALS['pfb']['install'] = TRUE;
			$GLOBALS['pfb']['hook_lifecycle'] = 'uninstall';
			ob_start();
		} else {
			$GLOBALS['pfb']['save'] = FALSE;
			unset($GLOBALS['pfb']['hook_lifecycle']);
		}
		@unlink("{$this->dir}/reload.log");
		@unlink("{$this->dir}/pfctl.log");
		@unlink($GLOBALS['pfb']['log']);
		pfb_mark_pending_changes();
		try {
			sync_package_pfblockerng();
		} finally {
			while (ob_get_level() > $level) {
				ob_end_clean();
			}
		}
		if (!empty($GLOBALS['pfb']['filter_configure'])
		    || str_contains((string) @file_get_contents($GLOBALS['pfb']['log']), 'applying Filter Reload')) {
			$log = "{$this->dir}/reload.log";
			for ($i = 0; $i < 300 && !is_file($log); $i++) {
				usleep(100000);
			}
		}
	}

	private function load(string $family): void
	{
		$this->setLimit(1000);
		$this->update($this->rows($family, FALSE), $family);
		$suffix = $this->scenario($family)['suffix'];
		$this->assertFileExists("{$this->dir}/kernel/pfB_Owner{$suffix}", 'the first Update did not load the table');
		$this->assertStringContainsString("pfB_Owner{$suffix}", (string) file_get_contents("{$this->dir}/ruled"));
		$this->assertSame(0, $this->pfctlCalls('-sr'), $this->pfctlLog());
	}

	private function change(string $family, int $limit): void
	{
		$this->setLimit($limit);
		$this->watch($this->watched($family));
		$this->begin('change');
		$this->update($this->rows($family, TRUE), $family);
		$this->assertCovered();
	}

	/** The lists are loaded, then one Update removes Owner and renames Gone while pf refuses the reload. */
	private function changed(string $family, int $limit, bool $stray = FALSE): string
	{
		$suffix = $this->scenario($family)['suffix'];
		$this->load($family);
		if ($stray) {
			$this->plant("pfB_Stray{$suffix}", $family === 'v6' ? "2001:db8:9::9\n" : "192.0.2.9\n");
		}
		$this->change($family, $limit);
		$this->assertStringContainsString('reload-REFUSED', $this->steps(), $this->steps());
		$this->assertFileExists("{$this->dir}/kernel/pfB_Owner{$suffix}");
		$this->assertFileExists("{$this->dir}/kernel/pfB_Gone{$suffix}");
		$one = $this->scenario($family);
		$this->assertStringContainsString($one['shared'][0], (string) file_get_contents("{$this->dir}/aliastables/pfB_Later{$suffix}.txt"));
		$this->assertFileDoesNotExist("{$this->dir}/aliastables/pfB_Owner{$suffix}.txt");
		if ($stray) {
			$this->assertKilled("pfB_Stray{$suffix}");
		}
		return $suffix;
	}

	private function script(string $body): string
	{
		$path = "{$this->dir}/bin/helper-pfctl.sh";
		file_put_contents($path, "#!/bin/sh\n{$body}");
		chmod($path, 0755);
		return $path;
	}

	public function testLoadedBlockRulesNameTheirTables(): void
	{
		$lines = <<<'TXT'
			block drop in log quick on vtnet0 inet from <pfB_US_v4:100> to any label "USER_RULE: pfB_US_v4 auto rule" ridentifier 1770000001
			@4(1770000001) block return out log quick on vtnet1 inet from any to <pfB_Bad_v4:5> flags S/SA label "id:1"
			block drop in quick on em0 inet from ! <pfB_US_v4:100> to any
			pass in quick on em1 inet from <pfB_LanAllow_v4:5> to <pfB_Bad_v4:5> flags S/SA keep state
			block drop in quick on em2 inet from <pfB_One_v4:1> to <pfB_Two_v6:2>
			block drop in quick on em3 inet from !<pfB_Bang_v4> to any
			match in log on em4 inet from <pfB_Match_v4:1> to any
			block drop in quick on em5 inet from any to any label "USER_RULE: <pfB_Label_v4:9> auto rule"
			block drop in quick on em6 inet from <pfB_Seen_v4> to any
			TXT;
		file_put_contents("{$this->dir}/rule-lines", $lines);
		$bin = $this->script('if [ "$1" = -sr ]; then cat ' . escapeshellarg("{$this->dir}/rule-lines") . "; exit 0; fi\nexit 1\n");
		$this->assertSame([
			'pfB_US_v4'   => TRUE,
			'pfB_Bad_v4'  => TRUE,
			'pfB_One_v4'  => TRUE,
			'pfB_Two_v6'  => TRUE,
			'pfB_Seen_v4' => TRUE,
		], pfb_loaded_block_tables($bin));
	}

	public function testNoTablesWhenPfRulesCannotBeRead(): void
	{
		$bin = $this->script("echo 'pfctl: DIOCGETRULES: Device not configured' >&2\nexit 1\n");
		$this->assertNull(pfb_loaded_block_tables($bin));
	}

	public function testNoBlockRuleNamesNoTable(): void
	{
		$bin = $this->script("if [ \"\$1\" = -sr ]; then exit 0; fi\nexit 1\n");
		$this->assertSame([], pfb_loaded_block_tables($bin));
	}

	public function testTheUpdateThatChangesTheListsKillsOnlyATableNoRuleUses(): void
	{
		$suffix = $this->changed('v4', 5, TRUE);
		$one = $this->scenario('v4');
		$this->assertNotKilled("pfB_Owner{$suffix}");
		$this->assertNotKilled("pfB_Gone{$suffix}");
		$this->assertAddressBlocked($one['shared'][0], "pfB_Owner{$suffix}");
		$this->assertAddressBlocked($one['gone'][0], "pfB_Gone{$suffix}");
	}

	public function testAnUpdateWithoutAChangeKillsNothing(): void
	{
		$this->changed('v4', 5);
		$this->begin('again');
		$this->update($this->rows('v4', TRUE), 'v4');
		$this->assertCovered();
		$this->assertStringNotContainsString('STEP kill ', $this->steps(), $this->steps());
		$this->assertSame(0, $this->pfctlCalls('-sr'), $this->pfctlLog());
		$this->assertAddressBlocked('198.51.100.1', 'pfB_Owner_v4');
		$this->assertAddressBlocked('10.1.0.1', 'pfB_Gone_v4');
	}

	public function testAnAddedListKeepsOldTablesWhenTheReloadIsRefusedAndDropsThemWhenItLoads(): void
	{
		$this->changed('v4', 5);
		$this->plant('pfB_Stray_v4', "192.0.2.9\n");
		$this->setLimit(5);
		$this->begin('add');
		$this->update($this->rows('v4', TRUE, TRUE), 'v4');
		$this->assertCovered();
		$this->assertKilled('pfB_Stray_v4');
		$this->assertNotKilled('pfB_Owner_v4');
		$this->assertNotKilled('pfB_Gone_v4');
		$this->assertStringContainsString('reload-REFUSED', $this->steps(), $this->steps());
		$log = $this->logText();
		$this->assertStringContainsString($this->keepLine('pfB_Owner_v4'), $log);
		$this->assertStringContainsString($this->keepLine('pfB_Gone_v4'), $log);
		$this->assertSame(1, $this->pfctlCalls('-sr'), $this->pfctlLog());
		$this->assertAddressBlocked('198.51.100.1', 'pfB_Owner_v4');
		$this->assertAddressBlocked('10.1.0.1', 'pfB_Gone_v4');

		// The added list is already in the saved rules, so this Update changes the block action.
		// With room, the reload loads, and the old tables go with that reload.
		$this->setLimit(1000);
		PfbConfig::writeSystem('ip/inbound_deny_action', 'reject');
		$this->begin('load');
		$this->update($this->rows('v4', TRUE, TRUE), 'v4');
		$this->assertCovered();
		$this->assertStringContainsString('reload-commit', $this->steps(), $this->steps());
		$this->assertReloadKilled('pfB_Owner_v4');
		$this->assertReloadKilled('pfB_Gone_v4');
		$this->assertAddressBlocked('198.51.100.1', 'pfB_Later_v4');
		$this->assertAddressBlocked('10.1.0.1', 'pfB_Gone2_v4');
		$this->assertSame('pfB_Extra_v4,pfB_Gone2_v4,pfB_Later_v4', $this->linesOf("{$this->dir}/ruled"));
		$log = $this->logText();
		$this->assertStringContainsString($this->keepLine('pfB_Owner_v4'), $log);
	}

	public function testAnIpv6ListChangeKeepsOldTablesWhenTheReloadIsRefused(): void
	{
		$this->changed('v6', 5);
		$this->plant('pfB_Stray_v6', "2001:db8:9::9\n");
		$this->setLimit(5);
		$this->begin('add');
		$this->update($this->rows('v6', TRUE, TRUE), 'v6');
		$this->assertCovered();
		$this->assertKilled('pfB_Stray_v6');
		$this->assertNotKilled('pfB_Owner_v6');
		$this->assertNotKilled('pfB_Gone_v6');
		$this->assertStringContainsString('reload-REFUSED', $this->steps(), $this->steps());
		$log = $this->logText();
		$this->assertStringContainsString($this->keepLine('pfB_Owner_v6'), $log);
		$this->assertStringContainsString($this->keepLine('pfB_Gone_v6'), $log);
		$one = $this->scenario('v6');
		$this->assertAddressBlocked($one['shared'][0], 'pfB_Owner_v6');
		$this->assertAddressBlocked($one['gone'][0], 'pfB_Gone_v6');
	}

	public function testARemovedPermitListIsKilledWhileTheReloadIsRefused(): void
	{
		PfbConfig::writeSystem('ip/enable_dup', '');
		$actions = ['Stay' => 'Deny_Inbound', 'Permit' => 'Permit_Inbound'];
		$this->setLimit(1000);
		$this->update([
			'Stay'   => "198.51.100.10\n",
			'Permit' => "203.0.113.10\n",
		], 'v4', FALSE, $actions);
		$this->assertFileExists("{$this->dir}/kernel/pfB_Permit_v4");
		$this->assertFileExists("{$this->dir}/kernel/pfB_Stay_v4");
		$this->verbs(['pfB_Stay_v4' => 'block', 'pfB_Permit_v4' => 'pass']);
		$this->refuseReload();
		$this->watch(['198.51.100.10']);
		$this->update(['Stay' => "198.51.100.10\n"], 'v4', FALSE, $actions);
		$this->assertFileExists("{$this->dir}/kernel/pfB_Permit_v4", 'the removal itself still has the permit table in the saved rules');

		PfbConfig::writeSystem('ip/inbound_deny_action', 'reject');
		$this->begin('permit');
		$this->update(['Stay' => "198.51.100.10\n"], 'v4', FALSE, $actions);
		$this->assertCovered();
		$this->assertStringContainsString('reload-REFUSED', $this->steps(), $this->steps());
		$this->assertKilled('pfB_Permit_v4');
		$this->assertNotKilled('pfB_Stay_v4');
		$this->assertAddressBlocked('198.51.100.10', 'pfB_Stay_v4');
	}

	public function testATableOnlyBehindANegationIsKilled(): void
	{
		$this->setLimit(1000);
		$this->update(['Stay' => "198.51.100.10\n", 'Other' => "203.0.113.10\n"]);
		$this->assertFileExists("{$this->dir}/kernel/pfB_Stay_v4");
		$this->rules(<<<'TXT'
			block drop in log quick on vtnet0 inet from <pfB_Stay_v4:1> to any label "USER_RULE: Stay"
			block drop in quick on em0 inet from ! <pfB_Neg_v4:1> to any
			TXT);
		$this->plant('pfB_Neg_v4', "192.0.2.9\n");
		$this->refuseReload();
		$this->watch(['198.51.100.10']);
		$this->begin('bang');
		$this->update(['Stay' => "198.51.100.10\n"]);
		$this->assertCovered();
		$this->assertStringContainsString('reload-REFUSED', $this->steps(), $this->steps());
		$this->assertKilled('pfB_Neg_v4');
		$this->assertNotKilled('pfB_Stay_v4');
		$this->assertAddressBlocked('198.51.100.10', 'pfB_Stay_v4');
	}

	public function testTwoTablesOnOneBlockRuleAreBothKept(): void
	{
		PfbConfig::writeSystem('ip/enable_dup', '');
		$this->setLimit(1000);
		$this->update([
			'A' => "198.51.100.10\n",
			'B' => "198.51.100.11\n",
			'C' => "198.51.100.12\n",
		]);
		$this->assertFileExists("{$this->dir}/kernel/pfB_A_v4");
		$this->rules(<<<'TXT'
			block drop in log quick on vtnet0 inet from <pfB_A_v4:1> to <pfB_B_v4:1> label "USER_RULE: two"
			block drop in log quick on vtnet0 inet from <pfB_C_v4:1> to any label "USER_RULE: stay"
			TXT);
		$this->refuseReload();
		$this->update(['C' => "198.51.100.12\n"]);
		$this->assertFileExists("{$this->dir}/kernel/pfB_A_v4");
		$this->assertFileExists("{$this->dir}/kernel/pfB_B_v4");

		$this->plant('pfB_Stray_v4', "192.0.2.9\n");
		$this->watch(['198.51.100.10', '198.51.100.11', '198.51.100.12']);
		$this->begin('two');
		$this->update(['C' => "198.51.100.12\n", 'More' => "198.51.100.13\n"]);
		$this->assertCovered();
		$this->assertStringContainsString('reload-REFUSED', $this->steps(), $this->steps());
		$this->assertKilled('pfB_Stray_v4');
		$this->assertNotKilled('pfB_A_v4');
		$this->assertNotKilled('pfB_B_v4');
		$this->assertAddressBlocked('198.51.100.10', 'pfB_A_v4');
		$this->assertAddressBlocked('198.51.100.11', 'pfB_B_v4');
		$this->assertAddressBlocked('198.51.100.12', 'pfB_C_v4');
	}

	public function testATableNamedOnlyInTheLabelIsKilled(): void
	{
		$this->setLimit(1000);
		$this->update(['Stay' => "198.51.100.10\n", 'Other' => "203.0.113.10\n"]);
		$this->rules(<<<'TXT'
			block drop in log quick on vtnet0 inet from <pfB_Stay_v4:1> to any label "USER_RULE: <pfB_Label_v4:9> auto rule"
			TXT);
		$this->plant('pfB_Label_v4', "192.0.2.9\n");
		$this->refuseReload();
		$this->watch(['198.51.100.10']);
		$this->begin('label');
		$this->update(['Stay' => "198.51.100.10\n"]);
		$this->assertCovered();
		$this->assertStringContainsString('reload-REFUSED', $this->steps(), $this->steps());
		$this->assertKilled('pfB_Label_v4');
		$this->assertNotKilled('pfB_Stay_v4');
		$this->assertAddressBlocked('198.51.100.10', 'pfB_Stay_v4');
	}

	public function testWhenPfCannotBeReadNoTableIsKilled(): void
	{
		$this->changed('v4', 5);
		$this->plant('pfB_Stray_v4', "192.0.2.9\n");
		file_put_contents("{$this->dir}/pf-unreadable", "1\n");
		$this->setLimit(5);
		$this->begin('unreadable');
		$this->update($this->rows('v4', TRUE, TRUE), 'v4');
		$this->assertCovered();
		$steps = $this->steps();
		$this->assertStringNotContainsString('STEP kill ', $steps, $steps);
		$this->assertFileExists("{$this->dir}/kernel/pfB_Owner_v4");
		$this->assertFileExists("{$this->dir}/kernel/pfB_Gone_v4");
		$this->assertFileExists("{$this->dir}/kernel/pfB_Stray_v4");
		$this->assertStringNotContainsString('still block', $this->logText());
		$this->assertAddressBlocked('198.51.100.1', 'pfB_Owner_v4');
		$this->assertAddressBlocked('10.1.0.1', 'pfB_Gone_v4');
	}

	public function testAnOpenApplyEntryStaysWhileABlockRuleNamesTheTable(): void
	{
		$this->plant('pfB_Old_v4', "198.51.100.10\n");
		$this->plant('pfB_Other_v4', "203.0.113.10\n");
		$this->rules("block drop in log quick on vtnet0 inet from <pfB_Old_v4:1> to any label \"USER_RULE: pfB_Old_v4 auto rule\"\n");
		$msg = '[pfctl] op=replace table=pfB_Old_v4 failed (rc=1)';
		$other = '[pfctl] op=replace table=pfB_Other_v4 failed (rc=1)';
		pfb_sync_status_open('ip', 'pfB_Old_v4', 'apply', $msg, $this->dir, static fn (): int => 1000);
		pfb_sync_status_open('ip', 'pfB_Other_v4', 'apply', $other, $this->dir, static fn (): int => 1000);
		$before = pfb_sync_status_list_open($this->dir, 'ip');
		$this->assertCount(2, $before);
		@unlink("{$this->dir}/pfctl.log");
		@unlink($GLOBALS['pfb']['log']);

		pfb_ip_apply_retry('pfB_Old_v4');

		$open = pfb_sync_status_list_open($this->dir, 'ip');
		$this->assertCount(2, $open);
		$this->assertSame($before[0], $open[0]);
		$this->assertFileExists("{$this->dir}/kernel/pfB_Old_v4");
		$pf = $this->pfctlLog();
		$this->assertStringContainsString("-sr\n", $pf);
		$this->assertStringNotContainsString('-T kill', $pf);
		$this->assertStringNotContainsString('[pfctl]', $this->logText());

		file_put_contents("{$this->dir}/pf-unreadable", "1\n");
		pfb_ip_apply_retry('pfB_Other_v4');
		$this->assertFileExists("{$this->dir}/kernel/pfB_Other_v4", 'a rule may block with it as long as pf cannot be read');
		unlink("{$this->dir}/pf-unreadable");

		pfb_ip_apply_retry('pfB_Other_v4');

		$this->assertFileDoesNotExist("{$this->dir}/kernel/pfB_Other_v4");
		$this->assertStringContainsString('-t pfB_Other_v4 -T kill', $this->pfctlLog());
		$left = pfb_sync_status_list_open($this->dir, 'ip');
		$this->assertCount(1, $left);
		$this->assertSame('pfB_Old_v4', $left[0]['item']);
		$this->assertSame($msg, $left[0]['message']);

		$this->rules("pass in quick on em1 inet from <pfB_Old_v4:1> to any\n");
		pfb_ip_apply_retry('pfB_Old_v4');
		$this->assertFileDoesNotExist("{$this->dir}/kernel/pfB_Old_v4");
		$this->assertStringContainsString('-t pfB_Old_v4 -T kill', $this->pfctlLog());
		$this->assertSame([], pfb_sync_status_list_open($this->dir, 'ip'));
	}

	/** A list that the user empties: Later still lists its shared addresses, and takes them over with the reload. */
	public function testTheTableOfAnEmptiedListStaysUntilTheReloadLoads(): void
	{
		$this->setLimit(1000);
		$rows = $this->rows('v4', FALSE);
		$this->update($rows);
		$this->assertAddressBlocked('198.51.100.1', 'pfB_Owner_v4');

		$this->setLimit(5);
		$this->watch(['198.51.100.1', '198.51.100.2']);
		$this->begin('emptied');
		$this->update(['Owner' => ''] + $rows);
		$this->assertCovered();
		$this->assertNotKilled('pfB_Owner_v4');
		$this->assertAddressBlocked('198.51.100.1', 'pfB_Owner_v4');

		$this->setLimit(1000);
		$this->begin('emptied-room');
		$this->update(['Owner' => '', 'Extra' => "192.0.2.77\n"] + $rows);
		$this->assertCovered();
		$this->assertAddressBlocked('198.51.100.1', 'pfB_Later_v4');
		$this->assertFileDoesNotExist("{$this->dir}/kernel/pfB_Owner_v4", 'its own address is not blocked any more');
	}

	public function testTheAliasOfAnEmptiedListGoesWithTheReload(): void
	{
		$this->setLimit(1000);
		$rows = ['Mine' => "198.51.100.40\n", 'Watch' => "198.51.100.41\n"];
		$this->update($rows, actions: ['Mine' => 'Alias_Deny']);
		$this->assertFileExists("{$this->dir}/kernel/pfB_Mine_v4");
		$this->rules("block drop in quick on vtnet0 inet from <pfB_Mine_v4:1> to any label \"USER_RULE: mine\"\n");

		$this->begin('alias-emptied');
		$this->update(['Mine' => ''] + $rows, actions: ['Mine' => 'Alias_Deny']);
		$this->assertStringContainsString('reload-commit', $this->steps(), 'the change reaches pf at once');
		$this->assertFileDoesNotExist("{$this->dir}/kernel/pfB_Mine_v4");
	}

	/** No file of the list is left, so nothing else asks for a filter reload. */
	public function testAnEmptiedListWithoutAFileIsReloadedAway(): void
	{
		$this->setLimit(1000);
		$rows = ['Mine' => "198.51.100.40\n", 'Watch' => "198.51.100.41\n"];
		$this->update($rows, actions: ['Mine' => 'Alias_Deny']);
		$this->rules("block drop in quick on vtnet0 inet from <pfB_Mine_v4:1> to any label \"USER_RULE: mine\"\n");
		foreach (glob("{$this->dir}/deny/Mine*") ?: [] as $file) {
			unlink($file);
		}

		$this->begin('alias-emptied');
		$this->update(['Mine' => ''] + $rows, actions: ['Mine' => 'Alias_Deny']);
		$this->assertStringContainsString('reload-commit', $this->steps());
		$this->assertFileDoesNotExist("{$this->dir}/kernel/pfB_Mine_v4");
	}

	/** The group stays configured without a source. Only the Update that drops its alias asks for a reload. */
	public function testAnEmptiedListAsksForAReloadOnceWhilePfRefuses(): void
	{
		$this->setLimit(1000);
		$rows = ['Mine' => "198.51.100.40\n", 'Watch' => "198.51.100.41\n"];
		$this->update($rows, actions: ['Mine' => 'Alias_Deny']);
		$this->rules("block drop in quick on vtnet0 inet from <pfB_Mine_v4:1> to any label \"USER_RULE: mine\"\n");
		foreach (glob("{$this->dir}/deny/Mine*") ?: [] as $file) {
			unlink($file);
		}
		$this->refuseReload();

		$this->begin('alias-emptied');
		$this->update(['Mine' => ''] + $rows, actions: ['Mine' => 'Alias_Deny']);
		$this->assertStringContainsString('reload-REFUSED', $this->steps());
		$this->assertFileExists("{$this->dir}/kernel/pfB_Mine_v4");

		$this->begin('next');
		$this->update(['Mine' => ''] + $rows, actions: ['Mine' => 'Alias_Deny']);
		$this->assertStringNotContainsString('reload-begin', $this->steps());
		$this->assertFileExists("{$this->dir}/kernel/pfB_Mine_v4", 'the loaded rule still blocks with it');
	}

	public function testAnEmptyGroupAsksForNoReloadWhilePfCannotBeRead(): void
	{
		$this->setLimit(1000);
		$rows = ['Mine' => '', 'Watch' => "198.51.100.41\n"];
		$this->update($rows);
		file_put_contents("{$this->dir}/pf-unreadable", "1\n");

		$this->begin('unreadable');
		$this->update($rows);
		$this->assertStringNotContainsString('reload-begin', $this->steps());
	}

	public function testAnAggregateThatIsSwitchedOffIsReloadedAway(): void
	{
		$name = 'pfB_Deny_Aggregated_v4';
		$this->setLimit(1000);
		$rows = ['Watch' => "198.51.100.41\n"];
		$this->update($rows);
		file_put_contents("{$GLOBALS['pfb']['aliasdir']}/{$name}.txt", "198.51.100.10\n");
		$this->plant($name, "198.51.100.10\n");
		$aliases   = config_get_path('aliases/alias', []);
		$aliases[] = ['name' => $name, 'type' => 'urltable', 'url' => "https://127.0.0.1/pfblockerng/pfblockerng.php?pfb={$name}",
			'updatefreq' => '32', 'address' => '', 'descr' => 'pfBlockerNG Deny Aggregated Alias [ v4 ]', 'detail' => 'DO NOT EDIT THIS ALIAS'];
		config_set_path('aliases/alias', $aliases);
		$this->rules("block drop in quick on vtnet0 inet from <{$name}:1> to any label \"USER_RULE: mine\"\n");

		$this->begin('aggregate-off');
		$this->update($rows);
		$this->assertStringContainsString('reload-commit', $this->steps());
		$this->assertFileDoesNotExist("{$this->dir}/kernel/{$name}");

		$this->rules("pass in quick on em1 inet from any to any\n");
		$this->begin('next');
		$this->update($rows);
		$this->assertStringNotContainsString('reload-begin', $this->steps(), 'only the Update that drops the table reloads');
	}

	public function testTheTableOfAnAggregateThatIsSwitchedOffStaysWhileALoadedRuleBlocksWithIt(): void
	{
		$name = 'pfB_Deny_Aggregated_v4';
		$pfb  = &$GLOBALS['pfb'];
		$pfb['agg_types'] = [];
		$touch = function () use ($name, $pfb): void {
			file_put_contents("{$pfb['aliasdir']}/{$name}.txt", "198.51.100.10\n");
			$this->plant($name, "198.51.100.10\n");
		};
		$build = static function (): void {
			$a = $b = $c = $d = [];
			pfb_build_aggregate_aliases($a, $b, $c, $d);
		};

		$touch();
		$this->rules("block drop in quick on vtnet0 inet from <{$name}:1> to any label \"USER_RULE: mine\"\n");
		$build();
		$this->assertFileExists("{$this->dir}/kernel/{$name}");

		$touch();
		$this->rules("pass in quick on em1 inet from any to any\n");
		$build();
		$this->assertFileDoesNotExist("{$this->dir}/kernel/{$name}");
	}

	public function testSwitchingThePackageOffKeepsTablesUntilTheReloadRemovesTheRules(): void
	{
		$this->setLimit(1000);
		$rows = $this->rows('v4', FALSE);
		$this->update($rows);
		$this->assertStringContainsString('pfB_Owner_v4', (string) file_get_contents("{$this->dir}/ruled"));

		$this->setLimit(1);
		$this->watch($this->watched('v4'));
		PfbConfig::writeSystem('gen/enable_cb', '');
		$this->begin('off');
		$this->update($rows);
		$this->assertCovered();
		$this->assertFileExists("{$this->dir}/kernel/pfB_Owner_v4");

		$this->plant('pfB_Stray_v4', "192.0.2.9\n");
		$this->begin('off-again');
		$this->update($rows);
		$this->assertCovered();
		$this->assertKilled('pfB_Stray_v4');
		$this->assertNotKilled('pfB_Owner_v4');
		$this->assertNotKilled('pfB_Gone_v4');
		$log = $this->logText();
		$this->assertStringContainsString($this->keepLine('pfB_Owner_v4'), $log);
		$this->assertAddressBlocked('198.51.100.1', 'pfB_Owner_v4');
		$this->assertAddressBlocked('10.1.0.1', 'pfB_Gone_v4');

		$this->setLimit(1000);
		file_put_contents("{$this->dir}/watch", '');
		$this->begin('off-room');
		$this->update($rows);
		$this->assertReloadKilled('pfB_Owner_v4');
		$this->assertReloadKilled('pfB_Gone_v4');
		$this->assertSame([], $this->kernelTables());
		$this->assertSame('', $this->linesOf("{$this->dir}/ruled"));

		$this->plant('pfB_Left_v4', "192.0.2.9\n");
		$this->begin('left');
		$this->update($rows);
		$this->assertKilled('pfB_Left_v4');
	}

	public function testUninstallKeepsTablesTheLoadedRulesBlockWithUntilTheRemovalKillsThem(): void
	{
		$this->setLimit(1000);
		$rows = $this->rows('v4', FALSE);
		$this->update($rows);
		$this->setLimit(1);
		$this->watch($this->watched('v4'));
		$this->begin('remove');
		$this->update($rows, 'v4', TRUE);
		$this->assertCovered();
		$this->assertFileExists("{$this->dir}/kernel/pfB_Owner_v4");

		$this->plant('pfB_Stray_v4', "192.0.2.9\n");
		$this->begin('remove-again');
		$this->update($rows, 'v4', TRUE);
		$this->assertCovered();
		$this->assertKilled('pfB_Stray_v4');
		$this->assertNotKilled('pfB_Owner_v4');
		$this->assertStringContainsString($this->keepLine('pfB_Owner_v4'), $this->logText());
		$this->assertAddressBlocked('198.51.100.1', 'pfB_Owner_v4');

		file_put_contents("{$this->dir}/watch", '');
		$tables = [];
		exec("{$GLOBALS['pfb']['pfctl']} -s Tables | {$GLOBALS['pfb']['grep']} '^pfB_'", $tables);
		foreach ($tables as $table) {
			pfb_pfctl_table_op($table, 'kill');
		}
		$this->assertKilled('pfB_Owner_v4');
		$this->assertKilled('pfB_Gone_v4');
		$this->assertSame([], $this->kernelTables());
	}
}
