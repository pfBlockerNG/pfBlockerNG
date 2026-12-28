<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * issue #5680: with De-Duplication on, a Deny continent's alias file and table keep addresses the De-Duplication pass
 * removed from its continent file. That file is published before the pass, and nothing publishes it again.
 *
 * Real passes on a temp tree (UpdatePassTrait) plus the real recompute. Top Spammers is the earlier Deny continent,
 * Africa the later one. A booting process returns before GeoIP, so the empty-table pass is the one that runs once the
 * tables are gone. A save does not itself recompute or write a continent alias file.
 *
 * issue #5917: a changed IPv6 Deny continent requests that pass only when De-Duplication is on.
 * With it off, an IPv6 change does not start it. Only an earlier continent can empty a later one.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class GeoipDedupAliasTest extends TestCase
{
	use UpdatePassTrait;

	private const PKG = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.sh';

	private function deDuplicationOn(): void
	{
		PfbConfig::write('ip/enable_dup', PfbToggle::On);
	}

	/** One Deny continent whose country file is $body. */
	private function continent(string $name, string $iso, string $body, string $vtype = '_v4', string $action = 'Deny_Both'): void
	{
		$key = 'pfblockerng' . strtolower(str_replace(' ', '', $name));
		$GLOBALS['pfb']['ccdir']     = "{$this->dir}/cc";
		$GLOBALS['pfb']['geoip_tmp'] = "{$this->dir}/pfb_continent";
		@mkdir("{$this->dir}/cc", 0755, TRUE);
		$family = $vtype === '_v6' ? '6' : '4';
		file_put_contents("{$this->dir}/cc/{$iso}_v{$family}.txt", $body);
		config_set_path("installedpackages/{$key}/config/0", [
			'action' => $action, 'countries4' => $family === '4' ? $iso : '', 'countries6' => $family === '6' ? $iso : '',
			'aliaslog' => 'enabled', 'stateremoval' => 'enabled', 'autoproto_in' => '', 'agateway_in' => 'default', 'aaddr_in' => '',
			'aports_in' => '', 'autoproto_out' => '', 'agateway_out' => 'default', 'aaddr_out' => '', 'aports_out' => '',
		]);
	}

	/** Top holds $top; Africa holds $later and is the continent De-Duplication trims. */
	private function pair(string $top, string $later, string $vtype = '_v4'): void
	{
		$this->deDuplicationOn();
		$this->continent('Top Spammers', 'TS', $top, $vtype);
		$this->continent('Africa', 'ZZ', $later, $vtype);
		$this->arm();
	}

	/** Point this pass's recompute at the temp tree and record each table load from the alias file it reads. */
	private function arm(): void
	{
		$GLOBALS['pfb']['snapdir']     = "{$this->dir}/snapshot";
		$GLOBALS['pfb']['matchgendir'] = "{$this->dir}/match/generated";
		@mkdir($GLOBALS['pfb']['snapdir'], 0755, TRUE);
		@mkdir($GLOBALS['pfb']['matchgendir'], 0755, TRUE);
		$this->writeGrepcidr();
		$this->writeWrapper();
		$this->recordPfctl();
	}

	private function writeGrepcidr(): void
	{
		// grepcidr -vf: host lines of the target not contained in the patterns. rc 1 when nothing is printed.
		file_put_contents("{$this->dir}/bin/grepcidr", <<<'SH'
#!/bin/sh
[ "$1" = -vf ] || exit 2
LC_ALL=C awk -v patfile="$2" '
function ip2int(ip,   a) { split(ip, a, "."); return (a[1]*16777216) + (a[2]*65536) + (a[3]*256) + a[4] }
function net(ipint, bits,   div) { div = 2 ^ (32 - bits); return int(ipint / div) }
BEGIN {
	while ((getline line < patfile) > 0) {
		sub(/\r$/, "", line)
		if (line ~ /^[ \t]*$/) continue
		if (index(line, ":")) { split(line, hp, "/"); v6[line] = 1; v6[hp[1]] = 1; continue }
		split(line, parts, "/")
		n++
		pbits[n] = (parts[2] == "" ? 32 : parts[2] + 0)
		pnet[n] = net(ip2int(parts[1]), pbits[n])
	}
	close(patfile)
}
index($0, ":") {
	split($0, tp, "/")
	if (($0 in v6) || (tp[1] in v6)) next
	print; out++; next
}
n == 0 { next }
{
	if ($0 == "") { print; next }
	split($0, tp, "/")
	matched = 0
	for (i = 1; i <= n; i++) if (net(ip2int(tp[1]), pbits[i]) == pnet[i]) { matched = 1; break }
	if (!matched) { print; out++ }
}
END { if (n == 0 || !out) exit 1 }
' "$3"
SH);
		chmod("{$this->dir}/bin/grepcidr", 0755);
	}

	private function writeWrapper(): void
	{
		$pkg   = escapeshellarg(self::PKG);
		$deny  = escapeshellarg($GLOBALS['pfb']['denydir'] . '/');
		$snap  = escapeshellarg($GLOBALS['pfb']['snapdir'] . '/');
		$orig  = escapeshellarg($GLOBALS['pfb']['origdir'] . '/');
		$gen   = escapeshellarg($GLOBALS['pfb']['matchgendir'] . '/');
		$match = escapeshellarg($GLOBALS['pfb']['matchdir'] . '/');
		$perm  = escapeshellarg($GLOBALS['pfb']['permitdir'] . '/');
		$nat   = escapeshellarg($GLOBALS['pfb']['nativedir'] . '/');
		$dns   = escapeshellarg($GLOBALS['pfb']['dnsdir'] . '/');
		$alias = escapeshellarg($GLOBALS['pfb']['aliasdir'] . '/');
		$close = escapeshellarg($this->closeAliasFlag());
		$pfctl = escapeshellarg($GLOBALS['pfb']['pfctl']);
		$db    = escapeshellarg($this->dir);
		$grep  = escapeshellarg("{$this->dir}/bin/grepcidr");
		$wrap  = "{$this->dir}/bin/pfblockerng-under-test.sh";
		file_put_contents($wrap, <<<SH
#!/bin/sh
case "\$1" in
recompute)
	# This arm runs between the two publications. The flag closes the folder once, so the second write fails.
	if [ -f {$close} ]; then
		chmod 0555 {$alias}
		rm -f {$close}
	fi
	PFB_SOURCED=1
	. {$pkg}
	pfbdeny={$deny}
	pfbsnap={$snap}
	pfborig={$orig}
	pfbmatchgen={$gen}
	masterfile={$db}/masterfile
	mastercat={$db}/mastercat
	errorlog={$db}/error.log
	pfbcustomlists={$db}/pfb_recompute_custom.lists
	tmpdir={$db}/rectmp
	mkdir -p "\$tmpdir"
	pathgrepcidr={$grep}
	pfb_recompute "\$@"
	exit \$?
	;;
closing)
	PFB_SOURCED=1
	. {$pkg}
	pfbdeny={$deny}
	pfbsnap={$snap}
	pfborig={$orig}
	pfbmatch={$match}
	pfbmatchgen={$gen}
	pfbpermit={$perm}
	pfbnative={$nat}
	pfbdomain={$dns}
	pfsensealias={$alias}
	masterfile={$db}/masterfile
	mastercat={$db}/mastercat
	errorlog={$db}/error.log
	pfbcustomlists={$db}/pfb_recompute_custom.lists
	tmpdir={$db}/rectmp
	mkdir -p "\$tmpdir"
	pathpfctl={$pfctl}
	ip_placeholder="\${PFB_IP_PLACEHOLDER:-127.1.7.7}"
	alias="\$2"
	emptyfiles
	closingprocess
	exit 0
	;;
esac
exit 0
SH);
		chmod($wrap, 0755);
		$GLOBALS['pfb']['script'] = $wrap;
	}

	/** pf lists $tables. A replace copies the alias file it was given, which is what the table was loaded from. */
	private function recordPfctl(): void
	{
		$dir = escapeshellarg($this->dir);
		file_put_contents("{$this->dir}/bin/pfctl.sh", <<<SH
#!/bin/sh
echo "\$*" >> {$dir}/pfctl.log
[ "\$1" = -s ] && cat {$dir}/tables 2>/dev/null
if [ "\$1" = -t ] && [ "\$4" = show ]; then
	if [ -f {$dir}/show."\$2" ]; then cat {$dir}/show."\$2"
	elif grep -qx "\$2" {$dir}/tables 2>/dev/null; then echo 192.0.2.1
	fi
fi
if [ "\$1" = -t ] && [ "\$4" = replace ] && [ "\$5" = -f ]; then cp "\$6" {$dir}/loaded."\$2"; fi
exit 0
SH);
		chmod("{$this->dir}/bin/pfctl.sh", 0755);
	}

	/** The named tables hold an address, so this pass does not treat them as empty. */
	private function hold(string ...$tables): void
	{
		file_put_contents("{$this->dir}/tables", implode("\n", $tables) . "\n");
		$this->recordPfctl();
	}

	/** @param array<string, mixed> ...$groups */
	private function pass(string $cron, array ...$groups): void
	{
		config_set_path('installedpackages/pfblockernglistsv4/config', $groups);
		$GLOBALS['pfb']['filter_configure_sync'] = "{$this->dir}/bin/reload.sh";
		@unlink("{$this->dir}/reload.log");
		@unlink("{$this->dir}/pfctl.log");
		@unlink($GLOBALS['pfb']['log']);
		pfb_mark_pending_changes();
		sync_package_pfblockerng($cron);
		if (str_contains((string) @file_get_contents($GLOBALS['pfb']['log']), 'applying Filter Reload')) {
			$log = "{$this->dir}/reload.log";
			for ($i = 0; $i < 300 && !is_file($log); $i++) {
				usleep(100000);
			}
		}
	}

	/** @return list<string> */
	private function setOf(string $path): array
	{
		return pfb_canonical_alias_set((string) @file_get_contents($path));
	}

	private function log(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	private function pfctlLog(): string
	{
		return (string) @file_get_contents("{$this->dir}/pfctl.log");
	}

	/** The continent file, its alias file and the table loaded from that file are all $expect. */
	private function assertHolds(string $alias, array $expect): void
	{
		$deny   = $this->setOf("{$this->dir}/deny/{$alias}.txt");
		$file   = $this->setOf("{$this->dir}/aliastables/{$alias}.txt");
		$loaded = $this->setOf("{$this->dir}/loaded.{$alias}");
		$this->assertSame($expect, $deny, "de-duplication left {$alias} as [" . implode(' ', $expect) . "]; the continent file is [" . implode(' ', $deny) . ']');
		$this->assertSame($expect, $file, "the alias file of {$alias} is [" . implode(' ', $file) . ']');
		$this->assertSame($expect, $loaded, "the table of {$alias} was loaded from [" . implode(' ', $loaded) . ']');
	}

	public function testAnUpdatePublishesTheContinentAliasTheDeDuplicationPassLeft(): void
	{
		$this->pair("192.0.2.7\n", "192.0.2.7\n192.0.2.8\n");
		$group = self::group('Watch', 'Alias_Deny', '192.0.2.1');
		$this->pass('', $group);

		$this->assertHolds('pfB_Africa_v4', ['192.0.2.8']);
		$this->assertSame(['192.0.2.7'], $this->setOf("{$this->dir}/aliastables/pfB_Top_v4.txt"), 'the earlier continent keeps its own address');

		// Nothing changed: the next pass does not publish or load the continent again.
		$this->hold('pfB_Top_v4', 'pfB_Africa_v4', 'pfB_Watch_v4');
		@unlink("{$this->dir}/loaded.pfB_Africa_v4");
		$this->pass('', $group);
		$this->assertStringNotContainsString('Changes found', $this->log(), 'nothing changed, so the continent is not published again');
		$this->assertStringNotContainsString('-t pfB_Africa_v4 -T replace', $this->pfctlLog(), 'and its table is not loaded again');
		$this->assertSame(['192.0.2.8'], $this->setOf("{$this->dir}/aliastables/pfB_Africa_v4.txt"), 'the alias file stays as the pass left it');
	}

	public function testAScheduledPassPublishesTheContinentAliasTheDeDuplicationPassLeft(): void
	{
		$this->pair("192.0.2.7\n", "192.0.2.7\n192.0.2.8\n");
		$this->pass('cron', self::group('Watch', 'Alias_Deny', '192.0.2.1'));

		$this->assertHolds('pfB_Africa_v4', ['192.0.2.8']);
	}

	public function testAGeoipChangePublishesTheOtherContinentAliasTheDeDuplicationPassLeft(): void
	{
		$this->pair("192.0.2.7\n", "192.0.2.8\n192.0.2.9\n");
		$group = self::group('Watch', 'Alias_Deny', '192.0.2.1');
		$this->pass('', $group);
		$this->assertSame(['192.0.2.8', '192.0.2.9'], $this->setOf("{$this->dir}/deny/pfB_Africa_v4.txt"), 'before: Africa keeps both addresses');
		$this->assertSame(['192.0.2.8', '192.0.2.9'], $this->setOf("{$this->dir}/aliastables/pfB_Africa_v4.txt"), 'before: its alias file already matches');

		// Only the earlier continent's country file gains an address Africa holds. Africa's own file is unchanged.
		$this->hold('pfB_Top_v4', 'pfB_Africa_v4', 'pfB_Watch_v4');
		file_put_contents("{$this->dir}/cc/TS_v4.txt", "192.0.2.7\n192.0.2.8\n");
		@unlink("{$this->dir}/loaded.pfB_Africa_v4");
		$this->pass('', $group);

		$this->assertHolds('pfB_Africa_v4', ['192.0.2.9']);
	}

	public function testAnEmptyTablePassPublishesTheContinentAliasTheDeDuplicationPassLeft(): void
	{
		$this->pair("192.0.2.7\n", "192.0.2.7\n192.0.2.8\n");
		$group = self::group('Watch', 'Alias_Deny', '192.0.2.1');
		$this->pass('', $group);

		// The continent tables are absent, as they are on the pass after a reboot. The country files are unchanged.
		$this->hold('pfB_Watch_v4');
		@unlink("{$this->dir}/loaded.pfB_Africa_v4");
		$this->pass('', $group);

		$this->assertHolds('pfB_Africa_v4', ['192.0.2.8']);
	}

	public function testASaveLeavesTheContinentAliasTheDeDuplicationPassLeft(): void
	{
		$this->pair("192.0.2.7\n", "192.0.2.7\n192.0.2.8\n");
		$group = self::group('Watch', 'Alias_Deny', '192.0.2.1');
		$this->pass('', $group);
		$this->assertSame(['192.0.2.8'], $this->setOf("{$this->dir}/deny/pfB_Africa_v4.txt"), 'de-duplication left Africa as 192.0.2.8');

		// The tables are present, so a save does not take the empty-table copy of the continent file.
		$this->hold('pfB_Top_v4', 'pfB_Africa_v4', 'pfB_Watch_v4');
		$GLOBALS['pfb']['save'] = TRUE;
		$this->pass('', $group);

		$this->assertSame(['192.0.2.8'], $this->setOf("{$this->dir}/aliastables/pfB_Africa_v4.txt"),
		    'a save leaves the alias file as the de-duplication pass published it; it is [' . implode(' ', $this->setOf("{$this->dir}/aliastables/pfB_Africa_v4.txt")) . ']');
		$this->assertStringNotContainsString('-t pfB_Africa_v4 -T replace', $this->pfctlLog(), 'a save loads no continent table');
	}

	public function testAnIpv6UpdatePublishesTheContinentAliasTheDeDuplicationPassLeft(): void
	{
		$this->pair("2001:db8::7\n", "2001:db8::7\n2001:db8::8\n", '_v6');
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));

		$this->assertHolds('pfB_Africa_v6', ['2001:db8::8']);
	}

	/** The recompute arm closes the alias folder when this flag is present, then removes it. */
	private function closeAliasFlag(): string
	{
		return "{$this->dir}/close-alias";
	}

	public function testAFailedSecondWriteDropsTheSavedDataSoTheNextUpdatePublishesIt(): void
	{
		if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
			$this->markTestSkipped('root writes into a folder of mode 0555; the ci image runs as root');
		}
		$this->pair("192.0.2.7\n", "192.0.2.7\n192.0.2.8\n");
		$group = self::group('Watch', 'Alias_Deny', '192.0.2.1');
		$dir   = "{$this->dir}/aliastables";
		touch($this->closeAliasFlag());
		try {
			$this->pass('', $group);
			$this->assertSame(0555, fileperms($dir) & 0777, 'the alias folder was closed after the first publication');
			chmod($dir, 0755);
			$this->assertSame(['192.0.2.7', '192.0.2.8'], $this->setOf("{$dir}/pfB_Africa_v4.txt"),
			    'the second write failed, so the alias file still holds both addresses');
			$this->assertFileDoesNotExist("{$this->dir}/orig/pfB_Africa_v4.orig",
			    'a failed publication drops the saved continent data, so the next update publishes again');

			$this->hold('pfB_Top_v4', 'pfB_Africa_v4', 'pfB_Watch_v4');
			@unlink("{$this->dir}/loaded.pfB_Africa_v4");
			$this->pass('', $group);
			$this->assertHolds('pfB_Africa_v4', ['192.0.2.8']);
		} finally {
			@chmod($dir, 0755);
		}
	}

	public function testAnEmptiedContinentPublishesThePlaceholder(): void
	{
		$this->pair("192.0.2.7\n", "192.0.2.7\n");
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));

		$this->assertHolds('pfB_Africa_v4', ['127.1.7.7']);
	}

	public function testAnEmptyTablePassKeepsThePlaceholderAnEmptiedContinentPublished(): void
	{
		$this->pair("192.0.2.7\n", "192.0.2.7\n");
		$group = self::group('Watch', 'Alias_Deny', '192.0.2.1');
		$this->pass('', $group);

		// The continent tables are absent. The country files are unchanged.
		$this->hold('pfB_Watch_v4');
		@unlink("{$this->dir}/loaded.pfB_Africa_v4");
		$this->pass('', $group);

		$this->assertHolds('pfB_Africa_v4', ['127.1.7.7']);
	}

	public function testAnEmptiedIpv6ContinentPublishesThePlaceholder(): void
	{
		$this->pair("2001:db8::7\n", "2001:db8::7\n", '_v6');
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));

		$this->assertSame(['::127.1.7.7'], $this->setOf("{$this->dir}/aliastables/pfB_Africa_v6.txt"),
		    'an emptied IPv6 continent publishes the placeholder');
		$this->assertSame(['::127.1.7.7'], $this->setOf("{$this->dir}/loaded.pfB_Africa_v6"),
		    'and its table is loaded from that placeholder');
	}

	/** @return array<string, array{string, string, string}> */
	public static function familyProvider(): array
	{
		return ['IPv4' => ['_v4', '192.0.2.7', '192.0.2.8'], 'IPv6' => ['_v6', '2001:db8::7', '2001:db8::8']];
	}

	/** Update with De-Duplication on, then the settings of the next Update; no country file and no group changes. */
	private function trimAfrica(string $vtype, string $shared, string $own): void
	{
		$this->pair("{$shared}\n", "{$shared}\n{$own}\n", $vtype);
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));
		$this->assertHolds("pfB_Africa{$vtype}", [$own]);
		$this->hold("pfB_Top{$vtype}", "pfB_Africa{$vtype}", 'pfB_Watch_v4');
	}

	private function assertAQuietPassRecomputesNothing(string $vtype): void
	{
		@unlink("{$this->dir}/loaded.pfB_Africa{$vtype}");
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));
		$this->assertStringNotContainsString('===[ Recompute Stats', $this->log(), 'nothing changed since, so no list is built again');
		$this->assertFileDoesNotExist("{$this->dir}/loaded.pfB_Africa{$vtype}", 'and no table is loaded again');
	}

	/** issue #6007: no feed changes, so only the setting itself can start the pass that gives the rows back. */
	#[DataProvider('familyProvider')]
	public function testTurningDeDuplicationOffGivesTheRowsBackAndTurningItOnTakesThemAgain(string $vtype, string $shared, string $own): void
	{
		$this->trimAfrica($vtype, $shared, $own);

		PfbConfig::write('ip/enable_dup', PfbToggle::Off);
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));
		$this->assertHolds("pfB_Africa{$vtype}", [$shared, $own]);
		$this->assertAQuietPassRecomputesNothing($vtype);

		PfbConfig::write('ip/enable_dup', PfbToggle::On);
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));
		$this->assertHolds("pfB_Africa{$vtype}", [$own]);
		$this->assertAQuietPassRecomputesNothing($vtype);
	}

	/** issue #6007: with pMax on, the IPv4 pass goes on under it; IPv6 has no Reputation, and gets its rows back too. */
	#[DataProvider('familyProvider')]
	public function testTurningDeDuplicationOffWithPmaxOnGivesTheRowsBack(string $vtype, string $shared, string $own): void
	{
		PfbConfig::write('rep/enable_pdup', PfbToggle::On);
		config_set_path('installedpackages/pfblockerngreputation/config/0/p24_pmax_var', '50');
		$this->trimAfrica($vtype, $shared, $own);

		PfbConfig::write('ip/enable_dup', PfbToggle::Off);
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));
		$this->assertHolds("pfB_Africa{$vtype}", [$shared, $own]);
		$this->assertAQuietPassRecomputesNothing($vtype);
	}

	/** issue #6007: an earlier version left no record of its settings; its De-Duplication was turned off before the upgrade. */
	#[DataProvider('familyProvider')]
	public function testTheFirstUpdateAfterAnUpgradeGivesTheRowsBack(string $vtype, string $shared, string $own): void
	{
		$this->trimAfrica($vtype, $shared, $own);
		array_map('unlink', glob("{$this->dir}/snapshot/recompute_*.state") ?: []);

		PfbConfig::write('ip/enable_dup', PfbToggle::Off);
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));
		$this->assertHolds("pfB_Africa{$vtype}", [$shared, $own]);
		$this->assertAQuietPassRecomputesNothing($vtype);
	}

	/** issue #6007: Reputation starts the IPv4 pass itself here, as a list changed. IPv6 had its rows back already. */
	public function testAnUpdateWithAChangedListGivesTheContinentItsRowsBackToo(): void
	{
		PfbConfig::write('rep/enable_pdup', PfbToggle::On);
		config_set_path('installedpackages/pfblockerngreputation/config/0/p24_pmax_var', '50');
		$this->trimAfrica('_v4', '192.0.2.7', '192.0.2.8');
		file_put_contents("{$this->dir}/snapshot/recompute_v6.state", "end\n");

		PfbConfig::write('ip/enable_dup', PfbToggle::Off);
		touch("{$this->dir}/deny/Watch_custom_v4.update");
		$this->pass('', self::group('Watch', 'Alias_Deny', "192.0.2.1\n192.0.2.3"));
		$this->assertSame(['192.0.2.1', '192.0.2.3'], $this->setOf("{$this->dir}/deny/Watch_custom_v4.txt"), 'the changed list was built');
		$this->assertHolds('pfB_Africa_v4', ['192.0.2.7', '192.0.2.8']);
	}

	/** issue #6007: each family reads its own record; here the IPv4 lists were built without De-Duplication already. */
	public function testIpv6GetsItsRowsBackWhenOnlyItsOwnRecordNamesDeDuplication(): void
	{
		$this->trimAfrica('_v6', '2001:db8::7', '2001:db8::8');
		file_put_contents("{$this->dir}/snapshot/recompute_v4.state", "end\n");

		PfbConfig::write('ip/enable_dup', PfbToggle::Off);
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));
		$this->assertHolds('pfB_Africa_v6', ['2001:db8::7', '2001:db8::8']);
	}

	/** issue #6007: a Save and a disabled package build no list, so the next Update gives the rows back. */
	#[DataProvider('familyProvider')]
	public function testASaveAndADisabledPackageLeaveTheRowsToTheNextUpdate(string $vtype, string $shared, string $own): void
	{
		$this->trimAfrica($vtype, $shared, $own);

		PfbConfig::write('ip/enable_dup', PfbToggle::Off);
		$GLOBALS['pfb']['save'] = TRUE;
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));
		$this->assertSame([$own], $this->setOf("{$this->dir}/deny/pfB_Africa{$vtype}.txt"));

		$GLOBALS['pfb']['save'] = FALSE;
		PfbConfig::write('gen/enable_cb', PfbToggle::Off);
		PfbConfig::write('gen/pfb_keep', PfbToggle::On);
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));
		$this->assertStringNotContainsString('===[ Recompute Stats', $this->log(), 'a disabled package builds no list');

		PfbConfig::write('gen/enable_cb', PfbToggle::On);
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));
		$this->assertHolds("pfB_Africa{$vtype}", [$shared, $own]);
	}

	/** issue #6007: an install that never had De-Duplication or Reputation on builds no list again. */
	public function testAnInstallWithTheSettingsAlwaysOffRecomputesNothing(): void
	{
		$this->continent('Top Spammers', 'TS', "192.0.2.7\n");
		$this->continent('Africa', 'ZZ', "192.0.2.7\n192.0.2.8\n");
		$this->arm();
		$this->pass('', self::group('Watch', 'Alias_Deny', '192.0.2.1'));
		$this->assertStringNotContainsString('===[ Recompute Stats', $this->log());
		$this->hold('pfB_Top_v4', 'pfB_Africa_v4', 'pfB_Watch_v4');
		$this->assertAQuietPassRecomputesNothing('_v4');
	}

	/** issue #6007: dMax leaves its /24 behind in the same way. The list below is as a dMax pass left it. */
	public function testTurningDmaxOffGivesAListItsRowsBack(): void
	{
		PfbConfig::write('rep/enable_dedup', PfbToggle::On);
		config_set_path('installedpackages/pfblockerngreputation/config/0/p24_dmax_var', '50');
		$this->arm();
		$group = self::group('Spam', 'Alias_Deny', "192.0.2.1\n192.0.2.2");
		$this->pass('', $group);
		file_put_contents("{$this->dir}/deny/Spam_custom_v4.txt", "192.0.2.0/24\n");
		file_put_contents("{$this->dir}/aliastables/pfB_Spam_v4.txt", "192.0.2.0/24\n");
		$this->hold('pfB_Spam_v4');
		$this->pass('', $group);
		$this->assertSame(['192.0.2.0/24'], $this->setOf("{$this->dir}/deny/Spam_custom_v4.txt"), 'dMax still on: a quiet Update leaves the /24');

		PfbConfig::write('rep/enable_dedup', PfbToggle::Off);
		$this->pass('', $group);
		$this->assertSame(['192.0.2.1', '192.0.2.2'], $this->setOf("{$this->dir}/deny/Spam_custom_v4.txt"));
		$this->assertSame(['192.0.2.1', '192.0.2.2'], $this->setOf("{$this->dir}/loaded.pfB_Spam_v4"));

		@unlink("{$this->dir}/loaded.pfB_Spam_v4");
		$this->pass('', $group);
		$this->assertStringNotContainsString('===[ Recompute Stats', $this->log());
		$this->assertFileDoesNotExist("{$this->dir}/loaded.pfB_Spam_v4");
	}

	/** pRep on, De-Duplication off. Two hosts in one /24 are enough for pMax 1 to collapse the Deny list. */
	private function reputationOn(): void
	{
		PfbConfig::write('rep/enable_pdup', PfbToggle::On);
		config_set_path('installedpackages/pfblockerngreputation/config/0/p24_pmax_var', '1');
	}

	public function testADenyContinentKeepsTheAddressesReputationLeftInItsFile(): void
	{
		$this->reputationOn();
		$this->continent('Africa', 'ZZ', "192.0.2.3\n198.51.100.9\n", action: 'Alias_Deny');
		$this->arm();
		$this->pass('', self::group('Spam', 'Alias_Deny', "192.0.2.1\n192.0.2.2"));

		$this->assertSame(['192.0.2.0/24'], $this->setOf("{$this->dir}/deny/Spam_custom_v4.txt"),
		    'reputation collapsed the Deny list, so the recompute ran');
		$continent = $this->setOf("{$this->dir}/deny/pfB_Africa_v4.txt");
		$this->assertSame(['192.0.2.3', '198.51.100.9'], $continent,
		    'reputation leaves a Deny continent its own addresses; the file is [' . implode(' ', $continent) . ']');
		$this->assertSame($continent, $this->setOf("{$this->dir}/aliastables/pfB_Africa_v4.txt"),
		    'the alias file holds that result; it is [' . implode(' ', $this->setOf("{$this->dir}/aliastables/pfB_Africa_v4.txt")) . ']');
		$this->assertSame($continent, $this->setOf("{$this->dir}/loaded.pfB_Africa_v4"),
		    'the table was loaded from it; it is [' . implode(' ', $this->setOf("{$this->dir}/loaded.pfB_Africa_v4")) . ']');
	}

	/**
	 * An IPv6 Deny feed whose file is $body. A feed loses a row an earlier list holds; a custom list keeps every row.
	 *
	 * @return array<string, mixed>
	 */
	private function v6Group(string $name, string $body): array
	{
		$url = "{$this->dir}/{$name}.src";
		file_put_contents($url, $body);
		$group            = self::group($name, 'Deny_Both');
		$group['custom']  = '';
		$group['row']     = [['format' => 'auto', 'state' => 'Enabled', 'url' => $url, 'header' => $name]];

		return $group;
	}

	/** Whether this pass's log shows the recompute verb for each family. */
	private function assertRecompute(bool $v4, bool $v6): void
	{
		$log = $this->log();
		$this->assertSame($v4, str_contains($log, 'recompute [ v4 ]'), 'the v4 recompute verb');
		$this->assertSame($v6, str_contains($log, 'recompute [ v6 ]'), 'the v6 recompute verb');
	}

	/**
	 * De-Duplication on. Six is settled holding 2001:db8::7; Africa then gains that row and 2001:db8::8.
	 * The second pass is $cron. Continents are collected first, so Africa keeps the shared row.
	 */
	private function changeIpv6ContinentOntoTheFeed(string $cron): void
	{
		$this->deDuplicationOn();
		$this->continent('Africa', 'ZZ', "2001:db8::9\n", '_v6');
		$this->arm();
		config_set_path('installedpackages/pfblockernglistsv6/config', [$this->v6Group('Six', "2001:db8::7\n2001:db8::1\n")]);
		$this->pass('');
		$this->assertSame(['2001:db8::1', '2001:db8::7'], $this->setOf("{$this->dir}/aliastables/pfB_Six_v6.txt"), 'before: the feed holds the shared address');
		$this->assertSame(['2001:db8::9'], $this->setOf("{$this->dir}/aliastables/pfB_Africa_v6.txt"), 'before: the continent does not');

		$this->hold('pfB_Africa_v6', 'pfB_Six_v6');
		file_put_contents("{$this->dir}/cc/ZZ_v6.txt", "2001:db8::7\n2001:db8::8\n");
		@unlink("{$this->dir}/loaded.pfB_Africa_v6");
		@unlink("{$this->dir}/loaded.pfB_Six_v6");
		$this->pass($cron);
	}

	/** The shared row is in the continent only: its file, its alias and the table loaded from it. The new row is loaded. */
	private function assertTheSharedRowAndTheNewRow(): void
	{
		$shared = '2001:db8::7';
		$africa = "{$this->dir}/aliastables/pfB_Africa_v6.txt";
		$six    = "{$this->dir}/aliastables/pfB_Six_v6.txt";
		$this->assertContains($shared, $this->setOf($africa), 'the earlier continent keeps the shared address');
		$this->assertNotContains($shared, $this->setOf($six), 'the feed drops it, so one alias file holds it; the feed is [' . implode(' ', $this->setOf($six)) . ']');
		$this->assertContains($shared, $this->setOf("{$this->dir}/deny/pfB_Africa_v6.txt"), 'and it is in that continent file');
		$this->assertContains($shared, $this->setOf("{$this->dir}/loaded.pfB_Africa_v6"), 'and in the table loaded from it');
		$this->assertContains('2001:db8::8', $this->setOf("{$this->dir}/loaded.pfB_Africa_v6"), 'the new address is loaded');
		$this->assertContains('2001:db8::1', $this->setOf($six), 'the feed keeps the address only it holds');
	}

	public function testAnIpv6ContinentChangeKeepsASharedAddressInOneAlias(): void
	{
		$this->changeIpv6ContinentOntoTheFeed('');
		$this->assertTheSharedRowAndTheNewRow();
	}

	public function testAScheduledIpv6ContinentChangeKeepsASharedAddressInOneAlias(): void
	{
		$this->changeIpv6ContinentOntoTheFeed('cron');
		$this->assertTheSharedRowAndTheNewRow();
	}

	public function testAnIpv6ContinentChangeKeepsASuppressedAddressOutOfAnUnchangedList(): void
	{
		$GLOBALS['pfb']['supptxt']    = "{$this->dir}/pfbsuppression.txt";
		$GLOBALS['pfb']['supptxt_v6'] = "{$this->dir}/pfbsuppression_v6.txt";
		$this->deDuplicationOn();
		PfbConfig::write('ip/suppression', PfbToggle::On);
		PfbConfig::write('ip/v6suppression', base64_encode("2606:4700:4700::1111/128\n"));
		$this->continent('Africa', 'ZZ', "2001:db8::9\n", '_v6');
		$this->arm();
		// 2001:db8::/32 is dropped from a feed while Suppression is on, so these rows are public addresses.
		$hidden = '2606:4700:4700::1111';
		$shared = '2606:4700:4700::7';
		$own    = '2606:4700:4700::1';
		config_set_path('installedpackages/pfblockernglistsv6/config', [
			$this->v6Group('Hold', "{$hidden}\n{$shared}\n{$own}\n"),
		]);
		$this->pass('');
		$denied = "{$this->dir}/deny/Hold_v6.txt";
		$alias  = "{$this->dir}/aliastables/pfB_Hold_v6.txt";
		$this->assertAddressOut($denied, $hidden, 'before: suppression removed the address from the list');
		$this->assertAddressOut($alias, $hidden, 'before: and from its alias');
		$this->assertAddressIn($alias, $shared, 'before: the list holds the address the continent will take');
		$this->assertAddressIn($alias, $own, 'before: and the address only it holds');

		$this->hold('pfB_Africa_v6', 'pfB_Hold_v6');
		file_put_contents("{$this->dir}/cc/ZZ_v6.txt", "{$shared}\n2001:db8::8\n");
		$this->pass('');

		$this->assertRecompute(TRUE, TRUE);
		$this->assertAddressOut($denied, $shared, 'the continent took the shared row out of the list');
		$this->assertAddressOut($alias, $shared, 'and out of its alias');
		$this->assertAddressIn($denied, $own, 'the list keeps its own row');
		$this->assertAddressIn($alias, $own, 'and so does its alias');
		$this->assertAddressOut($denied, $hidden, 'the suppressed address stays out of the list');
		$this->assertAddressOut($alias, $hidden, 'and out of its alias');
	}

	/** $address is present as a host or as a CIDR. */
	private function assertAddressIn(string $path, string $address, string $why): void
	{
		$hit = $this->addressRows($path, $address);
		$this->assertNotSame([], $hit, $why . '; the file is [' . implode(' ', $this->setOf($path)) . ']');
	}

	/** $address is in neither host nor CIDR form. Suppression writes a bare IPv6 host as /128. */
	private function assertAddressOut(string $path, string $address, string $why): void
	{
		$set = $this->setOf($path);
		$this->assertSame([], $this->addressRows($path, $address), $why . '; the file is [' . implode(' ', $set) . ']');
	}

	/** @return list<string> */
	private function addressRows(string $path, string $address): array
	{
		return array_values(array_filter(
			$this->setOf($path),
			static fn (string $row): bool => $row === $address || str_starts_with($row, $address . '/')
		));
	}

	public function testAnIpv6ContinentWhoseRowsAnEarlierContinentHoldsPublishesThePlaceholder(): void
	{
		// A Deny group is collected after the continents, so it cannot empty one. Top Spammers is the holder.
		$this->deDuplicationOn();
		$this->continent('Top Spammers', 'TS', "2001:db8::7\n", '_v6');
		$this->continent('Africa', 'ZZ', "2001:db8::9\n", '_v6');
		$this->arm();
		$this->pass('');
		$this->assertSame(['2001:db8::9'], $this->setOf("{$this->dir}/aliastables/pfB_Africa_v6.txt"), 'before: Africa holds its own address');

		$this->hold('pfB_Top_v6', 'pfB_Africa_v6');
		file_put_contents("{$this->dir}/cc/ZZ_v6.txt", "2001:db8::7\n");
		@unlink("{$this->dir}/loaded.pfB_Africa_v6");
		$this->pass('');

		$loaded = $this->setOf("{$this->dir}/loaded.pfB_Africa_v6");
		$this->assertNotEmpty($loaded, 'its table is not empty');
		$this->assertSame(['::127.1.7.7'], $this->setOf("{$this->dir}/aliastables/pfB_Africa_v6.txt"),
		    'every row is held by the earlier continent, so Africa publishes the placeholder; it is [' . implode(' ', $this->setOf("{$this->dir}/aliastables/pfB_Africa_v6.txt")) . ']');
		$this->assertSame(['::127.1.7.7'], $loaded, 'and the table is loaded from that placeholder');
	}

	/** A settled IPv6 continent and custom list. $dup selects De-Duplication. The next pass's log is that pass only. */
	private function settleIpv6(bool $dup): void
	{
		if ($dup) {
			$this->deDuplicationOn();
		}
		$this->continent('Africa', 'ZZ', "2001:db8::9\n", '_v6');
		$this->arm();
		config_set_path('installedpackages/pfblockernglistsv6/config', [self::group('Six', 'Alias_Deny', '2001:db8::1')]);
		$this->pass('');
		$this->hold('pfB_Africa_v6', 'pfB_Six_v6');
	}

	public function testAnUnchangedIpv6PassDoesNotRecompute(): void
	{
		$this->settleIpv6(TRUE);
		$this->pass('');

		$this->assertRecompute(FALSE, FALSE);
	}

	public function testASaveAfterAnIpv6ContinentChangeDoesNotRecompute(): void
	{
		$this->settleIpv6(TRUE);
		file_put_contents("{$this->dir}/cc/ZZ_v6.txt", "2001:db8::9\n2001:db8::8\n");
		$GLOBALS['pfb']['save'] = TRUE;
		$this->pass('');

		$this->assertRecompute(FALSE, FALSE);
	}

	public function testAnIpv6ContinentChangeWithDeDuplicationOffDoesNotRecompute(): void
	{
		$this->settleIpv6(FALSE);
		file_put_contents("{$this->dir}/cc/ZZ_v6.txt", "2001:db8::9\n2001:db8::8\n");
		$this->pass('');

		$this->assertRecompute(FALSE, FALSE);
	}

	public function testAnIpv6ContinentChangeWithDeDuplicationOffAndReputationOnDoesNotRecompute(): void
	{
		$this->reputationOn();
		$this->settleIpv6(FALSE);
		file_put_contents("{$this->dir}/cc/ZZ_v6.txt", "2001:db8::9\n2001:db8::8\n");
		$this->pass('');

		$this->assertRecompute(FALSE, FALSE);
	}
}
