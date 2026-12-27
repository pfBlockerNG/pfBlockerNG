<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * A full Update (sync_package_pfblockerng()) of two staged Hold lists, neither of which has a rules
 * stamp. The stamp may call a list stale only when that list and its last download are both on disk.
 *
 * - Held has a current-generation list and no last download: it stays in the manifest and logs
 *   "static hold." It is not fetched, and it is not dropped.
 * - Once has a last download: the first Update parses that download, and the next Update reuses the list.
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_dnsbl_rules_current')]
final class DnsblHoldStampPassTest extends TestCase
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
		tearDown as private updatePassTearDown;
	}

	private const HELD = 'Held';

	private const ONCE = 'Once';

	private const HELD_LIST = "[\"d\",\"held.example\"]\n";

	protected function setUp(): void
	{
		$this->updatePassSetUp();
		foreach ($GLOBALS['pfb'] as $key => $value) {
			if (is_string($value) && str_starts_with($value, '/var/unbound/')) {
				$GLOBALS['pfb'][$key] = "{$this->dir}/" . basename($value);
			}
		}
		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['g']['unbound_chroot_path'] = $this->dir;
		$grep = "{$this->dir}/bin/mounted-grep.sh";
		file_put_contents($grep, "#!/bin/sh\ncase \"\$1\" in {$this->dir}/usr/local/*|{$this->dir}/lib) echo \"\$1\"; exit 0 ;; esac\nexec {$GLOBALS['pfb']['grep']} \"\$@\"\n");
		chmod($grep, 0755);
		$GLOBALS['pfb']['grep'] = $grep;
		PfbConfig::write('dnsbl/pfb_dnsbl', 'on');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', 'on');
		config_set_path('unbound/enable', '');
		foreach (['whitelist' => '', 'tld_wildcard' => '', 'tld_wildcard_blacklist' => '', 'tld_wildcard_exclusion' => ''] as $key => $value) {
			config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", $value);
		}
		foreach ([$GLOBALS['pfb']['dnsdir'], $GLOBALS['pfb']['dnsorigdir']] as $folder) {
			if (!is_dir($folder)) {
				mkdir($folder, 0755, TRUE);
			}
		}
		// Stats and a manifest are already on disk, so this pass does not turn reuse on and rebuild everything.
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info']);
		$db->exec('CREATE TABLE dnsbl (groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER)');
		$db->close();
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], "{}\n");
	}

	protected function tearDown(): void
	{
		$this->updatePassTearDown();
	}

	/** @return list<string> feed headers in the manifest the resolver reads */
	private function manifestFeeds(): array
	{
		$manifest = json_decode((string) @file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE);
		$names = [];
		foreach (is_array($manifest['feeds'] ?? NULL) ? $manifest['feeds'] : [] as $feed) {
			if (isset($feed['feed'])) {
				$names[] = $feed['feed'];
			}
		}
		sort($names);
		return $names;
	}

	/** @return list<string> log lines that name $header */
	private function feedLines(string $log, string $header): array
	{
		$lines = [];
		foreach (preg_split("/\n/", $log) ?: [] as $line) {
			if (str_contains($line, "[ {$header} ]")) {
				$lines[] = trim($line);
			}
		}
		return $lines;
	}

	private function pass(): string
	{
		@unlink($GLOBALS['pfb']['log']);
		pfb_mark_pending_changes();
		sync_package_pfblockerng();
		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('UPDATE PROCESS ENDED', $log, "the Update ran to its end\n{$log}");
		return $log;
	}

	public function testAStagedHoldListWithoutADownloadStaysHeldAndOneWithADownloadIsParsedOnce(): void
	{
		$dns = $GLOBALS['pfb']['dnsdir'];
		$orig = $GLOBALS['pfb']['dnsorigdir'];
		file_put_contents("{$dns}/" . self::HELD . '.txt', self::HELD_LIST);
		file_put_contents("{$dns}/" . self::ONCE . '.txt', "[\"d\",\"old.example\"]\n");
		file_put_contents("{$orig}/" . self::ONCE . '.orig', "fresh.example\n");
		$this->assertFileDoesNotExist("{$orig}/" . self::HELD . '.orig');
		$this->assertFileDoesNotExist("{$orig}/" . self::HELD . '.rules');
		$this->assertFileDoesNotExist("{$orig}/" . self::ONCE . '.rules');
		config_set_path('installedpackages/pfblockerngdnsbl/config', [[
			'aliasname' => 'Probe', 'action' => 'unbound', 'cron' => 'EveryDay', 'logging' => 'disabled_log',
			'order' => 'default', 'filter_top1m' => '', 'custom' => '',
			'row' => [
				['format' => 'auto', 'state' => 'Hold', 'url' => "{$this->dir}/held-source.txt", 'header' => self::HELD],
				['format' => 'auto', 'state' => 'Hold', 'url' => "{$this->dir}/once-source.txt", 'header' => self::ONCE],
			],
		]]);
		file_put_contents("{$this->dir}/held-source.txt", "other.example\n");
		file_put_contents("{$this->dir}/once-source.txt", "fresh.example\n");

		$first = $this->pass();
		$held = $this->feedLines($first, self::HELD);
		$once = $this->feedLines($first, self::ONCE);

		$this->assertStringContainsString('static hold.', implode("\n", $held), "a Hold list with no download stays held\n" . implode("\n", $held));
		$this->assertStringNotContainsString('Rebuild', implode("\n", $held), 'the missing stamp does not rebuild a list that has no download');
		$this->assertContains(self::HELD, $this->manifestFeeds(), "the held list stays in the manifest\n{$first}");
		$this->assertSame(self::HELD_LIST, (string) file_get_contents("{$dns}/" . self::HELD . '.txt'), 'the held list is not replaced');
		$this->assertFileDoesNotExist("{$orig}/" . self::HELD . '.orig', 'no download is fetched for the stamp');

		$this->assertStringContainsString('Rebuild', implode("\n", $once), "a list with its download is parsed\n" . implode("\n", $once));
		$parsed = (string) file_get_contents("{$dns}/" . self::ONCE . '.txt');
		$this->assertStringContainsString('fresh.example', $parsed, "the download is what got parsed\n{$parsed}");
		$this->assertStringNotContainsString('old.example', $parsed, 'the previous staged list is not reused for this parse');
		$this->assertSame(pfb_dnsbl_parse_rules_stamp() . "\n", (string) file_get_contents("{$orig}/" . self::ONCE . '.rules'));
		$this->assertContains(self::ONCE, $this->manifestFeeds(), 'the parsed list is in the manifest');

		$second = $this->pass();
		$again = $this->feedLines($second, self::ONCE);
		$this->assertStringContainsString('static hold.', implode("\n", $again), "the next Update reuses the parsed list\n" . implode("\n", $again));
		$this->assertStringNotContainsString('Rebuild', implode("\n", $again), 'the next Update does not parse it again');
		$this->assertSame($parsed, (string) file_get_contents("{$dns}/" . self::ONCE . '.txt'));
		$this->assertContains(self::HELD, $this->manifestFeeds(), 'the held list is still in the manifest');
		$this->assertStringContainsString('static hold.', implode("\n", $this->feedLines($second, self::HELD)));
	}
}
