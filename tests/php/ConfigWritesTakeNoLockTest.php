<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * Issue #5330 -- pfSense writes config.xml as last writer wins, with the whole file: a GUI request reads config.xml once at its start,
 * and write_config() writes that whole copy. pfBlockerNG's writers do as pfSense's own pages do: they read, change and call
 * write_config(), with no lock, no second read and no retry. A save made after another writer changed config.xml is written all the
 * same, from the copy the request read, and nothing is refused for it.
 */
final class ConfigWritesTakeNoLockTest extends TestCase
{
	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_config_writes_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
	}

	public function testAPageSaveAfterAnotherWriterChangedConfigXmlWritesTheCopyItReadWithThePostedChange(): void
	{
		// Given Core changing the category schedule and appending a group after this request read config.xml
		$result = "{$this->dir}/result.json";
		$process = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/GroupsPageWorker.php', 'blacklist', 'interleave', $result, json_encode(['arm' => 'auto'])], 60.0);
		$this->assertFileExists($result, "the worker reported nothing (exit {$process['exit']}): {$process['stderr']}{$process['stdout']}");
		$page = json_decode((string) file_get_contents($result), TRUE, 512, JSON_THROW_ON_ERROR);
		$this->assertSame('Never', $page['before']['installedpackages']['pfblockerngblacklist']['blacklist_freq'], 'before-state: the request read Never');
		$this->assertSame('Weekly', $page['diskBefore']['installedpackages']['pfblockerngblacklist']['blacklist_freq'], 'before-state: on disk Core had set Weekly');

		// Then the save is written once, nothing is refused, and config.xml holds the request's copy with the posted change: the last writer wins
		$this->assertSame([], $page['inputErrors'], 'nothing is refused');
		$this->assertSame(['[ pfBlockerNG ] save DNSBL Category settings'], $page['writes'], 'config.xml is written once');
		$saved = $page['disk']['installedpackages']['pfblockerngblacklist'];
		$this->assertSame('Enable', $saved['blacklist_enable'], 'the posted change is saved');
		$this->assertSame('Never', $saved['blacklist_freq'], "the request's copy is written whole");
		$this->assertTrue($page['pendingMarked'], 'the Update is pending');
	}
}
