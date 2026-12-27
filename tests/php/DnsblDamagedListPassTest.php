<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/DnsblUpdatePassTrait.php';

/**
 * A published list file was damaged on the disk. Force: Parse builds the lists again, but the folder for these lists exists
 * already, with the damage in it. The lists go to a folder with a free name then, and the damaged one is not touched as long as
 * the manifest names it.
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_unbound_python_sources')]
final class DnsblDamagedListPassTest extends TestCase
{
	use DnsblUpdatePassTrait;

	/** @return array<string, array{callable(string): mixed}> */
	public static function damages(): array
	{
		return [
			'the file is empty'        => [static fn (string $file) => file_put_contents($file, '')],
			'the file has other names' => [static fn (string $file) => file_put_contents($file, "bad.feed.example\n")],
			'the file is gone'         => [static fn (string $file) => unlink($file)],
			'the folder has one more'  => [static fn (string $file) => touch(dirname($file) . '/Extra.raw')],
		];
	}

	#[DataProvider('damages')]
	public function testForceParseRepairsTheList(callable $damage): void
	{
		$this->loadFeeds('Feed', 'Other');
		$usual = dirname($this->listFile('Feed'));
		$damage($this->listFile('Feed'));

		$log = $this->pass(self::PARSE);

		$this->assertSame(['old.feed.example', 'old.other.example'], [$this->published('Feed'), $this->published('Other')], $log);
		$free = dirname($this->listFile('Feed'));
		$this->assertNotSame($usual, $free, 'the damaged folder was in use until now, so it was not changed');
		$this->assertMatchesRegularExpression('/\/pfb_py_raw\.[0-9a-f]{32}$/D', $free, 'the cleanup and the module know this form of the name');

		// The cleanup removes the damaged folder once the module has loaded the new one; then the usual name is free again.
		$this->assertTrue(pfb_unbound_py_gc(TRUE));
		$this->assertDirectoryDoesNotExist($usual);
		$this->pass(self::PARSE);
		$this->assertSame($usual, dirname($this->listFile('Feed')));
		$this->assertSame('old.feed.example', $this->published('Feed'));
	}

	public function testTheNextUpdateWithoutAChangeWritesNothing(): void
	{
		$this->loadFeeds('Feed', 'Other');
		file_put_contents($this->listFile('Feed'), '');
		$this->pass(self::PARSE);
		$this->pass();
		$file = $this->listFile('Feed');
		$manifest = file_get_contents($GLOBALS['pfb']['unbound_py_sources']);

		$log = $this->pass();

		$this->assertStringNotContainsString('Assembling DNSBL database', $log);
		$this->assertSame($manifest, file_get_contents($GLOBALS['pfb']['unbound_py_sources']));
		$this->assertSame("old.feed.example\n", file_get_contents($file));
	}
}
