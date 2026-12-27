<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/DnsblUpdatePassTrait.php';

/**
 * The boxes "Invert Source" and "Invert Destination" of DNSBL > DNSBL IPs belong to the firewall rules of the DNSBL IPs. They
 * put that IP list into the native folder. The domain lists stay in the DNSBL folder, where the publication reads them
 * (issue #4091).
 */
#[CoversFunction('pfb_determine_list_detail')]
#[CoversFunction('sync_package_pfblockerng')]
final class DnsblInvertBoxPassTest extends TestCase
{
	use DnsblUpdatePassTrait;

	/** @return array<string, array{string}> */
	public static function boxes(): array
	{
		return ['Invert Source' => ['autoaddrnot_in'], 'Invert Destination' => ['autoaddrnot_out']];
	}

	#[DataProvider('boxes')]
	public function testTheDomainListsAreStillBuiltAndPublished(string $box): void
	{
		$this->loadFeeds('First', 'Second');
		PfbConfig::write("dnsbl/{$box}", 'on');
		$this->source('First', 'new');
		touch("{$GLOBALS['pfb']['dnsdir']}/First.update");

		$log = $this->pass();

		$this->assertSame('new.first.example', $this->published('First'), "the new version of the list is in use\n{$log}");
		$this->assertSame('old.second.example', $this->published('Second'), $log);
		$this->assertSame([], glob("{$GLOBALS['pfb']['nativedir']}/*") ?: [], 'no domain list is in the folder of the IP lists');

		$this->pass(self::PARSE);
		$this->assertSame(['new.first.example', 'old.second.example'], [$this->published('First'), $this->published('Second')], 'also when all lists are built again');
	}

	/** A box that was ticked before: the lists come back with the next Update, from their last download. */
	#[DataProvider('boxes')]
	public function testAListThatWasBuiltInTheNativeFolderComesBack(string $box): void
	{
		$this->loadFeeds('First', 'Second');
		PfbConfig::write("dnsbl/{$box}", 'on');
		foreach (['First', 'Second'] as $name) {
			rename("{$GLOBALS['pfb']['dnsdir']}/{$name}.txt", "{$GLOBALS['pfb']['nativedir']}/{$name}.txt");
		}
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], json_encode(['version' => 1, 'config' => [], 'feeds' => []]));

		$log = $this->pass();

		$this->assertSame(['old.first.example', 'old.second.example'], [$this->published('First'), $this->published('Second')], $log);
		$this->assertSame([], glob("{$GLOBALS['pfb']['nativedir']}/*") ?: []);
	}

	#[DataProvider('boxes')]
	public function testTheIpListOfTheDnsblIpsIsStillAnAliasNative(string $box): void
	{
		$folder = static fn (string $action): string => pfb_determine_list_detail($action, 'DNSBLIP_v4', 'pfblockerngdnsblsettings', '0')['folder'];
		$this->assertSame($GLOBALS['pfb']['denydir'], $folder('Deny_Both'), 'given: with both boxes off');

		PfbConfig::write("dnsbl/{$box}", 'on');

		$this->assertSame($GLOBALS['pfb']['nativedir'], $folder('Deny_Both'));
		$this->assertSame($GLOBALS['pfb']['dnsdir'], $folder('unbound'));
	}
}
