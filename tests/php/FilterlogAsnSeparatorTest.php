<?php

declare(strict_types=1);

require_once __DIR__ . '/FilterlogDaemonTrait.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6000 -- the ASN lookup answers one line, "ASN:  AS64500 | domain:  ab.example | name:  A Net |". The filter log
 * daemon converts a value with a character outside ASCII to its IDN form, which turns a full-width | or : into the plain
 * one. Those must not separate fields either: the three ASN columns of the row stay the ones the lookup answered.
 */
final class FilterlogAsnSeparatorTest extends TestCase
{
	use FilterlogDaemonTrait;

	private const HOST = '198.51.100.10';

	/** @return array<string, array{string, string, string, string}> domain and name of the lookup, both columns of the row */
	public static function values(): array
	{
		return [
			'full-width | and : in the name'   => ['ab.example', 'Net｜asn：AS64511', 'ab.example', 'net asn as64511'],
			'full-width : alone'               => ['ab.example', 'Net：One', 'ab.example', 'net one'],
			'full-width | and : in the domain' => ['ab.example｜name：x', 'A Net', 'ab.example name x', 'A Net'],
		];
	}

	/**
	 * Scenario: the ASN lookup of a host answers a value with a full-width separator, and two packets of the host are logged.
	 * Then the ASN, domain and name columns hold the lookup's own three values, also in the row the cache answers.
	 */
	#[DataProvider('values')]
	public function testAFullWidthSeparatorStartsNoFieldInTheRow(string $domain, string $name, string $loggedDomain, string $loggedName): void
	{
		$packet = ['tracker' => '6000001', 'src' => self::HOST, 'dport' => '80', 'ipver' => '4', 'stamp' => 'Dec 15 12:00:00'];
		$run = $this->runFilterlogLines(
			[['tracker' => '6000001', 'action' => 'block', 'alias' => 'pfB_Abuse_v4']],
			[$this->filterlogLine($packet, 'block'), $this->filterlogLine(['dport' => '81'] + $packet, 'block')],
			['deny/Abuse_v4.txt' => self::HOST . "\n", 'asn.sh' => "#!/bin/sh\nprintf '%s' '  ASN:  AS64500 | domain:  {$domain} | name:  {$name} |'\n"],
			[],
			static function (string $root): void {
				chmod("{$root}/asn.sh", 0755);
			},
			NULL,
			['asn_reporting' => '24hour', 'script' => '{root}/asn.sh']
		);
		$lines = array_values(array_filter(explode("\n", $run['logs']['block'])));

		$this->assertCount(2, $lines, $run['logs']['block'] . $run['stderr']);
		foreach ($lines as $line) {
			$this->assertSame(['AS64500', $loggedDomain, $loggedName], array_slice(str_getcsv($line, ',', '"', ''), 19, 3), $line);
		}
	}
}
