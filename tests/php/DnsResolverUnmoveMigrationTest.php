<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: config.xml never records pfB-DNS's takeover any more. An upgraded box whose config.xml still holds the Resolver an
 * earlier version moved aside (the snapshot in dns/pfb_dns_saved, our marked clause in Custom Options, Core's boot hook named as
 * Unbound's python script) gets it back once, at the upgrade's migrations: each moved key as the snapshot recorded it, present or
 * absent; with no valid snapshot, only our clause is cut. Nothing else is touched.
 */
#[CoversFunction('pfb_dns_resolver_unmove_migrate')]
#[CoversFunction('pfb_migration_registry')]
final class DnsResolverUnmoveMigrationTest extends TestCase
{
	private const DNS = 'installedpackages/pfblockerngdns/config/0';
	private const BLOCK = "server:\n# pfBlockerNG DNS proxy\nport: 5354\ninterface: 127.0.0.1@5353\ninterface: ::1@5353\n"
		. "proxy-protocol-port: 5353\n# end pfBlockerNG DNS proxy";

	/** @param array<string, array{present: bool, value: ?string}> $keys */
	private static function snapshot(array $keys): string
	{
		return base64_encode((string) json_encode($keys));
	}

	/** A Resolver an earlier version moved: loopback, no SSL/TLS service, our clause after the admin's text, the boot hook named. */
	private static function moved(): array
	{
		return ['enable' => '', 'port' => '53', 'active_interface' => 'lo0', 'custom_options' => base64_encode("prefetch: yes\n" . self::BLOCK),
			'python' => '', 'python_script' => 'pfb_core', 'sslcertref' => 'cert123'];
	}

	public function testAMovedResolverIsPutBackAsItsSnapshotRecordedIt(): void
	{
		$saved = self::snapshot(['active_interface' => ['present' => TRUE, 'value' => 'lan,opt1'], 'enablessl' => ['present' => TRUE, 'value' => ''],
			'custom_options' => ['present' => TRUE, 'value' => base64_encode('prefetch: yes')]]);
		$dns = ['pfb_dns' => 'on', 'pfb_dns_interface' => 'lan', 'pfb_dns_saved' => $saved];

		$out = pfb_dns_resolver_unmove_migrate([self::DNS => $dns, 'unbound' => self::moved()]);

		$this->assertSame(['pfb_dns' => 'on', 'pfb_dns_interface' => 'lan'], $out[self::DNS], 'the snapshot goes, every pfB-DNS setting stays');
		$this->assertSame(['enable' => '', 'port' => '53', 'active_interface' => 'lan,opt1', 'custom_options' => base64_encode('prefetch: yes'),
			'python' => '', 'python_script' => 'pfb_core', 'sslcertref' => 'cert123', 'enablessl' => ''], $out['unbound'],
			'the Outpost\'s Resolver hook stays named (issue #4303, owner 2026-12-05)');
	}

	public function testAKeyTheSnapshotRecordedAbsentIsRemoved(): void
	{
		$saved = self::snapshot(['active_interface' => ['present' => FALSE, 'value' => NULL], 'enablessl' => ['present' => FALSE, 'value' => NULL],
			'custom_options' => ['present' => FALSE, 'value' => NULL]]);

		$out = pfb_dns_resolver_unmove_migrate([self::DNS => ['pfb_dns_saved' => $saved], 'unbound' => self::moved()]);

		foreach (['active_interface', 'enablessl', 'custom_options'] as $key) {
			$this->assertArrayNotHasKey($key, $out['unbound'], "{$key} was absent before the move");
		}
	}

	public function testWithNoValidSnapshotOnlyOurClauseIsCut(): void
	{
		$out = pfb_dns_resolver_unmove_migrate([self::DNS => ['pfb_dns_saved' => 'not base64 json'], 'unbound' => self::moved()]);

		$this->assertSame('prefetch: yes', base64_decode($out['unbound']['custom_options']), "the admin's text stays, our clause goes");
		$this->assertSame('lo0', $out['unbound']['active_interface'], 'nothing says what it was: it stays');
		$this->assertSame('pfb_core', $out['unbound']['python_script'], "the Outpost's Resolver hook stays named");
		$this->assertArrayNotHasKey('pfb_dns_saved', $out[self::DNS]);
	}

	public function testAnAdminsOwnPythonScriptStays(): void
	{
		$unbound = ['enable' => '', 'python' => 'on', 'python_script' => 'mine', 'custom_options' => base64_encode(self::BLOCK)];

		$out = pfb_dns_resolver_unmove_migrate([self::DNS => [], 'unbound' => $unbound]);

		$this->assertSame('mine', $out['unbound']['python_script']);
		$this->assertSame('', base64_decode($out['unbound']['custom_options']));
	}

	public function testAResolverNeverMovedIsNotTouched(): void
	{
		$unbound = ['enable' => '', 'active_interface' => 'lo0', 'python_script' => '', 'custom_options' => base64_encode('prefetch: yes')];

		$this->assertNull(pfb_dns_resolver_unmove_migrate([self::DNS => ['pfb_dns' => 'on'], 'unbound' => $unbound]));
		$this->assertNull(pfb_dns_resolver_unmove_migrate([self::DNS => [], 'unbound' => []]), 'a box with no Resolver section');
		$this->assertNull(pfb_dns_resolver_unmove_migrate([self::DNS => ['pfb_dns' => 'on'], 'unbound' => ['python_script' => 'pfb_core'] + $unbound]),
			"the Outpost's Resolver hook named is no move");
	}

	public function testTheUpgradeRunsIt(): void
	{
		$entry = array_values(array_filter(pfb_migration_registry(), static fn(array $m): bool => $m['apply'] === 'pfb_dns_resolver_unmove_migrate'));

		$this->assertCount(1, $entry);
		$this->assertSame([self::DNS, 'unbound'], $entry[0]['sections']);
	}
}
