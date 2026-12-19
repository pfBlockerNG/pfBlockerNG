<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: what the runtime move and the upgrade's un-move leave behind. The un-move cuts only our clause from the admin's Custom
 * Options and touches nothing on a Resolver no earlier version moved; a refused move's notice goes once a move is made.
 */
#[CoversFunction('pfb_dns_resolver_unmove_migrate')]
#[CoversFunction('pfb_core_unbound')]
final class DnsResolverMoveCleanupTest extends TestCase
{
	private const DNS = 'installedpackages/pfblockerngdns/config/0';
	private const BLOCK = "server:\n# pfBlockerNG DNS proxy\nport: 5354\ninterface: ::1@5353\n# end pfBlockerNG DNS proxy";

	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_service_running'] ?? NULL,
			$GLOBALS['pfb_test_interface_ip'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_move_cleanup_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], ['dnsbldir' => $this->dir,
			'logdir' => $this->dir, 'log' => "{$this->dir}/pfb.log", 'errlog' => "{$this->dir}/pfb.err",
			'enable' => PfbToggle::On, 'pfb_dns' => PfbToggle::On, 'unbound_state' => PfbToggle::On]);
		$GLOBALS['pfb_test_interface_ip'] = ['lo0' => '127.0.0.1'];
		$GLOBALS['pfb_test_service_running'] = ['unbound' => TRUE];
		$GLOBALS['config'] = ['unbound' => ['enable' => '', 'port' => '53', 'active_interface' => 'lan', 'python_script' => 'pfb_core',
			'custom_options' => base64_encode("prefetch: yes\nport: 5300")]];
		PfbConfig::write('dns/pfb_dns_interface', 'lan');
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_resolver'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb'], $GLOBALS['pfb_test_service_running'], $GLOBALS['pfb_test_interface_ip']] = $this->saved;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_unbound_configure_calls'], $GLOBALS['pfb_test_unbound_configure_resolver'],
			$GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_unbound_configure_hook']);
		rmdir_recursive($this->dir);
	}

	public function testTheUnmoveKeepsTheAdminsLinesAroundOurClauseApart(): void
	{
		// Given a clause with no snapshot beside it (a Resolver sync copied it to this node) and the admin's own lines on either side
		$unbound = ['enable' => '', 'custom_options' => base64_encode("a: 1\n" . self::BLOCK . "\nb: 2\n")];

		$out = pfb_dns_resolver_unmove_migrate([self::DNS => [], 'unbound' => $unbound]);

		// Then only the clause goes: each of the admin's lines stays a line of its own
		$this->assertSame(['a: 1', 'b: 2'], array_values(array_filter(explode("\n", base64_decode($out['unbound']['custom_options'])))));
	}

	public function testAnEmptySnapshotOnAResolverWithNoClauseLeavesTheCustomOptionsAsTheyAre(): void
	{
		// Given the empty snapshot an earlier version's restore left, on a Resolver with no clause, Custom Options saved with CRLF
		$custom = base64_encode("prefetch: yes\r\nserve-expired: yes");
		$out = pfb_dns_resolver_unmove_migrate([self::DNS => ['pfb_dns' => 'on', 'pfb_dns_saved' => ''], 'unbound' => ['enable' => '', 'custom_options' => $custom]]);

		// Then the snapshot goes and the Resolver is left byte for byte
		$this->assertSame(['pfb_dns' => 'on'], $out[self::DNS]);
		$this->assertSame(['enable' => '', 'custom_options' => $custom], $out['unbound']);
	}

	public function testARefusedMovesNoticeGoesOnceTheMoveIsMade(): void
	{
		// Given a move refused for the admin's port: line
		$this->assertNotNull(pfb_core_unbound('move'));
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices'], 'the refusal is filed');

		// When the admin removes the line and the next Up moves Unbound (the Outpost's hook marks the conf pfSense writes)
		$GLOBALS['config']['unbound']['custom_options'] = base64_encode('prefetch: yes');
		$GLOBALS['pfb_test_unbound_configure_hook'] = fn () => file_put_contents("{$this->dir}/unbound.conf", "server:\n" . PFB_DNS_PROXY_MARKER . "\n");
		$this->assertNull(pfb_core_unbound('move'));

		// Then the notice is gone
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}

	public function testGivingUnboundBackLeavesOtherNoticesAlone(): void
	{
		$GLOBALS['pfb']['pfb_dns'] = PfbToggle::Off;
		file_notice('pfBlockerNG DNS Proxy', 'pfBlockerNG removal was stopped', 'pfBlockerNG');

		$this->assertNull(pfb_core_unbound('start'));

		$this->assertCount(1, $GLOBALS['pfb_test_file_notices']);
	}
}
