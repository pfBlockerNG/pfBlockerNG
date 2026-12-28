<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../../src/usr/local/www/widgets/include/widget-pfblockerng.inc';

/**
 * issue #6254: the dashboard DNSBL status line names the VIP that is set.
 * An IPv4 VIP alone keeps the line it has now. An IPv6 VIP alone is named in its place.
 * Both are named. With neither, the line stays "DNSBL is Active." and has no VIP part.
 * The line is still one pass through the helper that strips "|" and line breaks.
 *
 * The widget file runs as a page, so this extracts the shipped status block and runs it.
 */
final class WidgetDnsblVipLineTest extends TestCase
{
	private const PORT = '8081';
	private const PORT_SSL = '8443';
	private const VIP4 = '198.51.100.1';
	private const VIP6 = '2001:db8::10';

	private string $dir;
	private mixed $savedPfb = NULL;

	public static function setUpBeforeClass(): void
	{
		if (function_exists('pfb_widget_vip_line_status')) {
			return;
		}
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/widgets/widgets/pfblockerng.widget.php');
		if ($src === false) {
			throw new RuntimeException('failed to read the widget');
		}
		$start = strpos($src, "\tif (\$pfb['enable'] === PfbToggle::On) {");
		$end = strpos($src, "\t\$stats = array();", $start === false ? 0 : $start);
		if ($start === false || $end === false || $end <= $start) {
			throw new RuntimeException('the DNSBL status block was not found in the widget');
		}
		$region = substr($src, $start, $end - $start);
		eval(
			'function pfb_widget_vip_line_status(array $pfb): string { ' . $region
			. ' return $dnsbl_msg; }'
		);
	}

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_widget_vip_line_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
		file_put_contents($this->dir . '/unbound.conf', "python:\n\tpython-script: pfb_unbound.py\n");
		// The wiring check reads the global $pfb, not the status block's parameter.
		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
	}

	protected function tearDown(): void
	{
		foreach (glob($this->dir . '/*') ?: [] as $file) {
			@unlink($file);
		}
		@rmdir($this->dir);
		$GLOBALS['pfb'] = $this->savedPfb;
	}

	/** @return array<string,mixed> */
	private function live(string $vip4, string $vip6): array
	{
		$pfb = [
			'enable'           => PfbToggle::On,
			'dnsbl'            => PfbToggle::On,
			'unbound_state'    => PfbToggle::On,
			'dbdir'            => $this->dir,
			'dnsbldir'         => $this->dir,
			'errlog'           => $this->dir . '/error.log',
			'dnsbl_vip4'       => $vip4,
			'dnsbl_port'       => self::PORT,
			'dnsbl_port_ssl'   => self::PORT_SSL,
			'dnsbl_vip_demand' => TRUE,
			'config'           => [],
		];
		if ($vip6 !== '') {
			$pfb['dnsbl_vip6'] = $vip6;
		}
		return $pfb;
	}

	private function line(string $address): string
	{
		return 'DNSBL is Active on vip: ' . $address . ' ports: ' . self::PORT . ' & ' . self::PORT_SSL;
	}

	public function testIpv4VipAloneKeepsTheCurrentStatusLine(): void
	{
		$this->assertSame($this->line(self::VIP4), pfb_widget_vip_line_status($this->live(self::VIP4, '')));
	}

	public function testIpv6VipAloneIsTheAddressNamed(): void
	{
		$pfb = $this->live('', self::VIP6);

		$this->assertSame($this->line(self::VIP6), pfb_widget_vip_line_status($pfb));
	}

	public function testBothVipsAreNamed(): void
	{
		$pfb = $this->live(self::VIP4, self::VIP6);

		$this->assertSame($this->line(self::VIP4 . ' and ' . self::VIP6), pfb_widget_vip_line_status($pfb));
	}

	public function testNeitherVipOmitsTheVipPart(): void
	{
		$pfb = $this->live('', '');

		$message = pfb_widget_vip_line_status($pfb);

		$this->assertSame('DNSBL is Active.', $message);
		$this->assertStringNotContainsString('vip:', $message);
	}

	/**
	 * Given  DNSBL answers with the VIP and an IPv4 address is set
	 * When   that demand is turned off
	 * Then   the line no longer names a VIP
	 */
	public function testDemandOffDoesNotNameEitherVip(): void
	{
		$pfb = $this->live(self::VIP4, self::VIP6);
		$this->assertSame($this->line(self::VIP4 . ' and ' . self::VIP6), pfb_widget_vip_line_status($pfb), 'before-state: demand on names both VIPs');

		$pfb['dnsbl_vip_demand'] = FALSE;

		$message = pfb_widget_vip_line_status($pfb);

		$this->assertSame('DNSBL is Active.', $message);
		$this->assertStringNotContainsString('vip:', $message);
		$this->assertStringNotContainsString(self::VIP6, $message);
	}

	public function testIpv6VipTextDropsTheSeparatorAndLineBreaks(): void
	{
		$pfb = $this->live('', "2001:db8::9|extra\r\nline");

		$message = pfb_widget_vip_line_status($pfb);

		$this->assertSame($this->line('2001:db8::9extra line'), $message);
		$this->assertStringNotContainsString('|', $message);
		$this->assertStringNotContainsString("\n", $message);
		$this->assertStringNotContainsString("\r", $message);
	}

	public function testIpv4VipTextDropsTheSeparatorAndLineBreaks(): void
	{
		$pfb = $this->live("198.51.100.1|extra\nline", '');

		$message = pfb_widget_vip_line_status($pfb);

		$this->assertSame($this->line('198.51.100.1extra line'), $message);
		$this->assertStringNotContainsString('|', $message);
		$this->assertStringNotContainsString("\n", $message);
	}
}
