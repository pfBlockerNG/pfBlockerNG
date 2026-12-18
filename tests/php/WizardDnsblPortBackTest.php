<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The setup wizard's DNSBL step stores each field as it is posted, before the step's own
 * validation runs. Its Back button returned ahead of the port check, so a value that is not a
 * port was kept, later written into the DNSBL settings, and printed by the dashboard widget.
 * Back now checks the ports too: a bad value is refused and is not kept.
 */
final class WizardDnsblPortBackTest extends TestCase
{
	private const WIZARD_INC = __DIR__ . '/../../src/usr/local/www/wizards/pfblockerng_wizard.inc';
	private const MARKUP = '"><img src=x title=t>';

	private array $savedGlobals = [];

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(self::WIZARD_INC);
		if ($src === false) {
			throw new RuntimeException('failed to read the wizard include');
		}
		foreach (['pfb_wizard_skip_check', 'step3_submitphpaction', 'pfb_wizard_dnsbl_section', 'pfb_wizard_dnsvip_settings'] as $name) {
			if (function_exists($name)) {
				continue;
			}
			$start = strpos($src, "\nfunction {$name}(");
			if ($start === false) {
				continue;
			}
			$end = strpos($src, "\n}\n", $start);
			eval(substr($src, $start + 1, $end - $start + 2));
		}
	}

	protected function setUp(): void
	{
		foreach (['stepid', 'input_errors', '_POST', 'config'] as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? null];
		}
		$GLOBALS['input_errors'] = [];
		$GLOBALS['stepid'] = 2;
		$GLOBALS['config'] = [];
		config_del_path('pfblockerng_wizard');
	}

	protected function tearDown(): void
	{
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		config_del_path('pfblockerng_wizard');
	}

	/** Post step 3 the way wizard.php does: the bound fields are stored first, then the step action runs. */
	private function postStep3(array $post): void
	{
		$_POST = $post + ['back' => '', 'pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '', 'pfb_dnsport_ssl' => ''];
		config_set_path('pfblockerng_wizard/step3/pfb_dnsport', $_POST['pfb_dnsport']);
		config_set_path('pfblockerng_wizard/step3/pfb_dnsport_ssl', $_POST['pfb_dnsport_ssl']);
		step3_submitphpaction();
	}

	public function testBackWithABadPortIsRefusedAndNotKept(): void
	{
		$this->postStep3(['back' => 'Back', 'pfb_dnsport' => self::MARKUP]);

		$this->assertNotEmpty($GLOBALS['input_errors'], 'Back with a value that is not a port is refused');
		$this->assertSame(2, $GLOBALS['stepid'], 'the DNSBL step is shown again');
		$this->assertNotSame(self::MARKUP, config_get_path('pfblockerng_wizard/step3/pfb_dnsport'), 'the bad value is not kept');
	}

	public function testBackWithABadSslPortIsRefusedAndNotKept(): void
	{
		$this->postStep3(['back' => 'Back', 'pfb_dnsport_ssl' => 'x<b>']);

		$this->assertNotEmpty($GLOBALS['input_errors']);
		$this->assertNotSame('x<b>', config_get_path('pfblockerng_wizard/step3/pfb_dnsport_ssl'));
	}

	public function testBackWithValidPortsStillGoesBack(): void
	{
		$this->postStep3(['back' => 'Back', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443']);

		$this->assertSame([], $GLOBALS['input_errors']);
		$this->assertSame(0, $GLOBALS['stepid']);
		$this->assertSame('8081', config_get_path('pfblockerng_wizard/step3/pfb_dnsport'), 'a valid port is kept');
	}

	public function testBackWithBlankPortsStillGoesBack(): void
	{
		$this->postStep3(['back' => 'Back']);

		$this->assertSame([], $GLOBALS['input_errors']);
		$this->assertSame(0, $GLOBALS['stepid']);
	}

	public function testNextWithABadPortIsStillRefused(): void
	{
		$this->postStep3(['pfb_dnsport' => self::MARKUP]);

		$this->assertNotEmpty($GLOBALS['input_errors']);
		$this->assertSame(2, $GLOBALS['stepid']);
	}

	/**
	 * Given  the DNSBL step posted with Next, which sends no 'back' field at all
	 * When   the step action runs with valid ports
	 * Then   it does not go back to the first step: the wizard moves on from this step
	 */
	public function testNextWithoutABackFieldDoesNotGoBack(): void
	{
		$_POST = ['pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443'];
		config_set_path('pfblockerng_wizard/step3/pfb_dnsport', '8081');
		config_set_path('pfblockerng_wizard/step3/pfb_dnsport_ssl', '8443');
		step3_submitphpaction();

		$this->assertSame([], $GLOBALS['input_errors']);
		$this->assertSame(2, $GLOBALS['stepid'], 'a forward submit stays on the step wizard.php advances, not step 0');
	}

	public function testFinishWritesADefaultPortWhenAStoredPortIsNotAPort(): void
	{
		$section = pfb_wizard_dnsbl_section(false, '', '', self::MARKUP, 'x<b>');
		$registry = pfb_cfg_registry();

		$this->assertSame($registry['dnsbl/pfb_dnsport']['default'], $section['pfb_dnsport']);
		$this->assertSame($registry['dnsbl/pfb_dnsport_ssl']['default'], $section['pfb_dnsport_ssl']);
	}

	public function testFinishKeepsAValidPort(): void
	{
		$section = pfb_wizard_dnsbl_section(false, '', '', '8081', '8443');

		$this->assertSame('8081', $section['pfb_dnsport']);
		$this->assertSame('8443', $section['pfb_dnsport_ssl']);
	}
}
