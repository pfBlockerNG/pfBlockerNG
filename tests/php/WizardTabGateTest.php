<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The setup wizard runs on core's /wizard.php, which no pfBlockerNG privilege
 * authorises (PrivPageMatchesTest::testNoPrivilegeAuthorisesCoreWizard). A scoped
 * operator reaches it only with core's own Wizard Subsystem privilege, so every
 * pfBlockerNG link to it -- the first-run redirect on General and the Wizard tabs --
 * must ask isAllowedPage() first: an unguarded redirect would bounce the operator
 * between General and the framework's refusal, and an unguarded tab dead-ends.
 *
 * The privilege check has no seam: every case goes through the real isAllowedPage()
 * call, controlled by its double via $GLOBALS['pfb_test_allowed_pages'] (absent key
 * = allowed). The live scoped-operator leg is in
 * tests/smoke/ui/test_general_scoped_operator.py.
 */
#[CoversFunction('pfb_wizard_allowed')]
#[CoversFunction('pfb_wizard_add_tab')]
final class WizardTabGateTest extends TestCase
{
	private const WIZARD_URL = '/wizard.php?xml=pfblockerng_wizard.xml';
	private const WWW = __DIR__ . '/../../src/usr/local/www/pfblockerng';
	private const SRC = __DIR__ . '/../../src/usr/local';

	protected function setUp(): void
	{
		$GLOBALS['pfb_test_allowed_pages'] = [];
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_allowed_pages']);
	}

	/** @param array<int, array{0: string, 1: bool, 2: string}> $tab_array */
	private static function wizardTabs(array $tab_array): array
	{
		return array_values(array_filter($tab_array, static fn (array $tab): bool => ($tab[2] ?? '') === self::WIZARD_URL));
	}

	/**
	 * Given a user who may open the wizard URL (an admin, or a user granted core's
	 * Wizard Subsystem privilege),
	 * When a page builds its top row,
	 * Then the Wizard tab is appended, inactive, pointing at the pfBlockerNG wizard.
	 */
	public function testAUserAllowedTheWizardGetsTheWizardTab(): void
	{
		$tab_array = [['General', TRUE, '/pfblockerng/pfblockerng_general.php']];
		$this->assertSame([], self::wizardTabs($tab_array), 'before: no Wizard tab yet');

		pfb_wizard_add_tab($tab_array);

		$this->assertTrue(pfb_wizard_allowed());
		$this->assertSame([['Wizard', FALSE, self::WIZARD_URL]], self::wizardTabs($tab_array));
	}

	/**
	 * Given a user holding only the pfBlockerNG privilege (isAllowedPage() refuses the
	 * wizard URL),
	 * When a page builds its top row,
	 * Then no Wizard tab is appended and the first-run redirect is not allowed.
	 */
	public function testAUserRefusedTheWizardGetsNoTabAndNoRedirect(): void
	{
		$GLOBALS['pfb_test_allowed_pages'][self::WIZARD_URL] = FALSE;
		$tab_array = [['General', TRUE, '/pfblockerng/pfblockerng_general.php']];

		pfb_wizard_add_tab($tab_array);

		$this->assertFalse(pfb_wizard_allowed(), 'the first-run redirect must not send this user to a page they cannot open');
		$this->assertSame([['General', TRUE, '/pfblockerng/pfblockerng_general.php']], $tab_array, 'no Wizard tab for this user');
	}

	/**
	 * Every pfBlockerNG page, widget and include reaches the wizard only through the gated
	 * helpers: nothing else names wizard.php, so no tab, link or redirect skips the check.
	 * The wizard's own step files (www/wizards/) and the one PFB_WIZARD_URL definition are exempt.
	 */
	public function testNoPageLinksTheWizardOutsideTheGate(): void
	{
		$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(self::SRC, FilesystemIterator::SKIP_DOTS));
		$naming = [];
		$scanned = 0;
		foreach ($files as $file) {
			$path = $file->getPathname();
			if (!preg_match('~\.(php|inc)$~', $path) || str_contains($path, '/www/wizards/')) {
				continue;
			}
			$scanned++;
			$code = str_replace("const PFB_WIZARD_URL = '/wizard.php?xml=pfblockerng_wizard.xml';", '', php_strip_whitespace($path));
			if (str_contains($code, 'wizard.php')) {
				$naming[] = substr($path, strlen(self::SRC) + 1);
			}
		}
		$this->assertGreaterThan(10, $scanned, 'the scan reached the package sources');
		$this->assertSame([], $naming, 'files naming wizard.php outside pfb_wizard_add_tab()/pfb_wizard_allowed()');
	}

	/**
	 * General's first-run redirect is taken only when the wizard is allowed; otherwise
	 * the page renders its settings, so a scoped operator on a fresh install is not
	 * bounced to a refused page. PageTabsTest covers the pages with a Wizard tab.
	 */
	public function testTheRedirectGoesThroughTheGate(): void
	{
		$general = php_strip_whitespace(self::WWW . '/pfblockerng_general.php');
		$this->assertSame(1, preg_match('~if \(\$pfb_wizard && pfb_wizard_allowed\(\)\) \{ header\(\'Location: \' \. PFB_WIZARD_URL\);~', $general),
			'General redirects to the wizard only when pfb_wizard_allowed()');
	}

	/**
	 * The first-run redirect must send its Location header before head.inc writes HTML.
	 * A redirect after that include is already too late: the response has a body.
	 */
	public function testTheFirstRunRedirectPrecedesThePageHead(): void
	{
		$general = php_strip_whitespace(self::WWW . '/pfblockerng_general.php');
		$redirect = strpos($general, "header('Location: ' . PFB_WIZARD_URL);");
		$head = strpos($general, "include_once('head.inc');");

		$this->assertNotFalse($redirect, 'General redirects to the wizard');
		$this->assertNotFalse($head, 'General includes the page head');
		$this->assertLessThan($head, $redirect, 'the redirect comes before head.inc is included');
	}
}
