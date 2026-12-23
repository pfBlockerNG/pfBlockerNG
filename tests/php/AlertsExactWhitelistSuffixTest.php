<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * An exact whitelist entry from the Alerts tab (no wildcard option, not 'Exclude') stores the single name it is, so it is
 * refused only when that name is itself a counted public suffix (the ICANN section always, the PRIVATE section while the
 * DNSBL setting pfb_psl_include_private is on), has no dot, or cannot be checked because the Public Suffix List cannot be
 * read. The page names it and nothing is written. A name with public suffixes below it (kawasaki.jp, the parent of
 * '*.kawasaki.jp'; amazonaws.com, above s3.amazonaws.com) is written.
 *
 * The addwhitelistdom block (the CNAME lookup through the whitelist save) is cut out of the handler and run with a drill
 * fixture that answers with no CNAME, over an empty stored whitelist.
 */
final class AlertsExactWhitelistSuffixTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/dnsbl_psl';

	private const IS_SUFFIX = 'Cannot Whitelist [ %s ]: it is a whole public suffix.';

	private const UNREADABLE = 'Cannot Whitelist [ %s ]: the Public Suffix List cannot be read, so it cannot be checked.';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_exact_wl_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		foreach (['pfb', 'g', 'config', 'pfb_test_write_config_calls'] as $name) {
			$this->savedGlobals[$name] = $GLOBALS[$name] ?? NULL;
		}
	}

	protected function tearDown(): void
	{
		foreach ($this->savedGlobals as $name => $value) {
			$GLOBALS[$name] = $value;
		}
		rmdir_recursive($this->tmp);
	}

	/**
	 * Whitelist $domain in its exact form (or wildcard form), with a drill that answers no CNAME.
	 *
	 * @return array{message: string, stored: list<string>, writes: int, refused: bool}
	 */
	private function whitelist(string $domain, bool $wildcard, PfbToggle $includePrivate, string $psl = self::PSL): array
	{
		$drill = $this->fixture('drill', "printf ';; ANSWER SECTION:\\n\\n'\n");
		$timeout = $this->fixture('timeout', "shift 5\n\"\$@\"\n");

		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "\t\t\$cname_list = \$wl_cnames;");
		$this->assertNotFalse($start, 'anchor: the CNAME lookup');
		$end = strpos($source, "\t\t\t// ADR-06: the user whitelist is applied at QUERY TIME", $start);
		$this->assertNotFalse($end, 'anchor: the Unbound refresh after the save');
		$block = substr($source, $start, $end - $start);
		// The early refusal leaves the page; here it returns what it would have left with.
		$this->assertStringContainsString("\t\t\texit;", $block, 'anchor: the early refusal exit');
		$block = str_replace("\t\t\texit;", "\t\t\treturn [\$savemsg, TRUE];", $block);
		$function = 'pfb_alerts_test_exact_wl_' . bin2hex(random_bytes(4));
		eval("function {$function}(string \$domain, bool \$wildcard, array \$clists): array { global \$pfb, \$g; \$wl_cnames = pfb_alerts_cname_lookup(\$domain, \$pfb['extdns']); "
			. '$dnsbl_exclude = FALSE; $descr = \'\'; $savemsg = \'\'; '
			. $block . ' } return [$savemsg, FALSE]; }');

		$GLOBALS['pfb'] = [
			'extdns'    => '127.0.0.1',
			'drill'     => $drill,
			'timeout'   => $timeout,
			'dnsbl_psl' => $psl,
			'log'       => "{$this->tmp}/pfblockerng.log",
			'errlog'    => "{$this->tmp}/pfblockerng.errlog",
		];
		$GLOBALS['g'] = ['tmp_path' => $this->tmp];
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		PfbConfig::write('dnsbl/pfb_psl_include_private', $includePrivate);

		$clists = ['dnsblwhitelist' => ['data' => []], 'dnsbl' => ['options' => []]];
		[$message, $refused] = $function($domain, $wildcard, $clists);
		$written = $GLOBALS['pfb_test_write_config_calls'] === [] ? '' : base64_decode((string) PfbConfig::read('dnsbl/whitelist'));
		return [
			'message' => $message,
			'stored'  => array_values(array_filter(preg_split('/\r?\n/', $written), static fn (string $line): bool => $line !== '')),
			'writes'  => count($GLOBALS['pfb_test_write_config_calls']),
			'refused' => $refused,
		];
	}

	private function fixture(string $name, string $body): string
	{
		$path = "{$this->tmp}/{$name}";
		file_put_contents($path, "#!/bin/sh\n{$body}");
		chmod($path, 0755);
		return $path;
	}

	/** @return array<string, array{string, PfbToggle}> posted domain, PRIVATE setting */
	public static function suffixes(): array
	{
		return [
			'ICANN suffix'               => ['co.uk', PfbToggle::Off],
			'www. form of a suffix'      => ['www.co.uk', PfbToggle::On],
			'PRIVATE suffix, setting on' => ['github.io', PfbToggle::On],
			'PRIVATE deep, setting on'   => ['s3.amazonaws.com', PfbToggle::On],
			'name under a * rule'        => ['x.ck', PfbToggle::Off],
		];
	}

	/**
	 * Given  an empty whitelist
	 * When   a domain that is itself a counted public suffix is whitelisted in its exact form
	 * Then   the post is refused with a message naming it as posted, and nothing is written
	 */
	#[DataProvider('suffixes')]
	public function testAnExactEntryThatIsAPublicSuffixIsRefused(string $posted, PfbToggle $includePrivate): void
	{
		$run = $this->whitelist($posted, FALSE, $includePrivate);

		$this->assertTrue($run['refused']);
		$this->assertSame(0, $run['writes']);
		$this->assertSame(sprintf(self::IS_SUFFIX, $posted), $run['message']);
	}

	/** @return array<string, array{string, PfbToggle}> posted domain (no www.), PRIVATE setting */
	public static function namesAboveASuffix(): array
	{
		return [
			'PRIVATE suffix, setting off'      => ['github.io', PfbToggle::Off],
			'PRIVATE suffix below, setting on' => ['amazonaws.com', PfbToggle::On],
			'parent of a * rule'               => ['kawasaki.jp', PfbToggle::Off],
			'ICANN suffix below'               => ['hedmark.no', PfbToggle::Off],
			'* rule exception'                 => ['city.kawasaki.jp', PfbToggle::Off],
			'registrable domain'               => ['example.co.uk', PfbToggle::On],
		];
	}

	/**
	 * Given  an empty whitelist
	 * When   a domain that is not itself a counted public suffix is whitelisted in its exact form
	 * Then   it is written with its www. form, as before
	 */
	#[DataProvider('namesAboveASuffix')]
	public function testAnExactEntryAboveASuffixIsWritten(string $posted, PfbToggle $includePrivate): void
	{
		$run = $this->whitelist($posted, FALSE, $includePrivate);

		$this->assertFalse($run['refused']);
		$this->assertSame([$posted, "www.{$posted}"], $run['stored']);
		$this->assertStringContainsString("Added to the DNSBL Whitelist: [ {$posted} ].", $run['message']);
	}

	/**
	 * Given  the Public Suffix List cannot be read
	 * When   a domain is whitelisted in its exact form
	 * Then   the post is refused because the name cannot be checked: nothing is written, and the page says why
	 */
	public function testAnExactEntryIsRefusedWhileTheListCannotBeRead(): void
	{
		$run = $this->whitelist('www.example.com', FALSE, PfbToggle::On, "{$this->tmp}/no_such_list");

		$this->assertTrue($run['refused']);
		$this->assertSame(0, $run['writes']);
		$this->assertSame(sprintf(self::UNREADABLE, 'www.example.com'), $run['message']);
	}

	/**
	 * Given  the shipped list
	 * When   the wildcard form of amazonaws.com is whitelisted while the PRIVATE section counts
	 * Then   it is still refused by the wildcard rule (s3.amazonaws.com lies below it), unlike its exact form
	 */
	public function testTheWildcardFormKeepsItsOwnRule(): void
	{
		$run = $this->whitelist('amazonaws.com', TRUE, PfbToggle::On);

		$this->assertTrue($run['refused']);
		$this->assertSame('Cannot Wildcard Whitelist [ amazonaws.com ]: it would cover a whole public suffix.', $run['message']);
	}

	/**
	 * Given  names with and without a dot
	 * When   the exact-entry check runs on each
	 * Then   a name with no dot (a top-level label under the list's default rule) and a listed suffix are suffixes; a name
	 *        with suffixes only below it is not; a name that cannot be checked is NULL
	 */
	public function testTheExactEntryCheck(): void
	{
		foreach (['com', 'lan', 'localhost', 'lan.'] as $name) {
			$this->assertTrue(pfb_alerts_exact_is_suffix($name, self::PSL, TRUE), $name);
		}
		$this->assertTrue(pfb_alerts_exact_is_suffix('s3.amazonaws.com', self::PSL, TRUE));
		$this->assertFalse(pfb_alerts_exact_is_suffix('s3.amazonaws.com', self::PSL, FALSE));
		$this->assertFalse(pfb_alerts_exact_is_suffix('amazonaws.com', self::PSL, TRUE));
		$this->assertFalse(pfb_alerts_exact_is_suffix('kawasaki.jp', self::PSL, TRUE));
		$this->assertNull(pfb_alerts_exact_is_suffix('example.com', "{$this->tmp}/no_such_list", TRUE));
		$this->assertTrue(pfb_alerts_exact_is_suffix('lan', "{$this->tmp}/no_such_list", TRUE), 'no dot needs no list');

		$this->assertSame(sprintf(self::IS_SUFFIX, 'www.co.uk'), pfb_alerts_exact_refusal('www.co.uk', 'co.uk', self::PSL, FALSE));
		$this->assertSame('', pfb_alerts_exact_refusal('kawasaki.jp', 'kawasaki.jp', self::PSL, TRUE));
	}
}
