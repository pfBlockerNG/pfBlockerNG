<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * An exact whitelist entry for the named domain is refused when the stored name is itself a whole public suffix (no dot,
 * or a public suffix by the list's own algorithm; the PRIVATE section counts only while pfb_psl_include_private is on),
 * and when it cannot be checked because the Public Suffix List cannot be read. The page names the posted domain and
 * nothing is written. A name with public suffixes below it ('amazonaws.com', 'kawasaki.jp') is written: an exact entry
 * does not cover them.
 */
#[CoversFunction('pfb_alerts_exact_refusal')]
final class AlertsExactWhitelistNameTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl';

	private const SUFFIX = 'Cannot Whitelist [ %s ]: it is a whole public suffix.';
	private const UNREADABLE = 'Cannot Whitelist [ %s ]: the Public Suffix List cannot be read, so it cannot be checked.';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	/** @var array<string, bool> */
	private array $hadGlobals = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_exact_wl_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		foreach (['pfb', 'g', 'config', 'pfb_test_write_config_calls'] as $name) {
			$this->hadGlobals[$name] = array_key_exists($name, $GLOBALS);
			$this->savedGlobals[$name] = $GLOBALS[$name] ?? NULL;
		}
	}

	protected function tearDown(): void
	{
		foreach ($this->savedGlobals as $name => $value) {
			if ($this->hadGlobals[$name]) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		rmdir_recursive($this->tmp);
	}

	/** @return array<string, array{string, string, bool, bool}> posted, stored name, PRIVATE on, refused */
	public static function names(): array
	{
		return [
			'ICANN suffix'           => ['co.uk', 'co.uk', FALSE, TRUE],
			'www. of a suffix'       => ['www.co.uk', 'co.uk', FALSE, TRUE],
			'TLD'                    => ['www.com', 'com', FALSE, TRUE],
			'child of a * rule'      => ['x.kawasaki.jp', 'x.kawasaki.jp', FALSE, TRUE],
			'PRIVATE suffix, on'     => ['github.io', 'github.io', TRUE, TRUE],
			'PRIVATE suffix, off'    => ['github.io', 'github.io', FALSE, FALSE],
			'parent of a * rule'     => ['kawasaki.jp', 'kawasaki.jp', FALSE, FALSE],
			'parent of a rule, on'   => ['amazonaws.com', 'amazonaws.com', TRUE, FALSE],
			'exception name'         => ['www.ck', 'www.ck', TRUE, FALSE],
			'registrable domain'     => ['www.example.co.uk', 'example.co.uk', TRUE, FALSE],
		];
	}

	#[DataProvider('names')]
	public function testAnExactEntryIsRefusedOnlyWhenTheNameIsASuffix(string $posted, string $name, bool $includePrivate, bool $refused): void
	{
		$this->assertSame($refused ? sprintf(self::SUFFIX, $posted) : '', pfb_alerts_exact_refusal($posted, $name, self::PSL, $includePrivate));
	}

	public function testAnExactEntryIsRefusedWhileTheListCannotBeRead(): void
	{
		$GLOBALS['pfb'] = ['log' => "{$this->tmp}/pfblockerng.log", 'errlog' => "{$this->tmp}/pfblockerng.errlog"];
		$this->assertSame(sprintf(self::UNREADABLE, 'www.example.com'),
			pfb_alerts_exact_refusal('www.example.com', 'example.com', "{$this->tmp}/psl_missing", TRUE));
	}

	/**
	 * Post $domain to the addwhitelistdom handler as an exact whitelist (or as the Exclude choice), with a drill that answers
	 * no CNAME. The block from the CNAME lookup to the save after both branches is cut out and run; its redirect exit returns.
	 *
	 * @return array{message: string, stored: list<string>, writes: int}
	 */
	private function post(string $domain, bool $exclude, string $psl = self::PSL, PfbToggle $includePrivate = PfbToggle::On): array
	{
		$drill = $this->fixture('drill', "printf ';; ANSWER SECTION:\\n\\n'\n");
		$timeout = $this->fixture('timeout', "shift 5\n\"\$@\"\n");

		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "\t\t\$cname_list = array();");
		$this->assertNotFalse($start, 'anchor: the CNAME lookup');
		$end = strpos($source, "\t\t// Issue #4706: the whitelist and the TLD Exclusion are settings", $start);
		$this->assertNotFalse($end, 'anchor: the save path after both branches');
		$block = substr($source, $start, $end - $start);
		$block = str_replace(['header(', 'exit;'], ['strlen(', 'return $savemsg;'], $block);
		$function = 'pfb_alerts_test_exact_wl_' . bin2hex(random_bytes(4));
		eval("function {$function}(string \$domain, bool \$dnsbl_exclude, array \$clists): string { global \$pfb, \$g; "
			. '$wildcard = FALSE; $descr = \'\'; $row_policy = $policy = \'\'; $savemsg = \'\'; $dnsbl_changed = FALSE; '
			. $block . ' return $savemsg; }');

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
		PfbConfig::write('dnsbl/pfb_psl_include_private', $includePrivate);
		$GLOBALS['pfb_test_write_config_calls'] = [];

		$clists = ['dnsblwhitelist' => ['data' => []], 'tld_wildcard_exclusion' => ['data' => []]];
		$message = $function($domain, $exclude, $clists);
		$text = $exclude ? (string) PfbConfig::read('dnsbl/tld_wildcard_exclusion') : (array_column(pfb_shared_feeds_stored('feeds/dnsbl', 0), 'text', 'name')['User_DNSBL_Whitelist'] ?? '');
		$raw = $GLOBALS['pfb_test_write_config_calls'] === [] ? '' : base64_decode($text);
		return [
			'message' => (string) $message,
			'stored'  => array_values(array_filter(preg_split('/\r?\n/', $raw), static fn (string $line): bool => $line !== '')),
			'writes'  => count($GLOBALS['pfb_test_write_config_calls']),
		];
	}

	private function fixture(string $name, string $body): string
	{
		$path = "{$this->tmp}/{$name}";
		file_put_contents($path, "#!/bin/sh\n{$body}");
		chmod($path, 0755);
		return $path;
	}

	public function testTheHandlerRefusesAnExactSuffixAndNamesIt(): void
	{
		foreach (['co.uk', 'www.co.uk', 'github.io'] as $posted) {
			$run = $this->post($posted, FALSE);
			$this->assertSame(sprintf(self::SUFFIX, $posted), $run['message'], $posted);
			$this->assertSame(0, $run['writes'], "{$posted}: nothing is written");
		}
	}

	public function testTheHandlerWritesTheParentOfASuffix(): void
	{
		$run = $this->post('amazonaws.com', FALSE);
		$this->assertSame(['amazonaws.com', 'www.amazonaws.com'], $run['stored']);

		$off = $this->post('github.io', FALSE, self::PSL, PfbToggle::Off);
		$this->assertSame(['github.io', 'www.github.io'], $off['stored']);
	}

	public function testTheHandlerRefusesAnExactEntryWhileTheListCannotBeRead(): void
	{
		$run = $this->post('example.com', FALSE, "{$this->tmp}/psl_missing");
		$this->assertSame(sprintf(self::UNREADABLE, 'example.com'), $run['message']);
		$this->assertSame(0, $run['writes'], 'nothing is written');
	}
}
