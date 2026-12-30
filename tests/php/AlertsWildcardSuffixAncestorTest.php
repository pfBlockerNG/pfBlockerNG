<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A wildcard whitelist entry ('.' + name) covers the name and every name under it, so it is refused when any counted
 * public suffix lies at or under the name: the name itself, a name an exact rule names below it ('.amazonaws.com' covers
 * the PRIVATE rule 's3.amazonaws.com'; '.akershus.no' covers the ICANN rule 'nes.akershus.no'), or a name a '*.' rule
 * makes a suffix below it ('*.b.wild.test' makes every child of b.wild.test a suffix, so '.wild.test' is refused). An
 * exception rule's name ('!www.ck') is not a suffix, and nothing lies under it. The ICANN section always counts; the
 * PRIVATE section only while pfb_psl_include_private is on.
 *
 * The names a wildcard entry may not be on are kept as one index per list and section (pfb_psl_suffix_ancestors()):
 * every exact rule and every '*.' rule's parent, with each of their ancestors.
 */
#[CoversFunction('pfb_psl_suffix_ancestors')]
#[CoversFunction('pfb_alerts_wildcard_covers_suffix')]
#[CoversFunction('pfb_alerts_wildcard_refusal')]
final class AlertsWildcardSuffixAncestorTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl';

	private const WL_COVERS = 'Cannot Wildcard Whitelist [ %s ]: it would cover a whole public suffix.';

	private const FIXTURE = "// a small list\n"
		. "// ===BEGIN ICANN DOMAINS===\n"
		. "test\n"
		. "*.b.wild.test\n"
		. "!x.b.wild.test\n"
		. "deep.a.plain.test\n"
		. "// ===END ICANN DOMAINS===\n"
		. "// ===BEGIN PRIVATE DOMAINS===\n"
		. "p.priv.test\n"
		. "// ===END PRIVATE DOMAINS===\n";

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	/** @var array<string, bool> */
	private array $hadGlobals = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_wc_anc_' . bin2hex(random_bytes(6));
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

	private function fixtureList(): string
	{
		$path = "{$this->tmp}/psl_fixture";
		file_put_contents($path, self::FIXTURE);
		return $path;
	}

	/** @return array<string, array{string, bool, bool}> name, PRIVATE section on, a wildcard on it is refused */
	public static function shippedWildcards(): array
	{
		return [
			'PRIVATE rule below, on'    => ['amazonaws.com', TRUE, TRUE],
			'PRIVATE rule below, off'   => ['amazonaws.com', FALSE, FALSE],
			'ICANN rule below, off'     => ['akershus.no', FALSE, TRUE],
			'ICANN rule below, on'      => ['akershus.no', TRUE, TRUE],
			'exception name'            => ['www.ck', TRUE, FALSE],
			'* rule parent'             => ['kawasaki.jp', FALSE, TRUE],
			'suffix itself'             => ['co.uk', FALSE, TRUE],
			'registrable domain'        => ['example.co.uk', TRUE, FALSE],
			'name under a PRIVATE rule' => ['bucket.s3.amazonaws.com', TRUE, FALSE],
		];
	}

	#[DataProvider('shippedWildcards')]
	public function testAWildcardIsRefusedWhenACountedSuffixLiesAtOrUnderIt(string $name, bool $includePrivate, bool $refused): void
	{
		$this->assertSame($refused, pfb_alerts_wildcard_covers_suffix($name, self::PSL, $includePrivate), $name);
		$this->assertSame($refused ? sprintf(self::WL_COVERS, "www.{$name}") : '',
			pfb_alerts_wildcard_refusal("www.{$name}", $name, self::PSL, $includePrivate), $name);
	}

	/** @return array<string, array{string, bool, bool}> name, PRIVATE on, a wildcard on it is refused */
	public static function fixtureNames(): array
	{
		return [
			'grandparent of a * rule'     => ['wild.test', TRUE, TRUE],
			'parent of a * rule'          => ['b.wild.test', TRUE, TRUE],
			'child of a * rule'           => ['y.b.wild.test', TRUE, TRUE],
			'exception of a * rule'       => ['x.b.wild.test', TRUE, FALSE],
			'under an exception'          => ['z.x.b.wild.test', TRUE, FALSE],
			'grandparent of a rule'       => ['plain.test', TRUE, TRUE],
			'parent of a rule'            => ['a.plain.test', TRUE, TRUE],
			'rule'                        => ['deep.a.plain.test', TRUE, TRUE],
			'under a rule'                => ['z.deep.a.plain.test', TRUE, FALSE],
			'no rule at or under'         => ['other.test', TRUE, FALSE],
			'PRIVATE parent, on'          => ['priv.test', TRUE, TRUE],
			'PRIVATE parent, off'         => ['priv.test', FALSE, FALSE],
			'PRIVATE rule, on'            => ['p.priv.test', TRUE, TRUE],
			'PRIVATE rule, off'           => ['p.priv.test', FALSE, FALSE],
			'TLD rule'                    => ['test', FALSE, TRUE],
			'single label, no rule'       => ['localhost', FALSE, TRUE],
			'mixed case and trailing dot' => ['Wild.Test.', TRUE, TRUE],
		];
	}

	#[DataProvider('fixtureNames')]
	public function testAWildcardOnAFixtureName(string $name, bool $includePrivate, bool $refused): void
	{
		$this->assertSame($refused, pfb_alerts_wildcard_covers_suffix($name, $this->fixtureList(), $includePrivate), $name);
	}

	public function testTheIndexHoldsEachRuleAndStarRuleParentWithTheirAncestors(): void
	{
		$psl = $this->fixtureList();
		$icann = pfb_psl_suffix_ancestors($psl, FALSE);
		$this->assertIsArray($icann);
		$keys = array_keys($icann);
		sort($keys);
		$this->assertSame(['a.plain.test', 'b.wild.test', 'deep.a.plain.test', 'plain.test', 'test', 'wild.test'], $keys);

		$all = pfb_psl_suffix_ancestors($psl, TRUE);
		$this->assertIsArray($all);
		$keys = array_keys($all);
		sort($keys);
		$this->assertSame(['a.plain.test', 'b.wild.test', 'deep.a.plain.test', 'p.priv.test', 'plain.test', 'priv.test', 'test',
			'wild.test'], $keys);
	}

	public function testNothingCanBeCheckedWhileTheListCannotBeRead(): void
	{
		$GLOBALS['pfb'] = ['log' => "{$this->tmp}/pfblockerng.log", 'errlog' => "{$this->tmp}/pfblockerng.errlog"];
		$missing = "{$this->tmp}/psl_missing";
		$this->assertNull(pfb_psl_suffix_ancestors($missing, TRUE));
		$this->assertNull(pfb_alerts_wildcard_covers_suffix('amazonaws.com', $missing, TRUE));
	}

	/**
	 * Post $domain to the addwhitelistdom handler as a wildcard whitelist. The block from the CNAME lookup to the save after
	 * both branches is cut out and run with a drill that answers no CNAME; its redirect exit returns instead.
	 *
	 * @return array{message: string, stored: list<string>}
	 */
	private function postWildcard(string $domain, PfbToggle $includePrivate): array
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
		$function = 'pfb_alerts_test_wc_anc_' . bin2hex(random_bytes(4));
		eval("function {$function}(string \$domain, array \$clists): string { global \$pfb, \$g; "
			. '$wildcard = TRUE; $dnsbl_exclude = FALSE; $descr = \'\'; $row_policy = $policy = \'\'; $savemsg = \'\'; $dnsbl_changed = FALSE; '
			. $block . ' return $savemsg; }');

		$GLOBALS['pfb'] = [
			'extdns'    => '127.0.0.1',
			'drill'     => $drill,
			'timeout'   => $timeout,
			'dnsbl_psl' => self::PSL,
			'log'       => "{$this->tmp}/pfblockerng.log",
			'errlog'    => "{$this->tmp}/pfblockerng.errlog",
		];
		$GLOBALS['g'] = ['tmp_path' => $this->tmp];
		$GLOBALS['config'] = [];
		PfbConfig::write('dnsbl/pfb_psl_include_private', $includePrivate);
		$GLOBALS['pfb_test_write_config_calls'] = [];

		$message = $function($domain, ['dnsblwhitelist' => ['data' => []]]);
		$raw = $GLOBALS['pfb_test_write_config_calls'] === [] ? '' : base64_decode(array_column(pfb_shared_feeds_stored('feeds/dnsbl', 0), 'text', 'name')['User_DNSBL_Whitelist'] ?? '');
		return [
			'message' => (string) $message,
			'stored'  => array_values(array_filter(preg_split('/\r?\n/', $raw), static fn (string $line): bool => $line !== '')),
		];
	}

	private function fixture(string $name, string $body): string
	{
		$path = "{$this->tmp}/{$name}";
		file_put_contents($path, "#!/bin/sh\n{$body}");
		chmod($path, 0755);
		return $path;
	}

	public function testAWildcardWhitelistOnAmazonawsFollowsThePrivateSetting(): void
	{
		$on = $this->postWildcard('www.amazonaws.com', PfbToggle::On);
		$this->assertSame(sprintf(self::WL_COVERS, 'www.amazonaws.com'), $on['message']);
		$this->assertSame([], $on['stored'], 'nothing is written');

		$off = $this->postWildcard('www.amazonaws.com', PfbToggle::Off);
		$this->assertSame(['.amazonaws.com'], $off['stored']);
	}
}
