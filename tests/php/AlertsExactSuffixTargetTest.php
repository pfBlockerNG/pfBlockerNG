<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Alerts whitelist dialog's exact entries are refused as public suffixes only when the name itself is one
 * (pfb_alerts_exact_is_suffix(): no dot, or pfb_psl_is_public_suffix()). The parent of a '*.' rule ('kawasaki.jp') or of
 * an exact rule ('amazonaws.com' above 's3.amazonaws.com', 'akershus.no' above 'nes.akershus.no') is written; an exception
 * rule's name is not a suffix. The PRIVATE section counts only while pfb_psl_include_private is on.
 *
 * Exact entries are a whitelist CNAME target (written as the single name it is) and every TLD Exclusion entry, named or a
 * CNAME target: the resolver matches an exclusion entry against the name being classified, its public suffix and its
 * top-level label, so an entry for a name that is not itself a suffix acts on that one name only.
 */
#[CoversFunction('pfb_alerts_exact_is_suffix')]
#[CoversFunction('pfb_alerts_exclude_refusal')]
final class AlertsExactSuffixTargetTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl';

	private const EX_SUFFIX = 'Cannot add [ %s ] to the TLD Exclusion customlist: it is a whole public suffix.';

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
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_exact_sfx_' . bin2hex(random_bytes(6));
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

	/** @return array<string, array{string, bool, bool}> name, PRIVATE on, an exact entry for it is refused */
	public static function exactNames(): array
	{
		return [
			'grandparent of a * rule'     => ['wild.test', TRUE, FALSE],
			'parent of a * rule'          => ['b.wild.test', TRUE, FALSE],
			'child of a * rule'           => ['y.b.wild.test', TRUE, TRUE],
			'exception of a * rule'       => ['x.b.wild.test', TRUE, FALSE],
			'parent of a rule'            => ['a.plain.test', TRUE, FALSE],
			'rule'                        => ['deep.a.plain.test', TRUE, TRUE],
			'PRIVATE parent, on'          => ['priv.test', TRUE, FALSE],
			'PRIVATE rule, on'            => ['p.priv.test', TRUE, TRUE],
			'PRIVATE rule, off'           => ['p.priv.test', FALSE, FALSE],
			'TLD rule'                    => ['test', FALSE, TRUE],
			'single label, no rule'       => ['localhost', FALSE, TRUE],
			'mixed case and trailing dot' => ['Deep.A.Plain.Test.', TRUE, TRUE],
		];
	}

	#[DataProvider('exactNames')]
	public function testAnExactEntryIsRefusedOnlyWhenTheNameIsASuffix(string $name, bool $includePrivate, bool $refused): void
	{
		$psl = "{$this->tmp}/psl_fixture";
		file_put_contents($psl, self::FIXTURE);
		$this->assertSame($refused, pfb_alerts_exact_is_suffix($name, $psl, $includePrivate), $name);
	}

	public function testAnExactEntryCannotBeCheckedWhileTheListCannotBeRead(): void
	{
		$GLOBALS['pfb'] = ['log' => "{$this->tmp}/pfblockerng.log", 'errlog' => "{$this->tmp}/pfblockerng.errlog"];
		$this->assertNull(pfb_alerts_exact_is_suffix('amazonaws.com', "{$this->tmp}/psl_missing", TRUE));
	}

	/** @return array<string, array{string, bool, bool}> name, PRIVATE on, refused */
	public static function exclusions(): array
	{
		return [
			'PRIVATE rule below, on' => ['amazonaws.com', TRUE, FALSE],
			'ICANN rule below'       => ['akershus.no', FALSE, FALSE],
			'parent of a * rule'     => ['kawasaki.jp', FALSE, FALSE],
			'exception name'         => ['www.ck', TRUE, FALSE],
			'PRIVATE rule, on'       => ['s3.amazonaws.com', TRUE, TRUE],
			'PRIVATE rule, off'      => ['s3.amazonaws.com', FALSE, FALSE],
			'child of a * rule'      => ['x.kawasaki.jp', FALSE, TRUE],
			'ICANN rule'             => ['co.uk', FALSE, TRUE],
		];
	}

	#[DataProvider('exclusions')]
	public function testATldExclusionIsRefusedOnlyWhenTheNameIsASuffix(string $name, bool $includePrivate, bool $refused): void
	{
		$this->assertSame($refused ? sprintf(self::EX_SUFFIX, $name) : '',
			pfb_alerts_exclude_refusal($name, $name, self::PSL, $includePrivate), $name);
	}

	/**
	 * Post $domain to the addwhitelistdom handler (whitelist, or the Exclude choice when $exclude), with a drill that answers
	 * $targets as its CNAME chain. The block from the CNAME lookup to the save after both branches is cut out and run; its
	 * redirect exit returns instead.
	 *
	 * @param list<string> $targets
	 * @return array{message: string, stored: list<string>, log: string}
	 */
	private function post(string $domain, bool $exclude, bool $wildcard, array $targets, PfbToggle $includePrivate): array
	{
		$answer = ";; ANSWER SECTION:\n";
		$owner = "{$domain}.";
		foreach ($targets as $target) {
			$answer .= "{$owner}\t300\tIN\tCNAME\t{$target}\n";
			$owner = $target;
		}
		$answer .= "\n";
		$drill = $this->fixture('drill', 'printf %s ' . escapeshellarg($answer) . "\n");
		$timeout = $this->fixture('timeout', "shift 5\n\"\$@\"\n");

		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "\t\t\$cname_list = array();");
		$this->assertNotFalse($start, 'anchor: the CNAME lookup');
		$end = strpos($source, "\t\t// Issue #4706: the whitelist and the TLD Exclusion are settings", $start);
		$this->assertNotFalse($end, 'anchor: the save path after both branches');
		$block = substr($source, $start, $end - $start);
		$block = str_replace(['header(', 'exit;'], ['strlen(', 'return $savemsg;'], $block);
		$function = 'pfb_alerts_test_exact_sfx_' . bin2hex(random_bytes(4));
		eval("function {$function}(string \$domain, bool \$wildcard, bool \$dnsbl_exclude, array \$clists): string { global \$pfb, \$g; "
			. '$descr = \'\'; $row_policy = $policy = \'\'; $savemsg = \'\'; $dnsbl_changed = FALSE; '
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

		$clists = ['dnsblwhitelist' => ['data' => []], 'tld_wildcard_exclusion' => ['data' => []]];
		$message = $function($domain, $wildcard, $exclude, $clists);
		$text = $exclude ? (string) PfbConfig::read('dnsbl/tld_wildcard_exclusion') : (array_column(pfb_shared_feeds_stored('feeds/dnsbl', 0), 'text', 'name')['User_DNSBL_Whitelist'] ?? '');
		$raw = $GLOBALS['pfb_test_write_config_calls'] === [] ? '' : base64_decode($text);
		$log = is_file("{$this->tmp}/pfblockerng.log") ? (string) file_get_contents("{$this->tmp}/pfblockerng.log") : '';
		return [
			'message' => (string) $message,
			'stored'  => array_values(array_filter(preg_split('/\r?\n/', $raw), static fn (string $line): bool => $line !== '')),
			'log'     => $log,
		];
	}

	private function fixture(string $name, string $body): string
	{
		$path = "{$this->tmp}/{$name}";
		file_put_contents($path, "#!/bin/sh\n{$body}");
		chmod($path, 0755);
		return $path;
	}

	public function testAnExactWhitelistCnameTargetIsRefusedOnlyWhenItIsASuffix(): void
	{
		foreach ([TRUE, FALSE] as $wildcard) {
			$run = $this->post('x.example.com', FALSE, $wildcard, ['kawasaki.jp.', 'amazonaws.com.', 's3.amazonaws.com.'], PfbToggle::On);

			$named = $wildcard ? ['.x.example.com'] : ['x.example.com', 'www.x.example.com'];
			$this->assertSame(array_merge($named, ['kawasaki.jp # CNAME for (x.example.com)', 'amazonaws.com # CNAME for (x.example.com)']),
				$run['stored']);
			$this->assertStringContainsString('Not whitelisted, a whole public suffix: [ s3.amazonaws.com ].', $run['message']);
			$this->assertStringNotContainsString('CNAME [ kawasaki.jp ]', $run['log']);
		}
	}

	public function testATldExclusionOnTheParentOfASuffixIsWritten(): void
	{
		foreach (['amazonaws.com', 'kawasaki.jp'] as $name) {
			$run = $this->post($name, TRUE, FALSE, [], PfbToggle::On);
			$this->assertSame([$name], $run['stored'], $name);
		}

		$on = $this->post('s3.amazonaws.com', TRUE, FALSE, [], PfbToggle::On);
		$this->assertSame(sprintf(self::EX_SUFFIX, 's3.amazonaws.com'), $on['message']);
		$this->assertSame([], $on['stored'], 'nothing is written');

		$off = $this->post('s3.amazonaws.com', TRUE, FALSE, [], PfbToggle::Off);
		$this->assertSame(['s3.amazonaws.com'], $off['stored']);
	}

	public function testATldExclusionCnameTargetIsRefusedOnlyWhenItIsASuffix(): void
	{
		$run = $this->post('x.example.com', TRUE, FALSE, ['kawasaki.jp.', 'amazonaws.com.', 's3.amazonaws.com.'], PfbToggle::On);

		$this->assertSame(['x.example.com', 'kawasaki.jp # CNAME for (x.example.com)', 'amazonaws.com # CNAME for (x.example.com)'],
			$run['stored']);
		$this->assertStringContainsString('Not excluded, a whole public suffix: [ s3.amazonaws.com ].', $run['message']);
		$this->assertStringNotContainsString('CNAME [ kawasaki.jp ]', $run['log']);
	}

	/** @return array<string, array{bool, bool}> Exclude choice, wildcard option */
	public static function dialogChoices(): array
	{
		return [
			'exact whitelist'    => [FALSE, FALSE],
			'wildcard whitelist' => [FALSE, TRUE],
			'TLD Exclusion'      => [TRUE, FALSE],
		];
	}

	/**
	 * Given  a domain whose CNAME chain passes through a name with no punycode form, a valid target, and a single label
	 * When   the domain is whitelisted (either form) or excluded
	 * Then   neither of the two invalid targets is written; the page names the single label as a whole public suffix and
	 *        the other as a name that cannot be checked, as it names any other refused target; the valid one is written
	 */
	#[DataProvider('dialogChoices')]
	public function testAnInvalidCnameTargetTheSuffixCheckRefusesIsNamed(bool $exclude, bool $wildcard): void
	{
		$noPunycode = "a\u{200D}b.com";
		$this->assertFalse(idn_to_ascii($noPunycode, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII), 'fixture: conversion fails');

		$run = $this->post('x.example.com', $exclude, $wildcard, ["{$noPunycode}.", 'cdn.example.net.', 'com.'], PfbToggle::On);

		$named = $exclude ? ['x.example.com'] : ($wildcard ? ['.x.example.com'] : ['x.example.com', 'www.x.example.com']);
		$this->assertSame(array_merge($named, ['cdn.example.net # CNAME for (x.example.com)']), $run['stored']);
		$not = $exclude ? 'Not excluded' : 'Not whitelisted';
		$this->assertStringContainsString("{$not}, a whole public suffix: [ com ].", $run['message']);
		$this->assertStringContainsString("{$not}, the Public Suffix List cannot be read: [ {$noPunycode} ].", $run['message']);
		$this->assertStringContainsString('CNAME [ com ] for [ x.example.com ]', $run['log']);
	}

	/**
	 * Given  a domain whose CNAME chain passes through a single "label" that is not name text, then a valid target
	 * When   the domain is whitelisted (either form) or excluded
	 * Then   that target is not written; the page names it as not a usable name, in its escaped form, so none of its
	 *        text reaches the page as it came; the valid one is written
	 */
	#[DataProvider('dialogChoices')]
	public function testATargetThatIsNotNameTextIsNamedEscaped(bool $exclude, bool $wildcard): void
	{
		$run = $this->post('x.example.com', $exclude, $wildcard, ['bad&savemsg=x.', 'cdn.example.net.'], PfbToggle::On);

		$named = $exclude ? ['x.example.com'] : ($wildcard ? ['.x.example.com'] : ['x.example.com', 'www.x.example.com']);
		$this->assertSame(array_merge($named, ['cdn.example.net # CNAME for (x.example.com)']), $run['stored']);
		$not = $exclude ? 'Not excluded' : 'Not whitelisted';
		$this->assertStringContainsString("{$not}, not a usable name: [ bad\\038savemsg\\061x ].", $run['message']);
		$this->assertStringNotContainsString('&', $run['message']);
		$this->assertStringNotContainsString('=', $run['message']);
	}

	/**
	 * Given  a domain whose CNAME chain, as drill prints it, passes through a Unicode name (its UTF-8 bytes as '\DDD'
	 *        escapes), a name with an escaped '.' inside a label, a name whose bytes are not UTF-8, and a plain name
	 * When   the domain is whitelisted (either form) or excluded
	 * Then   the Unicode name is written and named in its punycode form; the two others are not written and the page names
	 *        them as not usable names, escaped; the plain name is written as it is
	 */
	#[DataProvider('dialogChoices')]
	public function testADrillEscapedTargetIsReadBackAsTheNameItIs(bool $exclude, bool $wildcard): void
	{
		$run = $this->post('x.example.com', $exclude, $wildcard,
			['b\\195\\188cher.example.', 'a\\.b.example.', 'b\\255cher.example.', 'cdn.example.net.'], PfbToggle::On);

		$named = $exclude ? ['x.example.com'] : ($wildcard ? ['.x.example.com'] : ['x.example.com', 'www.x.example.com']);
		$this->assertSame(array_merge($named, ['xn--bcher-kva.example # CNAME for (x.example.com)',
			'cdn.example.net # CNAME for (x.example.com)']), $run['stored']);
		$this->assertStringContainsString($exclude ? '| xn--bcher-kva.example | cdn.example.net |' : '| xn--bcher-kva.example | cdn.example.net ]',
			$run['message']);
		$not = $exclude ? 'Not excluded' : 'Not whitelisted';
		$this->assertStringContainsString("{$not}, not a usable name: [ a\\046b.example | b\\255cher.example ].", $run['message']);
		$this->assertStringNotContainsString('\\195', $run['message']);
		$this->assertStringContainsString('CNAME [ a\\046b.example ] for [ x.example.com ]', $run['log']);
	}

	/**
	 * Given  a domain whose CNAME chain passes through name text that is not a valid name (a label longer than 63 bytes)
	 *        and that is not a public suffix, then a valid target
	 * When   the domain is whitelisted (either form) or excluded
	 * Then   that target is not written and the page names it as not a usable name; the valid one is written
	 */
	#[DataProvider('dialogChoices')]
	public function testNameTextThatIsNotAValidNameIsNamed(bool $exclude, bool $wildcard): void
	{
		$long = str_repeat('a', 64) . '.example.net';
		$run = $this->post('x.example.com', $exclude, $wildcard, ["{$long}.", 'cdn.example.net.'], PfbToggle::On);

		$named = $exclude ? ['x.example.com'] : ($wildcard ? ['.x.example.com'] : ['x.example.com', 'www.x.example.com']);
		$this->assertSame(array_merge($named, ['cdn.example.net # CNAME for (x.example.com)']), $run['stored']);
		$not = $exclude ? 'Not excluded' : 'Not whitelisted';
		$this->assertStringContainsString("{$not}, not a usable name: [ {$long} ].", $run['message']);
	}

	/**
	 * Given  a domain whose CNAME chain, as drill prints it, passes through one-label targets holding a fullwidth '<', '&',
	 *        '"', '#' or '=' (each maps to that ASCII character in punycode conversion), then a valid target
	 * When   the domain is whitelisted (either form) or excluded
	 * Then   none of them is written; the page and the log name each one only in its escaped form, as not a usable name,
	 *        never as the ASCII text it maps to; the valid target is written
	 */
	#[DataProvider('dialogChoices')]
	public function testAFullwidthPunctuationTargetIsNamedOnlyEscaped(bool $exclude, bool $wildcard): void
	{
		$codes = ['<' => '156', '&' => '134', '"' => '130', '#' => '131', '=' => '157'];
		$targets = array_map(static fn (string $code): string => "a\\239\\188\\{$code}b", $codes);
		$run = $this->post('x.example.com', $exclude, $wildcard,
			array_merge(array_map(static fn (string $target): string => "{$target}.", array_values($targets)), ['cdn.example.net.']),
			PfbToggle::On);

		$named = $exclude ? ['x.example.com'] : ($wildcard ? ['.x.example.com'] : ['x.example.com', 'www.x.example.com']);
		$this->assertSame(array_merge($named, ['cdn.example.net # CNAME for (x.example.com)']), $run['stored']);
		$not = $exclude ? 'Not excluded' : 'Not whitelisted';
		$this->assertStringContainsString("{$not}, not a usable name: [ " . implode(' | ', $targets) . ' ].', $run['message']);
		foreach (array_keys($codes) as $char) {
			$this->assertStringNotContainsString("a{$char}b", $run['message'], $char);
			$this->assertStringNotContainsString("a{$char}b", $run['log'], $char);
		}
	}
}
