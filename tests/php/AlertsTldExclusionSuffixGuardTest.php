<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Adding a domain from the Alerts tab to the TLD Exclusion customlist ('Exclude') writes exact entries: an exclusion
 * entry acts only on the name itself (as a public suffix, a TLD or the one domain), so the named domain is refused only
 * when it is itself a counted public suffix (or has no dot), or cannot be checked because the Public Suffix List cannot
 * be read, and nothing is written then. A name with suffixes below it (amazonaws.com, kawasaki.jp) is written. A CNAME
 * target takes the same rule: it is not written only when it is itself a public suffix, or cannot be checked; it then
 * keeps its temporary unlock and is named on the page, while the named domain and the other targets are written.
 *
 * The wildcard check counts every suffix below the name: an exact rule ('s3.amazonaws.com' under 'amazonaws.com'), the
 * children of a '*.' rule (each '*.kawasaki.jp' suffix under 'kawasaki.jp'), but not an exception rule's name. It treats
 * a name it cannot convert to its punycode form as one it cannot check, and says in the log whether the list could not
 * be read or was read with no ICANN section.
 *
 * The addwhitelistdom block (the CNAME lookup through the TLD Exclusion save) is cut out of the handler and run with a
 * drill fixture that answers with a fixed CNAME chain, over a stored exclusion list the test seeds.
 */
final class AlertsTldExclusionSuffixGuardTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/dnsbl_psl';

	private const EXCLUDE_COVERS = 'Cannot add [ %s ] to the TLD Exclusion customlist: it is a whole public suffix.';

	private const EXCLUDE_UNREADABLE = 'Cannot add [ %s ] to the TLD Exclusion customlist: the Public Suffix List cannot be read, '
		. 'so it cannot be checked.';

	private const WILDCARD_COVERS = 'Cannot Wildcard Whitelist [ %s ]: it would cover a whole public suffix.';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_tld_excl_' . bin2hex(random_bytes(6));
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
	 * Post an Exclude of $domain ($dnsbl_exclude TRUE) with a drill that answers $targets as its CNAME chain, over a
	 * stored exclusion list of $stored lines.
	 *
	 * @param list<string> $targets
	 * @param list<string> $stored
	 * @return array{message: string, stored: list<string>, writes: int, refused: bool, unlock: list<string>}
	 */
	private function exclude(string $domain, array $targets, array $stored, string $psl = self::PSL,
		?PfbToggle $includePrivate = NULL): array
	{
		$answer = ";; ANSWER SECTION:\n";
		$owner = "{$domain}.";
		foreach ($targets as $target) {
			$answer .= "{$owner}\t300\tIN\tCNAME\t{$target}.\n";
			$owner = "{$target}.";
		}
		$answer .= "\n";
		$drill = $this->fixture('drill', 'printf %s ' . escapeshellarg($answer) . "\n");
		$timeout = $this->fixture('timeout', "shift 5\n\"\$@\"\n");

		$source = (string) file_get_contents(self::ALERTS_PHP);
		$start = strpos($source, "\t\t\$cname_list = \$wl_cnames;");
		$this->assertNotFalse($start, 'anchor: the CNAME lookup');
		$end = strpos($source, "\t\t// issue #2670: durable whitelist/TLD exclusion replaces the temporary unlock row.", $start);
		$this->assertNotFalse($end, 'anchor: the unlock step after the save');
		$block = substr($source, $start, $end - $start);
		// The early refusal leaves the page; here it returns what it would have left with.
		$this->assertStringContainsString("\t\t\texit;", $block, 'anchor: the early refusal exit');
		$block = str_replace("\t\t\texit;", "\t\t\treturn [\$savemsg, \$cname_list, \$domain, TRUE];", $block);
		$function = 'pfb_alerts_test_tld_excl_' . bin2hex(random_bytes(4));
		eval("function {$function}(string \$domain, array \$clists): array { global \$pfb, \$g; \$wl_cnames = pfb_alerts_cname_lookup(\$domain, \$pfb['extdns']); "
			. '$wildcard = FALSE; $dnsbl_exclude = TRUE; $descr = \'\'; $savemsg = \'\'; '
			. $block . ' return [$savemsg, $cname_list, $domain, FALSE]; }');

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
		if ($includePrivate !== NULL) {
			PfbConfig::write('dnsbl/pfb_psl_include_private', $includePrivate);
		}

		$data = [];
		foreach ($stored as $line) {
			$data[explode(' ', $line, 2)[0]] = "{$line}\r\n";
		}
		$clists = ['tld_wildcard_exclusion' => ['data' => $data], 'dnsblwhitelist' => ['data' => []]];

		[$message, $cname_list, $stripped, $refused] = $function($domain, $clists);
		$written = $GLOBALS['pfb_test_write_config_calls'] === []
			? implode("\r\n", $stored)
			: base64_decode((string) PfbConfig::read('dnsbl/tld_wildcard_exclusion'));
		return [
			'message' => $message,
			'stored'  => array_values(array_filter(preg_split('/\r?\n/', $written), static fn (string $line): bool => $line !== '')),
			'writes'  => count($GLOBALS['pfb_test_write_config_calls']),
			'refused' => $refused,
			// The temporary unlock rows the handler's later unlock step drops; a refused post leaves before that step.
			'unlock'  => $refused ? [] : pfb_alerts_whitelist_unlock_tokens($domain, $stripped, TRUE, $cname_list),
		];
	}

	private function fixture(string $name, string $body): string
	{
		$path = "{$this->tmp}/{$name}";
		file_put_contents($path, "#!/bin/sh\n{$body}");
		chmod($path, 0755);
		return $path;
	}

	/**
	 * Given  an empty exclusion list, and a registrable domain whose CNAME chain names two ordinary targets
	 * When   the domain is excluded
	 * Then   the domain and both targets are written in one save, and their temporary unlocks are dropped
	 */
	public function testARegistrableDomainIsExcludedWithItsTargets(): void
	{
		$run = $this->exclude('example.co.uk', ['edge.example.net', 'cdn.example.org'], []);

		$this->assertFalse($run['refused']);
		$this->assertSame(1, $run['writes']);
		$this->assertSame(['example.co.uk', 'edge.example.net # CNAME for (example.co.uk)',
			'cdn.example.org # CNAME for (example.co.uk)'], $run['stored']);
		$this->assertStringContainsString('example.co.uk | edge.example.net | cdn.example.org |', $run['message']);
		$this->assertSame(['example.co.uk', 'edge.example.net', 'cdn.example.org'], $run['unlock']);
	}

	/** @return array<string, array{string, ?PfbToggle}> */
	public static function publicSuffixTargets(): array
	{
		return [
			'ICANN suffix'                  => ['co.uk', NULL],
			'PRIVATE suffix, setting on'    => ['github.io', PfbToggle::On],
			'name under a * rule'           => ['x.ck', NULL],
		];
	}

	/** @return array<string, array{string, ?PfbToggle}> */
	public static function namesAboveASuffix(): array
	{
		return [
			'parent of a * rule'                     => ['kawasaki.jp', NULL],
			'PRIVATE suffix below, setting on'       => ['amazonaws.com', PfbToggle::On],
			'ICANN suffix below'                     => ['hedmark.no', PfbToggle::Off],
			'* rule exception'                       => ['www.ck', NULL],
		];
	}

	/**
	 * Given  an empty exclusion list, and a domain whose CNAME chain passes through a name that is not itself a public
	 *        suffix, though suffixes lie below it (or it is an exception rule's name)
	 * When   the domain is excluded
	 * Then   the target is written as the exact entry it is, and its temporary unlock is dropped
	 */
	#[DataProvider('namesAboveASuffix')]
	public function testACnameTargetAboveASuffixIsExcluded(string $target, ?PfbToggle $includePrivate): void
	{
		$run = $this->exclude('u.example.com', [$target], [], self::PSL, $includePrivate);

		$this->assertFalse($run['refused']);
		$this->assertSame(['u.example.com', "{$target} # CNAME for (u.example.com)"], $run['stored']);
		$this->assertStringNotContainsString('Not excluded', $run['message']);
		$this->assertContains($target, $run['unlock']);
	}

	/**
	 * Given  an empty exclusion list, and a domain whose CNAME chain passes through a public suffix
	 * When   the domain is excluded
	 * Then   the public-suffix target is not written, keeps its temporary unlock and is named on the page; the domain and
	 *        the ordinary target after it are written
	 */
	#[DataProvider('publicSuffixTargets')]
	public function testAPublicSuffixCnameTargetIsNotExcluded(string $suffix, ?PfbToggle $includePrivate): void
	{
		$run = $this->exclude('t.example.com', [$suffix, 'edge.example.net'], [], self::PSL, $includePrivate);

		$this->assertFalse($run['refused']);
		$this->assertSame(['t.example.com', 'edge.example.net # CNAME for (t.example.com)'], $run['stored']);
		$this->assertStringContainsString("Not excluded, a whole public suffix: [ {$suffix} ].", $run['message']);
		$this->assertContains('edge.example.net', $run['unlock'], 'the excluded target\'s unlock row is dropped');
		$this->assertNotContains($suffix, $run['unlock'], 'a refused target must not drop its unlock row');
	}

	/**
	 * Given  an empty exclusion list, and a domain whose CNAME chain passes through a one-label name
	 * When   the domain is excluded
	 * Then   the one-label target is not written and keeps its temporary unlock; the domain and the next target are
	 */
	public function testAOneLabelCnameTargetIsNotExcluded(): void
	{
		$run = $this->exclude('l.example.com', ['lan', 'edge.example.net'], []);

		$this->assertSame(['l.example.com', 'edge.example.net # CNAME for (l.example.com)'], $run['stored']);
		$this->assertNotContains('lan', $run['unlock']);
	}

	/**
	 * Given  the DNSBL setting pfb_psl_include_private is off, and a domain whose CNAME chain passes through github.io
	 *        (a PRIVATE-section suffix) and co.uk
	 * When   the domain is excluded
	 * Then   github.io is written; co.uk, an ICANN-section suffix, is still refused
	 */
	public function testAPrivateSectionTargetIsExcludedWhileThatSectionIsOff(): void
	{
		$run = $this->exclude('q.example.com', ['github.io', 'co.uk'], [], self::PSL, PfbToggle::Off);

		$this->assertSame(['q.example.com', 'github.io # CNAME for (q.example.com)'], $run['stored']);
		$this->assertStringContainsString('Not excluded, a whole public suffix: [ co.uk ].', $run['message']);
	}

	/**
	 * Given  a chain whose only targets are public suffixes
	 * When   the domain is excluded
	 * Then   only the domain is written, with no blank line after it
	 */
	public function testOnlyTheDomainIsWrittenWhenEveryTargetIsRefused(): void
	{
		$run = $this->exclude('s.example.com', ['co.uk', 'github.io'], ['old.example.net'], self::PSL, PfbToggle::On);

		$this->assertSame(1, $run['writes']);
		$this->assertSame(['old.example.net', 's.example.com'], $run['stored']);
		$this->assertSame("old.example.net\ns.example.com\n", base64_decode((string) PfbConfig::read('dnsbl/tld_wildcard_exclusion')));
		$this->assertStringContainsString('Not excluded, a whole public suffix: [ co.uk | github.io ].', $run['message']);
		$this->assertSame(['s.example.com'], $run['unlock']);
	}

	/** @return array<string, array{string, string, ?PfbToggle}> posted domain, name refused, PRIVATE setting */
	public static function publicSuffixDomains(): array
	{
		return [
			'ICANN suffix'               => ['co.uk', 'co.uk', NULL],
			'www. form of a suffix'      => ['www.co.uk', 'www.co.uk', NULL],
			'PRIVATE suffix, setting on' => ['github.io', 'github.io', PfbToggle::On],
			'PRIVATE deep, setting on'   => ['s3.amazonaws.com', 's3.amazonaws.com', PfbToggle::On],
			'name under a * rule'        => ['x.ck', 'x.ck', NULL],
		];
	}

	/**
	 * Given  an empty exclusion list
	 * When   a domain that is itself a counted public suffix is excluded
	 * Then   the post is refused with a message naming it, nothing is written, and no temporary unlock is dropped
	 */
	#[DataProvider('publicSuffixDomains')]
	public function testAnExcludeEntryThatIsAPublicSuffixIsRefused(string $posted, string $named, ?PfbToggle $includePrivate): void
	{
		$run = $this->exclude($posted, ['edge.example.net'], [], self::PSL, $includePrivate);

		$this->assertTrue($run['refused']);
		$this->assertSame(0, $run['writes']);
		$this->assertSame(sprintf(self::EXCLUDE_COVERS, $named), $run['message']);
	}

	/**
	 * Given  the DNSBL setting pfb_psl_include_private is off
	 * When   github.io (a PRIVATE-section suffix) is excluded
	 * Then   it is written, as the whitelist takes it under the same setting
	 */
	public function testAPrivateSectionDomainIsExcludedWhileThatSectionIsOff(): void
	{
		$run = $this->exclude('github.io', [], [], self::PSL, PfbToggle::Off);

		$this->assertFalse($run['refused']);
		$this->assertSame(['github.io'], $run['stored']);
	}

	/** @return array<string, array{string, string, PfbToggle}> posted domain, name written, PRIVATE setting */
	public static function domainsAboveASuffix(): array
	{
		return [
			'PRIVATE suffix below, on'  => ['amazonaws.com', 'amazonaws.com', PfbToggle::On],
			'PRIVATE suffix below, off' => ['amazonaws.com', 'amazonaws.com', PfbToggle::Off],
			'ICANN suffix below'        => ['www.hedmark.no', 'hedmark.no', PfbToggle::Off],
			'parent of a * rule'        => ['kawasaki.jp', 'kawasaki.jp', PfbToggle::On],
		];
	}

	/**
	 * Given  an empty exclusion list
	 * When   a domain that is not itself a public suffix, though suffixes lie below it, is excluded
	 * Then   it is written as the exact entry it is
	 */
	#[DataProvider('domainsAboveASuffix')]
	public function testAnExcludeEntryAboveASuffixIsWritten(string $posted, string $written, PfbToggle $includePrivate): void
	{
		$run = $this->exclude($posted, [], [], self::PSL, $includePrivate);

		$this->assertFalse($run['refused']);
		$this->assertSame([$written], $run['stored']);
		$this->assertSame('', pfb_alerts_exclude_refusal($posted, $written, self::PSL, $includePrivate === PfbToggle::On));
	}

	/**
	 * Given  the Public Suffix List cannot be read
	 * When   a domain with a CNAME target is excluded
	 * Then   the post is refused because the domain cannot be checked: nothing is written, and the page says why
	 */
	public function testAnExcludeIsRefusedWhileTheListCannotBeRead(): void
	{
		$run = $this->exclude('r.example.com', ['edge.example.net'], [], "{$this->tmp}/no_such_list");

		$this->assertTrue($run['refused']);
		$this->assertSame(0, $run['writes']);
		$this->assertSame(sprintf(self::EXCLUDE_UNREADABLE, 'r.example.com'), $run['message']);
	}

	/**
	 * Given  a name whose children a '*.' rule makes public suffixes
	 * When   its wildcard form is checked
	 * Then   it counts as covering a public suffix, in either PSL section and only while that section counts; an
	 *        exception rule's name and a name one label deeper do not
	 */
	public function testAWildcardOnTheParentOfAStarRuleCoversASuffix(): void
	{
		$this->assertTrue(pfb_alerts_wildcard_covers_suffix('kawasaki.jp', self::PSL, FALSE), 'ICANN *.kawasaki.jp');
		$this->assertTrue(pfb_alerts_wildcard_covers_suffix('Kawasaki.JP.', self::PSL, FALSE), 'case and trailing dot');
		$this->assertTrue(pfb_alerts_wildcard_covers_suffix('compute.amazonaws.com.cn', self::PSL, TRUE), 'PRIVATE, setting on');
		$this->assertFalse(pfb_alerts_wildcard_covers_suffix('compute.amazonaws.com.cn', self::PSL, FALSE), 'PRIVATE, setting off');
		$this->assertFalse(pfb_alerts_wildcard_covers_suffix('city.kawasaki.jp', self::PSL, FALSE), 'exception rule');
		$this->assertFalse(pfb_alerts_wildcard_covers_suffix('x.example.kawasaki.jp', self::PSL, FALSE), 'below the suffix');
		$this->assertFalse(pfb_psl_is_public_suffix('kawasaki.jp', self::PSL, FALSE), 'the name itself is not a suffix');

		$this->assertSame(sprintf(self::WILDCARD_COVERS, 'www.kawasaki.jp'),
			pfb_alerts_wildcard_refusal('www.kawasaki.jp', 'kawasaki.jp', self::PSL, FALSE));
	}

	/**
	 * Given  the shipped list
	 * When   the wildcard form of a name that is not itself a public suffix is checked
	 * Then   it covers a suffix when any counted rule lies below it: s3.amazonaws.com under amazonaws.com while the PRIVATE
	 *        section counts (not while it is off), os.hedmark.no under hedmark.no in the ICANN section
	 */
	public function testAWildcardCoversASuffixAnywhereBelowIt(): void
	{
		$this->assertFalse(pfb_psl_is_public_suffix('amazonaws.com', self::PSL, TRUE), 'fixture: not itself a suffix');
		$this->assertTrue(pfb_alerts_wildcard_covers_suffix('amazonaws.com', self::PSL, TRUE), 'PRIVATE, setting on');
		$this->assertFalse(pfb_alerts_wildcard_covers_suffix('amazonaws.com', self::PSL, FALSE), 'PRIVATE, setting off');
		$this->assertFalse(pfb_psl_is_public_suffix('hedmark.no', self::PSL, FALSE), 'fixture: not itself a suffix');
		$this->assertTrue(pfb_alerts_wildcard_covers_suffix('hedmark.no', self::PSL, FALSE), 'ICANN, two labels below');
		$this->assertTrue(pfb_alerts_wildcard_covers_suffix('Hedmark.NO.', self::PSL, FALSE), 'case and trailing dot');
		$this->assertFalse(pfb_alerts_wildcard_covers_suffix('example.hedmark.no', self::PSL, FALSE), 'a sibling of the rule');

		$this->assertSame(sprintf(self::WILDCARD_COVERS, 'www.amazonaws.com'),
			pfb_alerts_wildcard_refusal('www.amazonaws.com', 'amazonaws.com', self::PSL, TRUE));
		$this->assertSame('', pfb_alerts_wildcard_refusal('www.amazonaws.com', 'amazonaws.com', self::PSL, FALSE));
		$this->assertSame(sprintf(self::EXCLUDE_COVERS, 's3.amazonaws.com'),
			pfb_alerts_exclude_refusal('s3.amazonaws.com', 's3.amazonaws.com', self::PSL, TRUE));
		$this->assertSame(sprintf(self::EXCLUDE_COVERS, 'co.uk'), pfb_alerts_exclude_refusal('co.uk', 'co.uk', self::PSL, FALSE));
	}

	/**
	 * Given  a list whose ICANN section holds a '*.' rule with an exception, and an exception rule with no '*.' rule
	 * When   the wildcard form of each name around them is checked
	 * Then   the exception rule's name, and the names above a lone exception, cover no suffix; the '*.' rule's parent and
	 *        its other children do
	 */
	public function testAnExceptionRuleAddsNoSuffix(): void
	{
		$fixture = "{$this->tmp}/psl_exceptions";
		file_put_contents($fixture, "// ===BEGIN ICANN DOMAINS===
test
*.p.test
!e.p.test
!q.r.test
"
			. "// ===END ICANN DOMAINS===
");

		$this->assertTrue(pfb_alerts_wildcard_covers_suffix('p.test', $fixture, FALSE), 'parent of the * rule');
		$this->assertTrue(pfb_alerts_wildcard_covers_suffix('o.p.test', $fixture, FALSE), 'a child the * rule names');
		$this->assertFalse(pfb_alerts_wildcard_covers_suffix('e.p.test', $fixture, FALSE), 'the exception');
		$this->assertFalse(pfb_alerts_wildcard_covers_suffix('x.e.p.test', $fixture, FALSE), 'under the exception');
		$this->assertFalse(pfb_alerts_wildcard_covers_suffix('r.test', $fixture, FALSE), 'above a lone exception');
		$this->assertFalse(pfb_alerts_wildcard_covers_suffix('q.r.test', $fixture, FALSE), 'a lone exception');
	}

	/**
	 * Given  a name that cannot be converted to its punycode form
	 * When   it is checked against the list
	 * Then   it is a name that cannot be checked (NULL), so a wildcard or exclusion entry for it is refused
	 */
	public function testANameWithoutAPunycodeFormCannotBeChecked(): void
	{
		$name = "a\u{200D}b.com";
		$this->assertFalse(idn_to_ascii($name, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII), 'fixture: conversion fails');
		$this->assertNull(pfb_psl_is_public_suffix($name, self::PSL, TRUE));
		$this->assertNull(pfb_alerts_wildcard_covers_suffix($name, self::PSL, TRUE));
		$this->assertNotSame('', pfb_alerts_wildcard_refusal($name, $name, self::PSL, TRUE));
		$this->assertSame(sprintf(self::EXCLUDE_UNREADABLE, $name), pfb_alerts_exclude_refusal($name, $name, self::PSL, TRUE));
	}

	/**
	 * Given  a list file that cannot be read, and another that is read but has no ICANN section
	 * When   each is checked
	 * Then   both are refused, and the log line says which of the two happened
	 */
	public function testTheLogSaysWhetherTheListWasReadWithoutAnIcannSection(): void
	{
		$log = "{$this->tmp}/psl.log";
		$GLOBALS['pfb'] = ['log' => $log, 'errlog' => "{$this->tmp}/psl.errlog"];

		$missing = "{$this->tmp}/no_such_list";
		$this->assertNull(pfb_psl_suffix_rules($missing, TRUE));
		$text = (string) file_get_contents($log);
		$this->assertStringContainsString("cannot read the Public Suffix List [ {$missing} ]", $text);

		$fixture = "{$this->tmp}/psl_without_icann";
		file_put_contents($fixture, "co.uk\ncom\n");
		$this->assertNull(pfb_psl_suffix_rules($fixture, TRUE));
		$text = substr((string) file_get_contents($log), strlen($text));
		$this->assertStringContainsString("the Public Suffix List [ {$fixture} ] has no ICANN section", $text);
		$this->assertStringNotContainsString('cannot read', $text);
	}

	/**
	 * Given  an empty exclusion list, and a domain whose CNAME chain passes through a name with no punycode form, a valid
	 *        target, and a single label
	 * When   the domain is excluded
	 * Then   neither of the two invalid targets is written and both keep their temporary unlocks; the page names the
	 *        single label as a whole public suffix and the other as a name that cannot be checked, as it names any other
	 *        refused target; the valid target is written
	 */
	public function testAnInvalidCnameTargetTheSuffixCheckRefusesIsNamed(): void
	{
		$noPunycode = "a\u{200D}b.com";
		$this->assertFalse(idn_to_ascii($noPunycode, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII), 'fixture: conversion fails');

		$run = $this->exclude('n.example.com', [$noPunycode, 'edge.example.net', 'com'], []);

		$this->assertSame(['n.example.com', 'edge.example.net # CNAME for (n.example.com)'], $run['stored']);
		$this->assertStringContainsString('Not excluded, a whole public suffix: [ com ].', $run['message']);
		$this->assertStringContainsString("Not excluded, the Public Suffix List cannot be read: [ {$noPunycode} ].", $run['message']);
		$this->assertNotContains('com', $run['unlock']);
		$this->assertNotContains($noPunycode, $run['unlock']);
	}

	/**
	 * Given  a domain whose CNAME chain passes through a single "label" that is not name text, then a valid target
	 * When   the domain is excluded
	 * Then   that target is not written and keeps its temporary unlock; the page names it as not a usable name, in its
	 *        escaped form, so none of its text reaches the page as it came; the valid target is written
	 */
	public function testATargetThatIsNotNameTextIsNamedEscaped(): void
	{
		$run = $this->exclude('n.example.com', ['bad&savemsg=x', 'edge.example.net'], []);

		$this->assertSame(['n.example.com', 'edge.example.net # CNAME for (n.example.com)'], $run['stored']);
		$this->assertStringContainsString('Not excluded, not a usable name: [ bad\\038savemsg\\061x ].', $run['message']);
		$this->assertStringNotContainsString('&', $run['message']);
		$this->assertStringNotContainsString('=', $run['message']);
		$this->assertNotContains('bad&savemsg=x', $run['unlock']);
	}

	/**
	 * Given  an empty exclusion list, and a domain whose CNAME chain, as drill prints it, passes through a Unicode name
	 *        (its UTF-8 bytes as '\DDD' escapes), a name with an escaped '.' inside a label, a name whose bytes are not
	 *        UTF-8, and a plain name
	 * When   the domain is excluded
	 * Then   the Unicode name is written, named and unlocked in its punycode form; the two others are not written, keep
	 *        their temporary unlocks and are named as not usable names, escaped; the plain name is written as it is
	 */
	public function testADrillEscapedTargetIsReadBackAsTheNameItIs(): void
	{
		$run = $this->exclude('n.example.com', ['b\\195\\188cher.example', 'a\\.b.example', 'b\\255cher.example', 'edge.example.net'], []);

		$this->assertSame(['n.example.com', 'xn--bcher-kva.example # CNAME for (n.example.com)',
			'edge.example.net # CNAME for (n.example.com)'], $run['stored']);
		$this->assertStringContainsString('| n.example.com | xn--bcher-kva.example | edge.example.net |', $run['message']);
		$this->assertStringContainsString('Not excluded, not a usable name: [ a\\046b.example | b\\255cher.example ].', $run['message']);
		$this->assertStringNotContainsString('\\195', $run['message']);
		$this->assertContains('xn--bcher-kva.example', $run['unlock']);
		$this->assertNotContains('b\\195\\188cher.example', $run['unlock']);
		$this->assertNotContains('a\\.b.example', $run['unlock']);
		$this->assertNotContains('b\\255cher.example', $run['unlock']);
	}

	/**
	 * Given  a domain whose CNAME chain passes through name text that is not a valid name (a label longer than 63 bytes)
	 *        and that is not a public suffix, then a valid target
	 * When   the domain is excluded
	 * Then   that target is not written, keeps its temporary unlock and is named as not a usable name; the valid one is
	 *        written
	 */
	public function testNameTextThatIsNotAValidNameIsNamed(): void
	{
		$long = str_repeat('a', 64) . '.example.net';
		$run = $this->exclude('n.example.com', [$long, 'edge.example.net'], []);

		$this->assertSame(['n.example.com', 'edge.example.net # CNAME for (n.example.com)'], $run['stored']);
		$this->assertStringContainsString("Not excluded, not a usable name: [ {$long} ].", $run['message']);
		$this->assertNotContains($long, $run['unlock']);
	}

	/**
	 * Given  a domain whose CNAME chain, as drill prints it, passes through one-label targets holding a fullwidth '<', '&',
	 *        '"', '#' or '=' (each maps to that ASCII character in punycode conversion), then a valid target
	 * When   the domain is excluded
	 * Then   none of them is written and each keeps its temporary unlock; the page and the log name each one only in its
	 *        escaped form, as not a usable name, never as the ASCII text it maps to; the valid target is written
	 */
	public function testAFullwidthPunctuationTargetIsNamedOnlyEscaped(): void
	{
		$codes = ['<' => '156', '&' => '134', '"' => '130', '#' => '131', '=' => '157'];
		$targets = array_map(static fn (string $code): string => "a\\239\\188\\{$code}b", $codes);
		$run = $this->exclude('n.example.com', array_merge(array_values($targets), ['edge.example.net']), []);
		$log = is_file("{$this->tmp}/pfblockerng.log") ? (string) file_get_contents("{$this->tmp}/pfblockerng.log") : '';

		$this->assertSame(['n.example.com', 'edge.example.net # CNAME for (n.example.com)'], $run['stored']);
		$this->assertStringContainsString('Not excluded, not a usable name: [ ' . implode(' | ', $targets) . ' ].', $run['message']);
		$this->assertStringContainsString('CNAME [ ' . $targets['<'] . ' ]', $log);
		foreach (array_keys($codes) as $char) {
			$this->assertStringNotContainsString("a{$char}b", $run['message'], $char);
			$this->assertStringNotContainsString("a{$char}b", $log, $char);
			$this->assertNotContains("a{$char}b", $run['unlock'], $char);
		}
	}
}
