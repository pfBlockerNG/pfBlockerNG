<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Whitelisting a domain from the Alerts tab writes each entry the stored whitelist is missing: the named domain and
 * each CNAME target are compared with the stored entries one by one. A domain that is already whitelisted does not stop
 * a new CNAME target from being written, nothing already listed is written twice, and the message says what was
 * written and what was already there. A CNAME target is an exact entry: when it is itself a whole public suffix, or cannot
 * be checked because the Public Suffix List cannot be read, it is written in neither form and named as not whitelisted;
 * a target that only lies above public suffixes (such as the parent of a '*.' rule) is written.
 *
 * The whitelist block is cut out of the addwhitelistdom handler (the CNAME lookup through the whitelist save) and run
 * with a drill fixture that answers with a fixed CNAME chain, over a stored whitelist the test seeds.
 */
final class AlertsWhitelistCnameWriteGuardTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/dnsbl_psl';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_wl_guard_' . bin2hex(random_bytes(6));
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
	 * Whitelist $domain with a drill that answers $targets as its CNAME chain, over a stored whitelist of $stored lines.
	 *
	 * @param list<string> $targets
	 * @param list<string> $stored
	 * @return array{message: string, stored: list<string>, writes: int, history: list<string>, unlock: list<string>}
	 */
	private function whitelist(string $domain, bool $wildcard, array $targets, array $stored, string $psl = self::PSL,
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
		$end = strpos($source, "\t\t\t// ADR-06: the user whitelist is applied at QUERY TIME", $start);
		$this->assertNotFalse($end, 'anchor: the Unbound refresh after the save');
		$block = substr($source, $start, $end - $start);
		// The early refusal leaves the page; here it returns what it would have left with.
		$this->assertStringContainsString("\t\t\texit;", $block, 'anchor: the early refusal exit');
		$block = str_replace("\t\t\texit;", "\t\t\treturn [\$savemsg, array(), \$domain];", $block);
		$function = 'pfb_alerts_test_wl_guard_' . bin2hex(random_bytes(4));
		eval("function {$function}(string \$domain, bool \$wildcard, array \$clists): array { global \$pfb, \$g; \$wl_cnames = pfb_alerts_cname_lookup(\$domain, \$pfb['extdns']); "
			. '$dnsbl_exclude = FALSE; $descr = \'\'; $savemsg = \'\'; '
			. $block . ' } return [$savemsg, $cname_list, $domain]; }');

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
		$clists = ['dnsblwhitelist' => ['data' => $data], 'dnsbl' => ['options' => []]];

		[$message, $cname_list, $stripped] = $function($domain, $wildcard, $clists);
		$written = $GLOBALS['pfb_test_write_config_calls'] === []
			? implode("\r\n", $stored)
			: base64_decode((string) PfbConfig::read('dnsbl/whitelist'));
		return [
			'message' => $message,
			'stored'  => array_values(array_filter(preg_split('/\r?\n/', $written), static fn (string $line): bool => $line !== '')),
			'writes'  => count($GLOBALS['pfb_test_write_config_calls']),
			'history' => $GLOBALS['pfb_test_write_config_calls'],
			// The temporary unlock rows the handler's later unlock step drops: the posted domain, the checked
			// (lower-case, www.-stripped) domain this block leaves, and its CNAME list, as the page passes them.
			'unlock'  => pfb_alerts_whitelist_unlock_tokens($domain, $stripped, FALSE, $cname_list),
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
	 * Given  x.example.com and an old CNAME target are already whitelisted, and x.example.com now answers with a new one
	 * When   x.example.com is whitelisted again
	 * Then   the new target is written once, nothing already listed is written again, and the message names the new one
	 */
	public function testANewCnameTargetOfAWhitelistedDomainIsWritten(): void
	{
		$run = $this->whitelist('x.example.com', FALSE, ['new.example.net'],
			['x.example.com', 'www.x.example.com', 'old.example.net # CNAME for (x.example.com)']);

		$this->assertSame(1, $run['writes'], 'the missing target is saved');
		$this->assertSame(['x.example.com', 'www.x.example.com', 'old.example.net # CNAME for (x.example.com)',
			'new.example.net # CNAME for (x.example.com)'], $run['stored']);
		$this->assertStringContainsString('new.example.net', $run['message']);
		$this->assertStringContainsString('Already whitelisted: [ x.example.com ]', $run['message']);
	}

	/**
	 * Given  a CNAME target already whitelisted exactly, and another covered by a leading-dot entry
	 * When   a domain that is not yet whitelisted is whitelisted with that chain
	 * Then   only the domain is written, and the message says both targets were already there
	 */
	public function testAListedTargetIsNotWrittenAgain(): void
	{
		$run = $this->whitelist('y.example.com', FALSE, ['edge.example.net', 'cdn.example.org'],
			['edge.example.net', '.cdn.example.org']);

		$this->assertSame(1, $run['writes']);
		$this->assertSame(['edge.example.net', '.cdn.example.org', 'y.example.com', 'www.y.example.com'], $run['stored']);
		$this->assertStringContainsString('Added to the DNSBL Whitelist: [ y.example.com ]', $run['message']);
		$this->assertStringContainsString('Already whitelisted: [ edge.example.net | cdn.example.org ]', $run['message']);
	}

	/**
	 * Given  the domain and its CNAME target are already whitelisted
	 * When   the domain is whitelisted again
	 * Then   nothing is saved and the message says everything was already there, never that it was removed now
	 */
	public function testNothingIsWrittenWhenEveryEntryIsListed(): void
	{
		$run = $this->whitelist('z.example.com', FALSE, ['edge.example.net'],
			['z.example.com', 'www.z.example.com', 'edge.example.net # CNAME for (z.example.com)']);

		$this->assertSame(0, $run['writes']);
		$this->assertStringContainsString('Already whitelisted: [ z.example.com | edge.example.net ]', $run['message']);
		$this->assertStringNotContainsString('Removed', $run['message']);
		$this->assertStringNotContainsString('Added', $run['message']);
	}

	/**
	 * Given  an empty whitelist
	 * When   a domain with a CNAME target is whitelisted with the wildcard option
	 * Then   the wildcard domain and the exact target are written in one save, and the message names both
	 */
	public function testAnEmptyWhitelistGetsTheDomainAndEveryTarget(): void
	{
		$run = $this->whitelist('w.example.com', TRUE, ['edge.example.net'], []);

		$this->assertSame(1, $run['writes']);
		$this->assertSame(['.w.example.com', 'edge.example.net # CNAME for (w.example.com)'], $run['stored']);
		$this->assertStringContainsString('Added to the DNSBL Whitelist: [ .w.example.com | edge.example.net ]', $run['message']);
		$this->assertStringNotContainsString('Already whitelisted', $run['message']);
	}

	/**
	 * Given  an empty whitelist, and www.x.example.com answering with a CNAME to x.example.com
	 * When   www.x.example.com is whitelisted (the www. prefix is removed, so the domain is x.example.com)
	 * Then   x.example.com is written once in that save, not again as its own CNAME target
	 */
	public function testAnEntryIsWrittenOnceWithinOneSave(): void
	{
		$run = $this->whitelist('www.x.example.com', FALSE, ['x.example.com'], []);

		$this->assertSame(1, $run['writes']);
		$this->assertSame(['x.example.com', 'www.x.example.com'], $run['stored']);
		$this->assertStringContainsString('Added to the DNSBL Whitelist: [ x.example.com ].', $run['message']);
		$this->assertStringNotContainsString('Already whitelisted', $run['message']);
	}

	/**
	 * Given  a CNAME target already whitelisted in lower case
	 * When   the chain answers it in mixed case
	 * Then   it counts as listed: nothing is written, and a new target is stored in lower case
	 */
	public function testACnameTargetIsComparedAndWrittenInLowerCase(): void
	{
		$run = $this->whitelist('v.example.com', FALSE, ['Edge.Example.NET', 'Cdn.Example.ORG'],
			['v.example.com', 'www.v.example.com', 'edge.example.net # CNAME for (v.example.com)']);

		$this->assertSame(1, $run['writes']);
		$this->assertSame(['v.example.com', 'www.v.example.com', 'edge.example.net # CNAME for (v.example.com)',
			'cdn.example.org # CNAME for (v.example.com)'], $run['stored']);
		$this->assertStringContainsString('Added to the DNSBL Whitelist: [ cdn.example.org ].', $run['message']);
		$this->assertStringContainsString('Already whitelisted: [ v.example.com | edge.example.net ].', $run['message']);
	}

	/**
	 * Given  a CNAME chain whose first target is not a valid domain name
	 * When   the domain is whitelisted
	 * Then   that target is not written, and the message names it as not a usable name only in its escaped form; the
	 *        valid target after it is written
	 */
	public function testAnInvalidCnameTargetIsNotWrittenAndIsNamedEscaped(): void
	{
		$run = $this->whitelist('i.example.com', FALSE, ['bad&x=1.example.net', 'good.example.org'], []);

		$this->assertSame(['i.example.com', 'www.i.example.com', 'good.example.org # CNAME for (i.example.com)'], $run['stored']);
		$this->assertStringContainsString('Not whitelisted, not a usable name: [ bad\\038x\\0611.example.net ].', $run['message']);
		$this->assertStringNotContainsString('&', $run['message']);
		$this->assertStringContainsString('Added to the DNSBL Whitelist: [ i.example.com | good.example.org ].', $run['message']);
	}

	/**
	 * Given  an empty whitelist, and www.x.example.com answering with a CNAME to x.example.com
	 * When   www.x.example.com is whitelisted with the wildcard option (the domain is x.example.com)
	 * Then   only .x.example.com is written: the target is the domain the wildcard entry already names
	 */
	public function testATargetTheWildcardDomainEntryNamesIsNotWrittenAgain(): void
	{
		$run = $this->whitelist('www.wx.example.com', TRUE, ['wx.example.com'], []);

		$this->assertSame(['.wx.example.com'], $run['stored']);
		$this->assertStringContainsString('Added to the DNSBL Whitelist: [ .wx.example.com ].', $run['message']);
	}

	/**
	 * Given  an empty whitelist, and x.example.com answering with a CNAME to www.x.example.com
	 * When   x.example.com is whitelisted (exact form, which also writes www.x.example.com)
	 * Then   www.x.example.com is written once, not again as the domain's CNAME target
	 */
	public function testATargetTheExactDomainsWwwEntryNamesIsNotWrittenAgain(): void
	{
		$run = $this->whitelist('wy.example.com', FALSE, ['www.wy.example.com'], []);

		$this->assertSame(['wy.example.com', 'www.wy.example.com'], $run['stored']);
		$this->assertStringContainsString('Added to the DNSBL Whitelist: [ wy.example.com ].', $run['message']);
	}

	/** @return array<string, array{bool, string}> */
	public static function publicSuffixTargets(): array
	{
		return [
			'exact form, private suffix'  => [FALSE, 'github.io'],
			'exact form, ICANN suffix'    => [FALSE, 'co.uk'],
			'wildcard form, ICANN suffix' => [TRUE, 'co.uk'],
		];
	}

	/**
	 * Given  an empty whitelist, and a domain whose CNAME chain passes through a public suffix
	 * When   the domain is whitelisted, with or without the wildcard option
	 * Then   the public-suffix target is written in neither form and the message names it as refused; the domain and
	 *        the valid target after it are written
	 */
	#[DataProvider('publicSuffixTargets')]
	public function testAPublicSuffixCnameTargetIsRefusedInBothForms(bool $wildcard, string $suffix): void
	{
		$run = $this->whitelist('p.example.com', $wildcard, [$suffix, 'edge.example.net'], []);

		$domain = $wildcard ? ['.p.example.com'] : ['p.example.com', 'www.p.example.com'];
		$this->assertSame([...$domain, 'edge.example.net # CNAME for (p.example.com)'], $run['stored']);
		$this->assertStringContainsString("Not whitelisted, a whole public suffix: [ {$suffix} ].", $run['message']);
		$this->assertStringContainsString('Added to the DNSBL Whitelist: [ ' . $domain[0] . ' | edge.example.net ].', $run['message']);
	}

	/** @return array<string, array{string}> */
	public static function oneLabelTargets(): array
	{
		return [
			'listed TLD'        => ['com'],
			'unlisted label'    => ['lan'],
			'localhost'         => ['localhost'],
		];
	}

	/**
	 * Given  an empty whitelist, and a domain whose CNAME chain passes through a one-label name (a top-level label under
	 *        the list's default rule)
	 * When   the domain is whitelisted
	 * Then   the one-label target is not written and keeps its temporary unlock; the domain and the target after it are
	 *        written
	 */
	#[DataProvider('oneLabelTargets')]
	public function testAOneLabelCnameTargetIsNotWritten(string $label): void
	{
		$run = $this->whitelist('o.example.com', FALSE, [$label, 'edge.example.net'], []);

		$this->assertSame(['o.example.com', 'www.o.example.com', 'edge.example.net # CNAME for (o.example.com)'], $run['stored']);
		$this->assertNotContains($label, $run['unlock']);
	}

	/**
	 * Given  the whitelist and TLD Exclusion CNAME loops
	 * When   each checks a target
	 * Then   both take the exact-entry check (no dot, or itself a public suffix), the same one as the named entry
	 */
	public function testBothCnameLoopsTakeTheExactEntryCheck(): void
	{
		$source = (string) file_get_contents(self::ALERTS_PHP);
		$this->assertSame(2, substr_count($source, '$covers = pfb_alerts_exact_is_suffix($cname);'));
		$this->assertStringNotContainsString('pfb_psl_is_public_suffix($cname)', $source);
		$this->assertStringNotContainsString('pfb_alerts_wildcard_covers_suffix($cname)', $source);
	}

	/** @return array<string, array{bool, string, PfbToggle}> */
	public static function targetsAboveASuffix(): array
	{
		return [
			'exact form, parent of a * rule'       => [FALSE, 'kawasaki.jp', PfbToggle::Off],
			'wildcard form, parent of a * rule'    => [TRUE, 'kawasaki.jp', PfbToggle::On],
			'exact form, PRIVATE suffix below'     => [FALSE, 'amazonaws.com', PfbToggle::On],
			'wildcard form, PRIVATE suffix below'  => [TRUE, 'amazonaws.com', PfbToggle::On],
			'exact form, ICANN suffix below'       => [FALSE, 'hedmark.no', PfbToggle::Off],
		];
	}

	/**
	 * Given  an empty whitelist, and a domain whose CNAME chain passes through a name that is not itself a public suffix,
	 *        though suffixes lie below it (kawasaki.jp, the parent of '*.kawasaki.jp'; amazonaws.com, above
	 *        s3.amazonaws.com while the PRIVATE section counts; hedmark.no, above os.hedmark.no)
	 * When   the domain is whitelisted, with or without the wildcard option
	 * Then   the target is written as the single exact name it is, and its temporary unlock is dropped
	 */
	#[DataProvider('targetsAboveASuffix')]
	public function testACnameTargetAboveASuffixIsWrittenExactly(bool $wildcard, string $target, PfbToggle $includePrivate): void
	{
		$run = $this->whitelist('k.example.com', $wildcard, [$target], [], self::PSL, $includePrivate);

		$domain = $wildcard ? ['.k.example.com'] : ['k.example.com', 'www.k.example.com'];
		$this->assertSame([...$domain, "{$target} # CNAME for (k.example.com)"], $run['stored']);
		$this->assertStringNotContainsString('Not whitelisted', $run['message']);
		$this->assertContains($target, $run['unlock']);
	}

	/** @return array<string, array{string}> */
	public static function mixedCaseDomains(): array
	{
		return [
			'mixed-case label'       => ['www.X.example.com'],
			'mixed-case www. prefix' => ['WWW.X.Example.COM'],
		];
	}

	/**
	 * Given  an empty whitelist, and a posted domain in mixed case answering with a CNAME to x.example.com
	 * When   the domain is whitelisted
	 * Then   the domain is lowercased before the www. prefix is removed, so x.example.com and www.x.example.com are
	 *        written once each in lower case and the target is not written again
	 */
	#[DataProvider('mixedCaseDomains')]
	public function testAMixedCasePostedDomainIsWhitelistedInLowerCase(string $posted): void
	{
		$run = $this->whitelist($posted, FALSE, ['x.example.com'], []);

		$this->assertSame(['x.example.com', 'www.x.example.com'], $run['stored']);
		$this->assertStringContainsString('Added to the DNSBL Whitelist: [ x.example.com ].', $run['message']);
	}

	/**
	 * Given  the wildcard entry .w.example.com is already whitelisted
	 * When   w.example.com is whitelisted again with the wildcard option
	 * Then   the message names the entry that is there, with its leading dot
	 */
	public function testAListedWildcardDomainIsNamedWithItsLeadingDot(): void
	{
		$run = $this->whitelist('w.example.com', TRUE, [], ['.w.example.com']);

		$this->assertSame(0, $run['writes']);
		$this->assertStringContainsString('Already whitelisted: [ .w.example.com ].', $run['message']);
	}

	/**
	 * Given  the domain is already whitelisted and answers with a new CNAME target
	 * When   the domain is whitelisted again
	 * Then   the config history line names the entry that was written, not the domain that was already there
	 */
	public function testTheConfigHistoryNamesWhatWasWritten(): void
	{
		$run = $this->whitelist('h.example.com', FALSE, ['new.example.net'], ['h.example.com', 'www.h.example.com']);

		$this->assertSame(['pfBlockerNG: Added [ new.example.net ] to DNSBL Whitelist'], $run['history']);
	}

	/**
	 * Given  temporary unlocks for github.io and www.github.io, and a domain whose CNAME chain passes through github.io
	 * When   the domain is whitelisted and github.io is refused as a whole public suffix
	 * Then   the unlock step drops only what was whitelisted: github.io and www.github.io stay unlocked
	 */
	public function testARefusedPublicSuffixTargetKeepsItsTemporaryUnlocks(): void
	{
		$run = $this->whitelist('p.example.com', FALSE, ['github.io', 'edge.example.net'], []);

		$this->assertStringContainsString('Not whitelisted, a whole public suffix: [ github.io ].', $run['message']);
		$this->assertContains('edge.example.net', $run['unlock'], 'the whitelisted target\'s unlock row is dropped');
		$this->assertNotContains('github.io', $run['unlock'], 'a refused target must not drop its unlock row');
		$this->assertNotContains('www.github.io', $run['unlock'], 'a refused target must not drop its www. unlock row');
	}

	/**
	 * Given  a CNAME target answered in mixed case
	 * When   the domain is whitelisted
	 * Then   the unlock step drops the target's row in lower case, the form it is whitelisted and unlocked under
	 */
	public function testTheUnlockStepGetsACnameTargetInLowerCase(): void
	{
		$run = $this->whitelist('u.example.com', FALSE, ['Edge.Example.NET'], []);

		$this->assertContains('edge.example.net', $run['unlock']);
		$this->assertNotContains('Edge.Example.NET', $run['unlock']);
	}

	/**
	 * Given  the DNSBL setting pfb_psl_include_private is off, and a domain whose CNAME chain passes through github.io
	 *        (a PRIVATE-section suffix)
	 * When   the domain is whitelisted (exact form)
	 * Then   github.io is written as the single name it is; an ICANN-section suffix is still refused
	 */
	public function testAPrivateSectionTargetIsWrittenWhileThatSectionIsOff(): void
	{
		$run = $this->whitelist('q.example.com', FALSE, ['github.io', 'co.uk'], [], self::PSL, PfbToggle::Off);

		$this->assertSame(['q.example.com', 'www.q.example.com', 'github.io # CNAME for (q.example.com)'], $run['stored']);
		$this->assertStringContainsString('Not whitelisted, a whole public suffix: [ co.uk ].', $run['message']);
	}

	/**
	 * Given  the Public Suffix List cannot be read
	 * When   a domain with a CNAME target is whitelisted (exact form)
	 * Then   the post is refused before anything is written, since the domain cannot be checked either; the page says
	 *        why, and no temporary unlock is dropped
	 */
	public function testNothingIsWrittenWhileTheListCannotBeRead(): void
	{
		$missing = "{$this->tmp}/no_such_list";
		$run = $this->whitelist('r.example.com', FALSE, ['edge.example.net'], [], $missing);

		$this->assertSame(0, $run['writes']);
		$this->assertSame('Cannot Whitelist [ r.example.com ]: the Public Suffix List cannot be read, so it cannot be checked.',
			$run['message']);
		$this->assertNotContains('edge.example.net', $run['unlock'], 'a target that was not written must not drop its unlock row');
	}

	/**
	 * Given  an empty whitelist, and a domain whose CNAME chain passes through a name with no punycode form, a valid
	 *        target, and a single label
	 * When   the domain is whitelisted, in either form
	 * Then   neither of the two invalid targets is written and both keep their temporary unlocks; the page names the
	 *        single label as a whole public suffix and the other as a name that cannot be checked, as it names any other
	 *        refused target; the valid target is written
	 */
	#[DataProvider('bothForms')]
	public function testAnInvalidCnameTargetTheSuffixCheckRefusesIsNamed(bool $wildcard): void
	{
		$noPunycode = "a\u{200D}b.com";
		$this->assertFalse(idn_to_ascii($noPunycode, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII), 'fixture: conversion fails');

		$run = $this->whitelist('n.example.com', $wildcard, [$noPunycode, 'edge.example.net', 'com'], []);

		$named = $wildcard ? ['.n.example.com'] : ['n.example.com', 'www.n.example.com'];
		$this->assertSame(array_merge($named, ['edge.example.net # CNAME for (n.example.com)']), $run['stored']);
		$this->assertStringContainsString('Not whitelisted, a whole public suffix: [ com ].', $run['message']);
		$this->assertStringContainsString("Not whitelisted, the Public Suffix List cannot be read: [ {$noPunycode} ].", $run['message']);
		$this->assertNotContains('com', $run['unlock']);
		$this->assertNotContains($noPunycode, $run['unlock']);
	}

	/**
	 * Given  a domain whose CNAME chain passes through a single "label" that is not name text, then a valid target
	 * When   the domain is whitelisted, in either form
	 * Then   that target is not written and keeps its temporary unlock; the page names it as not a usable name, in its
	 *        escaped form, so none of its text reaches the page as it came; the valid target is written
	 */
	#[DataProvider('bothForms')]
	public function testATargetThatIsNotNameTextIsNamedEscaped(bool $wildcard): void
	{
		$run = $this->whitelist('n.example.com', $wildcard, ['bad&savemsg=x', 'edge.example.net'], []);

		$named = $wildcard ? ['.n.example.com'] : ['n.example.com', 'www.n.example.com'];
		$this->assertSame(array_merge($named, ['edge.example.net # CNAME for (n.example.com)']), $run['stored']);
		$this->assertStringContainsString('Not whitelisted, not a usable name: [ bad\\038savemsg\\061x ].', $run['message']);
		$this->assertStringNotContainsString('&', $run['message']);
		$this->assertStringNotContainsString('=', $run['message']);
		$this->assertNotContains('bad&savemsg=x', $run['unlock']);
	}

	/**
	 * Given  an empty whitelist, and a domain whose CNAME chain, as drill prints it, passes through a Unicode name (its
	 *        UTF-8 bytes as '\DDD' escapes), a name with an escaped '.' inside a label, a name whose bytes are not UTF-8,
	 *        and a plain name
	 * When   the domain is whitelisted, in either form
	 * Then   the Unicode name is written, named and unlocked in its punycode form; the two others are not written, keep
	 *        their temporary unlocks and are named as not usable names, escaped; the plain name is written as it is
	 */
	#[DataProvider('bothForms')]
	public function testADrillEscapedTargetIsReadBackAsTheNameItIs(bool $wildcard): void
	{
		$run = $this->whitelist('n.example.com', $wildcard,
			['b\\195\\188cher.example', 'a\\.b.example', 'b\\255cher.example', 'edge.example.net'], []);

		$named = $wildcard ? ['.n.example.com'] : ['n.example.com', 'www.n.example.com'];
		$this->assertSame(array_merge($named, ['xn--bcher-kva.example # CNAME for (n.example.com)',
			'edge.example.net # CNAME for (n.example.com)']), $run['stored']);
		$this->assertStringContainsString('| xn--bcher-kva.example | edge.example.net ]', $run['message']);
		$this->assertStringContainsString('Not whitelisted, not a usable name: [ a\\046b.example | b\\255cher.example ].', $run['message']);
		$this->assertStringNotContainsString('\\195', $run['message']);
		$this->assertContains('xn--bcher-kva.example', $run['unlock']);
		$this->assertNotContains('b\\195\\188cher.example', $run['unlock']);
		$this->assertNotContains('a\\.b.example', $run['unlock']);
		$this->assertNotContains('b\\255cher.example', $run['unlock']);
	}

	/**
	 * Given  a domain whose CNAME chain passes through name text that is not a valid name (a label longer than 63 bytes)
	 *        and that is not a public suffix, then a valid target
	 * When   the domain is whitelisted, in either form
	 * Then   that target is not written, keeps its temporary unlock and is named as not a usable name; the valid one is
	 *        written
	 */
	#[DataProvider('bothForms')]
	public function testNameTextThatIsNotAValidNameIsNamed(bool $wildcard): void
	{
		$long = str_repeat('a', 64) . '.example.net';
		$run = $this->whitelist('n.example.com', $wildcard, [$long, 'edge.example.net'], []);

		$named = $wildcard ? ['.n.example.com'] : ['n.example.com', 'www.n.example.com'];
		$this->assertSame(array_merge($named, ['edge.example.net # CNAME for (n.example.com)']), $run['stored']);
		$this->assertStringContainsString("Not whitelisted, not a usable name: [ {$long} ].", $run['message']);
		$this->assertNotContains($long, $run['unlock']);
	}

	/**
	 * Given  a domain whose CNAME chain, as drill prints it, passes through one-label targets holding a fullwidth '<', '&',
	 *        '"', '#' or '=' (each maps to that ASCII character in punycode conversion), then a valid target
	 * When   the domain is whitelisted, in either form
	 * Then   none of them is written and each keeps its temporary unlock; the page and the log name each one only in its
	 *        escaped form, as not a usable name, never as the ASCII text it maps to; the valid target is written
	 */
	#[DataProvider('bothForms')]
	public function testAFullwidthPunctuationTargetIsNamedOnlyEscaped(bool $wildcard): void
	{
		$codes = ['<' => '156', '&' => '134', '"' => '130', '#' => '131', '=' => '157'];
		$targets = array_map(static fn (string $code): string => "a\\239\\188\\{$code}b", $codes);
		$run = $this->whitelist('n.example.com', $wildcard, array_merge(array_values($targets), ['edge.example.net']), []);
		$log = is_file("{$this->tmp}/pfblockerng.log") ? (string) file_get_contents("{$this->tmp}/pfblockerng.log") : '';

		$named = $wildcard ? ['.n.example.com'] : ['n.example.com', 'www.n.example.com'];
		$this->assertSame(array_merge($named, ['edge.example.net # CNAME for (n.example.com)']), $run['stored']);
		$this->assertStringContainsString('Not whitelisted, not a usable name: [ ' . implode(' | ', $targets) . ' ].', $run['message']);
		$this->assertStringContainsString('CNAME [ ' . $targets['<'] . ' ]', $log);
		foreach (array_keys($codes) as $char) {
			$this->assertStringNotContainsString("a{$char}b", $run['message'], $char);
			$this->assertStringNotContainsString("a{$char}b", $log, $char);
			$this->assertNotContains("a{$char}b", $run['unlock'], $char);
		}
	}

	/** @return array<string, array{bool}> wildcard option */
	public static function bothForms(): array
	{
		return ['exact' => [FALSE], 'wildcard' => [TRUE]];
	}
}
