<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Whitelisting a domain from the Alerts tab writes each entry the stored whitelist is missing: the named domain and
 * each CNAME target are compared with the stored entries one by one. A domain that is already whitelisted does not stop
 * a new CNAME target from being written, nothing already listed is written twice, and the message says what was
 * written and what was already there. A CNAME target that is a whole public suffix, or one that cannot be checked because
 * the Public Suffix List cannot be read, is written in neither form and named as not whitelisted.
 *
 * The whitelist block is cut out of the addwhitelistdom handler (the CNAME lookup through the whitelist save) and run
 * with a drill fixture that answers with a fixed CNAME chain, over a stored whitelist the test seeds.
 */
final class AlertsWhitelistCnameWriteGuardTest extends TestCase
{
	private const ALERTS_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const PSL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl';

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
	 * @return array{message: string, stored: list<string>, writes: int, history: list<string>, changed: bool}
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
		$start = strpos($source, "\t\t\$cname_list = array();");
		$this->assertNotFalse($start, 'anchor: the CNAME lookup');
		$end = strpos($source, "\t\t// Issue #4706: the whitelist and the TLD Exclusion are settings", $start);
		$this->assertNotFalse($end, 'anchor: after the save');
		$block = str_replace(['header(', 'exit;'], ['strlen(', 'return [$savemsg, $dnsbl_changed];'], substr($source, $start, $end - $start));
		$function = 'pfb_alerts_test_wl_guard_' . bin2hex(random_bytes(4));
		eval("function {$function}(string \$domain, bool \$wildcard, array \$clists): array { global \$pfb, \$g; "
			. '$dnsbl_exclude = FALSE; $descr = \'\'; $row_policy = $policy = \'\'; $savemsg = \'\'; $dnsbl_changed = FALSE; '
			. $block . ' return [$savemsg, $dnsbl_changed]; }');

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
		if ($includePrivate !== NULL) {
			PfbConfig::write('dnsbl/pfb_psl_include_private', $includePrivate);
		}
		if ($stored !== []) {
			pfb_own_list_add('dnsbl', 'Permit', '', implode("\r\n", $stored));
		}
		$GLOBALS['pfb_test_write_config_calls'] = [];

		$data = [];
		foreach ($stored as $line) {
			$data[explode(' ', $line, 2)[0]] = "{$line}\r\n";
		}
		$clists = ['dnsblwhitelist' => ['data' => $data], 'dnsbl' => ['options' => []]];

		[$message, $changed] = $function($domain, $wildcard, $clists);
		$written = $GLOBALS['pfb_test_write_config_calls'] === []
			? implode("\r\n", $stored)
			: base64_decode(array_column(pfb_shared_feeds_stored('feeds/dnsbl', 0), 'text', 'name')['User_DNSBL_Whitelist'] ?? '');
		return [
			'message' => $message,
			'stored'  => array_values(array_filter(preg_split('/\r?\n/', $written), static fn (string $line): bool => $line !== '')),
			'writes'  => count($GLOBALS['pfb_test_write_config_calls']),
			'history' => $GLOBALS['pfb_test_write_config_calls'],
			'changed' => $changed,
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
		$this->assertStringContainsString('Whitelisted: [ y.example.com ]', $run['message']);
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
		$this->assertStringContainsString('Whitelisted: [ .w.example.com | edge.example.net ]', $run['message']);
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
		$this->assertStringContainsString('Whitelisted: [ x.example.com ].', $run['message']);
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
		$this->assertStringContainsString('Whitelisted: [ cdn.example.org ].', $run['message']);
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
		$this->assertStringContainsString('Whitelisted: [ i.example.com | good.example.org ].', $run['message']);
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
		$this->assertStringContainsString('Whitelisted: [ .wx.example.com ].', $run['message']);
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
		$this->assertStringContainsString('Whitelisted: [ wy.example.com ].', $run['message']);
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
		$this->assertStringContainsString('Whitelisted: [ ' . $domain[0] . ' | edge.example.net ].', $run['message']);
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
		$this->assertStringContainsString('Whitelisted: [ x.example.com ].', $run['message']);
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

		$this->assertSame(['pfBlockerNG: Added [ new.example.net ] to the Custom Source [ User_DNSBL_Whitelist ]'], $run['history']);
	}

	/**
	 * Given  a domain whose CNAME chain passes through github.io
	 * When   the domain is whitelisted and github.io is refused as a whole public suffix
	 * Then   no whitelist entry covers github.io or www.github.io, so the next Update, which ends the temporary unlock of
	 *        what the whitelist covers, leaves their unlocks in force; the target after it is written
	 */
	public function testARefusedPublicSuffixTargetGetsNoEntryThatWouldEndItsUnlock(): void
	{
		$run = $this->whitelist('p.example.com', FALSE, ['github.io', 'edge.example.net'], []);

		$this->assertStringContainsString('Not whitelisted, a whole public suffix: [ github.io ].', $run['message']);
		$this->assertSame(['p.example.com', 'www.p.example.com', 'edge.example.net # CNAME for (p.example.com)'], $run['stored']);
		$this->assertTrue($run['changed'], 'the written entries are applied at the next Update');
	}

	/**
	 * Given  the DNSBL setting pfb_psl_include_private is off, and a domain whose CNAME chain passes through github.io
	 *        (a PRIVATE-section suffix)
	 * When   the domain is whitelisted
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
	 * Then   the domain is written; the target, which cannot be checked, is written in neither form and the page says why
	 */
	public function testTheNamedDomainIsRefusedBeforeItsTargetsWhileTheListCannotBeRead(): void
	{
		$GLOBALS['pfb'] = ['log' => "{$this->tmp}/pfblockerng.log", 'errlog' => "{$this->tmp}/pfblockerng.errlog"];
		$missing = "{$this->tmp}/no_such_list";
		$this->assertSame('Cannot Whitelist [ r.example.com ]: the Public Suffix List cannot be read, so it cannot be checked.',
			pfb_alerts_exact_refusal('r.example.com', 'r.example.com', $missing, TRUE));

		$source = (string) file_get_contents(self::ALERTS_PHP);
		$check = strpos($source, '$refusal = pfb_alerts_exact_refusal($posted_domain, $domain);');
		$this->assertNotFalse($check, 'the exact entry is checked');
		$this->assertNotFalse(strpos($source, "\t\t\t\$wl_added\t= array();", $check), 'before any target is looked at');
	}
}
