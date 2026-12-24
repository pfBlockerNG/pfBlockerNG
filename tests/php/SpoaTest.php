<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class SpoaTest extends TestCase
{
	public function testListenAddressValidation(): void
	{
		foreach (['127.0.0.1:10090', '[::1]:10091', '127.0.0.1:65535', '[::1]:1'] as $ok) {
			$this->assertTrue(pfb_spoa_listen_valid($ok), "expected valid listen address: {$ok}");
		}
		foreach (['', '0.0.0.0:10090', '192.168.1.1:10090', '127.0.0.1:0', '127.0.0.1:70000', "127.0.0.1:10090\n"] as $bad) {
			$this->assertFalse(pfb_spoa_listen_valid($bad), "expected invalid listen address: {$bad}");
		}
	}

	/**
	 * #4776, #4751: pfSense's HAProxy package runs HAProxy in /tmp/haproxy_chroot, so a Unix socket outside it is out of HAProxy's
	 * reach, and one inside it needs a server line other than its path: loopback TCP is the only listen address. Nor does an address
	 * pass that holds what HAProxy's configuration reads as syntax: a comment, a quote, a backslash or whitespace.
	 */
	public function testListenAddressIsLoopbackTcpOnly(): void
	{
		$hostile = [
			'unix:/var/run/pfb_core/spoa.sock',
			'unix:/var/empty/spoa.sock',
			'unix:/tmp/haproxy_chroot/spoa.sock',
			'unix:/tmp/haproxy_chroot/a#b.sock',
			"unix:/tmp/haproxy_chroot/a'b.sock",
			'unix:/tmp/haproxy_chroot/a"b.sock',
			'unix:/tmp/haproxy_chroot/a\\b.sock',
			'unix:/tmp/haproxy_chroot/' . str_repeat('a', 120) . '.sock',
			'unix@/tmp/haproxy_chroot/spoa.sock',
			'unix@127.0.0.1:10090',
			'127.0.0.1:10090#',
			'127.0.0.1:10090 check',
			"127.0.0.1:10090\tcheck",
			"'127.0.0.1:10090'",
			'"[::1]:10091"',
			'[::1]:10091\\',
			'127.0.0.1:010090',
			'localhost:10090',
		];
		foreach ($hostile as $bad) {
			$this->assertFalse(pfb_spoa_listen_valid($bad), "expected invalid listen address: {$bad}");
		}
	}

	public function testAliasesAndTimeoutValidation(): void
	{
		$this->assertTrue(pfb_spoa_aliases_valid(''));
		$this->assertTrue(pfb_spoa_aliases_valid('pfB_PRI1_v4, pfB_PRI1_v6'));
		$this->assertFalse(pfb_spoa_aliases_valid('pfB_PRI1_v4;rm -rf /'));
		$this->assertFalse(pfb_spoa_aliases_valid('pfB_PRI1_v4,,pfB_PRI2_v4'));

		$this->assertTrue(pfb_spoa_timeout_valid('50ms'));
		$this->assertTrue(pfb_spoa_timeout_valid('500ms'));
		$this->assertTrue(pfb_spoa_timeout_valid('30s'));
		$this->assertFalse(pfb_spoa_timeout_valid('10ms'));
		$this->assertFalse(pfb_spoa_timeout_valid('31s'));
		$this->assertFalse(pfb_spoa_timeout_valid('1m'));
	}

	/**
	 * #4303 slice D: one agent (var-prefix pfb), one backend and one SPOE file answer both checks; CrowdSec's variables are
	 * txn.pfb.crowdsec.*, and one remediation (#4767) carries the answer of both.
	 */
	public function testHaproxySnippetDeclaresOneAgentForBothChecks(): void
	{
		$tcp = pfb_spoa_haproxy_snippets('127.0.0.1:10090', FALSE);
		$this->assertSame(1, substr_count($tcp['spoe'], 'spoe-agent '), $tcp['spoe']);
		$this->assertSame(1, substr_count($tcp['spoe'], 'spoe-message '), $tcp['spoe']);
		$this->assertStringContainsString('option var-prefix pfb', $tcp['spoe']);
		$this->assertStringContainsString("spoe-message pfb-check\n    args src-ip=src\n", $tcp['spoe']);
		$this->assertStringContainsString('timeout processing 100ms', $tcp['spoe']);
		$this->assertSame(1, substr_count($tcp['haproxy_backend'], 'backend '), $tcp['haproxy_backend']);
		$this->assertStringContainsString('server pfb-core 127.0.0.1:10090 check', $tcp['haproxy_backend']);
		$this->assertSame(1, substr_count($tcp['haproxy_frontend'], 'filter spoe '), $tcp['haproxy_frontend']);
		$this->assertSame(1, substr_count($tcp['haproxy_frontend'], 'send-spoe-group '), $tcp['haproxy_frontend']);
		$this->assertSame(2, substr_count($tcp['haproxy_frontend'], 'var(txn.pfb.remediation) -m str ban'), 'the ban page and the plain answer');
		$this->assertStringNotContainsString('txn.crowdsec.', implode("\n", $tcp));
		$this->assertStringNotContainsString('var(txn.pfb.error)', $tcp['haproxy_frontend']);

		$v6AppSec = pfb_spoa_haproxy_snippets('[::1]:10091', TRUE, '2s', 'deny');
		$this->assertStringContainsString('server pfb-core [::1]:10091 check', $v6AppSec['haproxy_backend']);
		$this->assertStringContainsString('args src-ip=src method=method', $v6AppSec['spoe']);
		$this->assertStringContainsString('timeout processing 2250ms', $v6AppSec['spoe']);
		$this->assertStringContainsString('var(txn.pfb.error) -m found', $v6AppSec['haproxy_frontend']);
		$this->assertStringContainsString("    option dontlog-normal\n", $tcp['spoe'], 'one log line per request otherwise');
	}

	public function testHaproxyBackendOutlastsTheLongestCheck(): void
	{
		$longest = pfb_spoa_haproxy_snippets('127.0.0.1:10090', TRUE, '30s');
		$this->assertSame(1, preg_match('/timeout processing (\d+)ms/', $longest['spoe'], $processing));
		$this->assertSame(1, preg_match('/timeout server +(\d+)s/', $longest['haproxy_backend'], $server));
		$this->assertGreaterThan((int) $processing[1], (int) $server[1] * 1000);
	}

	/**
	 * #4771: a plain TCP health check ends in a reset that Core counts as an error; an SPOP check is a HELLO Core answers.
	 */
	public function testHaproxyBackendHealthChecksWithSpop(): void
	{
		foreach (['127.0.0.1:10090', '[::1]:10091'] as $addr) {
			$this->assertMatchesRegularExpression('/^    option spop-check$/m', pfb_spoa_haproxy_snippets($addr)['haproxy_backend']);
		}
	}

	/**
	 * #4387: HAProxy refused the generated text: send-spoe-group needs the agent to list the group, and every named ACL must be
	 * declared in the pasted text itself or predefined by HAProxy (pfSense's HAProxy package writes the GUI's ACLs after "Advanced pass thru").
	 */
	public function testHaproxySnippetNamesOnlyWhatItDeclares(): void
	{
		foreach ([pfb_spoa_haproxy_snippets(), pfb_spoa_haproxy_snippets('127.0.0.1:10090', TRUE, '2s', 'deny')] as $snippets) {
			$this->assertSame(1, preg_match('/^spoe-agent .*\n(?:    .*\n)*/m', $snippets['spoe'], $agent), $snippets['spoe']);
			$this->assertMatchesRegularExpression('/^    groups pfb-check(?: pfb-check-body)?$/m', $agent[0]);
			$this->assertStringNotContainsString('messages ', $agent[0], 'a message without an event is served through its group only');
			$this->assertStringContainsString("\nspoe-group pfb-check\n    messages pfb-check\n", $snippets['spoe']);
			$this->assertStringEndsWith("\n", $snippets['spoe'], 'HAProxy refuses a file whose last line has no newline');

			$active = preg_replace('/^#.*\n?/m', '', $snippets['haproxy_frontend']);
			$this->assertStringContainsString('http-request send-spoe-group pfb pfb-check', (string) $active);
			$this->assertDoesNotMatchRegularExpression('/ (?:if|unless) (?!\{ )/', (string) $active, 'a named ACL that nothing declares');
		}
	}

	/** #4387: pfSense's HAProxy package deletes /var/etc/haproxy each time it writes its configuration. */
	public function testHaproxySpoeFileIsOutsideTheDirectoryHaproxyDeletes(): void
	{
		$this->assertStringContainsString(
			"filter spoe engine pfb config /usr/local/etc/spoe-pfb.conf\n",
			pfb_spoa_haproxy_snippets()['haproxy_frontend']
		);
	}

	/**
	 * #4767: the snippets answer like CrowdSec's own HAProxy bouncer: one remediation (txn.pfb.remediation) serves the ban page, the
	 * captcha page with its cookie and redirect, or a plain answer to a client that does not ask for HTML. AppSec and the captcha
	 * send the request's method, URL, version, headers and TLS flag, and its body up to 51,200 bytes.
	 */
	public function testHaproxySnippetsServeTheRemediationLikeCrowdSecsBouncer(): void
	{
		$pages = '/usr/local/pkg/pfblockerng/haproxy/';
		$lists = pfb_spoa_haproxy_snippets('127.0.0.1:10090');
		$this->assertStringContainsString("spoe-message pfb-check\n    args src-ip=src\n", $lists['spoe'], 'the lists alone need the address only');
		$this->assertStringContainsString("lf-file {$pages}ban.html if { var(txn.pfb.remediation) -m str ban } { req.hdr(Accept) -m sub text/html }\n", $lists['haproxy_frontend']);
		$this->assertStringContainsString('string "Forbidden\n" if { var(txn.pfb.remediation) -m str ban }', $lists['haproxy_frontend']);
		foreach (['captcha', 'http-buffer-request', 'txn.pfb.blocked', 'pfb-check-body'] as $absent) {
			$this->assertStringNotContainsString($absent, $lists['haproxy_frontend'] . $lists['spoe'], "lists only: no {$absent}");
		}
		$this->assertStringNotContainsString('tune.bufsize', $lists['haproxy_backend']);

		$http = 'method=method url=url version=req.ver headers=req.hdrs ssl=ssl_fc';
		foreach ([[TRUE, FALSE], [FALSE, TRUE], [TRUE, TRUE]] as [$appsec, $captcha]) {
			$s = pfb_spoa_haproxy_snippets('127.0.0.1:10090', $appsec, '500ms', 'passthrough', $captcha);
			$label = 'appsec=' . var_export($appsec, TRUE) . ' captcha=' . var_export($captcha, TRUE);
			$this->assertMatchesRegularExpression('/^    groups pfb-check pfb-check-body$/m', $s['spoe'], $label);
			$this->assertStringContainsString("spoe-message pfb-check\n    args src-ip=src {$http}\n", $s['spoe'], $label);
			$this->assertStringContainsString("spoe-message pfb-check-body\n    args src-ip=src {$http} body=req.body\n", $s['spoe'], $label);
			$this->assertStringContainsString("\nspoe-group pfb-check-body\n    messages pfb-check-body\n", $s['spoe'], $label);
			$this->assertStringContainsString("tune.bufsize 65536\n", $s['haproxy_backend'], $label);
			$this->assertStringContainsString("option http-buffer-request\n", $s['haproxy_frontend'], $label);
			$this->assertStringContainsString('http-request send-spoe-group pfb pfb-check-body if { req.body_size -m int le 51200 } || !{ req.body_size -m found }', $s['haproxy_frontend'], $label);
			$this->assertStringContainsString('http-request send-spoe-group pfb pfb-check if { req.body_size -m int gt 51200 }', $s['haproxy_frontend'], $label);
			$this->assertSame($captcha, str_contains($s['haproxy_frontend'], "lf-file {$pages}captcha.html if { var(txn.pfb.remediation) -m str captcha } { req.hdr(Accept) -m sub text/html }"), $label);
			$this->assertSame($captcha, str_contains($s['haproxy_frontend'], 'http-request redirect code 302 location %[var(txn.pfb.redirect)] if { var(txn.pfb.redirect) -m found }'), $label);
			$this->assertSame($captcha, str_contains($s['haproxy_frontend'], 'http-after-response add-header Set-Cookie %[var(txn.pfb.captcha_cookie)] if { var(txn.pfb.captcha_cookie) -m found }'), $label);
			$this->assertStringNotContainsString('set-header Set-Cookie', $s['haproxy_frontend'], "{$label}: the application's own cookies are kept");
			$this->assertSame(1, preg_match('/timeout processing (\d+)ms/', $s['spoe'], $processing), $label);
			$this->assertGreaterThanOrEqual($captcha ? 3250 : 750, (int) $processing[1], "{$label}: the check covers the provider's 3-second answer");

			$active = (string) preg_replace('/^#.*\n?/m', '', $s['haproxy_frontend']);
			$this->assertDoesNotMatchRegularExpression('/ (?:if|unless|\|\|) (?!!?\{ )/', $active, "{$label}: a named ACL that nothing declares");
			$this->assertStringEndsWith("\n", $s['spoe'], $label);
		}

		$root = dirname(__DIR__, 2) . '/src';
		$this->assertFileExists("{$root}{$pages}ban.html");
		$captchaPage = (string) file_get_contents("{$root}{$pages}captcha.html");
		foreach (['captcha_frontend_js', 'captcha_frontend_key', 'captcha_site_key'] as $var) {
			$this->assertStringContainsString("%[var(txn.pfb.{$var})]", $captchaPage, "the captcha page reads txn.pfb.{$var}");
		}
		$this->assertMatchesRegularExpression('/<form method="post"[^>]*>/', $captchaPage, 'the answer is posted to the same URL');
		$this->assertStringContainsString('<input type="hidden" name="pfb_captcha_page" value="1">', $captchaPage, 'Core tells its own form from an application\'s');
	}

	/**
	 * HAProxy reads each page with lf-file as a log-format string (#4767): every per cent sign is either doubled or starts one of
	 * Core's variables, or HAProxy refuses the whole configuration.
	 */
	public function testThePagesAreHaproxyLogFormat(): void
	{
		$root = dirname(__DIR__, 2) . '/src' . PFB_SPOA_HAPROXY_PAGES;
		foreach (['ban.html', 'captcha.html'] as $page) {
			$text = str_replace('%%', '', (string) file_get_contents($root . $page));
			$stray = preg_replace('/%\[var\(txn\.pfb\.[a-z_]+\)\]/', '', $text);
			$this->assertStringNotContainsString('%', (string) $stray, "{$page}: a per cent sign HAProxy cannot read");
		}
	}

	/**
	 * A frontend copied before the captcha provider was set has no captcha lines, while Core already answers captcha and redirect
	 * (#4767): its last request rule refuses every remediation but allow, and a redirect, so such a request never reaches the backend.
	 */
	public function testTheFrontendRefusesWhatItDoesNotServe(): void
	{
		$last = 'http-request deny deny_status 403 if { var(txn.pfb.remediation) -m found } !{ var(txn.pfb.remediation) -m str allow } '
		    . '|| { var(txn.pfb.redirect) -m found }';
		foreach ([[FALSE, FALSE], [TRUE, FALSE], [FALSE, TRUE], [TRUE, TRUE]] as [$appsec, $captcha]) {
			$s = pfb_spoa_haproxy_snippets('127.0.0.1:10090', $appsec, '200ms', 'passthrough', $captcha);
			preg_match_all('/^http-request .*$/m', $s['haproxy_frontend'], $rules);
			$this->assertSame($last, end($rules[0]), "AppSec {$appsec}, captcha {$captcha}");
		}
	}

	/** AppSec answers first, then Core may ask the captcha provider: HAProxy waits for both (#4767). */
	public function testTheCheckWaitsForAppSecThenTheCaptchaProvider(): void
	{
		$s = pfb_spoa_haproxy_snippets('127.0.0.1:10090', TRUE, '2s', 'passthrough', TRUE);
		$this->assertSame(1, preg_match('/timeout processing (\d+)ms/', $s['spoe'], $processing));
		$this->assertGreaterThan(2000 + PFB_SPOA_CAPTCHA_VERIFY_MS, (int) $processing[1]);
	}

	/** One read-only field per destination, each naming where its text goes; none is submitted on Save, and nothing follows it (#4763). */
	public function testHaproxySnippetFieldsSeparateTheDestinations(): void
	{
		$snippets = pfb_spoa_haproxy_snippets('127.0.0.1:10090', TRUE, '2s', 'deny');
		$fields = pfb_spoa_haproxy_snippet_fields($snippets);
		$destinations = [
			['spoe', '/usr/local/etc/spoe-pfb.conf'],
			['haproxy_backend', 'Global Advanced pass thru'],
			['haproxy_frontend', 'Frontend'],
		];
		$this->assertSame([0, 1, 2], array_keys($fields), 'no field is keyed by its title: a language may give two the same');
		foreach ($destinations as $i => [$key, $where]) {
			[$title, $html] = $fields[$i];
			$this->assertSame(1, preg_match('~^(.*?)<textarea ([^>]*)>(.*)</textarea>(.*)$~s', $html, $m), $html);
			$this->assertStringContainsString('aria-label="' . htmlspecialchars($title) . '"', $m[2]);
			$this->assertStringContainsString($where, $m[1]);
			$this->assertStringContainsString('readonly', $m[2]);
			$this->assertStringNotContainsString('name=', $m[2]);
			$this->assertSame($snippets[$key], html_entity_decode($m[3], ENT_QUOTES, 'UTF-8'));
			$this->assertSame('', $m[4], 'Ctrl+A in the field selects its text: no button, no script');
		}
		$this->assertStringContainsString('Ctrl+A', $fields[0][1], 'how to select the whole SPOE text, its empty last line included');
	}

	public function testHaproxySnippetFieldsEscapeTheirText(): void
	{
		$text = '</textarea><b title="x">&amp;';
		foreach (pfb_spoa_haproxy_snippet_fields(['spoe' => $text, 'haproxy_backend' => $text, 'haproxy_frontend' => $text]) as [, $html]) {
			$this->assertStringContainsString('>&lt;/textarea&gt;&lt;b title=&quot;x&quot;&gt;&amp;amp;</textarea>', $html);
		}
	}

	public function testCrowdsecValidateKeepsAppsec(): void
	{
		$post = [
			'enable'                => 'on',
			'lapi_url'              => 'http://192.0.2.10:8080',
			'api_key'               => 'secret-key-123',
			'log_level'             => 'info',
			'rules_all_interfaces'  => 'on',
			'rules_interfaces'      => [],
			'rules_log'             => '',
			'rules_tag'             => '',
			'rule_v4'               => 'on',
			'rule_v6'               => 'on',
			'appsec_url'            => 'http://192.0.2.10:7422',
			'appsec_timeout'        => '750ms',
			'appsec_failure_action' => 'passthrough',
		];
		$res = pfb_crowdsec_validate($post, '', ['wan', 'lan']);
		$this->assertSame([], $res['errors']);
		$this->assertSame('http://192.0.2.10:7422', $res['values']['appsec_url']);
		$this->assertSame('750ms', $res['values']['appsec_timeout']);
		$this->assertSame('passthrough', $res['values']['appsec_failure_action']);
	}

	public function testCrowdsecStatusParsesSpoaMetrics(): void
	{
		$status = [
			'version'                  => '0.1.0',
			'start_time'               => 1000,
			'update_frequency_seconds' => 10,
			'updated_at'               => 1010,
			'last_pull'                => 1010,
			'last_error_time'          => 0,
			'last_error'               => '',
			'lapi_requests'            => 5,
			'lapi_errors'              => 0,
			'banned'                   => ['ipv4' => ['total' => 2, 'origins' => []], 'ipv6' => ['total' => 0, 'origins' => []]],
			'dropped'                  => ['ipv4' => ['packets' => 0, 'bytes' => 0], 'ipv6' => ['packets' => 0, 'bytes' => 0]],
			'spoa'                     => [
				'enabled'        => TRUE,
				'appsec_enabled' => TRUE,
				'lookups'        => 42,
				'blocked'        => 7,
				'appsec_lookups' => 35,
				'appsec_blocked' => 2,
				'appsec_errors'  => 0,
				'entries_v4'     => 2,
				'entries_v6'     => 0,
			],
		];
		$st = pfb_crowdsec_status(static fn (string $method, array $params): array
			=> ['status' => 200, 'body' => ['running' => TRUE, 'status' => $status], 'error' => NULL]);
		$this->assertIsArray($st);
		$this->assertSame(42, $st['spoa']['lookups']);
		$this->assertSame(7, $st['spoa']['blocked']);
		$this->assertSame(35, $st['spoa']['appsec_lookups']);
	}

	/** #4767: the captchas served and solved reach the status. */
	public function testCaptchaCountersReachTheStatus(): void
	{
		$status = [
			'version' => '0.1.0', 'start_time' => 1000, 'update_frequency_seconds' => 10, 'updated_at' => 1010, 'last_pull' => 1010,
			'last_error_time' => 0, 'last_error' => '', 'lapi_requests' => 5, 'lapi_errors' => 0,
			'banned'  => ['ipv4' => ['total' => 0, 'origins' => []], 'ipv6' => ['total' => 0, 'origins' => []]],
			'dropped' => ['ipv4' => ['packets' => 0, 'bytes' => 0], 'ipv6' => ['packets' => 0, 'bytes' => 0]],
			'spoa'    => ['enabled' => TRUE, 'appsec_enabled' => FALSE, 'lookups' => 9, 'blocked' => 4, 'captcha_served' => 6, 'captcha_solved' => 2],
		];
		$st = pfb_crowdsec_status(static fn (string $method, array $params): array
			=> ['status' => 200, 'body' => ['running' => TRUE, 'status' => $status], 'error' => NULL]);
		$this->assertIsArray($st);
		$this->assertSame([6, 2], [$st['spoa']['captcha_served'], $st['spoa']['captcha_solved']]);
	}
}
