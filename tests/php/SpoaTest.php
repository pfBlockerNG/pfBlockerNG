<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class SpoaTest extends TestCase
{
	public function testListenAddressValidation(): void
	{
		foreach (['127.0.0.1:10090', '[::1]:10091', 'unix:/var/run/pfb_core/spoa.sock', 'unix:/var/empty/spoa.sock'] as $ok) {
			$this->assertTrue(pfb_spoa_listen_valid($ok), "expected valid listen address: {$ok}");
		}
		foreach (['', '0.0.0.0:10090', '192.168.1.1:10090', '127.0.0.1:0', '127.0.0.1:70000', 'unix:relative.sock', 'unix:/var/run/../spoa.sock', "127.0.0.1:10090\n"] as $bad) {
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
	 * #4303 slice D: one agent (var-prefix pfb), one message, one backend and one SPOE file answer both checks; CrowdSec's
	 * variables are txn.pfb.crowdsec.*, and pfBlockerNG's deny comes before CrowdSec's.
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
		$pfbDeny = strpos($tcp['haproxy_frontend'], 'var(txn.pfb.blocked) -m bool');
		$csDeny = strpos($tcp['haproxy_frontend'], 'var(txn.pfb.crowdsec.remediation) -m str ban');
		$this->assertIsInt($pfbDeny, $tcp['haproxy_frontend']);
		$this->assertIsInt($csDeny, $tcp['haproxy_frontend']);
		$this->assertLessThan($csDeny, $pfbDeny, "pfBlockerNG's deny comes before CrowdSec's");
		$this->assertStringNotContainsString('txn.crowdsec.', implode("\n", $tcp));
		$this->assertStringNotContainsString('var(txn.pfb.error)', $tcp['haproxy_frontend']);

		$unixAppSec = pfb_spoa_haproxy_snippets('unix:/var/run/pfb_core/spoa.sock', TRUE, '2s', 'deny');
		$this->assertStringContainsString('server pfb-core unix@/var/run/pfb_core/spoa.sock check', $unixAppSec['haproxy_backend']);
		$this->assertStringContainsString('args src-ip=src method=method', $unixAppSec['spoe']);
		$this->assertStringContainsString('timeout processing 2250ms', $unixAppSec['spoe']);
		$this->assertStringContainsString('var(txn.pfb.error) -m found', $unixAppSec['haproxy_frontend']);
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
		foreach (['127.0.0.1:10090', 'unix:/var/run/pfb_core/spoa.sock'] as $addr) {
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
			$this->assertMatchesRegularExpression('/^    groups pfb-check$/m', $agent[0]);
			$this->assertStringNotContainsString('messages ', $agent[0], 'a message without an event is served through its group only');
			$this->assertStringContainsString("\nspoe-group pfb-check\n    messages pfb-check\n", $snippets['spoe']);
			$this->assertStringEndsWith("\n", $snippets['spoe'], 'HAProxy refuses a file whose last line has no newline');

			$active = preg_replace('/^#.*\n?/m', '', $snippets['haproxy_frontend']);
			$this->assertStringContainsString("http-request send-spoe-group pfb pfb-check\n", (string) $active);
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

	/** One read-only field per destination, each naming where its text goes; none is submitted on Save, and nothing follows it (#4763). */
	public function testHaproxySnippetFieldsSeparateTheDestinations(): void
	{
		$snippets = pfb_spoa_haproxy_snippets('127.0.0.1:10090', TRUE, '2s', 'deny');
		$fields = array_values(pfb_spoa_haproxy_snippet_fields($snippets));
		$destinations = [
			['spoe', '/usr/local/etc/spoe-pfb.conf'],
			['haproxy_backend', 'Global Advanced pass thru'],
			['haproxy_frontend', 'Frontend'],
		];
		$this->assertCount(count($destinations), $fields);
		foreach ($destinations as $i => [$key, $where]) {
			$this->assertSame(1, preg_match('~^(.*?)<textarea ([^>]*)>(.*)</textarea>(.*)$~s', $fields[$i], $m), $fields[$i]);
			$this->assertStringContainsString($where, $m[1]);
			$this->assertStringContainsString('readonly', $m[2]);
			$this->assertStringNotContainsString('name=', $m[2]);
			$this->assertSame($snippets[$key], html_entity_decode($m[3], ENT_QUOTES, 'UTF-8'));
			$this->assertSame('', $m[4], 'Ctrl+A in the field selects its text: no button, no script');
		}
		$this->assertStringContainsString('Ctrl+A', $fields[0], 'how to select the whole SPOE text, its empty last line included');
	}

	public function testHaproxySnippetFieldsEscapeTheirText(): void
	{
		$text = '</textarea><b title="x">&amp;';
		foreach (pfb_spoa_haproxy_snippet_fields(['spoe' => $text, 'haproxy_backend' => $text, 'haproxy_frontend' => $text]) as $field) {
			$this->assertStringContainsString('>&lt;/textarea&gt;&lt;b title=&quot;x&quot;&gt;&amp;amp;</textarea>', $field);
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
}
