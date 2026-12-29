<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6136 -- Traffic Simulator UI, wording, bug fixes, and i18n migration.
 */
#[CoversFunction('pfb_simulate')]
#[CoversFunction('pfb_simulator_html')]
#[CoversFunction('pfb_simulator_report')]
#[CoversFunction('pfb_simulator_step')]
#[CoversFunction('pfb_simulator_path')]
final class PfbSimulatorUiImprovementsTest extends TestCase
{
	private const FORM = ['sim_target' => 'ads.example', 'sim_client' => '192.0.2.8', 'sim_time' => '', 'sim_qtype' => 'A', 'sim_proto' => 'tcp',
		'sim_port' => '', 'sim_interface' => 'lan'];

	private mixed $savedConfig;

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		self::layers(['Ads']);
	}

	/** Stores that Baseline leaves out the DNSBL groups $names: with any, there are layers (pfb_policy_layers()). */
	private static function layers(array $names): void
	{
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_client_policies', base64_encode((string) json_encode(
			['users' => [], 'userGroups' => [], 'policies' => [], 'policyOnlyGroups' => array_map(static fn(string $n): array => ['group' => $n], $names)])));
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->savedConfig;
	}

	private static function answer(array $segments, array $diagnosis = [['layer' => '', 'code' => 'none']], array $input = []): array
	{
		return [
			'input' => $input + ['kind' => 'domain', 'target' => 'ads.example', 'client' => '192.0.2.8', 'time' => 1797595200, 'qtype' => 'A',
				'transport' => 'UDP', 'resolveUpstream' => TRUE],
			'segments' => [...$segments, ['id' => 'firewall', 'status' => 'unknown', 'code' => 'platform']],
			'diagnosis' => $diagnosis,
			'solutions' => [],
		];
	}

	private static function lists(array $addresses, string $status = 'pass', string $code = 'no_match'): array
	{
		$details = [];
		foreach ($addresses as $address => [$is, $why]) {
			$details[] = ['address' => $address, 'sets' => [], 'country' => 'NL', 'asn' => '', 'unknown' => [], 'status' => $is, 'code' => $why];
		}
		return ['id' => 'ip_lists', 'status' => $status, 'code' => $code] + ($details === [] ? [] : ['details' => $details]);
	}

	private static function firewall(int $verdict, array $step = [], ?array $after = NULL): array
	{
		$packet = ['FromFirewall' => FALSE, 'In' => 'igb1', 'Proto' => 6, 'Src' => ['Addr' => '192.0.2.8', 'Among' => NULL, 'Port' => ['First' => 0, 'Last' => 0]],
			'Dst' => ['Addr' => '198.51.100.7', 'Among' => NULL, 'Port' => ['First' => 443, 'Last' => 443]], 'ICMPType' => 0];
		return ['Verdict' => $verdict, 'Steps' => [$step + ['Point' => 0, 'Kind' => 0, 'Action' => $verdict === 1 ? 1 : 2, 'Rule' => 'filter/85', 'Why' => '',
			'Default' => FALSE, 'Reset' => FALSE, 'Also' => NULL, 'Sets' => NULL, 'Assumes' => NULL, 'Routes' => NULL, 'After' => $after ?? $packet]], 'After' => $after ?? $packet];
	}

	private function simulate(array $core, array $firewall = [], array $form = []): array
	{
		[$params, $traffic, $errors] = pfb_simulator_input($form + self::FORM, static fn (): string => 'igb1', ['lan' => 'LAN']);
		$this->assertSame([], $errors);
		return pfb_simulate($params, $traffic, static function (string $method) use ($core, &$firewall): array {
			$body = $method === 'SimulateTraffic' ? $core : array_shift($firewall);
			return ['status' => 200, 'body' => $body, 'error' => NULL];
		}, static fn (): array => ['85' => 'Allow LAN']);
	}

	public function testInputSummaryIsStructuredMetadataAndOmitsQueryTypeForAddressTargets(): void
	{
		$domainSim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(1)]);
		$domainHtml = pfb_simulator_html($domainSim);
		$this->assertStringContainsString('<dl class="pfb-sim-meta">', $domainHtml);
		$this->assertStringContainsString('<code class="pfb-sim-tuple">', $domainHtml);
		$this->assertStringNotContainsString(' · ', $domainHtml);
		$this->assertStringContainsString('Query Type: A', pfb_simulator_report($domainSim));

		$ipSim = $this->simulate(
			self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])], [['layer' => '', 'code' => 'none']], ['kind' => 'address', 'target' => '198.51.100.7']),
			[self::firewall(1)],
			['sim_target' => '198.51.100.7']
		);
		$this->assertStringNotContainsString('Query Type', pfb_simulator_report($ipSim));
		$this->assertStringNotContainsString('Query Type', pfb_simulator_html($ipSim));
	}

	public function testClientStepShowsActivePoliciesInlineWithoutRedundantCopy(): void
	{
		$single = $this->simulate(self::answer([
			['id' => 'clients', 'status' => 'pass', 'code' => 'policies', 'details' => ['policies' => ['group-policy.dnsbl.baseline']]],
			self::lists(['198.51.100.7' => ['pass', 'no_match']]),
		]), [self::firewall(1)]);
		$clientStep = array_column($single['steps'], NULL, 'title')['Client'];
		$this->assertSame('Baseline', $clientStep['text']);
		$this->assertSame([], $clientStep['details']);

		$multi = $this->simulate(self::answer([
			['id' => 'clients', 'status' => 'pass', 'code' => 'policies', 'details' => [
				'user' => 'Kim',
				'policies' => ['p.kids', 'group-policy.dnsbl.baseline'],
				'skipped' => [['policy' => 'p.night', 'why' => 'outside-schedule']],
			]],
			self::lists(['198.51.100.7' => ['pass', 'no_match']]),
		]), [self::firewall(1)]);
		$multiStep = array_column($multi['steps'], NULL, 'title')['Client'];
		$this->assertSame('p.kids → Baseline', $multiStep['text']);
		$this->assertStringNotContainsString('Policies, in order', implode("\n", $multiStep['details']));
		$this->assertContains('User: Kim', $multiStep['details']);
		$this->assertContains('Does not apply: p.night (outside its Schedule)', $multiStep['details']);
	}

	public function testListedStepDistinguishesPermitRuleAndHandlesEmptyPermit(): void
	{
		$withPermit = pfb_simulator_step(['id' => 'layers', 'status' => 'pass', 'code' => 'listed', 'params' => ['policy' => 'p.kids', 'rule' => 'google.com']]);
		$this->assertSame('Matched in p.kids, but permitted by google.com.', $withPermit['text']);

		$withoutPermit = pfb_simulator_step(['id' => 'layers', 'status' => 'pass', 'code' => 'listed', 'params' => ['policy' => 'p.kids', 'rule' => '']]);
		$this->assertSame('Matched in p.kids, but permitted by another rule.', $withoutPermit['text']);
		$this->assertStringNotContainsString('()', $withoutPermit['text']);
	}

	public function testNotTranslatedHasNoStrayComma(): void
	{
		$passed = self::firewall(1, ['Kind' => 1, 'Action' => 0, 'Rule' => 'rdr/1']);
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [$passed]);
		$fw = array_column($sim['steps'], NULL, 'title')['Firewall: 198.51.100.7'];
		$this->assertSame(['In on igb1: not translated by rdr/1'], $fw['details']);
	}

	public function testHtmlGroupsStepsByPhaseAutoExpandsBlockedAndNestsIpSets(): void
	{
		$lists = self::lists(['198.51.100.7' => ['blocked', 'blocked']], 'blocked', 'blocked');
		$lists['details'][0]['sets'] = [[
			'table' => 'pfB_Abuse_v4', 'class' => 'deny', 'action' => 'deny', 'direction' => ['egress'],
			'state' => 'held', 'entry' => '198.51.100.0/25',
			'feeds' => [['feed' => 'A1_v4', 'kind' => 'feed', 'entry' => '198.51.100.0/25']],
		]];
		$sim = $this->simulate(self::answer([
			['id' => 'access', 'status' => 'pass', 'code' => 'allowed'],
			['id' => 'layers', 'status' => 'blocked', 'code' => 'block', 'params' => ['policy' => '', 'rule' => 'ads.example'], 'details' => [
				['policy' => '', 'action' => 'block', 'match' => ['entry' => 'ads.example', 'group' => 'DNSBL_Ads', 'feed' => 'Ads_feed']],
			]],
			$lists,
		], [['layer' => 'dns', 'code' => 'blocked', 'params' => ['policy' => '', 'rule' => 'ads.example']]]), [self::firewall(2)]);
		$html = pfb_simulator_html($sim);

		$this->assertSame(3, substr_count($html, '<section class="pfb-sim-phase"'));
		$this->assertStringContainsString('pfb-sim-step--blocked', $html);
		$this->assertStringContainsString('<details open>', $html);
		$this->assertStringContainsString('<ol class="pfb-sim-layers">', $html);
		$this->assertMatchesRegularExpression('~<li>198\.51\.100\.7 \(NL\):[^<]*<ul><li>pfB_Abuse_v4~', $html);
	}

	public function testPassVerdictOmitsRedundantNoneFinding(): void
	{
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(1)]);
		$html = pfb_simulator_html($sim);
		$this->assertStringNotContainsString('Neither DNS nor an IP list stops the traffic', $html);
		$this->assertStringNotContainsString('<ul></ul>', $html);
	}

	public function testTranslatedFirewallConnectionShowsFinalTuple(): void
	{
		$after = ['FromFirewall' => FALSE, 'In' => 'igb1', 'Proto' => 6,
			'Src' => ['Addr' => '203.0.113.2', 'Among' => NULL, 'Port' => ['First' => 1024, 'Last' => 65535]],
			'Dst' => ['Addr' => '198.51.100.7', 'Among' => NULL, 'Port' => ['First' => 443, 'Last' => 443]], 'ICMPType' => 0];
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(1, [], $after)]);
		$html = pfb_simulator_html($sim);
		$this->assertStringContainsString('203.0.113.2 → 198.51.100.7:443', $html);
	}

	public function testDiagnosticsPageUsesInterfaceTextsAndNoBareGettextForSimulator(): void
	{
		$simInc = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_simulator.inc');
		$diagPhp = (string) file_get_contents(__DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_diagnostics.php');
		$enJson = json_decode((string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/i18n/en.json'), TRUE, 512, JSON_THROW_ON_ERROR);

		$this->assertSame(0, preg_match('/\bgettext\s*\(/', $simInc), 'pfblockerng_simulator.inc must use pfb_text()/pfb_text_html(), not gettext()');
		$this->assertStringContainsString("pfb_text('diagnostics.", $diagPhp);
		$this->assertNotEmpty(array_filter(array_keys($enJson), static fn (string $k): bool => str_starts_with($k, 'diagnostics.')));
	}
}
