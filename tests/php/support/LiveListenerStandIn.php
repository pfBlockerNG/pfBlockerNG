<?php

declare(strict_types=1);

/**
 * What the tests of pfB-DNS's listeners share: the gateway as the fake Core reports it (GetDNSStatus, support/CoreHostsDns.php,
 * issue #4459), and the listeners it serves and refuses.
 */
trait LiveListenerStandIn
{
	/**
	 * The gateway serves $served: `listening` (`<kind> <host:port>` entries) and `refused` (entries with their reasons), laid over its
	 * applied status as it reports it.
	 *
	 * @param array{listening?:list<string>,refused?:array<string,string>} $served
	 */
	private function standIn(array $served = []): void
	{
		pfb_test_dns_set(['listening' => $served['listening'] ?? [], 'refused' => $served['refused'] ?? []]);
	}

	/** The fake Core's pfB-DNS state is forgotten. */
	private function standInsStop(): void
	{
		pfb_test_dns_reset();
	}

	/** The applied status schema; tests override fields, never infer them from saved settings. */
	private static function appliedStatusFixture(array $overrides = []): array
	{
		return pfb_test_dns_applied($overrides);
	}

	/** Replace the running gateway's applied status without replacing its live listener state. */
	private function gatewayStatus(array $overrides): void
	{
		pfb_test_dns_set(['status' => self::appliedStatusFixture($overrides)]);
	}

	/** A single applied advertisement, independently of config.xml and of diagnostic DNS replies. */
	private function gatewayAdvertisement(string $host, string $alpn = 'dot', int $port = 853, ?array $answers = NULL): void
	{
		$this->gatewayStatus([
			'dns_name' => 'dns.example.com', 'ddr' => TRUE,
			'name_answers' => $answers === NULL ? [] : [$host => $answers],
			'advertisements' => [$host => ['records' => [[
				'priority' => 1, 'target' => 'dns.example.com', 'alpn' => $alpn,
				'port' => $port, 'hint' => $host, 'path' => $alpn === 'h2' ? '/dns-query{?dns}' : '',
			]], 'additional' => [$host]]],
		]);
	}

	/**
	 * What the gateway serves and refuses now, from its applied status as the fake Core reports it, so neither readiness nor the
	 * status's validation stands between a test and the listener state it asserts.
	 *
	 * @return array{listening: array<string,array<string,true>>, refused: array<string,array<string,string>>}|null by kind, then host:port
	 */
	private function standInListeners(): ?array
	{
		$status = pfb_test_core_dns_reply('GetDNSStatus')['body']['status'] ?? NULL;
		if (!is_array($status)) {
			return NULL;
		}
		$list = ['listening' => [], 'refused' => []];
		foreach ($status['listeners'] as $row) {
			$list[$row['state']][$row['kind']][$row['address']] = $row['state'] === 'listening' ? TRUE : $row['reason'];
		}
		return $list;
	}

	/**
	 * The gateway as the tests see it: it serves $listening and refuses $refused.
	 *
	 * @param list<string> $listening `<kind> <host:port>`
	 * @param array<string,string> $refused `<kind> <host:port>` => reason
	 */
	private function gatewayServes(array $listening, array $refused = []): void
	{
		$this->gatewayForgets();
		$this->standIn(['listening' => $listening, 'refused' => $refused]);
	}

	/** A gateway whose status Core reports as $raw, as it is (one the status's validation refuses). */
	private function gatewayAnswers(mixed $raw): void
	{
		$this->gatewayForgets();
		pfb_test_dns_set(['raw' => $raw]);
	}

	/** The gateway's listeners and applied status are forgotten; whether Core serves it is kept. */
	private function gatewayForgets(): void
	{
		unset($GLOBALS['pfb_test_dns']['listening'], $GLOBALS['pfb_test_dns']['refused'], $GLOBALS['pfb_test_dns']['status'],
		    $GLOBALS['pfb_test_dns']['raw']);
	}
}
