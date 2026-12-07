<?php

declare(strict_types=1);

/**
 * A Core for the tests of the DNS statistics' readers (issue #4449): it answers GetDNSBLStats, GetResolverStats and
 * ValidateClientEpochs from the databases a test seeded, as go/pfb_core/dns_stats.go reads them (one read-only transaction per
 * database, rows as SQLite holds them, a database that does not exist reads as empty, a policy row that is not exactly one valid
 * row is unavailable, bytes that are not UTF-8 arrive as U+FFFD as Go's JSON sends them), and hands any other method to
 * $other. go/pfb_core/dns_stats_test.go and dns_stats_snapshot_test.go pin the real reads.
 *
 * @param null|callable(string, array): array $other the answer to any other method; none: not_found
 * @return Closure(string, array=): array{status: int, body: ?array, error: ?string}
 */
function pfb_test_core_statistics(string $dnsbl, string $resolver, ?callable $other = NULL): Closure
{
	$read = static function (string $path, callable $work): mixed {
		if (!file_exists($path)) {
			return $work(NULL);
		}
		$db = new SQLite3($path, SQLITE3_OPEN_READONLY);
		try {
			$db->enableExceptions(TRUE);
			$db->busyTimeout(5000);
			$db->exec('BEGIN');
			$out = $work($db);
			$db->exec('COMMIT');
			return $out;
		} finally {
			$db->close();
		}
	};
	$rows = static function (?SQLite3 $db, string $table, string $query): array {
		$out = [];
		if ($db === NULL || $db->querySingle("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = '{$table}'") === 0) {
			return $out;
		}
		$result = $db->query($query);
		while (($row = $result->fetchArray(SQLITE3_ASSOC)) !== FALSE) {
			$out[] = $row;
		}
		return $out;
	};
	$epoch = static function (?SQLite3 $db) use ($rows): string {
		$policy = $rows($db, 'dns_metric_settings', 'SELECT row, client_ip, epoch FROM dns_metric_settings');
		if ($policy === []) {
			return '';
		}
		$row = $policy[0];
		if (count($policy) !== 1 || $row['row'] !== 0 || !in_array($row['client_ip'], [0, 1], TRUE) || !is_string($row['epoch'])
		    || preg_match('/^[0-9a-f]{32}$/D', $row['epoch']) !== 1) {
			throw new UnexpectedValueException('the client metric policy is invalid');
		}
		return $row['client_ip'] === 1 ? $row['epoch'] : '';
	};
	// The totals, the owners and the details only when the caller asks for detail, as Core serves them
	$dnsblStats = static fn (bool $detail): Closure => static fn (?SQLite3 $db): array => [
		'groups' => $rows($db, 'dnsbl', 'SELECT groupname, timestamp, entries, counter FROM dnsbl ORDER BY rowid'),
		'totals' => $detail ? $rows($db, 'dns_metric_totals', 'SELECT owner, origin, groupname, count FROM dns_metric_totals') : [],
		'owners' => $detail ? $rows($db, 'dnsbl_group_epochs', 'SELECT owner, origin, epoch FROM dnsbl_group_epochs') : [],
		'detail' => $detail ? $rows($db, 'dns_metric_blocks', 'SELECT * FROM dns_metric_blocks') : [],
		'clientEpoch' => $epoch($db),
	];
	$resolverStats = static fn (bool $detail): Closure => static function (?SQLite3 $db) use ($rows, $epoch, $detail): array {
		$clear = $rows($db, 'lastclear', 'SELECT lastipclear, lastdnsblclear FROM lastclear WHERE row = 0')[0] ?? [];
		return [
			'resolver' => $rows($db, 'resolver', 'SELECT totalqueries, queries FROM resolver WHERE row = 0'),
			'detail' => $detail ? $rows($db, 'dns_metric_queries', 'SELECT * FROM dns_metric_queries') : [],
			'lastClear' => ['ip' => (string) ($clear['lastipclear'] ?? ''), 'dnsbl' => (string) ($clear['lastdnsblclear'] ?? '')],
			'clientEpoch' => $epoch($db),
		];
	};
	// Valid only while every named database still grants under exactly that epoch; an unknown name is refused
	$validate = static function (array $epochs) use ($read, $epoch, $dnsbl, $resolver): array {
		$valid = $epochs !== [];
		foreach ($epochs as $name => $expected) {
			$path = ['dnsbl' => $dnsbl, 'resolver' => $resolver][$name] ?? NULL;
			if ($path === NULL) {
				return ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => "epochs.{$name}"]], 'error' => NULL];
			}
			$granted = $read($path, $epoch);
			$valid = $valid && $granted !== '' && $granted === $expected;
		}
		return ['status' => 200, 'body' => ['valid' => $valid], 'error' => NULL];
	};
	return static function (string $method, array $params = []) use ($read, $dnsblStats, $resolverStats, $validate, $dnsbl, $resolver, $other): array {
		$detail = ($params['detail'] ?? FALSE) === TRUE;
		try {
			if ($method === 'ValidateClientEpochs') {
				return $validate($params['epochs'] ?? []);
			}
			$body = match ($method) {
				'GetDNSBLStats' => $read($dnsbl, $dnsblStats($detail)),
				'GetResolverStats' => $read($resolver, $resolverStats($detail)),
				default => NULL,
			};
			// Core answers JSON: the reader gets what json_decode() makes of the answer
			$body = $body === NULL ? NULL : json_decode(json_encode($body, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE), TRUE, 512, JSON_THROW_ON_ERROR);
		} catch (Throwable $e) {
			return ['status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => $e->getMessage()]], 'error' => NULL];
		}
		if ($body === NULL) {
			return $other !== NULL ? $other($method, $params)
			    : ['status' => 404, 'body' => ['error' => ['code' => 'not_found', 'message' => $method]], 'error' => NULL];
		}
		return ['status' => 200, 'body' => $body, 'error' => NULL];
	};
}
