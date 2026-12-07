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
	$unavailable = static fn (string $message): array => ['status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => $message]], 'error' => NULL];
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
	$dnsblStats = static fn (?SQLite3 $db): array => [
		'groups' => $rows($db, 'dnsbl', 'SELECT groupname, timestamp, entries, counter FROM dnsbl ORDER BY rowid'),
		'totals' => $rows($db, 'dns_metric_totals', 'SELECT owner, origin, groupname, count FROM dns_metric_totals'),
		'owners' => $rows($db, 'dnsbl_group_epochs', 'SELECT owner, origin, epoch FROM dnsbl_group_epochs'),
		'detail' => $rows($db, 'dns_metric_blocks', 'SELECT * FROM dns_metric_blocks'),
		'clientEpoch' => $epoch($db),
	];
	$resolverStats = static function (?SQLite3 $db) use ($rows, $epoch): array {
		$clear = $rows($db, 'lastclear', 'SELECT lastipclear, lastdnsblclear FROM lastclear WHERE row = 0')[0] ?? [];
		return [
			'resolver' => $rows($db, 'resolver', 'SELECT totalqueries, queries FROM resolver WHERE row = 0'),
			'detail' => $rows($db, 'dns_metric_queries', 'SELECT * FROM dns_metric_queries'),
			'lastClear' => ['ip' => (string) ($clear['lastipclear'] ?? ''), 'dnsbl' => (string) ($clear['lastdnsblclear'] ?? '')],
			'clientEpoch' => $epoch($db),
		];
	};
	$paths = ['dnsbl' => $dnsbl, 'resolver' => $resolver];
	return static function (string $method, array $params = []) use ($read, $epoch, $dnsblStats, $resolverStats, $paths, $unavailable, $other): array {
		try {
			$body = match ($method) {
				'GetDNSBLStats' => $read($paths['dnsbl'], $dnsblStats),
				'GetResolverStats' => $read($paths['resolver'], $resolverStats),
				'ValidateClientEpochs' => ['valid' => array_reduce(array_keys($params['epochs']), static fn (bool $valid, string $name): bool =>
				    $valid && ($params['epochs'][$name] === $read($paths[$name], $epoch)), $params['epochs'] !== [])],
				default => NULL,
			};
			// Core answers JSON: the reader gets what json_decode() makes of the answer
			$body = $body === NULL ? NULL : json_decode(json_encode($body, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE), TRUE, 512, JSON_THROW_ON_ERROR);
		} catch (Throwable $e) {
			return $unavailable($e->getMessage());
		}
		if ($body === NULL) {
			return $other !== NULL ? $other($method, $params)
			    : ['status' => 404, 'body' => ['error' => ['code' => 'not_found', 'message' => $method]], 'error' => NULL];
		}
		return ['status' => 200, 'body' => $body, 'error' => NULL];
	};
}
