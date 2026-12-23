<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Run the real pfb_daemon_filterlog() in a child on raw filter-log lines.
 *
 * @mixin TestCase
 */
trait FilterlogDaemonTrait
{
	private const FILTERLOG_WATCHDOG_S = 30.0;

	private string $savedTz = 'UTC';

	private ?string $savedRulesEnv = NULL;

	/** @var list<string> */
	private array $filterlogRoots = [];

	/** What the last daemon child wrote to stderr, with the array-key warnings 'stderr' leaves out. */
	private string $filterlogRawStderr = '';

	protected function setUp(): void
	{
		$this->savedTz = date_default_timezone_get();
		date_default_timezone_set('UTC');
		$savedRules = getenv('PFB_FAKE_RULES');
		$this->savedRulesEnv = $savedRules === FALSE ? NULL : $savedRules;
	}

	protected function tearDown(): void
	{
		foreach ($this->filterlogRoots as $root) {
			if (is_dir($root)) {
				rmdir_recursive($root);
			}
		}
		$this->filterlogRoots = [];
		if ($this->savedRulesEnv === NULL) {
			putenv('PFB_FAKE_RULES');
		} else {
			putenv('PFB_FAKE_RULES=' . $this->savedRulesEnv);
		}
		date_default_timezone_set($this->savedTz);
	}

	/** @param array<string, list<string>> $members alias => member names recorded for the applied pass */
	protected function settleAliasMembers(string $dbdir, array $members): void
	{
		if ($members === []) {
			return;
		}
		$saved = $GLOBALS['pfb']['dbdir'];
		$GLOBALS['pfb']['dbdir'] = $dbdir;
		$encoded = [];
		$files = [];
		foreach ($members as $alias => $names) {
			$encoded[$alias] = implode(',', $names) . ',';
			$files[$alias] = $names;
		}
		$wrote = pfb_alias_members_settle($encoded, TRUE, $files);
		$GLOBALS['pfb']['dbdir'] = $saved;
		$this->assertTrue($wrote, 'fixture: the alias member record must be written');
	}

	/**
	 * @param list<array<string, string>> $rules
	 * @param list<string> $lines
	 * @param array<string, string> $files path under the sandbox => file body
	 * @param array<string, list<string>> $members
	 * @param ?callable(string): void $beforeStart called with the sandbox root just before the daemon starts
	 * @param ?callable(string, resource): void $beforeInputEnds called with the sandbox root and the daemon's input
	 *        after $lines are written, before the input is closed; it may write more lines
	 * @param array<string, string> $pfb $pfb settings the daemon uses instead of the sandbox defaults;
	 *        {root} in a value is the sandbox root
	 * @param array<string, mixed> $config entries added to the daemon's config, beside its interfaces
	 * @return array{logs: array<string, string>, cache: string, stderr: string, root: string}
	 */
	protected function runFilterlogLines(array $rules, array $lines, array $files = [], array $members = [], ?callable $beforeStart = NULL, ?callable $beforeInputEnds = NULL, array $pfb = [], array $config = []): array
	{
		$root = sys_get_temp_dir() . '/pfb_filterlog_' . bin2hex(random_bytes(8));
		$this->filterlogRoots[] = $root;
		foreach (['db', 'log', 'deny', 'permit', 'match', 'match/generated', 'native', 'cc', 'et'] as $dir) {
			if (!mkdir($root . '/' . $dir, 0777, TRUE) && !is_dir($root . '/' . $dir)) {
				$this->fail('fixture: cannot create ' . $dir);
			}
		}
		$pfctl = $root . '/pfctl';
		if (!copy(__DIR__ . '/fixtures/fake_pfctl.sh', $pfctl)) {
			$this->fail('fixture: cannot copy fake pfctl');
		}
		chmod($pfctl, 0755);
		$ruleText = '';
		foreach ($rules as $rule) {
			$ruleText .= $this->ruleLine($rule) . "\n";
		}
		$rulesPath = $root . '/rules.txt';
		file_put_contents($rulesPath, $ruleText);
		putenv('PFB_FAKE_RULES=' . $rulesPath);
		$savedPfctl = $GLOBALS['pfb']['pfctl'];
		$GLOBALS['pfb']['pfctl'] = $pfctl;
		// Reading a new tracker id warns once inside pfb_filterrules(); the rule is still stored.
		set_error_handler(static function (int $severity, string $message): bool {
			return str_contains($message, 'Undefined array key');
		});
		try {
			$parsed = pfb_filterrules();
		} finally {
			restore_error_handler();
		}
		$GLOBALS['pfb']['pfctl'] = $savedPfctl;
		foreach ($rules as $rule) {
			$got = $parsed[$rule['tracker']] ?? NULL;
			$expectType = $rule['action'] === 'match' ? 'unkn(%u)' : $rule['action'];
			$this->assertIsArray($got, "fixture: pfb_filterrules() did not accept tracker {$rule['tracker']}: {$this->ruleLine($rule)}");
			$this->assertSame($rule['alias'], $got['name'] ?? '', 'fixture: parsed alias');
			$this->assertSame($expectType, $got['type'] ?? '', 'fixture: parsed rule type');
		}
		foreach ($files as $rel => $body) {
			$path = $root . '/' . $rel;
			$dir = dirname($path);
			if (!is_dir($dir) && !mkdir($dir, 0777, TRUE) && !is_dir($dir)) {
				$this->fail('fixture: cannot create ' . $dir);
			}
			file_put_contents($path, $body);
		}
		$this->settleAliasMembers($root . '/db', $members);
		if ($beforeStart !== NULL) {
			$beforeStart($root);
		}

		$stderr = '';
		$this->spawnFilterlogDaemon($root, $pfctl, implode("\n", $lines) . "\n", $stderr, $beforeInputEnds, $pfb, $config);
		$logs = [];
		foreach (['ip_block.log' => 'block', 'ip_permit.log' => 'permit', 'ip_match.log' => 'match', 'unified.log' => 'unified'] as $file => $key) {
			$path = $root . '/log/' . $file;
			$logs[$key] = is_file($path) ? (string) file_get_contents($path) : '';
		}
		return [
			'logs' => $logs,
			'cache' => $root . '/db/ip_cache.sqlite',
			'stderr' => $stderr,
			'root' => $root,
		];
	}

	/** @return list<array{time: string, alias: string, entry: string, feed: string, dup: string, line: string}> */
	protected function parseIpLog(string $text): array
	{
		$rows = [];
		foreach (preg_split("/\n/", $text) ?: [] as $line) {
			if ($line === '') {
				continue;
			}
			$fields = str_getcsv($line, ',', '"', '');
			$rows[] = [
				'time' => (string) ($fields[0] ?? ''),
				'alias' => (string) ($fields[14] ?? ''),
				'entry' => (string) ($fields[15] ?? ''),
				'feed' => (string) ($fields[16] ?? ''),
				'dup' => (string) ($fields[count($fields) - 1] ?? ''),
				'line' => $line,
			];
		}
		return $rows;
	}

	/** @return list<array{host: string, feed: string, entry: string}> */
	protected function ipcacheFor(string $path, string $host): array
	{
		if (!is_file($path)) {
			return [];
		}
		$db = new SQLite3($path);
		$stmt = $db->prepare('SELECT host, q0, q1 FROM ipcache WHERE host = :host ORDER BY rowid');
		$this->assertNotFalse($stmt, 'ipcache query must prepare');
		$stmt->bindValue(':host', $host, SQLITE3_TEXT);
		$result = $stmt->execute();
		$this->assertNotFalse($result, 'ipcache query must run');
		$rows = [];
		while (($row = $result->fetchArray(SQLITE3_ASSOC)) !== FALSE) {
			$rows[] = [
				'host' => (string) $row['host'],
				'feed' => (string) $row['q0'],
				'entry' => (string) $row['q1'],
			];
		}
		$db->close();
		return $rows;
	}

	/** @param list<array<string, string>> $rows */
	protected function formatRows(array $rows): string
	{
		if ($rows === []) {
			return '(none)';
		}
		$lines = [];
		foreach ($rows as $i => $row) {
			$lines[] = '#' . $i
				. ' time=' . ($row['time'] ?? '')
				. ' alias=' . ($row['alias'] ?? '')
				. ' feed=' . ($row['feed'] ?? '')
				. ' entry=' . ($row['entry'] ?? '')
				. ' dup=' . ($row['dup'] ?? '')
				. (isset($row['line']) ? "\n    " . $row['line'] : '');
		}
		return implode("\n", $lines);
	}

	/**
	 * @param list<string> $keys
	 * @param list<array<string, string>> $rows
	 * @return list<array<string, string>>
	 */
	protected function projectRows(array $rows, array $keys): array
	{
		$out = [];
		foreach ($rows as $row) {
			$item = [];
			foreach ($keys as $key) {
				$item[$key] = $row[$key] ?? '';
			}
			$out[] = $item;
		}
		return $out;
	}

	/** @param array<string, string> $rule */
	protected function ruleLine(array $rule): string
	{
		$alias = $rule['alias'];
		$family = str_ends_with($alias, '_v6') ? 'inet6' : 'inet';
		$label = $rule['label'] ?? $alias;
		return '@1(0) ' . $rule['action'] . ' in log quick on em0 ' . $family
			. ' from <' . $alias . ':1> to any label "' . $label . '" ridentifier ' . $rule['tracker'];
	}

	/** @param array<string, string> $packet */
	protected function filterlogLine(array $packet, string $ruleAction): string
	{
		$ipver = (int) ($packet['ipver'] ?? '4');
		$action = $ruleAction === 'match' ? 'unkn(%u)' : $ruleAction;
		$csv = $ipver === 6 ? $this->v6Csv($packet, $action) : $this->v4Csv($packet, $action);
		$stamp = $packet['stamp'];
		if (($packet['format'] ?? 'bsd') === 'syslog') {
			return '<134>1 ' . $stamp . ' testfw filterlog 1 - - ' . $csv;
		}
		return $stamp . ' testfw filterlog[1]: ' . $csv;
	}

	/** Month, two spaces, then the day, when the day has one digit. */
	protected function bsdPrefix(int $ts): string
	{
		$day = (int) date('j', $ts);
		$month = date('M', $ts);
		$clock = date('H:i:s', $ts);
		if ($day < 10) {
			return sprintf('%s  %d %s', $month, $day, $clock);
		}
		return sprintf('%s %d %s', $month, $day, $clock);
	}

	/** A past one-digit day in the month of $now, or the previous month when that day is still ahead. */
	protected function pastDay(int $now, int $day, int $hour, int $minute, int $second): int
	{
		$year = (int) date('Y', $now);
		$month = (int) date('n', $now);
		if ((int) date('j', $now) <= $day) {
			$month--;
			if ($month < 1) {
				$month = 12;
				$year--;
			}
		}
		$stamp = mktime($hour, $minute, $second, $month, $day, $year);
		$this->assertNotFalse($stamp, 'fixture: clock time must build');
		return $stamp;
	}

	protected function parsedStamp(string $prefix, string $kind, int $now): string
	{
		if ($kind === 'syslog') {
			$fields = explode(' ', '<134>1 ' . $prefix . ' testfw filterlog 1 - - x');
			return pfb_filterlog_timestamp($fields, 'syslog', $now);
		}
		$fields = explode(' ', $prefix . ' testfw filterlog[1]: x');
		if (($fields[1] ?? NULL) === '') {
			array_splice($fields, 1, 1);
		}
		return pfb_filterlog_timestamp($fields, 'BSD', $now);
	}

	/** @param array<string, string> $packet */
	private function v4Csv(array $packet, string $action): string
	{
		$fields = array_fill(0, 24, '');
		$fields[0] = '0';
		$fields[3] = $packet['tracker'];
		$fields[4] = 'em0';
		$fields[5] = 'match';
		$fields[6] = $action;
		$fields[7] = 'in';
		$fields[8] = '4';
		$fields[9] = '0x0';
		$fields[11] = '64';
		$fields[12] = '1';
		$fields[14] = 'none';
		$fields[15] = '6';
		$fields[16] = 'tcp';
		$fields[17] = '60';
		$fields[18] = $packet['src'];
		$fields[19] = $packet['dst'] ?? '10.0.0.1';
		$fields[20] = $packet['sport'] ?? '40000';
		$fields[21] = $packet['dport'];
		$fields[22] = '0';
		$fields[23] = 'S';
		return implode(',', $fields);
	}

	/** @param array<string, string> $packet */
	private function v6Csv(array $packet, string $action): string
	{
		$fields = array_fill(0, 21, '');
		$fields[0] = '0';
		$fields[3] = $packet['tracker'];
		$fields[4] = 'em0';
		$fields[5] = 'match';
		$fields[6] = $action;
		$fields[7] = 'in';
		$fields[8] = '6';
		$fields[9] = '0x00';
		$fields[11] = '64';
		$fields[12] = 'tcp';
		$fields[13] = '6';
		$fields[14] = '40';
		$fields[15] = $packet['src'];
		$fields[16] = $packet['dst'] ?? '2001:db8:ffff::1';
		$fields[17] = $packet['sport'] ?? '40000';
		$fields[18] = $packet['dport'];
		$fields[19] = '0';
		$fields[20] = 'S';
		return implode(',', $fields);
	}

	private function spawnFilterlogDaemon(string $root, string $pfctl, string $stdin, string &$stderr, ?callable $beforeInputEnds = NULL, array $settings = [], array $config = []): int
	{
		$bootstrap = __DIR__ . '/bootstrap.php';
		$code = <<<'PHP'
			$root = $argv[1];
			$bootstrap = $argv[2];
			$pfctl = $argv[3];
			$settings = json_decode($argv[4], TRUE);
			$config = json_decode($argv[5], TRUE);
			require $bootstrap;
			date_default_timezone_set('UTC');
			$pfb = &$GLOBALS['pfb'];
			$pfb['dbdir'] = $root . '/db';
			$pfb['logdir'] = $root . '/log';
			$pfb['denydir'] = $root . '/deny';
			$pfb['permitdir'] = $root . '/permit';
			$pfb['matchdir'] = $root . '/match';
			$pfb['matchgendir'] = $root . '/match/generated';
			$pfb['nativedir'] = $root . '/native';
			$pfb['etdir'] = $root . '/et';
			$pfb['ccdir'] = $root . '/cc';
			$pfb['ip_blocklog'] = $root . '/log/ip_block.log';
			$pfb['ip_permitlog'] = $root . '/log/ip_permit.log';
			$pfb['ip_matchlog'] = $root . '/log/ip_match.log';
			$pfb['unilog'] = $root . '/log/unified.log';
			$pfb['log'] = $root . '/log/pfblockerng.log';
			$pfb['errlog'] = $root . '/log/error.log';
			$pfb['ip_cache'] = $root . '/db/ip_cache.sqlite';
			$pfb['asn_cache'] = $root . '/db/asn_cache.sqlite';
			$pfb['pfctl'] = $pfctl;
			$pfb['grep'] = '/usr/bin/grep';
			$pfb['geoipshare'] = $root . '/geoipshare';
			$pfb['asn_reporting'] = 'disabled';
			$pfb['asn_token'] = '';
			$pfb['rdns'] = FALSE;
			$pfb['sqlite_timeout'] = 1000;
			$pfb['script'] = '/bin/true';
			foreach ($settings as $key => $value) {
				$pfb[$key] = str_replace('{root}', $root, $value);
			}
			// Scripted reverse DNS: hrtime() and gethostbyaddr() are disabled for this run and replaced. Each reading
			// of the clock moves it on by the scripted tick, each lookup by its own time (both in ms); rdns.log lists the lookups.
			if (is_file($root . '/rdns.json')) {
				$GLOBALS['rdns_script'] = json_decode((string) file_get_contents($root . '/rdns.json'), TRUE);
				$GLOBALS['rdns_clock'] = 0;
				function hrtime($as_number = FALSE) {
					$now = $GLOBALS['rdns_clock'];
					$GLOBALS['rdns_clock'] += $GLOBALS['rdns_script']['tick'];
					return 1000000 * $now;
				}
				function gethostbyaddr($ip) {
					[$name, $ms] = $GLOBALS['rdns_script']['hosts'][$ip];
					$GLOBALS['rdns_clock'] += $ms;
					file_put_contents($GLOBALS['rdns_log'], "{$ip} " . (getenv('RES_OPTIONS') ?: 'default') . "\n", FILE_APPEND);
					return $name;
				}
				$GLOBALS['rdns_log'] = $root . '/rdns.log';
			}
			if (!function_exists('convert_real_interface_to_friendly_descr')) {
				function convert_real_interface_to_friendly_descr($interface) {
					return 'LAN';
				}
			}
			if (!function_exists('dhcp_is_backend')) {
				function dhcp_is_backend($backend) {
					return TRUE;
				}
			}
			if (!function_exists('gettext')) {
				function gettext($text) {
					return $text;
				}
			}
			$GLOBALS['config'] = $config + [
				'interfaces' => [
					'lan' => [
						'enable' => TRUE,
						'if' => 'em0',
						'ipaddr' => '10.0.0.1',
						'subnet' => '32',
					],
				],
			];
			$GLOBALS['g']['dhcpd_chroot_path'] = $root;
			$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '2001:db8:ffff::1'];
			pfb_daemon_filterlog();
			PHP;
		$disabled = is_file($root . '/rdns.json') ? ['-d', 'disable_functions=hrtime,gethostbyaddr'] : [];
		$proc = proc_open(
			[PHP_BINARY, '-d', 'display_errors=stderr', ...$disabled, '-r', $code, $root, $bootstrap, $pfctl, json_encode($settings), json_encode((object) $config)],
			[0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
			$pipes
		);
		$this->assertIsResource($proc, 'fixture: failed to spawn the filterlog daemon');
		fwrite($pipes[0], $stdin);
		if ($beforeInputEnds !== NULL) {
			fflush($pipes[0]);
			$beforeInputEnds($root, $pipes[0]);
		}
		fclose($pipes[0]);
		unset($pipes[0]);
		stream_set_blocking($pipes[1], FALSE);
		stream_set_blocking($pipes[2], FALSE);
		$stdout = '';
		$stderr = '';
		$open = [1 => $pipes[1], 2 => $pipes[2]];
		$deadline = microtime(TRUE) + self::FILTERLOG_WATCHDOG_S;
		while ($open !== []) {
			$remain = $deadline - microtime(TRUE);
			if ($remain <= 0) {
				$this->stuck($proc, $stderr);
			}
			$read = array_values($open);
			$write = NULL;
			$except = NULL;
			$seconds = (int) $remain;
			$usec = (int) (($remain - $seconds) * 1000000);
			$ready = @stream_select($read, $write, $except, $seconds, $usec);
			if ($ready === FALSE) {
				continue;
			}
			if ($ready === 0) {
				$this->stuck($proc, $stderr);
			}
			foreach ($read as $pipe) {
				$chunk = fread($pipe, 8192);
				$id = array_search($pipe, $open, TRUE);
				if ($id === 1) {
					$stdout .= $chunk === FALSE ? '' : $chunk;
				} elseif ($id === 2 && $chunk !== FALSE) {
					$stderr .= $chunk;
				}
				if ($chunk === FALSE || ($chunk === '' && feof($pipe))) {
					fclose($pipe);
					unset($open[$id]);
				}
			}
		}
		$exit = proc_close($proc);
		$this->filterlogRawStderr = $stderr;
		$eof = str_contains($stderr, 'str_starts_with(): Argument #1 ($haystack) must be of type string, false given');
		$marker = 'Fatal error: Uncaught TypeError: str_starts_with(): Argument #1 ($haystack) must be of type string, false given';
		$pos = strpos($stderr, $marker);
		$rest = $pos === FALSE ? $stderr : substr($stderr, 0, $pos);
		$rest = trim((string) preg_replace('/^.*Undefined array key \d+.*$\n?/m', '', $rest));
		if ($exit !== 0 && !($eof && $rest === '')) {
			$this->fail("filterlog daemon child exited {$exit}\n{$stderr}\n{$stdout}");
		}
		$stderr = $rest;
		return $exit;
	}

	/** @param resource $proc */
	private function stuck($proc, string $stderr): void
	{
		$status = proc_get_status($proc);
		if ($status['running']) {
			proc_terminate($proc, 15);
			proc_terminate($proc, 9);
		}
		proc_close($proc);
		$this->fail(
			'STUCK/ENVIRONMENT: filterlog daemon child exceeded ' . (int) self::FILTERLOG_WATCHDOG_S . "s\n" . $stderr
		);
	}
}
