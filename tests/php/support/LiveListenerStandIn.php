<?php

declare(strict_types=1);

/**
 * What the tests of the live listen-address verbs share (docs/specs/pfb-dns-live-listen-addresses.md): the stand-in gateway of
 * support/ListenerControlServer.php as a real process on a real Unix socket, the frames it recorded, the listeners it serves and
 * refuses, and ports that are free to bind.
 */
trait LiveListenerStandIn
{
	/** @var list<array{resource,array<int,resource>,string}> */
	private array $standIns = [];
	/** @var list<resource|Socket> sockets a test holds so that a bind of their address fails */
	private array $held = [];
	/** @var string|null the control socket pfb read before controlSocket() pointed it at the sandbox, and that sandbox socket */
	private ?string $shippedControl = NULL;
	private ?string $switchedControl = NULL;

	/**
	 * A gateway that takes frames on $socket until $this->standInsStop(), and replies per $replies and $served (see ListenerControlServer.php).
	 *
	 * @param list<string|null> $replies
	 * @param array{listening?:list<string>,refused?:array<string,string>,list?:string|null} $served what `list` answers: `<kind> <host:port>`
	 *        entries, refusals with their reasons, and optionally the whole reply (a string) or a hang-up (null); [] = serves nothing
	 * @return string the file its frames are recorded in; it does not exist until the first frame
	 */
	private function standIn(string $socket, array $replies = [], array $served = []): string
	{
		@unlink($socket);
		$served += ['status' => self::appliedStatusFixture()];
		if (array_key_exists('list', $served)) {
			$served += ['status_wire' => $served['list']];
		}
		$record = $socket . '.frames.' . count($this->standIns);
		$proc = proc_open(
			[PHP_BINARY, __DIR__ . '/ListenerControlServer.php', $socket, $record, json_encode($replies, JSON_THROW_ON_ERROR), json_encode($served, JSON_THROW_ON_ERROR)],
			[0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
			$pipes
		);
		if (!is_resource($proc)) {
			throw new RuntimeException('the stand-in gateway process could not start');
		}
		$read = [$pipes[1]];
		$write = $except = NULL;
		if (stream_select($read, $write, $except, 15) !== 1 || fgets($pipes[1]) !== "ready\n") {
			fclose($pipes[0]);
			proc_terminate($proc);
			foreach (array_slice($pipes, 1) as $pipe) {
				fclose($pipe);
			}
			proc_close($proc);
			throw new RuntimeException('the stand-in gateway did not start listening');
		}
		$this->standIns[] = [$proc, $pipes, $socket];
		return $record;
	}

	/** Let every stand-in gateway go (its stdin closes), and free what the test held. */
	private function standInsStop(): void
	{
		foreach ($this->standIns as [$proc, $pipes, $socket]) {
			@fclose($pipes[0]);
			@fclose($pipes[1]);
			@fclose($pipes[2]);
			proc_close($proc);
			@unlink($socket);
		}
		$this->standIns = [];
		foreach ($this->held as $socket) {
			if (is_resource($socket)) {
				fclose($socket);
			}
		}
		$this->held = [];
		if ($this->switchedControl !== NULL && ($GLOBALS['pfb']['dns_proxy_ctl'] ?? NULL) === $this->switchedControl) {
			$GLOBALS['pfb']['dns_proxy_ctl'] = $this->shippedControl;
		}
		$this->switchedControl = $this->shippedControl = NULL;
	}

	/** The applied control schema; tests override fields, never infer them from saved settings. */
	private static function appliedStatusFixture(array $overrides = []): array
	{
		return array_replace([
			'version' => 1, 'pid' => 4242,
			'executable' => PFB_DNS_PROXY_DIR . '/bin/freebsd-amd64/pfb-dns',
			'ready' => TRUE, 'upstream' => '127.0.0.1:5353', 'dns_name' => '',
			'listeners' => [], 'name_answers' => (object) [], 'ddr' => FALSE,
			'advertisements' => (object) [],
		], $overrides);
	}

	/** Replace the running gateway's applied response without replacing its live listener state. */
	private function gatewayStatus(array $overrides): void
	{
		file_put_contents($this->controlSocket() . '.status',
			json_encode(self::appliedStatusFixture($overrides), JSON_THROW_ON_ERROR));
	}

	/** A single applied advertisement, independently of config.xml and of diagnostic DNS replies. */
	private function gatewayAdvertisement(string $host, string $alpn = 'dot', int $port = 853, ?array $answers = NULL): void
	{
		$this->gatewayStatus([
			'dns_name' => 'dns.example.com', 'ddr' => TRUE,
			'name_answers' => (object) ($answers === NULL ? [] : [$host => $answers]),
			'advertisements' => (object) [$host => ['records' => [[
				'priority' => 1, 'target' => 'dns.example.com', 'alpn' => $alpn,
				'port' => $port, 'hint' => $host, 'path' => $alpn === 'h2' ? '/dns-query{?dns}' : '',
			]], 'additional' => [$host]]],
		]);
	}

	/**
	 * The control socket a seeded gateway listens on, which pfb reads: a sandbox path, never the appliance's /var/run one. The first
	 * seeding of a test points pfb there; standInsStop() gives back what pfb read before.
	 */
	private function controlSocket(): string
	{
		if (!$this->sandboxed()) {
			$this->shippedControl = (string) $GLOBALS['pfb']['dns_proxy_ctl'];
			$this->switchedControl = dirname((string) $GLOBALS['pfb']['dns_proxy_ready']) . '/pfb_dns_ctl.sock';
			$GLOBALS['pfb']['dns_proxy_ctl'] = $this->switchedControl;
		}
		return (string) $GLOBALS['pfb']['dns_proxy_ctl'];
	}

	/** Whether pfb's control socket is a sandbox path: the sandbox sits under the system temp directory. */
	private function sandboxed(): bool
	{
		return str_starts_with((string) $GLOBALS['pfb']['dns_proxy_ctl'], sys_get_temp_dir() . '/');
	}

	/** Remove the status file of pfb's sandbox control socket, if it has one: never the appliance's. */
	private function unlinkSandboxStatus(): void
	{
		if ($this->sandboxed()) {
			@unlink($GLOBALS['pfb']['dns_proxy_ctl'] . '.status');
		}
	}

	/**
	 * What the stand-in serves and refuses now, from its applied status (FF FF FF FA) read raw, so neither readiness nor the
	 * executable check stands between a test and the listener state it asserts.
	 *
	 * @return array{listening: array<string,array<string,true>>, refused: array<string,array<string,string>>}|null by kind, then host:port
	 */
	private function standInListeners(): ?array
	{
		[$wire] = pfb_dns_proxy_ctl_exchange("\xFF\xFF\xFF\xFA", (string) $GLOBALS['pfb']['dns_proxy_ctl'], 2.0, 'the applied status', [], TRUE);
		if ($wire === NULL || !str_ends_with($wire, "\nok")) {
			return NULL;
		}
		$list = ['listening' => [], 'refused' => []];
		foreach (json_decode(explode("\n", $wire)[0], TRUE, 32, JSON_THROW_ON_ERROR)['listeners'] as $row) {
			$list[$row['state']][$row['kind']][$row['address']] = $row['state'] === 'listening' ? TRUE : $row['reason'];
		}
		return $list;
	}

	/**
	 * The gateway as the tests see it: a stand-in on $GLOBALS['pfb']['dns_proxy_ctl'] that serves $listening and
	 * refuses $refused. The one a test started before is stopped first; no gateway at all is standInsStop().
	 *
	 * @param list<string> $listening `<kind> <host:port>`
	 * @param array<string,string> $refused `<kind> <host:port>` => reason
	 */
	private function gatewayServes(array $listening, array $refused = []): void
	{
		$this->standInsStop();
		$this->standIn($this->controlSocket(), [], ['listening' => $listening, 'refused' => $refused]);
	}

	/** A gateway that answers a list request with exactly $reply (NULL: it hangs up), as gatewayServes() starts it. */
	private function gatewayAnswers(?string $reply): void
	{
		$this->standInsStop();
		$this->standIn($this->controlSocket(), [], ['list' => $reply]);
	}

	/** @return list<array{head:string,body:string,fds:list<array{type:string,name:string,listening:bool}>}> the frames the stand-in got, in order */
	private static function frames(string $record): array
	{
		$lines = (is_file($record)) ? (array) file($record, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [];
		return array_map(static fn (string $line): array => json_decode($line, TRUE, 8, JSON_THROW_ON_ERROR), $lines);
	}

	/** @return list<array{head:string,body:string,fds:list<array{type:string,name:string,listening:bool}>}> the frames that change the gateway: its list requests (issue #3625) are not one */
	private static function changeFrames(string $record): array
	{
		return array_values(array_filter(self::frames($record), static fn (array $frame): bool => !in_array($frame['head'], ['fffffffc', 'fffffffa'], TRUE)));
	}

	/** @return list<array{head:string,body:string,fds:array}> frames with only the independent ownership rows projected out */
	private static function nameDdrFrames(string $record): array
	{
		return array_map(static function (array $frame): array {
			if ($frame['head'] === 'fffffffb') {
				$frame['body'] = implode("\n", array_filter(explode("\n", $frame['body']),
					static fn (string $line): bool => !str_starts_with($line, 'listener-interface ')));
			}
			return $frame;
		}, self::changeFrames($record));
	}

	/**
	 * Distinct ports above 1024 that a TCP and a UDP socket on loopback both bind now, on 127.0.0.1 and on ::1 (the rc script names both;
	 * a host daemon may hold only the IPv6 UDP port, as tailscaled held [::]:39293 in issue #3853). A CI user that is not root binds them too.
	 *
	 * @return list<int>
	 */
	private static function freePorts(int $count): array
	{
		$ports = $open = [];
		for ($try = 0; count($ports) < $count && $try < 200; $try++) {
			$tcp = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
			if ($tcp === FALSE) {
				continue;
			}
			$name = (string) stream_socket_get_name($tcp, FALSE);
			$port = (int) substr($name, (int) strrpos($name, ':') + 1);
			$udp = @stream_socket_server("udp://127.0.0.1:{$port}", $errno, $errstr, STREAM_SERVER_BIND);
			if ($port > 1024 && $udp !== FALSE && self::binds("[::1]:{$port}")) {
				array_push($open, $tcp, $udp);
				$ports[] = $port;
			} else {
				array_map('fclose', array_filter([$tcp, $udp]));
			}
		}
		foreach ($open as $socket) {
			fclose($socket);
		}
		if (count($ports) !== $count) {
			throw new RuntimeException('no free port');
		}
		return $ports;
	}

	private static function freePort(): int
	{
		return self::freePorts(1)[0];
	}

	/** Whether this host takes a TCP and a UDP bind on $at ("host:port") now; the sockets are closed at once. */
	private static function binds(string $at): bool
	{
		$tcp = @stream_socket_server("tcp://{$at}", $errno, $errstr);
		if ($tcp === FALSE) {
			return FALSE;
		}
		fclose($tcp);
		$udp = @stream_socket_server("udp://{$at}", $errno, $errstr, STREAM_SERVER_BIND);
		if ($udp === FALSE) {
			return FALSE;
		}
		fclose($udp);
		return TRUE;
	}

	/** Hold the TCP port of $at, so that a bind of it fails with `address in use` until standInsStop(). */
	private function hold(string $at): void
	{
		$socket = @stream_socket_server("tcp://{$at}", $errno, $errstr);
		$this->assertNotFalse($socket, "the test could not take {$at}: {$errstr}");
		$this->held[] = $socket;
	}

	/** Hold the UDP port of $host: unlike PHP's own binds this socket does not allow the address to be shared, so a UDP bind of it fails. */
	private function holdUdp(string $host, int $port): void
	{
		$socket = socket_create(str_contains($host, ':') ? AF_INET6 : AF_INET, SOCK_DGRAM, SOL_UDP);
		$this->assertTrue(@socket_bind($socket, trim($host, '[]'), $port), "the test could not take udp {$host}:{$port}");
		$this->held[] = $socket;
	}

	/** Why a TCP bind of $at ("host:port") fails now, as PHP words it; '' when it binds. */
	private static function bindError(string $at): string
	{
		$socket = @stream_socket_server("tcp://{$at}", $errno, $errstr);
		if ($socket !== FALSE) {
			fclose($socket);
			return '';
		}
		return $errstr;
	}

	/** How many descriptors this process holds (Linux). */
	private static function openDescriptors(): int
	{
		return count((array) scandir('/proc/self/fd')) - 2;
	}
}
