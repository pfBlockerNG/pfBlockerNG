<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\After;

/**
 * What the tests of the live listen-address verbs and of the listener list share (docs/specs/pfb-dns-live-listen-addresses.md): the
 * stand-in gateway of support/ListenerControlServer.php as a real process on a real Unix socket, the frames it recorded, the listeners
 * it serves and refuses (what `list` answers), and ports that are free to bind.
 */
trait LiveListenerStandIn
{
	/** @var list<array{resource,array<int,resource>}> */
	private array $standIns = [];
	/** @var list<resource|Socket> sockets a test holds so that a bind of their address fails */
	private array $held = [];
	/** @var array<int, array{tcp: Socket, udp: Socket}> by port, apart from $held, which standInsStop() closes */
	private array $reserved = [];
	/** Tries to take a new port after "address already in use". A real bind error fails on the first one. */
	private const HOLD_TRIES = 8;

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
		$record = $socket . '.frames.' . count($this->standIns);
		$proc = proc_open(
			[PHP_BINARY, __DIR__ . '/ListenerControlServer.php', $socket, $record, json_encode($replies, JSON_THROW_ON_ERROR), json_encode($served, JSON_THROW_ON_ERROR)],
			[0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
			$pipes
		);
		$this->assertIsResource($proc);
		$read = [$pipes[1]];
		$write = $except = NULL;
		$this->assertSame(1, stream_select($read, $write, $except, 15), 'the stand-in gateway did not start listening');
		$this->assertSame("ready\n", fgets($pipes[1]));
		$this->standIns[] = [$proc, $pipes];
		return $record;
	}

	/** Let every stand-in gateway go (its stdin closes), and free what the test held. */
	private function standInsStop(): void
	{
		foreach ($this->standIns as [$proc, $pipes]) {
			@fclose($pipes[0]);
			@fclose($pipes[1]);
			@fclose($pipes[2]);
			proc_close($proc);
		}
		$this->standIns = [];
		foreach ($this->held as $socket) {
			if (is_resource($socket)) {
				fclose($socket);
			}
		}
		$this->held = [];
	}

	/**
	 * The gateway as pfb_dns_proxy_listener_list() sees it: a stand-in on $GLOBALS['pfb']['dns_proxy_ctl'] that serves $listening and
	 * refuses $refused. The one a test started before is stopped first; no gateway at all is standInsStop().
	 *
	 * @param list<string> $listening `<kind> <host:port>`
	 * @param array<string,string> $refused `<kind> <host:port>` => reason
	 */
	private function gatewayServes(array $listening, array $refused = []): void
	{
		$this->standInsStop();
		$this->standIn($GLOBALS['pfb']['dns_proxy_ctl'], [], ['listening' => $listening, 'refused' => $refused]);
	}

	/** A gateway that answers a list request with exactly $reply (NULL: it hangs up), as gatewayServes() starts it. */
	private function gatewayAnswers(?string $reply): void
	{
		$this->standInsStop();
		$this->standIn($GLOBALS['pfb']['dns_proxy_ctl'], [], ['list' => $reply]);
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
		return array_values(array_filter(self::frames($record), static fn (array $frame): bool => $frame['head'] !== 'fffffffc'));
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
	 * Ports above 1024 that stay open until the test ends. Another socket that asks for a free port would get one
	 * before the program binds it. SO_REUSEADDR lets that bind succeed beside a socket that does not listen.
	 * UDP gets SO_REUSEADDR only after its bind, so the port is ours alone until then.
	 *
	 * @return list<int>
	 */
	private function freePorts(int $count): array
	{
		$ports = [];
		$domain = $this->bindReserved(AF_INET6, SOCK_STREAM, SOL_TCP, 0) !== NULL ? AF_INET6 : AF_INET;
		for ($try = 0; count($ports) < $count && $try < 200; $try++) {
			$tcp = $this->bindReserved($domain, SOCK_STREAM, SOL_TCP, 0);
			$bound = '';
			$port = 0;
			if ($tcp === NULL || !@socket_getsockname($tcp, $bound, $port) || $port <= 1024) {
				continue;
			}
			$udp = $this->bindReserved($domain, SOCK_DGRAM, SOL_UDP, $port);
			if ($udp !== NULL) {
				$this->reserved[$port] = ['tcp' => $tcp, 'udp' => $udp];
				$ports[] = $port;
			}
		}
		if (count($ports) !== $count) {
			throw new RuntimeException('no free port');
		}
		return $ports;
	}

	/** Bind $port on every address. A failed socket is released, which closes it. */
	private function bindReserved(int $domain, int $type, int $protocol, int $port): ?Socket
	{
		$socket = @socket_create($domain, $type, $protocol);
		$tcp = $type === SOCK_STREAM;
		if ($socket === FALSE
			|| ($domain === AF_INET6 && !@socket_set_option($socket, IPPROTO_IPV6, IPV6_V6ONLY, 0))
			|| ($tcp && !@socket_set_option($socket, SOL_SOCKET, SO_REUSEADDR, 1))
			|| !@socket_bind($socket, $domain === AF_INET6 ? '::' : '0.0.0.0', $port)
			|| (!$tcp && !@socket_set_option($socket, SOL_SOCKET, SO_REUSEADDR, 1))) {
			return NULL;
		}
		return $socket;
	}

	private function freePort(): int
	{
		return $this->freePorts(1)[0];
	}

	/** Close the ports freePorts() kept open. standInsStop() leaves them, because a test still binds them after it. */
	#[After]
	protected function closeReservedPorts(): void
	{
		foreach ($this->reserved as $pair) {
			socket_close($pair['tcp']);
			socket_close($pair['udp']);
		}
		$this->reserved = [];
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

	/**
	 * Hold TCP $at ("host:port") until standInsStop(). Returns the port kept open.
	 * "Address already in use" binds $host:0 and keeps that socket, at most HOLD_TRIES times. Any other error fails at once.
	 */
	private function hold(string $at): int
	{
		[$host, $port] = self::hostAndPort($at);
		$lastAt = $at;
		$last = 'address already in use';
		for ($try = 0; $try < self::HOLD_TRIES; $try++) {
			$want = ($try === 0) ? $port : 0;
			$lastAt = "{$host}:{$want}";
			$errno = 0;
			$errstr = '';
			$socket = @stream_socket_server("tcp://{$lastAt}", $errno, $errstr);
			if ($socket === FALSE) {
				$last = (string) $errstr;
				if (self::addressAlreadyInUse((int) $errno, $last)) {
					continue;
				}
				$this->fail("the test could not take {$lastAt}: {$last}");
			}
			$got = self::boundPort($socket);
			if ($got <= 1024) {
				fclose($socket);
				$last = "port {$got}";
				continue;
			}
			$this->held[] = $socket;
			return $got;
		}
		$this->fail("the test could not take {$lastAt}: {$last}");
	}

	/**
	 * Hold UDP $host:$port without address reuse and return the port kept open.
	 * A freePorts() port has SO_REUSEADDR cleared on its reserved socket, so every later bind fails as in use.
	 * Otherwise the socket is kept until standInsStop(). "Address already in use" takes a new port; any other error fails at once.
	 */
	private function holdUdp(string $host, int $port): int
	{
		if (isset($this->reserved[$port])) {
			socket_set_option($this->reserved[$port]['udp'], SOL_SOCKET, SO_REUSEADDR, 0);
			return $port;
		}
		$ip = trim($host, '[]');
		$domain = str_contains($host, ':') ? AF_INET6 : AF_INET;
		$last = 'address already in use';
		$shown = $port;
		for ($try = 0; $try < self::HOLD_TRIES; $try++) {
			$want = ($try === 0) ? $port : 0;
			$shown = $want;
			$socket = socket_create($domain, SOCK_DGRAM, SOL_UDP);
			if ($socket === FALSE) {
				$this->fail('the test could not take udp ' . $host . ':' . $want . ': ' . socket_strerror(socket_last_error()));
			}
			if (!@socket_bind($socket, $ip, $want)) {
				$code = socket_last_error($socket);
				$last = socket_strerror($code);
				socket_close($socket);
				if (self::addressAlreadyInUse($code, $last)) {
					continue;
				}
				$this->fail("the test could not take udp {$host}:{$want}: {$last}");
			}
			$got = $want;
			if ($want === 0) {
				$bound = '';
				$got = 0;
				if (!@socket_getsockname($socket, $bound, $got)) {
					$last = socket_strerror(socket_last_error($socket));
					socket_close($socket);
					$this->fail("the test could not take udp {$host}:0: {$last}");
				}
			}
			if ((int) $got <= 1024) {
				socket_close($socket);
				$last = "port {$got}";
				continue;
			}
			$this->held[] = $socket;
			return (int) $got;
		}
		$this->fail("the test could not take udp {$host}:{$shown}: {$last}");
	}

	/** @return array{string,int} host (IPv6 still bracketed) and port of "host:port" */
	private static function hostAndPort(string $at): array
	{
		$colon = (int) strrpos($at, ':');
		return [substr($at, 0, $colon), (int) substr($at, $colon + 1)];
	}

	/** @param resource $socket */
	private static function boundPort($socket): int
	{
		$name = stream_socket_get_name($socket, FALSE);
		if ($name === FALSE) {
			return 0;
		}
		return (int) substr($name, (int) strrpos($name, ':') + 1);
	}

	private static function addressAlreadyInUse(int $errno, string $errstr): bool
	{
		if (stripos($errstr, 'address already in use') !== FALSE) {
			return TRUE;
		}
		return $errno === 98 || $errno === 48 || (defined('SOCKET_EADDRINUSE') && $errno === SOCKET_EADDRINUSE);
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
