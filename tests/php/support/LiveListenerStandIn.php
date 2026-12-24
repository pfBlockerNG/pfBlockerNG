<?php

declare(strict_types=1);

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
	 * Distinct ports above 1024 that a TCP and a UDP socket on loopback both bind now (a CI user that is not root binds them too).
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
			if ($port > 1024 && $udp !== FALSE) {
				array_push($open, $tcp, $udp);
				$ports[] = $port;
			} else {
				fclose($tcp);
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
	 * Hold UDP $host:$port until standInsStop(), without address reuse, and return the port kept open.
	 * "Address already in use" takes a new port the same way as hold(). Any other error fails at once.
	 */
	private function holdUdp(string $host, int $port): int
	{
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
