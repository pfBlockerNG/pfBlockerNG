<?php

declare(strict_types=1);

/**
 * Issue #4454: Core's list-script methods as pfb_core_call() answers them, over an in-memory store: built-ins (Core's share)
 * and the admin's scripts. Invoke it as the `$call` of a list-script function; `calls` records every method and its params.
 */
final class FakeListScriptCore
{
	/** @var array<string, array{0: string, 1: bool}> name => [content, built-in] */
	public array $scripts = [];
	/** @var list<array{0: string, 1: array}> */
	public array $calls = [];
	/** no Core answers: every call is pfb_core_call()'s status 0 */
	public bool $down = FALSE;

	public function __invoke(string $method, array $params = [], ...$rest): array
	{
		$this->calls[] = [$method, $params];
		if ($this->down) {
			return ['status' => 0, 'body' => NULL, 'error' => 'connect: no such socket'];
		}
		$name = (string) ($params['name'] ?? '');
		$known = $this->scripts[$name] ?? NULL;
		switch ($method) {
			case 'ListListScripts':
				$list = [];
				foreach ($this->scripts as $n => [, $builtin]) {
					$list[] = ['name' => (string) $n, 'builtin' => $builtin];
				}
				usort($list, static fn (array $a, array $b): int => [!$a['builtin'], $a['name']] <=> [!$b['builtin'], $b['name']]);
				return self::ok(['scripts' => $list]);
			case 'ReadListScript':
				return $known === NULL ? self::error(404, 'not_found') : self::ok(['name' => $name, 'builtin' => $known[1], 'content' => $known[0]]);
			case 'SaveListScript':
				if (preg_match('/^(ip|dnsbl)_(pre|post)_pfB_/i', $name) === 1) {	// issue #5137: for the built-ins
					return self::error(400, 'invalid_argument');
				}
				if ($known !== NULL && ($params['create'] ?? FALSE) === TRUE) {
					return self::error(409, 'conflict');
				}
				$this->scripts[$name] = [(string) $params['content'], FALSE];
				return self::ok([]);
			case 'DeleteListScript':
				if ($known === NULL) {
					return self::error(404, 'not_found');
				}
				if ($known[1]) {
					return self::error(409, 'conflict');
				}
				unset($this->scripts[$name]);
				return self::ok([]);
		}
		return self::error(404, 'not_found');
	}

	/** The methods called, in order. @return list<string> */
	public function methods(): array
	{
		return array_column($this->calls, 0);
	}

	private static function ok(array $body): array
	{
		return ['status' => 200, 'body' => $body, 'error' => NULL];
	}

	private static function error(int $status, string $code): array
	{
		return ['status' => $status, 'body' => ['error' => ['code' => $code, 'message' => "Core says {$code}"]], 'error' => NULL];
	}
}
