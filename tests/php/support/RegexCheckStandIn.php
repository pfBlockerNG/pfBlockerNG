<?php

declare(strict_types=1);

/**
 * A stand-in `pfb-core --check-regex` (#4322) for tests of the PHP around it: a shell script at
 * <dir>/core/bin/freebsd-amd64/pfb-core that records its stdin and answers with the given stderr and exit status, found with
 * machine 'amd64'. go/pfb_core tests what the real one refuses.
 */
trait RegexCheckStandIn
{
	private string $checkDir = '';

	protected function setUp(): void
	{
		parent::setUp();
		$this->checkDir = sys_get_temp_dir() . '/pfb_regex_standin_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir("{$this->checkDir}/core/bin/freebsd-amd64", 0o755, TRUE);
	}

	protected function tearDown(): void
	{
		exec('rm -rf ' . escapeshellarg($this->checkDir));
		parent::tearDown();
	}

	/** Install the stand-in: it saves its stdin to stdinPath() unless $readStdin is FALSE, writes $stderr, exits $status. */
	private function standIn(int $status, string $stderr = '', bool $readStdin = TRUE): void
	{
		$bin = "{$this->checkDir}/core/bin/freebsd-amd64/pfb-core";
		$read = $readStdin ? 'cat > ' . escapeshellarg($this->stdinPath()) . "\n" : "exec 0<&-\n";
		file_put_contents("{$bin}.stderr", $stderr);
		file_put_contents($bin, "#!/bin/sh\n{$read}cat " . escapeshellarg("{$bin}.stderr") . " >&2\nexit {$status}\n");
		chmod($bin, 0o755);
	}

	private function stdinPath(): string
	{
		return "{$this->checkDir}/stdin";
	}

	/** @return array<int, string> */
	private function check(string $contents, bool $cap = FALSE, string $timeout = '/usr/bin/timeout'): array
	{
		return pfb_dnsbl_regex_validation_errors($contents, $cap, "{$this->checkDir}/core", 'amd64', $timeout);
	}
}
