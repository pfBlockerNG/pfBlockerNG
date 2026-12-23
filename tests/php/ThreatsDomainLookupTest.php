<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Threat Domain Lookup page opens for the names a DNS Reply row shows, underscores included, and refuses a
 * value that is no name. The page is run as it is, in its own PHP process, with the pfSense GUI includes replaced
 * by a print_info_box() that prints its message and empty page head and foot.
 */
final class ThreatsDomainLookupTest extends TestCase
{
	private const PAGE = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_threats.php';

	private const GUI_STUB = <<<'PHP'
		<?php
		function print_info_box($msg) { echo "INFO-BOX: {$msg}\n"; }
		function is_ipaddr($ip) { return filter_var($ip, FILTER_VALIDATE_IP) !== FALSE; }
		function is_port($port) { return ctype_digit((string) $port) && (int) $port >= 1 && (int) $port <= 65535; }
		if (!function_exists('gettext')) { function gettext($text) { return $text; } }
		PHP;

	private string $dir = '';

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_threats_' . bin2hex(random_bytes(6));
		if (!mkdir($this->dir, 0700)) {
			throw new RuntimeException("test bootstrap: cannot create {$this->dir}");
		}
		file_put_contents("{$this->dir}/guiconfig.inc", self::GUI_STUB);
		file_put_contents("{$this->dir}/head.inc", '<?php');
		file_put_contents("{$this->dir}/foot.inc", '<?php');
	}

	protected function tearDown(): void
	{
		foreach (['guiconfig.inc', 'head.inc', 'foot.inc', 'request.php'] as $file) {
			@unlink("{$this->dir}/{$file}");
		}
		@rmdir($this->dir);
	}

	/** The page's output for a request with the domain parameter $domain. */
	private function lookup(string $domain): string
	{
		file_put_contents("{$this->dir}/request.php", '<?php $_REQUEST = ' . var_export(['domain' => $domain], TRUE) . ';');
		$cmd = [PHP_BINARY, '-n', '-d', 'include_path=' . $this->dir, '-d', "auto_prepend_file={$this->dir}/request.php",
			self::PAGE];
		$proc = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
		if (!is_resource($proc)) {
			throw new RuntimeException('test bootstrap: cannot run the page');
		}
		$out = (string) stream_get_contents($pipes[1]);
		$err = (string) stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		$rc = proc_close($proc);
		$this->assertSame(0, $rc, "the page exited {$rc}: {$err}{$out}");
		return $out;
	}

	/** @return array<string, array{string}> */
	public static function names(): array
	{
		return [
			'plain name'                    => ['host.example.com'],
			'DMARC record name'             => ['_dmarc.example.com'],
			'SRV service name'              => ['_sip._tcp.example.com'],
			'TLSA name'                     => ['_443._tcp.mail.example.com'],
			'underscore inside a host name' => ['my_host.example.com'],
			'underscore as a whole label'   => ['_.example.com'],
			'single label'                  => ['localhost'],
		];
	}

	#[DataProvider('names')]
	public function testTheLookupOpensForANameADnsReplyRowShows(string $domain): void
	{
		$out = $this->lookup($domain);
		$this->assertStringNotContainsString('INFO-BOX:', $out);
		$this->assertStringContainsString("Threat Domain:&emsp;{$domain}", $out);
		$this->assertStringContainsString('Talos Threat Intelligence', $out);
	}

	/** @return array<string, array{string}> */
	public static function notNames(): array
	{
		return [
			'a blank'               => ['host .example.com'],
			'a label too long'      => [str_repeat('a', 64) . '.example.com'],
			'an empty label'        => ['host..example.com'],
			'a leading hyphen'      => ['-host.example.com'],
			'markup'                => ['a"<b>.example.com'],
			'a slash'               => ['host.example.com/path'],
		];
	}

	#[DataProvider('notNames')]
	public function testTheLookupRefusesAValueThatIsNoName(string $domain): void
	{
		$out = $this->lookup($domain);
		$this->assertStringContainsString('INFO-BOX: Invalid Domain name, cannot proceed!', $out);
		$this->assertStringNotContainsString('Threat Domain:', $out);
	}
}
