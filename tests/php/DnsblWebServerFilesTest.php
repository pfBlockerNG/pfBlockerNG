<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsblNatWriterSeedTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The configuration and the certificate of the DNSBL web server are in /var/etc, as those of pfSense's own services.
 */
#[CoversFunction('pfb_create_lighttpd')]
final class DnsblWebServerFilesTest extends TestCase
{
	use DnsblNatWriterSeedTrait;

	public function testTheFilesAreInVarEtc(): void
	{
		$code = 'require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . '; echo "\n", json_encode([$pfb["dnsbl_conf"], $pfb["dnsbl_cert"]]);';
		exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($code), $output, $status);

		$this->assertSame(0, $status, implode("\n", $output));
		$this->assertSame(['/var/etc/pfb_dnsbl_lighty.conf', '/var/etc/dnsbl_cert.pem'], json_decode((string) end($output), TRUE));
	}

	public function testEveryHttpsSocketUsesThatCertificate(): void
	{
		$saved = ['config' => $GLOBALS['config'] ?? NULL, 'pfb' => $GLOBALS['pfb'] ?? NULL, 'g' => $GLOBALS['g'] ?? NULL];
		$dir = sys_get_temp_dir() . '/pfb_dnsbl_web_' . bin2hex(random_bytes(6));
		mkdir($dir, 0700);
		try {
			$this->seedDnsblNatWriter($dir, []);
			pfb_global();
			$GLOBALS['pfb']['dnsbl_iface'] = 'lan';	// not lo0: the loopback sockets too
			$GLOBALS['pfb']['dnsbl_vip6'] = 'fd00::1';
			$GLOBALS['pfb']['dnsbl_cert'] = '/folder/cert.pem';

			preg_match_all('/ssl\.pemfile\s*=\s*"([^"]+)"/', pfb_create_lighttpd(), $files);

			$this->assertSame(array_fill(0, 4, '/folder/cert.pem'), $files[1]);
		} finally {
			rmdir_recursive($dir);
			foreach ($saved as $name => $value) {
				$GLOBALS[$name] = $value;
			}
		}
	}
}
