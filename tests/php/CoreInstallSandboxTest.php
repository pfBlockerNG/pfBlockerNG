<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4450: pfb_core_install_remove() deletes Core's install with /bin/rm, which PHP's open_basedir does not confine. Every
 * test process, the package-removal worker included, runs the shipped removal, so each path it deletes must be the sandbox's,
 * never a host's Core state or share.
 */
final class CoreInstallSandboxTest extends TestCase
{
	public function testEveryPathTheRemovalDeletesIsInTheSandbox(): void
	{
		$sandbox = (string) realpath(dirname($GLOBALS['g']['vardb_path']));	// the bootstrap's sandbox
		$this->assertNotSame('', $sandbox);
		foreach (['dbdir', 'corelogdir', 'core_state', 'coreshare', 'pkgdbdir', 'logdir'] as $key) {
			$path = (string) $GLOBALS['pfb'][$key];
			$this->assertStringStartsWith($sandbox . '/', $this->resolved($path), "\$pfb['{$key}'] ({$path}) is outside the sandbox");
		}
	}

	/** The path with its existing leading part resolved, so a sandbox under a linked temp folder still compares. */
	private function resolved(string $path): string
	{
		$tail = [];
		while ($path !== '/' && realpath($path) === FALSE) {
			array_unshift($tail, basename($path));
			$path = dirname($path);
		}
		return rtrim((string) realpath($path), '/') . ($tail === [] ? '' : '/' . implode('/', $tail));
	}
}
