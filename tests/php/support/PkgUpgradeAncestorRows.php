<?php

declare(strict_types=1);

/**
 * The process ancestries a package service's rc stop is judged by (pfb_rc_package_upgrade_keep()): a package upgrade or reinstall,
 * which keeps the service running, and every other stop, which stops it. Shared by the rc scripts' tests (issue #4303 moved
 * them out of the retired DnsProxyUpgradeStopTest with the pfb_dns_proxy rc script).
 */
final class PkgUpgradeAncestorRows
{
	private const DEINSTALL = '/usr/local/bin/php -f /etc/rc.packages pfSense-pkg-pfBlockerNG DEINSTALL';
	private const SHELL = '/bin/sh /tmp/x';

	/** @return array<string,array{list<string>}> ancestors above the stop's `sh -c`, nearest first */
	public static function upgradeRows(): array
	{
		$d = self::DEINSTALL;
		$s = self::SHELL;
		return [
			'pkg upgrade'                      => [[$d, $s, 'pkg upgrade -y pfSense-pkg-pfBlockerNG']],
			'pkg-static install -f (reinstall)' => [[$d, $s, '/usr/local/sbin/pkg-static install -f pfSense-pkg-pfBlockerNG']],
			'bundled -fy (reinstall)'          => [[$d, $s, 'pkg install -fy x']],
			'--force (reinstall)'              => [[$d, $s, 'pkg install --force x']],
			'pkg install'                      => [[$d, $s, 'pkg install x']],
			'global options with values'       => [[$d, $s, 'pkg -o ABI=x -r /rootdir upgrade']],
			'attached long option, upper case' => [[$d, $s, 'pkg --rootdir=/x UPGRADE']],
			'glued short value'                => [[$d, $s, 'pkg -r/x upgrade']],
			'path-qualified pkg'               => [[$d, $s, '/usr/sbin/pkg upgrade']],
			'unclassifiable pkg below upgrade' => [[$d, $s, 'pkg -C cfg query x', 'pkg upgrade -y x']],
			'pkg right above rc.packages'      => [[$d, 'pkg upgrade']],
			'deinstall above the pkg'          => [['pkg upgrade', $s, $d]],
			'glob and tabs in the pkg argv'    => [[$d, $s, "pkg\t\tupgrade   -y\tx *"]],
			'glob that expands to a value-taking option' => [[$d, $s, 'pkg -* upgrade']],
			'metacharacters in the pkg argv'   => [[$d, $s, 'pkg upgrade -y $(touch PWNED); echo x; `touch PWNED2` "a b\' c']],
			'metacharacters in rc.packages'    => [['/usr/local/bin/php -f /etc/rc.packages $(touch PWNED3) `touch PWNED4`; DEINSTALL', $s, 'pkg upgrade']],
			'tabs in rc.packages'              => [["/usr/local/bin/php\t-f  /etc/rc.packages\tp\t\tDEINSTALL", $s, 'pkg upgrade']],
		];
	}

	/** @return array<string,array{list<string>}> */
	public static function teardownRows(): array
	{
		$d = self::DEINSTALL;
		$s = self::SHELL;
		return [
			'pkg delete'                        => [[$d, $s, 'pkg delete -y x']],
			'pkg remove'                        => [[$d, $s, 'pkg remove x']],
			'pkg autoremove'                    => [[$d, $s, 'pkg autoremove']],
			'delete below an upgrade'           => [[$d, 'pkg delete -y x', $s, 'pkg upgrade']],
			'delete, pkg-static, upper case'    => [[$d, $s, '/usr/local/sbin/pkg-static DELETE x']],
			'deinstall, no pkg ancestor'        => [[$d, $s]],
			'only the stop itself, no ancestor' => [[]],
			'pkg upgrade, POST-INSTALL'         => [['/usr/local/bin/php -f /etc/rc.packages pfSense-pkg-pfBlockerNG POST-INSTALL', $s, 'pkg upgrade']],
			'pkg upgrade, POST-DEINSTALL'       => [['/usr/local/bin/php -f /etc/rc.packages pfSense-pkg-pfBlockerNG POST-DEINSTALL', $s, 'pkg upgrade']],
			'pkg upgrade, PRE-DEINSTALL'        => [['/usr/local/bin/php -f /etc/rc.packages pfSense-pkg-pfBlockerNG PRE-DEINSTALL', $s, 'pkg upgrade']],
			'pkg upgrade, no rc.packages'       => [[$s, 'pkg upgrade -y x']],
			'DEINSTALL without rc.packages'     => [['/usr/local/bin/php -f /etc/rc.packages.bak x DEINSTALL', $s, 'pkg upgrade']],
			'DEINSTALL before rc.packages'      => [['/usr/local/bin/php -f DEINSTALL /etc/rc.packages x', $s, 'pkg upgrade']],
			'DEINSTALL in another ancestor'     => [['/usr/local/bin/php -f /etc/rc.packages x', 'DEINSTALL', 'pkg upgrade']],
			'pkg with only global options'      => [[$d, $s, 'pkg -o ABI=x -v']],
			'pkg with a trailing option value'  => [[$d, $s, 'pkg -o']],
			'bare pkg'                          => [[$d, $s, 'pkg']],
			'other command, not pkg'            => [[$d, $s, '/usr/local/bin/mypkg upgrade']],
			'unknown pkg subcommand'            => [[$d, $s, 'pkg query x']],
			'glob that would expand to rc.packages args' => [['/usr/local/bin/php -f /etc/rc.packages x DEINSTAL?', $s, 'pkg upgrade']],
			'glob that would expand to a subcommand' => [[$d, $s, 'pkg ?pgrade']],
		];
	}
}
