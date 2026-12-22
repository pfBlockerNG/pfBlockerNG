<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyCertificateFixtures.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/ProcessRunner.php';

/**
 * issue #3515 -- a package removal must stop while Unbound still names pfBlockerNG's python script, and stopping must leave pfB-DNS working.
 *
 * The disable pass removes Unbound's python settings (an earlier version stored the observer), and the teardown that follows deletes the
 * staged scripts they name: when config.xml does not take that removal, the rest of the removal would leave Unbound loading a script that is
 * gone. pfSense ignores what the hook returns (rc.packages runs it through eval_once() and exits 0), and pkg(8) only logs a failed DEINSTALL
 * script and removes the files anyway; the one status that makes pkg abandon the removal is 3 (libpkg pkg_script_run_child()). So the hook
 * returns FALSE and the package XML exits with PFB_PKG_REMOVAL_ABORT.
 *
 * But pfSense's delete_package_xml() has already done its own half of the removal when the hook starts, and persisted it:
 * it stopped each registered service (Core, which hosts pfB-DNS), unlinked their rc scripts and deleted their
 * registrations and the menu entry. Aborting then leaves the package installed with nothing registered that could start pfB-DNS, and a
 * retry that finds no registered service to stop. So an abort also puts back what pfSense took: the registrations (next to every other
 * package's, never twice), the rc scripts, pfB-DNS serving as config.xml stores it (issue #4303: Unbound mode while pfBlockerNG, pfB-DNS
 * and the Resolver are on; not the uninstall's "pfBlockerNG is off" view), and only the other services config.xml says run.
 *
 * Each case runs the shipped hook in a private child process (support/PackageRemovalWorker.php) through the XML text that
 * pfSense evaluates, after a port of pfSense's own pre-hook half, and observes what survives ON DISK. The cases whose writes all
 * go through prove the observations can fail: the same removal then destroys them.
 */
final class DnsProxyUninstallAbortTest extends TestCase
{
	/** The status pkg(8) treats as "stop, leave the package installed". */
	private const PKG_ABORT = 3;

	/** What the package registers, next to the two services of other packages the worker seeds. */
	private const OURS = ['pfb_core'];
	private const THEIRS = ['squid', 'zeek'];

	/** @var list<string> */
	private array $dirs = [];

	protected function tearDown(): void
	{
		foreach ($this->dirs as $dir) {
			rmdir_recursive($dir);
		}
		$this->dirs = [];
	}

	/** The notice an abort with a complete recovery files (pfb_package_removal_stopped()). */
	private const STOPPED = 'pfBlockerNG removal was stopped: config.xml could not be written, so the DNS Resolver still loads pfBlockerNG\'s Unbound python ' .
		'script, which the removal would delete. pfBlockerNG\'s files and settings were left in place, and its service entries were registered again. ' .
		'Once config.xml can be written, remove the package again.';
	private const PYTHON_WRITE = 'Removing pfBlockerNG Unbound python script settings';

	/**
	 * @param array<string,mixed> $scenario extra worker scenario keys: stored, unmigratedPolicy, state (a directory a second run continues from), observer (Unbound runs the proxy's observer), refuseWrite (a write_config() that pfSense refuses: match and answer), startThrows, proxyWontStart, clientIp (client-IP metrics on)
	 * @return array{returned:bool,interface:?string,pythonScript:?string,unboundConf:string,sections:list<string>,services:list<string>,menus:list<string>,foreign:bool,pending:bool,dbCanary:bool,outpostCanary:bool,logCanary:bool,rawFeed:bool,rcScript:bool,rcSameAsBaseline:bool,running:list<string>,events:list<string>,notices:list<string>,writes:list<string>,exit:int,state:string}
	 */
	private function removal(string $failure, string $keep, array $scenario = []): array
	{
		$dir = sys_get_temp_dir() . '/pfb_removal_abort_' . bin2hex(random_bytes(6));
		mkdir($dir, 0700, TRUE);
		$this->dirs[] = $dir;
		$result = "{$dir}/result.json";
		$state = $scenario['state'] ?? "{$dir}/state";
		@mkdir($state, 0700, TRUE);
		$process = pfb_test_run_process([
			PHP_BINARY, __DIR__ . '/support/PackageRemovalWorker.php',
			(string) json_encode(['failure' => $failure, 'keep' => $keep, 'state' => $state, 'certificate' => DnsProxyCertificateFixtures::shared()] + $scenario), $result,
		], 120.0);
		$this->assertFileExists($result, "the worker reported nothing (exit {$process['exit']}): {$process['stderr']}");
		return ['exit' => $process['exit'], 'state' => $state]
			+ json_decode((string) file_get_contents($result), TRUE, 512, JSON_THROW_ON_ERROR);
	}

	/**
	 * A removal config.xml does not take the removal of Unbound's python settings for: it stops (pfb_package_removal_stopped()).
	 *
	 * @param array<string,mixed> $scenario
	 */
	private function aborted(string $keep, array $scenario = [], string $failure = 'none'): array
	{
		return $this->removal($failure, $keep, ['observer' => TRUE, 'refuseWrite' => ['match' => self::PYTHON_WRITE, 'answer' => FALSE]] + $scenario);
	}

	/** @return array{rc:string} what the last apply left behind while pfB-DNS served: the removal's before-state */
	private function baseline(string $state): array
	{
		return json_decode((string) file_get_contents("{$state}/baseline.json"), TRUE, 8, JSON_THROW_ON_ERROR);
	}

	#[DataProvider('keepSettings')]
	public function testAbortPutsBackTheRegistrationPfSenseDeletedBeforeTheHookNextToEveryOtherPackages(string $keep): void
	{
		$removal = $this->aborted($keep);

		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'before: the removal aborted');
		$services = $removal['services'];
		sort($services);
		$this->assertSame(['pfb_core', 'squid', 'zeek'], $services,
			'the package\'s services are registered again, once each, and the other packages\' are all still there: ' . json_encode($removal['services']));
		$this->assertSame(1, count(array_keys($removal['menus'], 'Firewall:pfBlockerNG', TRUE)), 'its menu entry is back, once: ' . json_encode($removal['menus']));
		$this->assertTrue($removal['foreign'], 'another package\'s service and menu entry are untouched, field for field');
	}

	#[DataProvider('keepSettings')]
	public function testAbortRestartsTheProxyThroughItsRegisteredServiceInTheModeConfigXmlStores(string $keep): void
	{
		$removal = $this->aborted($keep);

		$baseline = $this->baseline($removal['state']);
		$this->assertStringNotContainsString('--no-module', $baseline['rc'], 'before: pfB-DNS served with the DNSBL module');
		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'before: the removal aborted');

		$this->assertContains('pfb_dns_proxy', $removal['running'], 'pfB-DNS, which config.xml says serves in Unbound mode, is running');
		$this->assertContains('rc restart:pfb_core', $removal['events'], 'Core, which hosts the proxy, was restarted through its rc script (#4303): '
			. json_encode($removal['events']));
		$this->assertTrue($removal['rcSameAsBaseline'], 'its rc script is the one the last apply wrote');
	}

	#[DataProvider('keepSettings')]
	public function testAbortStartsTheOtherServicesConfigXmlSaysRunAndTellsTheOperatorWhatWasRestored(string $keep): void
	{
		$removal = $this->aborted($keep);

		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'before: the removal aborted');
		$this->assertContains('pfb_core', $removal['running'], 'the Core API: it runs whatever the settings say (issue #3841)');
		$this->assertEqualsCanonicalizing(['pfb_core', 'pfb_dns_proxy', 'squid', 'zeek'], $removal['running'], 'and nothing else comes up');
		$this->assertSame([self::STOPPED], $removal['notices'], 'the notice says the removal stopped and that the registrations are back');
	}

	#[DataProvider('keepSettings')]
	public function testAbortNeverStartsAnRcScriptBehindPfSensesBack(string $keep): void
	{
		$removal = $this->aborted($keep);

		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'before: the removal aborted');
		$this->assertSame([], array_filter($removal['events'], static fn (string $event): bool => str_starts_with($event, 'direct start:')),
			'nothing is started by running its rc script: a proxy no registration can stop is one a retry can never remove');
	}

	/** @return array<string,array{string,list<string>}> */
	public static function whatConfigXmlSaysIsOn(): array
	{
		return [
			'DNSBL off: the proxy only forwards, there is no web server to start'            => ['dnsbl_off', ['pfb_core', 'pfb_dns_proxy']],
			'pfBlockerNG off: pfB-DNS does not serve, the Core API runs, nothing else is started'   => ['disabled', ['pfb_core']],
		];
	}

	/** @param list<string> $started */
	#[DataProvider('whatConfigXmlSaysIsOn')]
	public function testAbortStartsOnlyWhatTheStoredSettingsRequire(string $stored, array $started): void
	{
		$removal = $this->aborted('on', ['stored' => $stored]);

		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'before: the removal aborted');
		$this->assertEqualsCanonicalizing(array_merge($started, self::THEIRS), $removal['running'], 'exactly the services the stored settings need run: ' . json_encode($removal['events']));
		$this->assertEqualsCanonicalizing(array_merge(self::OURS, self::THEIRS), $removal['services'], 'the registrations come back whatever is on');
	}

	/** @return array<string,array{string}> */
	public static function recoveryThatCannotRun(): array
	{
		return ['config.xml cannot be written' => ['write']];
	}

	#[DataProvider('recoveryThatCannotRun')]
	public function testAbortThatCannotRegisterTheServicesAgainSaysSoAndKeepsEveryFile(string $failure): void
	{
		$removal = $this->aborted('on', [], $failure);

		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'the removal still stops');
		$this->assertSame(self::THEIRS, $removal['services'], 'nothing was written into config.xml: the registrations stay as pfSense left them');
		$this->assertTrue($removal['foreign'], 'and the other packages\' entries are intact');
		$this->assertTrue($removal['rcScript'], 'the proxy\'s rc script is back, so the operator can start it by hand');
		$this->assertNotContains('pfb_dns_proxy', $removal['running'], 'the proxy is not started behind a registration nothing can stop it through');
		$text = implode("\n", $removal['notices']);
		$this->assertStringContainsString('pfBlockerNG\'s files and settings were left in place, but the recovery did not complete: the package\'s service ' .
			'entries could not be registered again (', $text, 'the operator is told the recovery did not complete');
		$this->assertStringNotContainsString('DNS proxy is running', $text, 'and is never told it is running');
	}

	public function testARecoveryThatThrowsStillStopsTheRemovalWithPkgsAbortStatus(): void
	{
		// An uncaught error would exit pkg's DEINSTALL script with a status other than 3, and pkg then deletes the package
		// files Unbound still loads: the one thing the abort exists to prevent.
		$removal = $this->aborted('on', ['startThrows' => TRUE]);

		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'the package hook still exits with the abort status');
		$this->assertFalse($removal['returned']);
		$this->assertSame('pfb_upstream_observer', $removal['pythonScript'], 'config.xml still names the script the removal would delete');
		$text = implode("\n", $removal['notices']);
		$this->assertStringContainsString('start exploded', $text, 'the operator is told what stopped the recovery');
		$this->assertStringNotContainsString('DNS proxy is running', $text, 'and is never told the proxy is running');
	}

	public function testTheRemovalKeepsItsSettingsSnapshotInTheTestsOwnFolder(): void
	{
		$removal = $this->aborted('on');

		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'the removal stops');
		$this->assertNotSame([], glob("{$removal['state']}/pkgdb/settings-*.xml") ?: [],
			'the settings snapshot is written in the test\'s state folder, never in the host\'s /var/db/pfblockerng (#4697)');
	}

	public function testAbortWhoseProxyNeverComesUpDoesNotClaimItIsRunning(): void
	{
		$removal = $this->aborted('on', ['proxyWontStart' => TRUE]);

		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'the removal still stops');
		$this->assertContains('rc restart:pfb_core', $removal['events'], 'Core was restarted with the proxy (#4303)');
		$this->assertNotContains('pfb_dns_proxy', $removal['running'], 'but nothing serves');
		$this->assertContains('pfb_core', $removal['services'], 'the registration stays: a retry can stop whatever does come up');
		$text = implode("\n", $removal['notices']);
		$this->assertStringContainsString('but the recovery did not complete: the DNS proxy did not become ready. ', $text, 'the operator is told so');
		$this->assertStringNotContainsString('DNS proxy is running', $text, 'and is never told it is running');
	}

	public function testAbortGivesCoreTheClientIpPermissionOnlyOnceCoreRunsAgain(): void
	{
		$removal = $this->aborted('on', ['clientIp' => TRUE]);

		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'before: the removal aborted');
		$events = $removal['events'];
		$restart = array_search('rc restart:pfb_core', $events, TRUE);
		$this->assertIsInt($restart, 'before: Core came back with the proxy (#4303): ' . json_encode($events));
		$grant = array_search('MetricsClientReconcile on', $events, TRUE);
		$this->assertIsInt($grant, 'Core, which pfSense stopped, got the permission config.xml stores (issue #4449): ' . json_encode($events));
		$this->assertGreaterThan($restart, $grant, 'once it ran again');
		$this->assertContains('MetricsClientReconcile acknowledged', array_slice($events, $grant), 'and Core acknowledged the grant');
	}

	/** @return list<string> the worker's write_config() descriptions, the order the removal changed config.xml in */
	private function writes(array $removal): array
	{
		return array_map(static fn (string $write): string => str_replace('pfBlockerNG: ', '', $write), $removal['writes']);
	}

	/** @return array<string,array{mixed}> pfSense's write_config() answers for a write it did not make: FALSE (refused), -1 (config.xml not written) */
	public static function refusedWrites(): array
	{
		return ['the write is refused' => [FALSE], 'config.xml could not be written' => [-1]];
	}

	/**
	 * The disable pass removes Unbound's python settings (the observer an earlier version stored), and the teardown that follows deletes
	 * the staged scripts they name: a removal of those settings that config.xml does not take must stop the removal, or the next Unbound
	 * start loads a script that is gone. pfB-DNS serves again as config.xml stores it.
	 */
	#[DataProvider('refusedWrites')]
	public function testARemovalOfUnboundsPythonSettingsThatConfigXmlDoesNotTakeStopsTheRemovalBeforeTheScriptsTheyNameAreDeleted(mixed $answer): void
	{
		// Given pfB-DNS serving in Unbound mode (Unbound runs the observer), and a config.xml that refuses the write that removes those settings
		$removal = $this->removal('none', 'off', ['observer' => TRUE, 'refuseWrite' => ['match' => self::PYTHON_WRITE, 'answer' => $answer]]);

		// When the removal runs: the disable pass tries to remove the python settings
		$writes = $this->writes($removal);
		$this->assertContains(self::PYTHON_WRITE, $writes, 'before: the settings\' removal was attempted: ' . json_encode($writes));

		// Then the removal stops with pkg's abort status, before the teardown that deletes the staged scripts
		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'the package hook exits with the one status that makes pkg abandon the removal: ' . json_encode($removal['notices']));
		$this->assertFalse($removal['returned'], 'and never returns into the rest of the removal');
		$this->assertSame('pfb_upstream_observer', $removal['pythonScript'], 'config.xml still names the observer, whose script is therefore kept');
		$this->assertTrue($removal['pending'], 'the pending-changes marker, the first thing the teardown clears, is still there');
		$this->assertTrue($removal['dbCanary'], 'the data directory, which a Keep Settings off removal wipes after the teardown, is kept');
		$this->assertTrue($removal['logCanary'], 'and so is the log directory');
		$this->assertTrue($removal['outpostCanary'], "and so is the driver's folder");
		$this->assertTrue($removal['rcScript'], 'Core\'s rc script is kept');
		$this->assertContains('pfblockerngdns', $removal['sections'], 'the package config sections are not wiped');
		$this->assertContains('pfblockerngipsettings', $removal['sections']);
		$this->assertSame('lan,opt1', $removal['interface'], 'config.xml keeps the Resolver on the user\'s interfaces');

		// ... what pfSense took before the hook is put back, and pfB-DNS serves as config.xml stores it (issue #4303)
		$services = $removal['services'];
		sort($services);
		$this->assertSame(['pfb_core', 'squid', 'zeek'], $services, 'the package\'s services are registered again, once each: ' . json_encode($removal['services']));
		$this->assertContains('pfb_dns_proxy', $removal['running'], 'pfB-DNS serves again');

		// ... and the operator is told why and what to do
		$this->assertSame([self::STOPPED], $removal['notices']);
	}

	public function testARemovalStoppedOnARefusedPythonSettingsRemovalFinishesOnceConfigXmlTakesTheWrite(): void
	{
		// Given a removal that stopped because config.xml did not take the write that removes Unbound's python settings
		$aborted = $this->aborted('on');
		$this->assertSame(self::PKG_ABORT, $aborted['exit'], 'before: the removal stopped');
		$this->assertSame('pfb_upstream_observer', $aborted['pythonScript'], 'before: the settings are still stored');

		// When the operator removes the package again and config.xml takes the write
		$retry = $this->removal('none', 'on', ['state' => $aborted['state']]);

		// Then the removal goes through: the python settings are gone and nothing of the package remains registered
		$this->assertSame(0, $retry['exit'], 'the retry removes the package: ' . json_encode($retry['notices']));
		$this->assertSame('', $retry['pythonScript'], 'Unbound no longer names a script the removal deletes');
		$this->assertSame('lan,opt1', $retry['interface']);
		$this->assertSame(self::THEIRS, $retry['services']);
		$this->assertSame([], $retry['notices']);
	}

	/**
	 * The disable pass patches Unbound's own conf in the same pass (pfb_unbound_dnsbl()), and the staged scripts that conf loads follow
	 * the script it is given: with config.xml still naming the observer, a pass that patched it out would have the files torn down
	 * before the removal stops, and the next Unbound start would load a script that is gone.
	 */
	#[DataProvider('refusedWrites')]
	public function testARemovalStoppedOnARefusedPythonSettingsRemovalLeavesUnboundLoadingTheScriptConfigXmlStillNames(mixed $answer): void
	{
		// Given Unbound's conf loading the observer, and a config.xml that refuses the write that removes the python settings
		$removal = $this->removal('none', 'off', ['observer' => TRUE, 'refuseWrite' => ['match' => self::PYTHON_WRITE, 'answer' => $answer]]);
		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'before: the removal stopped');
		$this->assertSame('pfb_upstream_observer', $removal['pythonScript'], 'before: config.xml still names the observer');

		// Then unbound.conf still loads it too: the script, its staging and the settings that name it stay consistent
		$this->assertStringContainsString('python-script: pfb_upstream_observer.py', $removal['unboundConf'], 'unbound.conf still loads the observer: ' . $removal['unboundConf']);
		$this->assertStringContainsString('module-config: "python', $removal['unboundConf']);
	}

	public function testARemovalThatFinishesPatchesTheObserverOutOfUnboundConf(): void
	{
		// Given Unbound's conf loading the observer, and a config.xml that takes every write
		// When the package is removed
		$removal = $this->removal('none', 'off', ['observer' => TRUE]);

		// Then the removal goes through, the settings and unbound.conf both drop the observer (so the check above can fail)
		$this->assertSame(0, $removal['exit'], 'the removal finishes: ' . json_encode($removal['notices']));
		$this->assertSame('', $removal['pythonScript'], 'config.xml no longer names the observer');
		$this->assertStringNotContainsString('pfb_upstream_observer.py', $removal['unboundConf'], 'and unbound.conf no longer loads it: ' . $removal['unboundConf']);
	}

	/**
	 * Issue #5288: pfSense 26.10 runs the removal a second time in the same `pkg delete`. The second pass finds what the first left
	 * and writes nothing back: no section after a keep=off removal, the kept ones unchanged after a keep=on one.
	 */
	#[DataProvider('keepSettings')]
	public function testARemovalRunTwiceLeavesTheSectionsTheFirstLeft(string $keep): void
	{
		$first = $this->removal('none', $keep);
		$second = $this->removal('none', $keep, ['state' => $first['state']]);

		$this->assertSame(0, $second['exit'], 'the second pass goes through: ' . json_encode($second['notices']));
		$this->assertSame($first['sections'], $second['sections'], 'and writes no section back');
	}

	/**
	 * #3977: a DNSBL logging policy no apply has migrated yet makes the pass's policy upgrade read the settings again. That
	 * read once turned the uninstall's disable off for the rest of the pass, so pfB-DNS was wanted again. A removal now runs no
	 * policy upgrade (#5288); the disable pass keeps pfBlockerNG off throughout, so the removal goes through and nothing of the
	 * package runs.
	 */
	public function testAnUnmigratedPolicyDoesNotTurnTheDisablePassBackOn(): void
	{
		$removal = $this->removal('none', 'on', ['unmigratedPolicy' => TRUE]);

		$this->assertSame(0, $removal['exit'], 'the removal goes ahead: ' . json_encode($removal['notices']));
		$this->assertSame('lan,opt1', $removal['interface'], 'the Resolver stays on the user\'s interfaces');
		$this->assertSame(self::THEIRS, $removal['services'], 'and only other packages\' services remain registered');
		$this->assertEqualsCanonicalizing(self::THEIRS, $removal['running'], 'nothing of the package runs');
	}

	/** @return array<string,array{string}> */
	public static function keepSettings(): array
	{
		return ['Keep Settings on' => ['on'], 'Keep Settings off' => ['off']];
	}

	#[DataProvider('keepSettings')]
	public function testARemovalConfigXmlTakesTearsDownAndExitsCleanly(string $keep): void
	{
		$removal = $this->removal('none', $keep);

		$this->assertSame(0, $removal['exit'], 'a removal whose writes config.xml takes is not aborted');
		$this->assertTrue($removal['returned']);
		$this->assertSame('lan,opt1', $removal['interface'], 'the Resolver stays on the user\'s interfaces');
		$this->assertFalse($removal['pending'], 'the teardown ran: the pending-changes marker is cleared');
		$this->assertFalse($removal['rcScript'], 'the proxy\'s rc script is removed');
		$this->assertFalse($removal['rawFeed'], 'and the raw feed it was read from');
		$this->assertSame($keep === 'on', $removal['dbCanary'], 'the data directory goes only with Keep Settings off');
		$this->assertSame($keep === 'on', $removal['logCanary'], 'so does the log directory');
		$this->assertSame($keep === 'on', $removal['outpostCanary'], "and the driver's folder (#4450)");
		$this->assertSame($keep === 'on', in_array('pfblockerngipsettings', $removal['sections'], TRUE), 'and the package config sections');
		$this->assertSame(self::THEIRS, $removal['services'], 'pfSense\'s deletion of the package\'s registrations stands: only other packages\' remain');
		$this->assertSame([], array_filter($removal['menus'], static fn (string $menu): bool => str_contains($menu, 'pfBlockerNG')), 'and its menu entry');
		$this->assertEqualsCanonicalizing(self::THEIRS, $removal['running'], 'nothing of the package runs');
		$this->assertSame([], array_filter($removal['events'], static fn (string $event): bool => str_starts_with($event, 'start:') && !str_ends_with($event, ':ignored')),
			'and nothing was started: a start aimed at an unregistered service is ignored by pfSense and is not one');
		$this->assertSame([], $removal['notices'], 'no notice: nothing went wrong');
	}

	public function testRetryOnceConfigXmlTakesTheWriteRemovesThePackageForRealAndStopsPfbDns(): void
	{
		// Given pfB-DNS serving with the DNSBL VIP and client logging, and a removal that stopped on a refused python settings write
		$aborted = $this->aborted('on');
		$state = $aborted['state'];
		$this->assertSame(self::PKG_ABORT, $aborted['exit'], 'the first removal aborted');
		$this->assertContains('pfb_dns_proxy', $aborted['running'], 'and left pfB-DNS answering');
		$this->assertTrue($aborted['rcSameAsBaseline']);

		// When the operator removes the package again, config.xml now taking the write.
		$retry = $this->removal('none', 'on', ['state' => $state]);

		// Then the removal succeeds: pfSense stops pfB-DNS through the registration the abort put back, and what pfSense deletes
		// this time stays deleted.
		$this->assertContains('stop:pfb_core', $retry['events'], 'pfSense found Core, which hosts the proxy, registered and stopped it');
		$this->assertSame(0, $retry['exit'], 'the retry removes the package: ' . json_encode($retry['notices']));
		$this->assertTrue($retry['returned']);
		$this->assertSame('lan,opt1', $retry['interface'], 'the Resolver stays on the user\'s interfaces');
		$this->assertNotContains('pfb_dns_proxy', $retry['running']);
		$this->assertFalse($retry['rcScript']);
		$this->assertSame(self::THEIRS, $retry['services']);
		$this->assertSame([], $retry['notices']);
	}
}
