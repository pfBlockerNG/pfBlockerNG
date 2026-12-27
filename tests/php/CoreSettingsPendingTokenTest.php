<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4031 (docs/specs/go-updater-pipeline.md §8.6): the settings adapter's read answers the pending-changes token beside the
 * settings, as `platform.pendingToken`, taken before the configuration is read. The
 * Core Updater hands it back unread and the Outpost apply settles exactly that token, so a change marked while the Update ran stays
 * pending. The token is opaque: a token the apply takes is carried whole; any other is answered as none (issue #4263), never
 * altered or truncated.
 */
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_serve')]
final class CoreSettingsPendingTokenTest extends TestCase
{
	private array $priorConfig;
	private array $priorPfb;
	private string $dir;
	private string $marker;

	/** The read's platform member without the settings of the apply (CoreApplySettingsTest). */
	private static function pending(array $reply): array
	{
		return array_diff_key($reply['platform'] ?? ['no platform member'], ['applySettings' => TRUE]);
	}

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_core_pending_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$this->marker = "{$this->dir}/pending";
		$GLOBALS['pfb']['pending_marker'] = $this->marker;
		$GLOBALS['pfb']['dbdir'] = $this->dir;
		$GLOBALS['pfb']['outpostdir'] = $this->dir;
		$GLOBALS['pfb']['core_revision_key'] = "{$this->dir}/core_revision.key";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog'] = '';
		$GLOBALS['pfb_test_write_config_calls'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_config_read_hook']);
		rmdir_recursive($this->dir);
	}

	/** @return array<string, mixed> the adapter's read; $interfaces runs while the settings are being read */
	private function read(?callable $interfaces = NULL): array
	{
		return pfb_core_settings_backend(['version' => 1, 'op' => 'read'], "{$this->dir}/node_exporter", $interfaces ?? static fn(): array => []);
	}

	public function testWithoutAMarkerTheReadAnswersNoToken(): void
	{
		$reply = $this->read();

		$this->assertArrayHasKey('settings', $reply, json_encode($reply));
		$this->assertSame(['pendingToken' => NULL, 'pendingApply' => FALSE], self::pending($reply), 'no marker, no token, nothing pending');
		$this->assertFileDoesNotExist($this->marker, 'a read creates no marker');
	}

	public function testTheReadAnswersTheMarkersTokenAndLeavesTheMarkerAlone(): void
	{
		file_put_contents($this->marker, '0123456789abcdef');

		$reply = $this->read();

		$this->assertSame(['pendingToken' => '0123456789abcdef', 'pendingApply' => TRUE], self::pending($reply));
		$this->assertSame('0123456789abcdef', file_get_contents($this->marker), 'the marker is as it was');
		$this->assertFileDoesNotExist("{$this->marker}.applied", 'a read settles nothing');
	}

	public function testAnEmptyMarkerIsVersionedFirstAsThePassDoes(): void
	{
		touch($this->marker);

		$token = $this->read()['platform']['pendingToken'] ?? 'no token';

		$this->assertMatchesRegularExpression('/^[0-9a-f]{16}$/D', (string) $token, 'the token pfb_pending_changes_token() gives an empty marker');
		$this->assertSame($token, file_get_contents($this->marker), 'the marker holds the token the read answered');
	}

	public function testTheTokenIsTakenBeforeTheSettingsAreRead(): void
	{
		file_put_contents($this->marker, 'before-the-read');
		config_set_path('installedpackages/pfblockerngfeedsv4/config/0', ['id' => 'aaaaaaaa-1111-4111-8111-111111111111', 'name' => 'F', 'cron' => 'Never', 'srcint' => 'em0']);
		$marked = FALSE;

		// the interface lookup runs while the feeds are projected
		$reply = $this->read(function () use (&$marked): array {
			file_put_contents($this->marker, 'marked-meanwhile');	// a save lands while the settings are being read
			$marked = TRUE;
			return ['em0' => ['192.0.2.1', '']];
		});

		$this->assertTrue($marked, 'the settings read ran the seam');
		$this->assertSame('before-the-read', $reply['platform']['pendingToken'] ?? 'no token',
			'the token of before the read: settling it leaves the change marked meanwhile pending');
	}

	/** issue #5513: a save that lands just after config.xml was read is not in the settings answered, so its token must not be either */
	public function testTheTokenIsTakenBeforeTheConfigurationIsRead(): void
	{
		file_put_contents($this->marker, 'before-the-read');
		$reads = 0;
		$GLOBALS['pfb_test_config_read_hook'] = function () use (&$reads): void {
			$reads++;
			file_put_contents($this->marker, 'marked-meanwhile');
		};

		$platform = $this->read()['platform'] ?? [];

		$this->assertGreaterThan(0, $reads, 'the read loaded the configuration');
		$this->assertSame('before-the-read', $platform['pendingToken'] ?? 'no token');
		pfb_settle_pending_changes($platform['pendingToken']);
		$this->assertTrue(pfb_pending_changes(), 'the Update that built the old settings leaves the save pending');
	}

	/** issue #5513: nothing was pending before the read, and a save that lands just after config.xml was read is answered as pending at once */
	public function testASaveDuringTheConfigurationReadIsAnsweredAsPending(): void
	{
		file_put_contents($this->marker, 'applied-already');
		pfb_settle_pending_changes('applied-already');
		$this->assertFalse($this->read()['platform']['pendingApply'] ?? NULL, 'before-state: nothing pending');
		$GLOBALS['pfb_test_config_read_hook'] = function (): void {
			file_put_contents($this->marker, 'marked-meanwhile');
		};

		$this->assertSame(['pendingToken' => 'applied-already', 'pendingApply' => TRUE], self::pending($this->read()));
	}

	public function testTheRevisionDoesNotDependOnTheToken(): void
	{
		$none = $this->read()['revision'];
		file_put_contents($this->marker, 'one');
		$one = $this->read()['revision'];
		file_put_contents($this->marker, 'two');

		$this->assertSame($none, $one, 'a token appearing moves no revision');
		$this->assertSame($one, $this->read()['revision'], 'a token changing moves no revision');
	}

	public function testPendingApplyFollowsTheMarkerAndTheApplyWithoutMovingTheRevision(): void
	{
		$none = $this->read();
		$this->assertFalse($none['platform']['pendingApply'] ?? NULL, 'before-state: nothing pending');

		pfb_mark_pending_changes();
		$marked = $this->read();
		$this->assertTrue($marked['platform']['pendingApply'] ?? NULL, 'a change marked waits for an apply');
		$this->assertSame($none['revision'], $marked['revision'], 'pending state is no setting: the revision stays');

		pfb_settle_pending_changes($marked['platform']['pendingToken']);
		$settled = $this->read();
		$this->assertFalse($settled['platform']['pendingApply'] ?? NULL, 'the apply took it');
		$this->assertSame($none['revision'], $settled['revision']);
	}

	public function testAWriteReplyCarriesNoPlatform(): void
	{
		file_put_contents($this->marker, 'tok');
		$read = $this->read();

		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $read['settings']],
			"{$this->dir}/node_exporter", static fn(): array => []);

		$this->assertSame(['version' => 1, 'revision' => $read['revision']], $reply, 'only a read answers the token');
	}

	/** @return array<string, array{0: string}> */
	public static function hostileTokens(): array
	{
		return [
			'one mebibyte'       => [str_repeat('a', 1048576)],
			'control characters' => ["a\x01b\nc\td\"e\\f\x7f"],
			'a NUL'              => ["a\0b"],
			'multibyte text'     => ['tökén-✓'],
			'not UTF-8'          => ["ab\xff\xfecd"],
		];
	}

	/**
	 * issue #4263: a token outside the apply's rule (pfb_pending_token_valid()) never leaves the Outpost: carried, a mebibyte
	 * of it would put Core's request over the 1 MiB the apply reads and stop every Update. The read answers no token, never a
	 * substituted or cut one, pendingApply still counts the marker, and the marker is left for the apply to repair.
	 */
	#[DataProvider('hostileTokens')]
	public function testAHostileTokenIsAnsweredAsNoTokenAndStillPending(string $token): void
	{
		file_put_contents($this->marker, $token);

		$reply = json_decode(pfb_core_settings_serve('{"version":1,"op":"read"}'), TRUE, 512, JSON_THROW_ON_ERROR);

		$this->assertArrayHasKey('settings', $reply, 'the read answered ' . json_encode(array_keys($reply)));
		$this->assertSame(['pendingToken' => NULL, 'pendingApply' => TRUE], self::pending($reply));
		$this->assertTrue($token === file_get_contents($this->marker), 'the marker is as it was');
	}
}
