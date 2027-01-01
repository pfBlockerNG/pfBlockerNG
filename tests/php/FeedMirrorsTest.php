<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #6713 -- mirrors for a feed on the Pages, catalog follow, diagnostics export, and HA sync. */
#[CoversFunction('pfb_catalog_feed_row')]
#[CoversFunction('pfb_feed_now')]
#[CoversFunction('pfb_feed_of_catalog')]
#[CoversFunction('pfb_feed_posted')]
#[CoversFunction('pfb_feed_save')]
#[CoversFunction('pfb_feed_use_errors')]
#[CoversFunction('pfb_feed_credentials_convert')]
#[CoversFunction('pfb_shared_feed_native')]
#[CoversFunction('pfb_shared_feed_faults')]
#[CoversFunction('pfb_core_shared_feeds_merge')]
#[CoversFunction('pfblockerng_plugin_xmlrpc_recv')]
#[CoversFunction('pfb_sync_lists_local')]
final class FeedMirrorsTest extends TestCase
{
	private const CAT = '11111111-1111-4111-8111-111111111111';
	private const CAT_PLAIN = '22222222-2222-4222-8222-222222222222';
	private const CAT_PAID = '33333333-3333-4333-8333-333333333333';
	private const OWN = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
	private const TYPED = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
	private const DOUBLES = ['pfb_test_write_config_calls', 'pfb_test_write_config_hook', 'pfb_test_write_config_result', 'pfb_test_core_call'];

	private array $prior;
	private string $dir;

	protected function setUp(): void
	{
		$this->prior = array_intersect_key($GLOBALS, array_flip(['pfb', 'config', ...self::DOUBLES]));
		foreach (self::DOUBLES as $name) {
			unset($GLOBALS[$name]);
		}
		$this->dir = sys_get_temp_dir() . '/pfb_mirrors_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb'] = ['feeds' => "{$this->dir}/feeds.bundle", 'core_settings_failed' => "{$this->dir}/failed", 'pending_marker' => "{$this->dir}/pending",
			'outpostdir' => $this->dir, 'dbdir' => $this->dir, 'log' => "{$this->dir}/log", 'errlog' => "{$this->dir}/err.log"] + $GLOBALS['pfb'];
		$group = static fn(array ...$feeds): array => ['description' => ['i18n' => 'd'], 'cron' => 'EveryDay', 'feeds' => $feeds];
		file_put_contents($GLOBALS['pfb']['feeds'], pfb_test_feeds_bundle([
			'credentials' => ['paid' => ['label' => ['i18n' => 'd'], 'register' => 'https://paid.example/', 'fields' => ['token' => ['label' => ['i18n' => 'd'], 'secret' => TRUE]]]],
			'ipv4' => ['G' => $group(
				['id' => self::CAT, 'header' => 'Mirrored', 'url' => 'https://cat.example/list', 'mirrors' => ['https://cat-m1.example/list', 'https://cat-m2.example/list']],
				['id' => self::CAT_PLAIN, 'header' => 'Plain', 'url' => 'https://plain.example/list'],
				['id' => self::CAT_PAID, 'header' => 'Paid', 'url' => 'https://paid.example/{token}/list', 'credential' => 'paid'],
			)],
			'ipv6' => [],
			'dnsbl' => [],
		], ['en' => ['d' => 'D']]));
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params = []): array {
			if ($method === 'CheckFeedURL') {
				$url = (string) ($params['url'] ?? '');
				return ['status' => 200, 'body' => ['allowed' => !str_contains($url, 'refused.example') && !str_starts_with($url, 'ftp:'), 'reason' => 'refused by policy'], 'error' => NULL];
			}
			return ['status' => 200, 'body' => ['scripts' => []], 'error' => NULL];
		};
	}

	protected function tearDown(): void
	{
		foreach (self::DOUBLES as $name) {
			unset($GLOBALS[$name]);
		}
		foreach ($this->prior as $name => $value) {
			$GLOBALS[$name] = $value;
		}
		pfb_sync_receive_changed(FALSE);
		rmdir_recursive($this->dir);
	}

	/** The form as posted: `mirrors` in $more are its rows, which pfSense's script numbers. */
	private static function post(array $more = []): array
	{
		foreach ($more['mirrors'] ?? [] as $i => $mirror) {
			$more["mirror-{$i}"] = $mirror;
		}
		unset($more['mirrors']);
		return $more + ['name' => 'Mine', 'url' => 'https://mine.example/list', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay', 'srcint' => '',
			'schedule_override' => '', 'schedule_weekday' => '7', 'schedule_hour' => '0', 'schedule_minute' => '0', 'script_pre' => '', 'script_post' => ''];
	}

	private static function renderEditor(array $get, array $post = []): Dom\HTMLDocument
	{
		$prior = [$_GET, $_POST, $_REQUEST];
		[$_GET, $_POST, $_REQUEST] = [$get, $post, $post + $get];
		try {
			return Dom\HTMLDocument::createFromString('<!DOCTYPE html><body>' . pfb_test_page_render('src/usr/local/www/pfblockerng/pfblockerng_feed_edit.php'), LIBXML_NOERROR);
		} finally {
			[$_GET, $_POST, $_REQUEST] = $prior;
		}
	}

	/** @return list<string> values of mirror inputs in the rendered editor */
	private static function mirrorValues(Dom\HTMLDocument $dom): array
	{
		return array_map(static fn($el): string => (string) $el->getAttribute('value'), iterator_to_array($dom->querySelectorAll('input[name^="mirror-"]')));
	}

	public function testAddRemoveOrderDropEmptyAndShowMirrors(): void
	{
		// Add mirrors with blank rows interspersed: blanks dropped, user order preserved.
		$saved = pfb_feed_save(self::post(['mirrors' => ['', 'https://m2.example/list', '   ', 'https://m1.example/list']]), 'ipv4');
		$this->assertSame([], $saved['errors']);
		$stored = pfb_shared_feeds_stored('feeds/ipv4', 0);
		$this->assertCount(1, $stored);
		$this->assertSame(['item' => ['https://m2.example/list', 'https://m1.example/list']], $stored[0]['mirrors'] ?? NULL);

		// The editor shows both in order, each a row that pfSense's own script adds and deletes.
		$dom = self::renderEditor(['type' => 'ipv4', 'id' => $saved['id']]);
		$this->assertSame(['https://m2.example/list', 'https://m1.example/list'], self::mirrorValues($dom));
		$this->assertSame(['mirror-0', 'mirror-1'], array_map(static fn($input): ?string => $input->getAttribute('name'), iterator_to_array($dom->querySelectorAll('.form-group.repeatable input'))));
		$this->assertSame(['deleterow0', 'deleterow1'], array_map(static fn($button): ?string => $button->getAttribute('id'), iterator_to_array($dom->querySelectorAll('.form-group.repeatable button.nowarn'))));
		$this->assertSame(pfb_text('feed.mirrors.add'), trim((string) $dom->querySelector('button#addrow')?->textContent));
		$this->assertSame(pfb_text('feed.mirrors.help'), trim((string) $dom->querySelector('.pfb-mirrors-help')?->textContent));

		// Remove one mirror: single mirror still stored under ['item' => [...]].
		$edited = pfb_feed_save(self::post(['id' => $saved['id'], 'mirrors' => ['https://m1.example/list']]), 'ipv4');
		$this->assertSame([], $edited['errors']);
		$stored = pfb_shared_feeds_stored('feeds/ipv4', 0);
		$this->assertSame(['item' => ['https://m1.example/list']], $stored[0]['mirrors'] ?? NULL);

		// Remove all mirrors: no 'mirrors' key stored in config.xml.
		$cleared = pfb_feed_save(self::post(['id' => $saved['id'], 'mirrors' => ['']]), 'ipv4');
		$this->assertSame([], $cleared['errors']);
		$stored = pfb_shared_feeds_stored('feeds/ipv4', 0);
		$this->assertArrayNotHasKey('mirrors', $stored[0]);
	}

	public function testStoredFeedWithoutMirrorsReadsAndSavesAsBefore(): void
	{
		$feed = ['id' => self::OWN, 'name' => 'Plain', 'url' => 'https://plain.example/list', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay'];
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config', [$feed]);

		$native = pfb_shared_feed_native($feed, 'ipv4', static fn(): array => []);
		$this->assertSame([], $native['mirrors']);

		$dom = self::renderEditor(['type' => 'ipv4', 'id' => self::OWN]);
		$this->assertSame([''], self::mirrorValues($dom), 'one empty row, which the add button copies');
		$this->assertNotNull($dom->querySelector('#addrow'));

		$saved = pfb_feed_save(self::post(['id' => self::OWN, 'name' => 'Plain', 'url' => 'https://plain.example/list']), 'ipv4');
		$this->assertSame([], $saved['errors']);
		$this->assertArrayNotHasKey('mirrors', pfb_shared_feeds_stored('feeds/ipv4', 0)[0]);
	}

	public function testRefusedDuplicateAndCredentialedMirrors(): void
	{
		// Refused mirror address (Core CheckFeedURL rejects it)
		$refused = pfb_feed_save(self::post(['mirrors' => ['https://refused.example/list']]), 'ipv4');
		$this->assertNotSame([], $refused['errors']);
		$this->assertStringContainsString('refused.example', implode(' ', $refused['errors']));

		// Disallowed characters in mirror
		$badChars = pfb_feed_save(self::post(['mirrors' => ['https://m.example/<bad>']]), 'ipv4');
		$this->assertNotSame([], $badChars['errors']);

		// Duplicate mirror
		$dup = pfb_feed_save(self::post(['mirrors' => ['https://m.example/list', 'https://m.example/list']]), 'ipv4');
		$this->assertNotSame([], $dup['errors']);

		// Mirror repeating primary url
		$sameAsUrl = pfb_feed_save(self::post(['mirrors' => ['https://mine.example/list']]), 'ipv4');
		$this->assertNotSame([], $sameAsUrl['errors']);

		// Mirror with login in its own URL
		$mirrorLogin = pfb_feed_save(self::post(['mirrors' => ['https://user:pass@m.example/list']]), 'ipv4');
		$this->assertNotSame([], $mirrorLogin['errors']);

		// Feed with login in primary URL refuses mirrors
		$urlLogin = pfb_feed_save(self::post(['url' => 'https://user:pass@mine.example/list', 'mirrors' => ['https://m.example/list']]), 'ipv4');
		$this->assertNotSame([], $urlLogin['errors']);

		// Feed with credential set refuses mirrors
		config_set_path(PFB_SECTIONS['credentials'] . '/config', [['id' => 'paid', 'item' => [['name' => 'token', 'value' => 'secret']]]]);
		$credSet = pfb_feed_save(self::post(['url' => 'https://mine.example/{token}', 'credential' => 'paid', 'mirrors' => ['https://m.example/list']]), 'ipv4');
		$this->assertNotSame([], $credSet['errors']);

		// A refused Save keeps every row as it was typed, and says why.
		$typed = ['https://m1.example/list', '', 'https://m2.example/list'];
		$dom = self::renderEditor(['type' => 'ipv4', 'new' => 'download'], self::post(['type' => 'ipv4', 'new' => 'download', 'save' => 'Save', 'url' => 'https://user:pass@mine.example/list', 'mirrors' => $typed]));
		$this->assertSame($typed, self::mirrorValues($dom));
		$this->assertStringContainsString(pfb_text('feed.mirrors.credentials'), (string) $dom->querySelector('.input-errors')?->textContent);
		$this->assertSame(pfb_text('feed.mirrors.credentials'), trim((string) $dom->querySelector('.pfb-mirrors-none')?->textContent));
	}

	/** Save compares addresses as Core reads them: a feed that it stores always reaches Core, which refuses an address that is there twice. */
	public function testAFeedThatSaveAcceptsReachesCoreWithItsMirrors(): void
	{
		$local = '/var/db/pfblockerng/x.txt';
		foreach (['the address' => [$local, ["file://{$local}"]], 'another mirror' => ['https://mine.example/list', [$local, "file://{$local}"]],
			'the address, with an empty login' => ['https://mine.example/list', ['https://@mine.example/list']]] as $what => [$url, $mirrors]) {
			$result = pfb_feed_save(self::post(['url' => $url, 'mirrors' => $mirrors]), 'ipv4');
			$this->assertSame([pfb_text('feed.error.mirror_duplicate', ['address' => end($mirrors)])], $result['errors'], $what);
		}

		[$feed, $errors] = pfb_feed_posted(self::post(['mirrors' => ['https://@m.example/list', $local]]), 'ipv4', ['id' => self::OWN],
			['catalog' => [], 'scripts' => ['pre' => [], 'post' => []], 'interfaces' => [], 'names' => [], 'on' => TRUE]);
		$this->assertSame([], $errors);
		$native = pfb_shared_feed_native($feed, 'ipv4', static fn(): array => []);
		$this->assertSame([], pfb_shared_feed_faults($native, 'ipv4', 'feeds[0]', static fn(): array => [], []));
		$this->assertSame([['url' => 'https://m.example/list'], ['url' => "file://{$local}"]], $native['mirrors']);
	}

	public function testCatalogFeedMirrorsAreLockedAndVariantCopiesThem(): void
	{
		$catalog = pfb_catalog_feeds('ipv4');
		$fromCatalog = pfb_feed_of_catalog($catalog[self::CAT], 'EveryDay', []);
		$this->assertSame(['item' => ['https://cat-m1.example/list', 'https://cat-m2.example/list']], $fromCatalog['mirrors'] ?? NULL);

		// pfb_feed_now follows catalog mirrors and clears stale mirrors when catalog has none.
		$now = pfb_feed_now(['id' => self::CAT, 'name' => 'Mirrored', 'url' => 'https://old.example/list', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay'], $catalog);
		$this->assertSame(['item' => ['https://cat-m1.example/list', 'https://cat-m2.example/list']], $now['mirrors'] ?? NULL);
		$cleared = pfb_feed_now(['id' => self::CAT_PLAIN, 'name' => 'Plain', 'url' => 'https://old.example/list', 'mirrors' => ['item' => ['https://stale.example/l']], 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay'], $catalog);
		$this->assertArrayNotHasKey('mirrors', $cleared);

		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config', [$fromCatalog]);

		// Locked catalog feed editor with mirrors: mirrors shown readonly, help shown, no button to add or delete.
		$lockedDom = self::renderEditor(['type' => 'ipv4', 'id' => self::CAT]);
		$this->assertSame(['https://cat-m1.example/list', 'https://cat-m2.example/list'], self::mirrorValues($lockedDom));
		foreach ($lockedDom->querySelectorAll('input[name^="mirror-"]') as $input) {
			$this->assertTrue($input->hasAttribute('readonly'));
		}
		$this->assertNull($lockedDom->querySelector('#addrow, [id^="deleterow"], .repeatable'));
		$this->assertStringContainsString(pfb_text('feed.mirrors.help'), (string) $lockedDom->querySelector('form')?->textContent);

		// Locked catalog feed without mirrors omits the Mirrors row and its help text.
		$plainCatalog = pfb_feed_of_catalog($catalog[self::CAT_PLAIN], 'EveryDay', []);
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config', [$fromCatalog, $plainCatalog]);
		$plainLockedDom = self::renderEditor(['type' => 'ipv4', 'id' => self::CAT_PLAIN]);
		$this->assertSame([], self::mirrorValues($plainLockedDom));
		$this->assertStringNotContainsString(pfb_text('feed.mirrors.help'), (string) $plainLockedDom->querySelector('form')?->textContent);
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config', [$fromCatalog]);

		// Saving a catalog feed ignores posted mirrors and keeps the catalog's mirrors.
		$savedCatalog = pfb_feed_save(self::post(['id' => self::CAT, 'name' => 'Mirrored', 'url' => 'https://evil.example/l', 'mirrors' => ['https://evil-m.example/l']]), 'ipv4');
		$this->assertSame([], $savedCatalog['errors']);
		$this->assertSame(['item' => ['https://cat-m1.example/list', 'https://cat-m2.example/list']], pfb_shared_feeds_stored('feeds/ipv4', 0)[0]['mirrors'] ?? NULL);

		// Make my own version (&variant=1): copies mirrors as editable inputs with the buttons to add and delete.
		$variantDom = self::renderEditor(['type' => 'ipv4', 'id' => self::CAT, 'variant' => '1']);
		$this->assertSame(['https://cat-m1.example/list', 'https://cat-m2.example/list'], self::mirrorValues($variantDom));
		foreach ($variantDom->querySelectorAll('input[name^="mirror-"]') as $input) {
			$this->assertFalse($input->hasAttribute('readonly'));
		}
		$this->assertCount(3, $variantDom->querySelectorAll('#addrow, [id^="deleterow"]'));
	}

	public function testCustomListEditorHasNoMirrorsField(): void
	{
		$dom = self::renderEditor(['type' => 'ipv4', 'new' => PFB_FEED_TYPED]);
		$this->assertNull($dom->querySelector('#addrow'));
		$this->assertSame([], self::mirrorValues($dom));
	}

	public function testDiagnosticsExportRedactsOwnMirrorsAndKeepsCatalogMirrors(): void
	{
		$xmlFile = "{$this->dir}/config.xml";
		file_put_contents($xmlFile, '<?xml version="1.0"?><pfsense><system><domain>lan.home</domain></system><installedpackages><pfblockerngfeedsv4>'
			. '<config><id>' . self::OWN . '</id><name>Own</name><url>https://own.example/secret-path/list.txt</url>'
			. '<mirrors><item>https://own-mirror.example/private-token/list.txt</item></mirrors></config>'
			. '<config><id>' . self::CAT . '</id><name>Mirrored</name><url>https://cat.example/list</url>'
			. '<mirrors><item>https://cat-m1.example/list</item></mirrors></config>'
			. '</pfblockerngfeedsv4></installedpackages></pfsense>');
		$export = (new PfbDiagExport(TRUE, pfb_feeds_catalog()))->export($xmlFile);
		$this->assertStringNotContainsString('private-token', $export);
		$this->assertStringContainsString('https://cat-m1.example/list', $export);
	}

	public function testHaSyncPreservesFeedMirrorsAndDistinguishesDifferentMirrors(): void
	{
		config_set_path(PFB_SECTIONS['sync'], ['syncscope' => PFB_SYNC_POLICY, 'varsynconchanges' => 'auto']);
		$feed = ['id' => self::OWN, 'name' => 'Synced', 'url' => 'https://mine.example/list', 'mirrors' => ['item' => ['https://m1.example/list', 'https://m2.example/list']], 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay'];
		$sections = [
			'pfblockerngfeedsv4' => ['config' => [$feed]],
			'pfblockernggroupsv4' => ['config' => [['aliasname' => 'G', 'action' => 'Deny_Both', 'item' => [['kind' => 'feed', 'state' => 'Enabled', 'feed' => self::OWN]]]]],
			'pfblockerngsync' => ['config' => [0 => ['syncscope' => PFB_SYNC_POLICY]]],
			'pfblockerngipsettings' => ['config' => [0 => ['pfb_agateway' => '']]],
		];
		$result = pfblockerng_plugin_xmlrpc_recv(['installedpackages' => $sections]);
		$this->assertSame(['item' => ['https://m1.example/list', 'https://m2.example/list']], $result['installedpackages/pfblockerngfeedsv4']['config'][0]['mirrors'] ?? NULL);

		// pfb_sync_lists_local keeps a local Exempt feed separate when its mirrors differ from the sender's.
		$otherId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
		$incoming = [
			'pfblockerngfeedsv4' => ['config' => [$feed]],
			'pfblockernggroupsv4' => ['config' => [['aliasname' => 'G', 'action' => 'Deny_Both', 'item' => [['kind' => 'feed', 'state' => 'Enabled', 'feed' => self::OWN]]]]],
		];
		$current = [
			'pfblockerngfeedsv4' => ['config' => [['id' => $otherId, 'name' => 'LocalEx', 'url' => 'https://mine.example/list', 'mirrors' => ['item' => ['https://other-m.example/list']], 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay']]],
			'pfblockernggroupsv4' => ['config' => [['aliasname' => 'Ex', 'action' => 'Exempt', 'item' => [['kind' => 'feed', 'state' => 'Enabled', 'feed' => $otherId]]]]],
		];
		$merged = pfb_sync_lists_local($incoming, $current);
		$this->assertCount(2, $merged['pfblockerngfeedsv4']['config']);
	}

	/** A feed with mirrors is not offered for the credentials move and is not moved (#6713). */
	public function testCredentialsMoveSkipsFeedWithMirrors(): void
	{
		$path = 'installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config';
		$feed = ['id' => self::OWN, 'name' => 'PaidOwn', 'url' => 'https://paid.example/KEY123/list', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay'];
		$withMirrors = $feed + ['mirrors' => ['item' => ['https://m1.example/list']]];
		$convert = static fn(array $row): array => pfb_feed_credentials_convert([$path => [$row]]);
		$this->assertCount(1, $convert($feed)[1], 'without mirrors the feed is moved');
		$this->assertSame([[], [], []], $convert($withMirrors), 'with mirrors the feed stays untouched');
	}

	/** Core shared-feeds adapter writes mirrors through merge and refuses mirrors with logins or duplicates in faults (#6713). */
	public function testSharedFeedsMergeWritesMirrorsAndFaultsCatchLoginAndDuplicates(): void
	{
		$path = 'installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config';
		$none = static fn(): array => [];
		config_set_path($path, [['id' => self::OWN, 'name' => 'Own', 'url' => 'https://own.example/list', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay']]);
		$read = pfb_core_shared_feeds('feeds/ipv4', $none);
		$read['feeds'][0]['mirrors'] = [['url' => 'https://m2.example/list'], ['url' => 'https://m1.example/list']];
		$this->assertSame([], pfb_core_shared_feeds_faults($read, 'feeds/ipv4', $none));
		$merged = pfb_core_shared_feeds_merge('feeds/ipv4', $read, $none);
		$this->assertNotNull($merged);
		$this->assertSame(['item' => ['https://m2.example/list', 'https://m1.example/list']], $merged[$path][0]['mirrors'] ?? NULL);
		config_set_path($path, $merged[$path]);
		$this->assertSame([['url' => 'https://m2.example/list'], ['url' => 'https://m1.example/list']], pfb_core_shared_feeds('feeds/ipv4', $none)['feeds'][0]['mirrors']);

		// Clearing mirrors removes the key from config.xml.
		$read['feeds'][0]['mirrors'] = [];
		$cleared = pfb_core_shared_feeds_merge('feeds/ipv4', $read, $none);
		$this->assertNotNull($cleared);
		$this->assertArrayNotHasKey('mirrors', $cleared[$path][0]);

		// Faults catch a login on the feed, a mirror repeating url, and a duplicate mirror.
		$base = $read['feeds'][0];
		$withLogin = ['credentials' => 'user:pass', 'mirrors' => [['url' => 'https://m1.example/list']]] + $base;
		$this->assertSame(['feeds/ipv4.feeds[0].mirrors'], array_column(pfb_shared_feed_faults($withLogin, 'ipv4', 'feeds/ipv4.feeds[0]', $none, []), 'field'));

		$repeatsUrl = ['mirrors' => [['url' => 'https://own.example/list']]] + $base;
		$this->assertSame(['feeds/ipv4.feeds[0].mirrors[0].url'], array_column(pfb_shared_feed_faults($repeatsUrl, 'ipv4', 'feeds/ipv4.feeds[0]', $none, []), 'field'));

		foreach ([['credential' => 'paid'], ['basicUser' => 'u'], ['basicPassword' => 'p'], ['headers' => [['name' => 'X-Key', 'value' => 'k']]]] as $login) {
			$with = $login + ['mirrors' => [['url' => 'https://m1.example/list']]] + $base;
			$this->assertNotSame([], pfb_shared_feed_faults($with, 'ipv4', 'feeds/ipv4.feeds[0]', $none, []), (string) key($login));
		}

		// A login that a stored mirror has is no address without it, and what would read back as another address is refused.
		$stored = pfb_shared_feed_native(['id' => self::OWN, 'name' => 'Own', 'url' => 'https://own.example/list', 'mirrors' => ['item' => ['https://u:p@m.example/list']]], 'ipv4', $none);
		$this->assertSame([['url' => 'https://u:p@m.example/list']], $stored['mirrors']);
		foreach (['https://u:p@m.example/list', 'https://m.example/?a&amp;b', '/var/db/pfblockerng/x.txt'] as $url) {
			$unread = ['mirrors' => [['url' => $url]]] + $base;
			$this->assertSame(['feeds/ipv4.feeds[0].mirrors[0].url'], array_column(pfb_shared_feed_faults($unread, 'ipv4', 'feeds/ipv4.feeds[0]', $none, []), 'field'), $url);
		}

		$dupMirror = ['mirrors' => [['url' => 'https://m1.example/list'], ['url' => 'https://m1.example/list']]] + $base;
		$this->assertSame(['feeds/ipv4.feeds[0].mirrors[1].url'], array_column(pfb_shared_feed_faults($dupMirror, 'ipv4', 'feeds/ipv4.feeds[0]', $none, []), 'field'));
	}
}
