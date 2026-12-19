<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4983 -- the credential sets of feeds in the pages: Feeds > Credentials stores and deletes a set, and the Groups editor
 * stores how a feed uses one. A stored value is never shown: a blank one is kept, and only Clear removes it.
 */
#[CoversFunction('pfb_credential_set_save')]
#[CoversFunction('pfb_credential_set_delete')]
#[CoversFunction('pfb_credential_set_uses')]
#[CoversFunction('pfb_feed_credential_errors')]
#[CoversFunction('pfb_feed_credential_cells')]
#[CoversFunction('pfb_feed_credentials_over_http')]
#[CoversFunction('pfb_feed_headers_parse')]
#[CoversFunction('pfb_feed_headers_text')]
#[CoversFunction('pfb_feed_posted_row')]
#[CoversFunction('pfb_feed_authentication')]
final class FeedCredentialSetsTest extends TestCase
{
	private const SETS = 'installedpackages/pfblockerngcredentials/config';

	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_credential_sets_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb'] = ['log' => "{$this->dir}/p.log", 'errlog' => "{$this->dir}/e.log", 'runlog' => '',
			'pending_marker' => "{$this->dir}/pending", 'core_settings_failed' => "{$this->dir}/failed"] + $this->priorPfb;
		$GLOBALS['pfb_test_write_config_calls'] = [];
		config_set_path(self::SETS, [
			['id' => 'qfeeds', 'item' => [['name' => 'token', 'value' => 's3cret'], ['name' => 'user', 'value' => 'me']]],
			['id' => 'other', 'item' => [['name' => 'key', 'value' => '']]],
		]);
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_write_config_result']);
		rmdir_recursive($this->dir);
	}

	/** @return array<string, array<string, string>> each stored set's values */
	private static function stored(): array
	{
		return array_map(static fn(array $set): array => array_column($set['item'] ?? [], 'value', 'name'),
			array_column(config_get_path(self::SETS, []), NULL, 'id'));
	}

	/** @return array<string, array{0: array<string, string>, 1: array<string, string>}> a posted edit of qfeeds, the values then stored */
	public static function edits(): array
	{
		return [
			'blank keeps'              => [['name-0' => 'token', 'value-0' => '', 'name-1' => 'user', 'value-1' => ''], ['token' => 's3cret', 'user' => 'me']],
			'a new value replaces'     => [['name-0' => 'token', 'value-0' => 'n3w', 'name-1' => 'user', 'value-1' => ''], ['token' => 'n3w', 'user' => 'me']],
			'clear removes'            => [['name-0' => 'token', 'value-0' => '', 'clear-0' => 'on', 'name-1' => 'user', 'value-1' => ''], ['token' => '', 'user' => 'me']],
			'a deleted row goes'       => [['name-0' => 'user', 'value-0' => ''], ['user' => 'me']],
			'a new field'              => [['name-0' => 'token', 'value-0' => '', 'name-4' => 'key', 'value-4' => 'k'], ['token' => 's3cret', 'key' => 'k']],
			'a value is kept verbatim' => [['name-0' => 'token', 'value-0' => ' a&b<"> '], ['token' => ' a&b<"> ']],
			'a row left empty'         => [['name-0' => 'token', 'value-0' => '', 'name-1' => '', 'value-1' => ''], ['token' => 's3cret']],
		];
	}

	#[DataProvider('edits')]
	public function testAnEditKeepsReplacesOrClearsEachValue(array $rows, array $want): void
	{
		$this->assertSame([], pfb_credential_set_save(['loaded' => 'qfeeds', 'id' => 'qfeeds'] + $rows));
		$this->assertSame(['qfeeds' => $want, 'other' => ['key' => '']], self::stored());
		$this->assertFileExists("{$this->dir}/pending", 'the next apply runs the feeds that waited');
	}

	public function testANewSetIsAdded(): void
	{
		$this->assertSame([], pfb_credential_set_save(['loaded' => '', 'id' => 'mine', 'name-0' => 'key', 'value-0' => 'v']));
		$this->assertSame(['key' => 'v'], self::stored()['mine']);
		$this->assertCount(3, self::stored());
	}

	/** @return array<string, array{0: array<string, mixed>, 1: string}> a posted save that is refused, the words of its reason */
	public static function refusals(): array
	{
		$row = ['name-0' => 'key', 'value-0' => 'v4lue'];
		return [
			'no name'                  => [['loaded' => '', 'id' => ''] + $row, 'Name'],
			'a name with a space'      => [['loaded' => '', 'id' => 'a b'] + $row, 'Name'],
			'a name over 64 characters' => [['loaded' => '', 'id' => str_repeat('a', 65)] + $row, 'Name'],
			'a name already used'      => [['loaded' => '', 'id' => 'other'] + $row, 'already'],
			'a set gone since'         => [['loaded' => 'gone', 'id' => 'gone'] + $row, 'another save'],
			'a rename'                 => [['loaded' => 'qfeeds', 'id' => 'renamed'] + $row, 'renamed'],
			'no field'                 => [['loaded' => '', 'id' => 'mine'], 'field'],
			'a field name with a dash' => [['loaded' => '', 'id' => 'mine', 'name-0' => 'a-b', 'value-0' => 'v4lue'], 'Field'],
			'a value without a field'  => [['loaded' => '', 'id' => 'mine', 'name-0' => '', 'value-0' => 'v4lue'], 'Field'],
			'a field twice'            => [['loaded' => '', 'id' => 'mine', 'name-1' => 'key', 'value-1' => 'x'] + $row, 'twice'],
			'a control character'      => [['loaded' => '', 'id' => 'mine', 'name-0' => 'key', 'value-0' => "v4lue\nx"], 'ASCII'],
			'a character XML cannot hold' => [['loaded' => '', 'id' => 'mine', 'name-0' => 'key', 'value-0' => "v4lue\u{FFFF}"], 'ASCII'],
			'an accent, which pfSense 2.8 writes as invalid XML' => [['loaded' => '', 'id' => 'mine', 'name-0' => 'key', 'value-0' => 'v4lueé'], 'ASCII'],
			'a value that is no text'  => [['loaded' => '', 'id' => 'mine', 'name-0' => 'key', 'value-0' => ['v4lue']], 'Invalid'],
		];
	}

	#[DataProvider('refusals')]
	public function testARefusedSaveWritesNothingAndShowsNoValue(array $post, string $reason): void
	{
		$before = config_get_path(self::SETS);
		$errors = implode("\n", pfb_credential_set_save($post));
		$this->assertStringContainsString($reason, $errors);
		$this->assertStringNotContainsString('v4lue', $errors);
		$this->assertSame($before, config_get_path(self::SETS));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	/** @return array<string, array{0: string, 1: string}> a failure under the save, the words of its reason */
	public static function failures(): array
	{
		return ['the lock is held' => ['pfb_test_try_lock_fail', 'another save'], 'the write fails' => ['pfb_test_write_config_result', 'could not be written']];
	}

	/** A save that did not reach config.xml says so: it is not reported as saved, and marks nothing for an Update. */
	#[DataProvider('failures')]
	public function testASaveThatCouldNotBeWrittenSaysSo(string $fault, string $reason): void
	{
		$GLOBALS[$fault] = $fault === 'pfb_test_write_config_result' ? FALSE : TRUE;
		try {
			$errors = pfb_credential_set_save(['loaded' => '', 'id' => 'mine', 'name-0' => 'key', 'value-0' => 'v']);
			$refused = pfb_credential_set_delete('other');
		} finally {
			unset($GLOBALS[$fault]);
		}
		$this->assertStringContainsString($reason, implode("\n", $errors));
		$this->assertStringContainsString($reason, (string) $refused);
		$this->assertFileDoesNotExist("{$this->dir}/pending");
	}

	/** Core is told of a stored set: with no Core listening, the failed notice is on record. */
	public function testAStoredSetIsToldToCore(): void
	{
		$GLOBALS['pfb']['core_socket'] = "{$this->dir}/none.sock";
		$this->assertSame([], pfb_credential_set_save(['loaded' => '', 'id' => 'mine', 'name-0' => 'key', 'value-0' => 'v']));
		$this->assertFileExists("{$this->dir}/failed");
	}

	/** Of two stored sets with one id, a save keeps the one Core reads: the first. */
	public function testASaveKeepsTheSetCoreReadsOfTwoWithOneId(): void
	{
		config_set_path(self::SETS . '/2', ['id' => 'qfeeds', 'item' => [['name' => 'token', 'value' => 'second']]]);
		$this->assertSame([], pfb_credential_set_save(['loaded' => 'other', 'id' => 'other', 'name-0' => 'key', 'value-0' => 'v']));
		$this->assertSame(['token' => 's3cret', 'user' => 'me'], self::stored()['qfeeds']);
	}

	/** A set that any feed names, a disabled one too, cannot be deleted; the refusal says where it is used. */
	public function testASetInUseIsNotDeleted(): void
	{
		config_set_path('installedpackages/pfblockerngdnsbl/config', [['aliasname' => 'Ads', 'row' => [['header' => 'Paid', 'state' => 'Disabled', 'credential' => 'qfeeds']]]]);
		config_set_path('installedpackages/pfblockernglistsv6/config', ['', ['aliasname' => 'Bad', 'row' => [['header' => 'Six', 'credential' => 'qfeeds'], ['header' => 'Free']]]]);

		$this->assertSame(['qfeeds' => ['IPv6: Bad / Six', 'DNSBL: Ads / Paid']], pfb_credential_set_uses());
		$this->assertStringContainsString('IPv6: Bad / Six, DNSBL: Ads / Paid', (string) pfb_credential_set_delete('qfeeds'));
		$this->assertArrayHasKey('qfeeds', self::stored());

		$this->assertNull(pfb_credential_set_delete('other'));
		$this->assertSame(['qfeeds'], array_keys(self::stored()));
		$this->assertNotNull(pfb_credential_set_delete('other'), 'a set that is gone says so');
	}

	/** @return array<string, array{0: string, 1: ?list<array{name: string, value: string}>}> */
	public static function headers(): array
	{
		return [
			'none'                        => ['', []],
			'one'                         => ['Key: {token}', [['name' => 'Key', 'value' => '{token}']]],
			'two'                         => ['Key: {token} | X-List: full', [['name' => 'Key', 'value' => '{token}'], ['name' => 'X-List', 'value' => 'full']]],
			'a browser as the agent'      => ['User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 | Key: {token}',
				[['name' => 'User-Agent', 'value' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101'], ['name' => 'Key', 'value' => '{token}']]],
			'a value with a bar'          => ['X-Any: a|b | c', [['name' => 'X-Any', 'value' => 'a|b | c']]],
			'a value with a colon'        => ['Referer: https://a.example/x', [['name' => 'Referer', 'value' => 'https://a.example/x']]],
			'an empty value'              => ['X-Empty:', [['name' => 'X-Empty', 'value' => '']]],
			'no colon'                    => ['{token}', NULL],
			'no name'                     => [': x', NULL],
		];
	}

	#[DataProvider('headers')]
	public function testHeadersAreReadFromOneLineAndWrittenBack(string $text, ?array $want): void
	{
		$this->assertSame($want, pfb_feed_headers_parse($text));
		if ($want !== NULL) {
			$this->assertSame($want, pfb_feed_headers_parse(pfb_feed_headers_text(['item' => $want])));
		}
	}

	/** @return array<string, array{0: array<string, string>, 1: ?string}> a posted row's fields over a valid row, the words of its error */
	public static function rows(): array
	{
		return [
			'no set'                          => [['credential' => '', 'url' => 'https://f.example/{token}'], NULL],
			'a field in the query'            => [['url' => 'https://f.example/?k={token}'], NULL],
			'a field in a header'             => [['headers' => 'Key: {token}'], NULL],
			'Basic credentials'               => [['basic_user' => 'user', 'basic_password' => 'token'], NULL],
			'a disabled feed without a value' => [['credential' => 'other', 'url' => 'https://f.example/{key}', 'state' => 'Disabled'], NULL],
			'a disabled feed whose set is not here' => [['credential' => 'gone', 'state' => 'Disabled'], NULL],
			'an enabled feed without a value' => [['credential' => 'other', 'url' => 'https://f.example/{key}'], 'has no value for key'],
			'an enabled feed whose set is not here' => [['credential' => 'gone'], 'does not exist'],
			'a field the set does not have'   => [['url' => 'https://f.example/{nokey}'], 'has no field nokey'],
			'a header field the set does not have' => [['headers' => 'Key: {nokey}'], 'has no field nokey'],
			'a header field without a value'  => [['credential' => 'other', 'headers' => 'Key: {key}'], 'has no value for key'],
			'a Basic field without a value'   => [['credential' => 'other', 'basic_password' => 'key'], 'has no value for key'],
			'a disabled feed whose field was removed' => [['url' => 'https://f.example/{nokey}', 'state' => 'Disabled'], NULL],
			'a field in the host'             => [['url' => 'https://{token}.example/'], 'after the URL'],
			'a user with a colon'             => [['credential' => 'colon', 'basic_user' => 'user'], 'colon'],
			'a login in the source too'       => [['url' => 'https://u:p@f.example/'], 'not both'],
			'a format that takes no set'      => [['format' => 'rsync'], 'takes no credential set'],
			'a reserved header'               => [['headers' => 'Host: x'], 'set by the download'],
			'headers that are none'           => [['headers' => 'nonsense'], 'Name: value'],
			'a header with an accent'         => [['headers' => 'Key: é', 'state' => 'Disabled'], 'ASCII'],
			'headers without a set'           => [['credential' => '', 'headers' => 'Key: x'], 'need a credential set'],
			'a set name that is none'         => [['credential' => 'a b', 'state' => 'Disabled'], 'credential set'],
		];
	}

	#[DataProvider('rows')]
	public function testAPostedFeedUsesItsSetAsCoreCanRunIt(array $fields, ?string $want): void
	{
		config_set_path(self::SETS . '/2', ['id' => 'colon', 'item' => [['name' => 'user', 'value' => 'a:b']]]);
		$row = $fields + ['state' => 'Enabled', 'format' => 'auto', 'url' => 'https://f.example/list', 'header' => 'F', 'credential' => 'qfeeds',
			'basic_user' => '', 'basic_password' => '', 'headers' => ''];

		$errors = pfb_feed_credential_errors($row);

		if ($want === NULL) {
			$this->assertSame([], $errors);
		} else {
			$this->assertCount(1, $errors);
			$this->assertStringContainsString($want, $errors[0]);
		}
		$this->assertStringNotContainsString('s3cret', implode('', $errors));
	}

	/** @return array<string, array{0: array<string, string>, 1: array<string, mixed>}> the posted authentication cells, what the row then stores */
	public static function authentications(): array
	{
		$typed = ['basic_user' => 'user', 'basic_password' => 'token', 'bearer' => 'token', 'headers' => 'X-A: b'];
		$header = static fn(string $name, string $value): array => ['name' => $name, 'value' => $value];
		return [
			'none drops both'       => [['auth' => 'none'] + $typed, ['headers' => ['item' => [$header('X-A', 'b')]]]],
			'Basic drops the token' => [['auth' => 'basic'] + $typed, ['basic_user' => 'user', 'basic_password' => 'token', 'headers' => ['item' => [$header('X-A', 'b')]]]],
			'Bearer is a header'    => [['auth' => 'bearer'] + $typed, ['headers' => ['item' => [$header('Authorization', 'Bearer {token}'), $header('X-A', 'b')]]]],
			'Bearer alone'          => [['auth' => 'bearer', 'bearer' => 'token'], ['headers' => ['item' => [$header('Authorization', 'Bearer {token}')]]]],
		];
	}

	/** The selector decides what is stored, whatever the hidden fields still hold, and the stored row opens on the same choice. */
	#[DataProvider('authentications')]
	public function testTheSelectedAuthenticationIsStoredAndShownAgain(array $cells, array $want): void
	{
		$post = ['credential-3' => 'qfeeds', 'format-3' => 'auto', 'state-3' => 'Enabled', 'url-3' => 'https://f.example/l'];
		foreach ($cells as $name => $value) {
			$post["{$name}-3"] = $value;
		}
		$row = pfb_feed_posted_row($post, '3');
		$this->assertSame([], pfb_feed_credential_errors($row));
		$stored = pfb_feed_credential_cells($row);
		$this->assertSame(['credential' => 'qfeeds'] + $want, $stored);
		$this->assertSame([$cells['auth'], $cells['auth'] === 'bearer' ? 'token' : '', $cells['headers'] ?? ''], pfb_feed_authentication($stored));
	}

	/** @return array<string, array{0: array<string, string>, 1: string}> posted authentication cells that are refused, the words of the reason */
	public static function refusedAuthentications(): array
	{
		return [
			'Basic without a field'     => [['auth' => 'basic'], 'Basic auth needs'],
			'Bearer without a field'    => [['auth' => 'bearer'], 'Bearer token needs'],
			'a token typed as a field'  => [['auth' => 'bearer', 'bearer' => 'ey.J0-x'], 'Bearer token needs'],
			'Bearer and an Authorization header' => [['auth' => 'bearer', 'bearer' => 'token', 'headers' => 'Authorization: x'], 'twice'],
			'Bearer and a header without its colon' => [['auth' => 'bearer', 'bearer' => 'token', 'headers' => 'X-A b'], 'Headers must be written'],
			'an unknown choice'         => [['auth' => 'digest'], 'not valid'],
		];
	}

	#[DataProvider('refusedAuthentications')]
	public function testAnIncompleteAuthenticationIsRefused(array $cells, string $reason): void
	{
		$post = ['credential-0' => 'qfeeds', 'format-0' => 'auto', 'state-0' => 'Disabled', 'url-0' => 'https://f.example/l'];
		foreach ($cells as $name => $value) {
			$post["{$name}-0"] = $value;
		}
		$errors = implode("\n", pfb_feed_credential_errors(pfb_feed_posted_row($post, '0')));
		$this->assertStringContainsString($reason, $errors);
		$this->assertStringNotContainsString('ey.J0-x', $errors);
	}

	/** @return array<string, array{0: array<string, mixed>, 1: array{string, string, string}}> a row, the choice, token field and headers it shows */
	public static function shown(): array
	{
		$headers = static fn(string ...$values): array => ['headers' => ['item' => array_map(static fn(string $v): array => ['name' => 'Authorization', 'value' => $v], $values)]];
		return [
			'a feed without a set'      => [[], ['none', '', '']],
			'another scheme is a header' => [$headers('Token {token}'), ['none', '', 'Authorization: Token {token}']],
			'a typed-in token is a header' => [$headers('Bearer abc'), ['none', '', 'Authorization: Bearer abc']],
			'a Bearer header in lower case' => [['headers' => ['item' => [['name' => 'authorization', 'value' => 'bearer {token}']]]], ['bearer', 'token', '']],
			'one Basic field'           => [['basic_password' => 'token'], ['basic', '', '']],
			'a post after an error'     => [['auth' => 'bearer', 'bearer' => '', 'headers' => 'X-A: b'], ['bearer', '', 'X-A: b']],
		];
	}

	#[DataProvider('shown')]
	public function testARowShowsItsAuthentication(array $row, array $want): void
	{
		$this->assertSame($want, pfb_feed_authentication($row));
	}

	/** Only the cells a feed fills in are stored, its headers as a list: a row that uses no set holds none of them. */
	public function testARowStoresOnlyTheCredentialCellsItFillsIn(): void
	{
		$this->assertSame([], pfb_feed_credential_cells(['credential' => '', 'basic_user' => '', 'basic_password' => '', 'headers' => '']));
		$this->assertSame(['credential' => 'q', 'basic_user' => 'user', 'headers' => ['item' => [['name' => 'Key', 'value' => '{token}&"x"']]]],
			pfb_feed_credential_cells(['credential' => 'q', 'basic_user' => 'user', 'basic_password' => '', 'headers' => 'Key: {token}&"x"']));
	}

	/** A custom feed may send its credentials without encryption, and the save says so; a disabled one sends nothing. */
	public function testFeedsThatSendCredentialsOverHttpAreNamed(): void
	{
		$row = static fn(string $header, string $url, string $set, string $state = 'Enabled'): array => ['header' => $header, 'url' => $url, 'credential' => $set, 'state' => $state];
		$this->assertSame(['A', 'E', 'F'], pfb_feed_credentials_over_http([
			$row('A', 'http://a.example/', 's'), $row('B', 'https://b.example/', 's'), $row('C', 'http://c.example/', ''),
			$row('D', 'http://d.example/', 's', 'Disabled'), $row('E', 'HTTP://e.example/', 's', 'Flex'),
			$row('F', 'http://me:pw@f.example/', ''), $row('G', 'http://g.example/me@home', ''),	// a login in the source itself
		]));
	}
}
