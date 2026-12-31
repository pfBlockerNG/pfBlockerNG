<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/** Issue #6168 -- No AAAA as the action of a Custom Source in a DNSBL group, in place of the list of the DNSBL page and that of a Group Policy. */
#[CoversFunction('pfb_entry_action')]
#[CoversFunction('pfb_core_shared_feeds')]
#[CoversFunction('pfb_core_shared_feeds_faults')]
#[CoversFunction('pfb_core_shared_feeds_merge')]
#[CoversFunction('pfb_core_policy_clients_settings')]
#[CoversFunction('pfb_custom_sources')]
#[CoversFunction('pfb_custom_sources_of')]
#[CoversFunction('pfb_group_row_html')]
#[CoversFunction('pfb_group_entry_search')]
#[CoversFunction('pfb_feeds_faults')]
#[CoversFunction('pfb_simulator_solution')]
final class NoAaaaActionTest extends TestCase
{
	private const NAMES = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
	private const TLDS = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
	private const REGEX = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
	private const LIST = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';

	private array $prior;

	protected function setUp(): void
	{
		$this->prior = array_intersect_key($GLOBALS, array_flip(['pfb', 'config', 'pfb_test_core_call']));
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
		foreach ($this->prior as $name => $value) {
			$GLOBALS[$name] = $value;
		}
	}

	/** One group with these entries: feed ID => action. */
	private static function store(array $actions): void
	{
		$typed = static fn(string $id, string $name, string $text, array $more = []): array => ['id' => $id, 'name' => $name, 'text' => base64_encode($text)] + $more + ['state' => 'Enabled'];
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['dnsbl'] . '/config', [$typed(self::NAMES, 'Names', "video.example\r\n"), $typed(self::TLDS, 'Tlds', 'lan', ['content' => 'tlds']),
			$typed(self::REGEX, 'Regex', '^v', ['content' => 'regex']), ['id' => self::LIST, 'name' => 'List', 'url' => 'https://list.example/l', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay']]);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config', [['aliasname' => 'G', 'action' => 'unbound', 'item' => array_map(static fn(string $id, string $action): array
			=> ['kind' => 'feed', 'state' => 'Enabled', 'feed' => $id, 'action' => $action], array_keys($actions), $actions)]]);
	}

	/** @return array<string, string> each entry that Core gets, with its action there */
	private static function native(): array
	{
		return array_column(pfb_core_shared_feeds('feeds/dnsbl', static fn(): array => [])['groups'][0]['entries'], 'action', 'ref');
	}

	public function testCoreGetsTheActionAndItComesBackAsItWasStored(): void
	{
		self::store([self::NAMES => 'NoAAAA', self::TLDS => 'NoAAAA', self::REGEX => 'Permit', self::LIST => 'Deny']);
		$this->assertSame([self::NAMES => 'noaaaa', self::TLDS => 'noaaaa', self::REGEX => 'permit', self::LIST => 'deny'], self::native());
		$none = static fn(): array => [];
		$value = pfb_core_shared_feeds('feeds/dnsbl', $none);
		$value = ['feeds' => array_values($value['feeds']), 'groups' => array_values($value['groups'])];
		$this->assertSame([], pfb_core_shared_feeds_faults($value, 'feeds/dnsbl', $none));
		$this->assertNull(pfb_core_shared_feeds_merge('feeds/dnsbl', $value, $none), 'nothing changes');
		$value['groups'][0]['entries'][2]['action'] = 'deny';
		$value['groups'][0]['entries'][3]['action'] = 'noaaaa';
		$this->assertSame(['feeds/dnsbl.groups[0].entries[3].action'], array_column(pfb_core_shared_feeds_faults($value, 'feeds/dnsbl', $none), 'field'), 'a feed that is downloaded');
		$value['groups'][0]['entries'][3]['action'] = 'permit';
		$value['groups'][0]['entries'][0]['action'] = 'permit';
		$merged = pfb_core_shared_feeds_merge('feeds/dnsbl', $value, $none)['installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config'];
		$this->assertSame(['Permit', 'NoAAAA', 'Deny', 'Permit'], array_column($merged[0]['item'], 'action'));
		$value['groups'][0]['entries'][0]['action'] = 'noaaaa';
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config', $merged);
		$this->assertSame('NoAAAA', pfb_core_shared_feeds_merge('feeds/dnsbl', $value, $none)['installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config'][0]['item'][0]['action']);
	}

	/** Core would refuse all of its settings over such an entry, which only a hand can have made. */
	#[TestWith([self::REGEX])]
	#[TestWith([self::LIST])]
	public function testAnEntryThatCannotHaveTheActionIsLeftOut(string $id): void
	{
		self::store([self::NAMES => 'Deny', $id => 'NoAAAA']);
		$this->assertSame([self::NAMES => 'deny'], self::native());
	}

	/** The Alerts page adds a domain to a source that blocks or allows: this one does neither. */
	public function testTheAlertsPageAddsNothingToSuchASource(): void
	{
		self::store([self::NAMES => 'NoAAAA']);
		foreach (['Deny', 'Permit'] as $use) {
			$this->assertSame([], pfb_custom_sources_of('dnsbl', 0, $use), $use);
			$this->assertSame(['options' => []], pfb_custom_sources('dnsbl', $use), $use);
		}
		$this->assertSame([], pfb_whitelisted());
		self::store([self::NAMES => 'NoAAAA', self::LIST => 'Deny']);
		$this->assertSame(['DNSBL_G:+'], pfb_custom_sources('dnsbl', 'Deny')['options'], 'a group that blocks');
	}

	/** @return list<string> the actions that the row of the group editor offers */
	private static function offered(array $row): array
	{
		$with = ['feeds' => array_column(pfb_shared_feeds_stored('feeds/dnsbl', 0), NULL, 'id'), 'catalog' => [], 'providers' => [], 'scripts' => ['pre' => [], 'post' => []]];
		$dom = Dom\HTMLDocument::createFromString('<!DOCTYPE html><table>' . pfb_group_row_html('dnsbl', '0', $row + PFB_ENTRY_ROW, $with) . '</table>', LIBXML_NOERROR);
		$found = [];
		foreach ($dom->querySelectorAll('[name="action-0"] option') as $option) {
			$found[] = ($option->hasAttribute('selected') ? '*' : '') . $option->getAttribute('value');
		}
		return $found;
	}

	public function testTheGroupEditorOffersTheActionForACustomSourceOfNames(): void
	{
		self::store([self::NAMES => 'NoAAAA', self::TLDS => 'Deny', self::REGEX => 'Deny', self::LIST => 'Deny']);
		$rows = pfb_group_rows_stored(pfb_shared_feeds_stored('feeds/dnsbl', 1)[0]['item']);
		$this->assertSame([['Deny', 'Permit', '*NoAAAA'], ['*Deny', 'Permit', 'NoAAAA'], ['*Deny', 'Permit'], ['*Deny', 'Permit']], array_map(self::offered(...), $rows));
		$this->assertSame(['*Deny', 'Permit', 'NoAAAA'], self::offered(['value' => '']), 'the template: the script takes the option out of a row that cannot have it');
		$this->assertSame(['Deny', 'Permit', '*NoAAAA'], self::offered(['value' => 'feed|' . self::LIST, 'action' => 'NoAAAA']), 'a refused save shows what was posted');
		$post = ['entry-0' => 'feed|' . self::NAMES, 'state-0' => 'Enabled', 'action-0' => 'NoAAAA', 'entry-1' => 'feed|' . self::TLDS, 'action-1' => 'other'];
		$this->assertSame(['NoAAAA', 'Deny'], array_column(pfb_group_rows_posted($post), 'action'));
		$this->assertSame(['Names' => TRUE, 'Tlds' => TRUE, 'Regex' => FALSE, 'List' => FALSE],
			array_column(array_filter(pfb_group_entry_search('dnsbl', ''), static fn(array $f): bool => in_array($f['name'], ['Names', 'Tlds', 'Regex', 'List'], TRUE)), 'noaaaa', 'name'));
	}

	public function testCoresRefusalsAreSaid(): void
	{
		self::store([self::NAMES => 'NoAAAA']);
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'x', 'fieldErrors' => [
			['field' => 'changes.feeds/dnsbl.groups[0].entries[0].action', 'message' => 'm', 'code' => 'no_aaaa_source'],
			['field' => 'changes.feeds/dnsbl.feeds[0].text', 'message' => 'm', 'code' => 'no_aaaa_line', 'params' => ['line' => 2, 'value' => '/x/']]]]], 'error' => NULL];
		$this->assertSame(['G: Only a Custom Source of the type Domains or TLDs can have the action No AAAA.',
			'Names: line 2: /x/ is not a single domain. A Custom Source with the action No AAAA takes one domain per line.'],
			pfb_feeds_faults('dnsbl', pfb_shared_feeds_stored('feeds/dnsbl', 0), pfb_shared_feeds_stored('feeds/dnsbl', 1)));
	}

	/** What is stored leaves such an entry out: a page that is about to store one has Core refuse it, or it would be saved and do nothing. */
	public function testCoreIsAskedAboutAnActionThatTheEntryCannotHave(): void
	{
		self::store([self::NAMES => 'NoAAAA', self::REGEX => 'NoAAAA', self::LIST => 'NoAAAA']);
		$groups = pfb_shared_feeds_stored('feeds/dnsbl', 1);
		$groups[0]['item'][] = ['kind' => 'category', 'state' => 'Disabled', 'action' => 'NoAAAA', 'provider' => 'ut1', 'category' => 'adult'];
		$asked = NULL;
		$GLOBALS['pfb_test_core_call'] = static function (string $method, ?array $params) use (&$asked): array {
			$asked = $params;
			return ['status' => 200, 'body' => [], 'error' => NULL];
		};
		pfb_feeds_faults('dnsbl', pfb_shared_feeds_stored('feeds/dnsbl', 0), $groups);
		$this->assertSame([self::NAMES => 'noaaaa', self::REGEX => 'noaaaa', self::LIST => 'noaaaa', 'ut1/adult' => 'noaaaa'],
			array_column($asked['changes']['feeds/dnsbl']['groups'][0]['entries'], 'action', 'ref'));
	}

	/** A policy of a development build: its own list is gone, and what it said of No AAAA besides that stays. */
	#[TestWith(['on', 'fallthrough'])]
	#[TestWith(['off', 'off'])]
	#[TestWith(['fallthrough', 'fallthrough'])]
	public function testAPolicyThatHadAListIsRead(string $stored, string $read): void
	{
		$fields = pfb_core_policy_content_fields();
		$this->assertSame(['fallthrough', 'off'], array_keys($fields['noAaaa'][2]));
		$this->assertArrayNotHasKey('noAaaaList', $fields);
		$policy = ['id' => 'p.1', 'name' => 'Kids', 'description' => '', 'enabled' => TRUE, 'bypassAll' => FALSE, 'userGroups' => [], 'schedule' => '', 'scheduleLabel' => '', 'dnsblGroups' => [], 'tldExclusions' => [],
			'tldAllowList' => [], 'top1mCount' => 1000, 'top1mInclusions' => [], 'idnBlockMalicious' => TRUE, 'idnEscalateSuspicious' => FALSE, 'safeSearchDohList' => [], 'blockResponse' => 'null', 'logBlocks' => TRUE, 'ztaExempt' => ''];
		$policy += array_fill_keys(['tldWildcard', 'tldAllow', 'top1m', 'idnMode', 'cnameValidation', 'safeSearch', 'safeSearchYoutube', 'safeSearchDoh', 'ztaMode'], 'fallthrough');
		$policy += ['noAaaa' => $stored, 'noAaaaList' => [['domain' => '.example.com']]];
		$clients = ['users' => [], 'userGroups' => [], 'policies' => [$policy]];
		$empty = pfb_core_policy_clients_settings('');
		$settings = pfb_core_policy_clients_settings(base64_encode(json_encode($clients + $empty)));
		$this->assertSame(['Kids'], array_column($settings['policies'], 'name'));
		$this->assertSame([$read, FALSE], [$settings['policies'][0]['noAaaa'], isset($settings['policies'][0]['noAaaaList'])]);
	}

	public function testTheSimulatorSaysWhereTheEntryIs(): void
	{
		$solution = pfb_simulator_solution(['layer' => 'dns', 'code' => 'remove_no_aaaa_entry', 'params' => ['policy' => 'group-policy.dnsbl.baseline', 'entry' => '.example.com'], 'guardrails' => []]);
		$this->assertSame(['Remove .example.com from the Custom Source that has the action No AAAA in a DNSBL group. Applies on the next Update.', '/pfblockerng/pfblockerng_category.php?type=dnsbl', 'DNSBL Groups'],
			[$solution['text'], $solution['url'], $solution['page']]);
	}
}
