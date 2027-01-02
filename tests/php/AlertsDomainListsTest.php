<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issue #6162: "+" and the trash of the Alerts page for domains use the Custom Sources: User_DNSBL_Whitelist for what the user allows,
 * User_DNSBL_Blacklist for what the user blocks from a DNS Reply row.
 */
#[CoversFunction('pfb_own_lists')]
#[CoversFunction('pfb_own_list_add')]
#[CoversFunction('pfb_whitelisted')]
#[CoversFunction('pfb_whitelist_entry')]
#[CoversFunction('pfb_whitelist_remove')]
#[CoversFunction('dnsbl_whitelist_type')]
#[CoversFunction('dnsbl_log_details')]
#[CoversFunction('pfb_alerts_unlocked_entry_actions')]
final class AlertsDomainListsTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_alerts.php';

	/** @var array<string, mixed> */
	private array $saved = [];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	protected function setUp(): void
	{
		foreach (['pfb', 'config', '_POST', 'clists', 'pfb_test_write_config_calls'] as $name) {
			$this->saved[$name] = $GLOBALS[$name] ?? NULL;
		}
		$GLOBALS['pfb'] = ['dnsbl_psl' => __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl', 'log' => '/dev/null', 'errlog' => '/dev/null', 'extdns' => '', 'core_settings_failed' => '/nonexistent/pfb',
			'pending_marker' => (string) tempnam(sys_get_temp_dir(), 'pfb_pending')];
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
	}

	protected function tearDown(): void
	{
		array_map(unlink(...), glob($GLOBALS['pfb']['pending_marker'] . '*'));	// and its .pages
		foreach ($this->saved as $name => $value) {
			$GLOBALS[$name] = $value;
		}
	}

	/** DNSBL groups: `[<group> => [<source> => [<use>, <text>, <content>]]]`; a text of NULL is a downloaded feed. */
	private static function store(array $groups): void
	{
		$feeds = $stored = [];
		foreach ($groups as $name => $sources) {
			$items = [];
			foreach ($sources as $source => [$use, $text, $content]) {
				$id = sprintf('cccccccc-cccc-4ccc-8ccc-%012d', count($feeds));
				$feeds[] = ['id' => $id, 'name' => $source] + ($text === NULL ? ['url' => 'https://lists.example/x'] : ['text' => base64_encode($text)])
					+ ($content === '' ? [] : ['content' => $content]) + ['state' => 'Enabled', 'cron' => 'Weekly'];
				$items[] = ['kind' => 'feed', 'state' => 'Enabled', 'feed' => $id, 'action' => $use];
			}
			$stored[] = ['aliasname' => $name, 'action' => 'unbound', 'item' => $items];
		}
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['dnsbl'] . '/config', $feeds);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config', $stored);
	}

	/** @return array<string, list<string>> the lines of each Custom Source */
	private static function texts(): array
	{
		$typed = array_filter(pfb_shared_feeds_stored('feeds/dnsbl', 0), static fn(array $f): bool => isset($f['text']));
		return array_map(static fn(string $t): array => array_values(array_filter(preg_split('/\r\n|\r|\n/', (string) base64_decode($t)))), array_column($typed, 'text', 'name'));
	}

	/** The view that the last post() came back to. */
	private string $view = '';

	/** What the page answers to $post: it runs the block that starts with the line $start. */
	private function post(string $start, array $post): string
	{
		$_POST = $post + ['alert_view' => '', 'dnsbl_wildcard' => 'false', 'dnsbl_exclude' => 'false', 'descr' => '', 'table' => 'FeedA'];
		$clists = ['dnsbl' => pfb_own_lists('dnsbl', 'Deny'), 'dnsblwhitelist' => ['data' => pfb_whitelisted()], 'tld_wildcard_exclusion' => ['data' => []]];
		$source = str_replace(['header(', 'exit;', "'pfb_core_call'"], ['$redirect = (', 'return $redirect;', "static fn (): array => ['status' => 200, 'body' => [], 'error' => NULL]"], pfb_test_page_block_from(self::PAGE, $start));
		$redirect = eval('return (static function (array $clists): string { global $pfb, $g; $alert_view = "unified"; $redirect = ""; if (FALSE) {} ' . $source . ' return $redirect; })($clists);');
		parse_str((string) parse_url(substr($redirect, 10), PHP_URL_QUERY), $query);
		$this->view = $query['view'] ?? '';
		return $query['savemsg'];
	}

	private function allow(string $domain, array $post = []): string
	{
		return $this->post("elseif (isset(\$_POST['addwhitelistdom'])", ['addwhitelistdom' => 'true', 'domain' => $domain] + $post);
	}

	private function block(string $domain, array $post = []): string
	{
		return $this->post("elseif (isset(\$_POST['dnsbl_add'])", $post + ['dnsbl_add' => 'true', 'domain' => $domain, 'dnsbl_customlist' => '']);
	}

	private function trash(string $domain, string $action, array $post = []): string
	{
		return $this->post("elseif (isset(\$_POST['entry_delete'])", ['entry_delete' => $action, 'domain' => $domain] + $post);
	}

	/** The user's list for each is made when it is missing, whatever feeds there are, and gets the next entry too. */
	public function testThePlusMakesTheUsersList(): void
	{
		self::store(['Ads' => ['EasyList' => ['Deny', NULL, '']]]);

		$this->assertStringContainsString('User_DNSBL_Whitelist', $this->allow('Shop.Example.com', ['descr' => 'Bob']));
		$this->allow('cdn.example.net', ['dnsbl_wildcard' => 'true']);
		$this->assertStringContainsString('User_DNSBL_Blacklist', $this->block('ads.example.org'));
		$this->block('track.example.org', ['dnsbl_wildcard' => 'true', 'descr' => 'Eve']);

		$this->assertSame(['User_DNSBL_Whitelist' => ['shop.example.com # Bob', 'www.shop.example.com # Bob', '.cdn.example.net'],
			'User_DNSBL_Blacklist' => ['ads.example.org', '.track.example.org # Eve']], self::texts());
		$groups = array_column(pfb_shared_feeds_stored('feeds/dnsbl', 1), NULL, 'aliasname');
		$this->assertSame(['Permit', 'Deny'], [$groups['User_DNSBL_Whitelist']['item'][0]['action'], $groups['User_DNSBL_Blacklist']['item'][0]['action']]);
		$this->assertSame(['default', 'default'], [$groups['User_DNSBL_Blacklist']['block_response'], $groups['User_DNSBL_Blacklist']['block_log']]);
		$this->assertCount(4, $GLOBALS['pfb_test_write_config_calls']);
	}

	/** A name that is taken by something else stays with its owner. */
	public function testATakenNameStaysWithItsOwner(): void
	{
		self::store(['User_DNSBL_Whitelist' => ['EasyList' => ['Deny', NULL, '']], 'Mine' => ['User_DNSBL_Blacklist' => ['Deny', NULL, '']]]);

		$this->allow('shop.example.com', ['dnsbl_wildcard' => 'true']);
		$this->allow('two.example.com', ['dnsbl_wildcard' => 'true']);
		$this->block('ads.example.org');

		$this->assertSame(['User_DNSBL_Whitelist_2' => ['.shop.example.com', '.two.example.com'], 'User_DNSBL_Blacklist_2' => ['ads.example.org']], self::texts());
	}

	/** @return array<string, array{0: string, 1: bool}> the user's own list that "+" adds to, and whether its group is for policies only; else it is off */
	public static function listsNotInForce(): array
	{
		return ['Permit, off' => ['User_DNSBL_Whitelist', FALSE], 'Permit, for policies only' => ['User_DNSBL_Whitelist', TRUE],
			'Deny, off' => ['User_DNSBL_Blacklist', FALSE], 'Deny, for policies only' => ['User_DNSBL_Blacklist', TRUE]];
	}

	/** The entry is to work at the next Update: a list that Baseline does not use keeps its text and its name, and the next free one gets the entry. */
	#[DataProvider('listsNotInForce')]
	public function testAListThatIsNotInForceKeepsItsText(string $name, bool $policyOnly): void
	{
		$use = $name === 'User_DNSBL_Whitelist' ? 'Permit' : 'Deny';
		self::store([$name => [$name => [$use, "# notes\r\nold.example", '']]]);
		if ($policyOnly) {
			$clients = pfb_core_policy_clients_settings();
			pfb_policy_clients_put($clients, ['policyOnlyGroups' => [['group' => $name]]] + $clients);
		} else {
			config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config/0/action', 'Disabled');
		}
		$add = fn(string $domain): string => $use === 'Permit' ? $this->allow($domain, ['dnsbl_wildcard' => 'true']) : $this->block($domain, ['dnsbl_wildcard' => 'true']);

		$this->assertSame([], pfb_own_lists('dnsbl', $use)['options'], 'nothing to ask: the one that is there is not offered');
		$this->assertStringContainsString("{$name}_2", $add('one.example.com'));
		$add('two.example.com');

		$this->assertSame([$name => ['# notes', 'old.example'], "{$name}_2" => ['.one.example.com', '.two.example.com']], self::texts());
		$this->assertSame(1, array_search("{$name}_2", pfb_whitelist_groups(), TRUE), 'Baseline uses the new group');
	}

	/** The page asks only when several Custom Sources fit, the one that is missing included; a source for another use or kind is none. */
	public function testThePageAsksWhichSourceWhenSeveralFit(): void
	{
		$asks = static fn(string $use): array => pfb_own_lists('dnsbl', $use)['options'];
		$this->assertSame([[], []], [$asks('Permit'), $asks('Deny')], 'none yet');

		self::store(['User_DNSBL_Whitelist' => ['User_DNSBL_Whitelist' => ['Permit', 'a.example', '']], 'User_TLD_Blacklist' => ['User_TLD_Blacklist' => ['Deny', 'xyz', 'tlds']],
			'Ads' => ['EasyList' => ['Deny', NULL, '']]]);
		$this->assertSame([[], []], [$asks('Permit'), $asks('Deny')], 'the list of the user');

		self::store(['User_DNSBL_Whitelist' => ['User_DNSBL_Whitelist' => ['Permit', 'a.example', '']], 'Office' => ['Allow' => ['Permit', 'b.example', ''], 'Stop' => ['Deny', 'c.example', '']]]);
		$this->assertSame(['DNSBL_User_DNSBL_Whitelist:User_DNSBL_Whitelist', 'DNSBL_User_DNSBL_Whitelist:+', 'DNSBL_Office:Allow', 'DNSBL_Office:+'], $asks('Permit'));
		$this->assertSame(['DNSBL_User_DNSBL_Blacklist:+', 'DNSBL_Office:Stop', 'DNSBL_Office:+'], $asks('Deny'), 'a group that only allows is no place for a block');
	}

	/** The entry goes to the source that was selected, a new one to its group, with what the group is to do with it. */
	public function testThePlusAddsToTheSelectedSource(): void
	{
		$office = ['Office' => ['Allow' => ['Permit', 'b.example', ''], 'Stop' => ['Deny', 'c.example', '']]];
		self::store($office);
		$this->allow('one.example.com', ['dnsbl_wildcard' => 'true', 'dnsbl_permitlist' => 'DNSBL_Office:Allow']);
		$this->allow('two.example.com', ['dnsbl_wildcard' => 'true', 'dnsbl_permitlist' => 'DNSBL_Office:+']);
		$this->block('one.example.org', ['dnsbl_customlist' => 'DNSBL_Office:Stop']);
		$this->assertSame(['Allow' => ['b.example', '.one.example.com'], 'Stop' => ['c.example', 'one.example.org'], 'Office_custom' => ['.two.example.com']], self::texts());
		$this->assertSame(['Permit', 'Deny', 'Permit'], array_column(pfb_shared_feeds_stored('feeds/dnsbl', 1)[0]['item'], 'action'));

		self::store($office);
		$this->allow('two.example.com', ['dnsbl_wildcard' => 'true', 'dnsbl_permitlist' => 'DNSBL_User_DNSBL_Whitelist:+']);
		$this->assertSame(['.two.example.com'], self::texts()['User_DNSBL_Whitelist']);
	}

	/** A selection that is not there, as from an old page, changes nothing: no list is replaced, and the domain leaves none. */
	public function testASelectionThatIsNotThereSavesNothing(): void
	{
		self::store(['User_DNSBL_Whitelist' => ['One' => ['Permit', 'a.example.com', ''], 'Two' => ['Permit', 'b.example.com', '']], 'Office' => ['Stop' => ['Deny', 'x.example.com', '']]]);
		$before = self::texts();
		foreach (['', 'DNSBL_Gone:One', 'DNSBL_User_DNSBL_Whitelist:Gone', '../etc'] as $option) {
			$this->assertStringContainsString('not added', $this->allow('x.example.com', ['dnsbl_permitlist' => $option]), $option);
			$this->assertSame($before, self::texts(), $option);
		}
		$this->assertStringContainsString('not added', $this->block('a.example.com', ['dnsbl_customlist' => 'DNSBL_Office:Gone']));
		$this->assertSame($before, self::texts());
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	/** The page was open while the list was made and filled: the entry joins it. */
	public function testAPageThatWasOpenBeforeKeepsTheListThatIsThere(): void
	{
		$clists = ['dnsbl' => pfb_own_lists('dnsbl', 'Deny'), 'dnsblwhitelist' => ['data' => []]];
		self::store(['User_DNSBL_Whitelist' => ['User_DNSBL_Whitelist' => ['Permit', "# notes\r\na.example.com # A", '']]]);
		$this->assertSame([], $clists['dnsbl']['options']);

		$this->assertSame('User_DNSBL_Whitelist', pfb_own_list_add('dnsbl', 'Permit', '', '.b.example.com'));
		$this->assertSame(['User_DNSBL_Whitelist' => ['# notes', 'a.example.com # A', '.b.example.com']], self::texts());
	}

	/** The newest choice wins: a domain that is allowed leaves the blocks, and one that is blocked leaves the allows, with the CNAME targets that came with it. */
	public function testAnEntryLeavesTheOtherSide(): void
	{
		self::store(['User_DNSBL_Whitelist' => ['User_DNSBL_Whitelist' => ['Permit', "shop.example.com\r\nwww.shop.example.com\r\ncdn.example.net # CNAME for (shop.example.com)\r\nkeep.example", '']],
			'Office' => ['Allow' => ['Permit', 'Shop.example.com', ''], 'Stop' => ['Deny', "ads.example.org\r\nkeep.example", '']]]);

		$this->block('shop.example.com', ['dnsbl_customlist' => 'DNSBL_Office:Stop']);
		$this->allow('ads.example.org', ['dnsbl_permitlist' => 'DNSBL_Office:Allow']);

		$this->assertSame(['User_DNSBL_Whitelist' => ['keep.example'], 'Allow' => ['ads.example.org', 'www.ads.example.org'], 'Stop' => ['keep.example', 'shop.example.com']], self::texts());
	}

	/** Issue #5930: a Block comes back to the view it was made in, whether it was stored or refused. */
	#[TestWith(['ads.example.org', 'Added'])]
	#[TestWith(['not a name', 'Cannot add'])]
	public function testABlockComesBackToItsView(string $domain, string $says): void
	{
		$this->assertStringContainsString($says, $this->block($domain));
		$this->assertSame('unified', $this->view);
	}

	/** Issue #5416: the log has a name as the client spelled it, and the lists that allow it have it in lower case. */
	public function testABlockInCapitalsTakesTheAllowedNameOut(): void
	{
		self::store(['Office' => ['Allow' => ['Permit', "shop.example.com\r\nkeep.example", ''], 'Stop' => ['Deny', 'x.example', '']]]);
		$this->block('Shop.Example.COM', ['dnsbl_customlist' => 'DNSBL_Office:Stop']);
		$this->assertSame(['keep.example'], self::texts()['Allow']);
	}

	/** A Permit in Baseline does not weaken a policy: a domain that is allowed leaves the blocks of Baseline, also in a source that a policy shares, but not those of a group for policies only or of one that is off. */
	public function testAnAllowedDomainLeavesTheBlocksOfBaseline(): void
	{
		$stop = static fn(string $keep): array => ['Deny', "ads.example.org\r\n{$keep}", ''];
		self::store(['Base' => ['Stop' => $stop('a.example')], 'Kids' => ['Strict' => $stop('b.example')], 'Off' => ['Old' => $stop('c.example')]]);
		$items = config_get_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config');
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config/1/item', [...$items[1]['item'], ...$items[0]['item']]);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config/2/action', 'Disabled');
		$clients = pfb_core_policy_clients_settings();
		pfb_policy_clients_put($clients, ['policyOnlyGroups' => [['group' => 'Kids']]] + $clients);

		$this->assertStringContainsString('Also removed from Custom List(s): Stop (also changes Kids).', $this->allow('ads.example.org', ['dnsbl_wildcard' => 'true']));

		$this->assertSame(['Stop' => ['a.example'], 'Strict' => ['ads.example.org', 'b.example'], 'Old' => ['ads.example.org', 'c.example'], 'User_DNSBL_Whitelist' => ['.ads.example.org']], self::texts());
	}

	/** Core still allows a name that a wider entry covers: the page names the entry, and leaves it as it is. */
	#[TestWith(['block', 'false', ['.example.com', 'shop.example.com'], '.example.com'])]
	#[TestWith(['block', 'false', ['.shop.example.com'], '.shop.example.com'])]
	#[TestWith(['block', 'true', ['.example.com', '.shop.example.com'], '.example.com'])]
	#[TestWith(['block', 'true', ['.shop.example.com', '.a.shop.example.com'], ''])]
	#[TestWith(['block', 'false', ['shop.example.com'], ''])]
	#[TestWith(['trash', 'delete_domain', ['.example.com', 'shop.example.com'], '.example.com'])]
	#[TestWith(['trash', 'delete_domain', ['shop.example.com', 'other.example.com'], ''])]
	#[TestWith(['trash', 'delete_domainwildcard', ['.example.com', '.shop.example.com'], '.example.com'])]
	#[TestWith(['trash', 'delete_domainwildcard', ['.shop.example.com', 'shop.example.com'], ''])]
	public function testThePageSaysWhatStillAllowsTheName(string $verb, string $how, array $entries, string $still): void
	{
		self::store(['Office' => ['Allow' => ['Permit', implode("\r\n", $entries), ''], 'Stop' => ['Deny', 'x.example', '']]]);
		$says = $verb === 'block' ? $this->block('shop.example.com', ['dnsbl_wildcard' => $how, 'dnsbl_customlist' => 'DNSBL_Office:Stop'])
			: $this->trash(($how === 'delete_domain' ? '' : '.') . 'shop.example.com', $how);
		if ($still === '') {
			$this->assertStringNotContainsString('still allowed', $says);
		} else {
			$this->assertStringContainsString("[ shop.example.com ] is still allowed: a Custom List on Permit has [ {$still} ].", $says);
			$this->assertContains($still, self::texts()['Allow']);
		}
	}

	/** The trash takes the entry that allows the name out of every source, with its `www.` and the CNAME targets that came with it. */
	public function testTheTrashTakesTheEntryOutOfEverySource(): void
	{
		$groups = ['User_DNSBL_Whitelist' => ['User_DNSBL_Whitelist' => ['Permit', "# mine\r\nshop.example.com # Bob\r\nwww.shop.example.com\r\nt.example.net # CNAME for (shop.example.com)\r\n.wide.example.com\r\nu.example.net # CNAME for (wide.example.com)\r\n.a.wide.example.com", '']],
			'Office' => ['Allow' => ['Permit', "SHOP.example.com\r\nother.example", ''], 'Stop' => ['Deny', 'shop.example.com', '']]];
		self::store($groups);
		$says = $this->trash('shop.example.com', 'delete_domain');
		$this->assertStringContainsString('User_DNSBL_Whitelist, Allow', $says);
		$this->assertSame(['User_DNSBL_Whitelist' => ['# mine', '.wide.example.com', 'u.example.net # CNAME for (wide.example.com)', '.a.wide.example.com'], 'Allow' => ['other.example'], 'Stop' => ['shop.example.com']], self::texts());

		$this->trash('.wide.example.com', 'delete_domainwildcard');
		$this->assertSame(['# mine', '.a.wide.example.com'], self::texts()['User_DNSBL_Whitelist']);
		$this->assertCount(2, $GLOBALS['pfb_test_write_config_calls'], 'one write for each');

		$this->assertStringContainsString('not found', $this->trash('gone.example.com', 'delete_domain'));
		$this->assertCount(2, $GLOBALS['pfb_test_write_config_calls'], 'nothing to store');
	}

	/** The trash of a row below a whole TLD that is allowed names it in a form that the page takes, which a single label is not. */
	public function testTheTrashTakesAWholeTldOut(): void
	{
		self::store(['User_DNSBL_Whitelist' => ['User_DNSBL_Whitelist' => ['Permit', "keep.example\r\n.lan # home", '']]]);
		[$ids, $listed] = self::icons([2 => 'nas.lan', 5 => 'DNSBL', 7 => 'nas.lan']);
		$this->assertTrue($listed);
		$this->assertCount(1, $ids);
		[$action, $name] = explode('|', $ids[0]);
		$this->assertStringContainsString('User_DNSBL_Whitelist', $this->trash($name, $action));
		$this->assertSame(['keep.example'], self::texts()['User_DNSBL_Whitelist']);
		$this->assertStringContainsString('missing or invalid', $this->trash('lan', $action), 'a single label is still refused');
	}

	/** An entry of a `www.` with its subdomains is taken out as it is, and not looked for without that. */
	public function testTheTrashTakesAWildcardOfAWwwOut(): void
	{
		self::store(['User_DNSBL_Whitelist' => ['User_DNSBL_Whitelist' => ['Permit', "keep.example\r\n.www.shop.example\r\nshop.example.net", '']]]);
		[$ids] = self::icons([2 => 'a.www.shop.example', 5 => 'DNSBL', 7 => 'a.www.shop.example']);
		[$action, $name] = explode('|', $ids[0]);
		$this->assertStringContainsString('Removed [ .www.shop.example ]', $this->trash($name, $action));
		$this->assertSame(['keep.example', 'shop.example.net'], self::texts()['User_DNSBL_Whitelist']);
	}

	/** Core reads a name with a dot behind it, and one behind the address of a line of a hosts file: such an entry counts, and the trash takes it out. */
	#[TestWith(['shop.example.com. # Bob'])]
	#[TestWith(['0.0.0.0 shop.example.com'])]
	#[TestWith(["127.0.0.1\tShop.example.com. # Bob"])]
	#[TestWith(['::1 shop.example.com'])]
	#[TestWith(['0.0.0.0 shop.example.com b.example # Bob'])]
	public function testAnEntryInAnotherFormThatCoreReadsCounts(string $line): void
	{
		self::store(['User_DNSBL_Whitelist' => ['User_DNSBL_Whitelist' => ['Permit', "{$line}\r\nkeep.example", '']]]);
		$this->assertSame('shop.example.com', pfb_whitelist_entry('shop.example.com', pfb_whitelisted()));
		$this->trash('shop.example.com', 'delete_domain');
		$this->assertSame(['keep.example'], self::texts()['User_DNSBL_Whitelist']);
	}

	/** `||name^`, which "+" writes to a list of Adblock rules, is the name with its subdomains, as `name^` is: that, Core takes no underscore in. */
	#[TestWith(['shop.example.com'])]
	#[TestWith(['my_shop.example.com'])]
	public function testAListOfAdblockRulesIsReadAsItsFormatHasIt(string $name): void
	{
		self::store(['User_DNSBL_Whitelist' => ['User_DNSBL_Whitelist' => ['Permit', "[Adblock Plus]\r\nz.example^", '']]]);
		$this->allow($name, ['dnsbl_wildcard' => 'true']);
		$this->assertSame(['[Adblock Plus]', 'z.example^', "||{$name}^"], self::texts()['User_DNSBL_Whitelist']);
		$this->assertSame(".{$name}", pfb_whitelist_entry("a.{$name}", pfb_whitelisted()));
		$this->trash(".{$name}", 'delete_domainwildcard');
		$this->assertSame('.z.example', pfb_whitelist_entry('a.z.example', pfb_whitelisted()));
		$this->assertSame(['[Adblock Plus]', 'z.example^'], self::texts()['User_DNSBL_Whitelist']);
	}

	/** @return iterable<string, array{string, string, string, string, list<string>}> each line of the fixture, which Core's reader takes too */
	public static function lines(): iterable
	{
		foreach (json_decode((string) file_get_contents(__DIR__ . '/../fixtures/custom_source_domain_lines.json'), TRUE, 8, JSON_THROW_ON_ERROR) as $type => $of) {
			foreach ($of['stored'] as [$kind, $name, $line]) {
				yield "{$type}: {$line}" => [$of['header'], $kind, $name, $line, $of['written']];
			}
		}
	}

	/**
	 * What each action does to a source that has $line, an entry of the $kind: `add` its own entry, or find that it `has` one; `out` when $line leaves.
	 * A note or a comment with the name in it stays, and a target that came with the name leaves with it.
	 */
	#[DataProvider('lines')]
	public function testThePageSaysAndStoresTheSameForEachForm(string $header, string $kind, string $name, string $line, array $written): void
	{
		$wants = [	// the source that has $line, the action, its posted name, and its outcome by $kind
			['Allow', 'allow', '', ['exact' => 'has', 'www' => 'add', 'below' => 'has', 'below www' => 'add', 'tld' => 'add']],
			['Allow', 'allow below', '', ['exact' => 'add', 'www' => 'add', 'below' => 'has', 'below www' => 'add', 'tld' => 'add']],
			['Allow', 'block', '', ['exact' => 'add out', 'www' => 'add out', 'below' => 'add', 'below www' => 'add', 'tld' => 'add']],
			['Allow', 'block below', '', ['exact' => 'add out', 'www' => 'add out', 'below' => 'add out', 'below www' => 'add', 'tld' => 'add']],
			['Allow', 'block below', 'www.', ['exact' => 'add out', 'www' => 'add out', 'below' => 'add out', 'below www' => 'add out', 'tld' => 'add']],
			['Stop', 'block', '', ['exact' => 'has', 'www' => 'add', 'below' => 'has', 'below www' => 'add', 'tld' => 'add']],
			['Stop', 'block below', '', ['exact' => 'add', 'www' => 'add', 'below' => 'has', 'below www' => 'add', 'tld' => 'add']],
			['Stop', 'allow', '', ['exact' => 'add out', 'www' => 'add out', 'below' => 'add', 'below www' => 'add', 'tld' => 'add']],
			['Stop', 'allow below', '', ['exact' => 'add out', 'www' => 'add out', 'below' => 'add out', 'below www' => 'add', 'tld' => 'add']],
			['Stop', 'allow below', 'www.', ['exact' => 'add out', 'www' => 'add out', 'below' => 'add out', 'below www' => 'add out', 'tld' => 'add']],
		];
		$base = $kind === 'tld' ? 'lan' : $name;
		$target = "t.example.net # CNAME for ({$base})";
		$others = ["printer.example # printer ({$base})", "# devices ({$base})", "# blokują {$base}", $target];
		$adblock = $header[0] === '[';
		$want = $got = [];
		foreach ($wants as [$holder, $action, $www, $outcomes]) {
			self::store(['Office' => ['Allow' => ['Permit', $header . ($holder === 'Allow' ? "\r\n{$line}" : '') . "\r\n" . implode("\r\n", $others), ''],
				'Stop' => ['Deny', $header . ($holder === 'Stop' ? "\r\n{$line}" : '') . "\r\n# blokują {$name}\r\nkeep.example", '']]]);
			[$verb, $below] = [strtok($action, ' '), str_contains($action, 'below')];
			$do = fn(string $domain): string => $this->{$verb}($domain, ['dnsbl_wildcard' => $below ? 'true' : 'false', 'dnsbl_permitlist' => 'DNSBL_Office:Allow', 'dnsbl_customlist' => 'DNSBL_Office:Stop']);
			$outcome = $outcomes[$kind];
			if ($adblock && !$below && preg_match('/_|\.-/', $name) === 1 && $outcome !== 'has') {
				$outcome = 'refused';
			}
			$case = "{$action} {$www}{$name}, held by {$holder}";
			$out = str_contains($outcome, 'out');
			$new = $verb === 'allow' ? $name : "{$www}{$name}";
			$added = !str_contains($outcome, 'add') ? [] : ($below ? [$adblock ? "||{$new}^" : ".{$new}"] : ($verb === 'allow' ? [$new, "www.{$new}"] : [$new]));
			$text = static fn(string $source, array $rest): array => [$header, ...($holder === $source && !$out ? [$line] : []), ...$rest, ...(($source === 'Allow') === ($verb === 'allow') ? $added : [])];
			$want[$case] = [$outcome, ['Allow' => $text('Allow', $out && $holder === 'Allow' ? array_diff($others, [$target]) : $others), 'Stop' => $text('Stop', ["# blokują {$name}", 'keep.example'])]];
			$got[$case] = [self::outcome($do("{$www}{$name}")), self::texts()];
			$want["{$case}, again"] = [$outcome === 'refused' ? 'refused' : 'has', $got[$case][1]];
			$got["{$case}, again"] = [self::outcome($do(strtoupper("{$www}{$name}"))), self::texts()];
			$this->assertSame([], array_diff($added, $written), 'Core is asked about each line that is written');
		}
		self::store(['Office' => ['Allow' => ['Permit', "{$header}\r\n{$line}\r\n" . implode("\r\n", $others), '']]]);
		$asked = ['exact' => $name, 'www' => "www.{$name}", 'below' => "a.{$name}", 'below www' => "a.www.{$name}", 'tld' => $name][$kind];
		[$ids, $listed] = self::icons([2 => $asked, 5 => 'DNSBL', 7 => $asked]);
		$this->assertTrue($listed, 'the row has the trash');
		[$action, $entry] = explode('|', $ids[0]);
		$want['trash'] = ['out', ['Allow' => [$header, ...($kind === 'below www' ? $others : array_diff($others, [$target]))]]];
		$got['trash'] = [self::outcome($this->trash($entry, $action)), self::texts()];
		$this->assertSame(self::plain($want), self::plain($got));
	}

	/** What the page says, in the words of the table. */
	private static function outcome(string $says): string
	{
		$words = ['refused' => 'was not added', 'has' => 'lready (whitelisted|exists)', 'add' => '(Added domain|Whitelisted:) \[', 'out' => '(^| )Removed \[|Also removed from'];
		return implode(' ', array_keys(array_filter($words, static fn(string $word): bool => preg_match("/{$word}/", $says) === 1)));
	}

	/** Lists without the gaps that array_diff() leaves. */
	private static function plain(array $cases): array
	{
		return array_map(static fn(array $case): array => [$case[0], array_map(array_values(...), $case[1])], $cases);
	}

	/** Every form of the note that a "+" has written: the former page also stored the list in lower case, with two blanks. */
	#[TestWith(['cdn.example.net # CNAME for (shop.example)', FALSE])]
	#[TestWith(['cdn.example.net  # cname for (shop.example)', FALSE])]
	#[TestWith(['cdn.example.net # CNAME for (www.shop.example)', TRUE])]
	#[TestWith(['cdn.example.net # see CNAME for (shop.example)', TRUE])]
	#[TestWith(['# CNAME for (shop.example)', TRUE])]
	#[TestWith(['cdn.example.net # CNAME for (shopxexample)', TRUE])]
	public function testOnlyTheNoteOfAPlusTakesATargetOut(string $line, bool $stays): void
	{
		self::store(['User_DNSBL_Whitelist' => ['User_DNSBL_Whitelist' => ['Permit', "shop.example\r\n{$line}\r\nkeep.example", '']]]);
		$this->trash('shop.example', 'delete_domain');
		$this->assertSame([...($stays ? [$line] : []), 'keep.example'], self::texts()['User_DNSBL_Whitelist']);
	}

	/** Core refuses the next save of a list of Adblock rules with such a line, so the page names the list and the way out, for the user's own list too. */
	#[TestWith(['User_DNSBL_Whitelist', 'Permit', ''])]
	#[TestWith(['Office', 'Permit', 'DNSBL_Office:Mine'])]
	#[TestWith(['User_DNSBL_Blacklist', 'Deny', ''])]
	#[TestWith(['Office', 'Deny', 'DNSBL_Office:Mine'])]
	public function testAnExactNameThatAListOfAdblockRulesDoesNotTakeIsRefused(string $group, string $use, string $option): void
	{
		$other = $use === 'Permit' ? 'Deny' : 'Permit';
		self::store([$group => ['Mine' => [$use, "[Adblock Plus]\r\n||z.example^", '']], 'Rest' => ['Other' => [$other, 'my_shop.example', '']]]);
		$before = self::texts();
		$says = $use === 'Permit' ? $this->allow('my_shop.example', ['dnsbl_permitlist' => $option]) : $this->block('my_shop.example', ['dnsbl_customlist' => $option]);
		foreach (['[ my_shop.example ] was not added', '[ Mine ]', 'Wildcard', 'another Custom List'] as $part) {
			$this->assertStringContainsString($part, $says);
		}
		$this->assertSame($before, self::texts());
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	/** A description is no part of the name, whatever its bytes are. */
	public function testADescriptionDoesNotRefuseTheDomain(): void
	{
		self::store(['User_DNSBL_Whitelist' => ['Mine' => ['Permit', '[Adblock Plus]', '']]]);
		$this->assertStringContainsString('Whitelisted: [ shop.example ]', $this->allow('shop.example', ['descr' => 'dla mamą - sklep']));
		$this->assertSame(['[Adblock Plus]', 'shop.example # dla mamą - sklep', 'www.shop.example # dla mamą - sklep'], self::texts()['Mine']);
	}

	/** A CNAME target that a list of Adblock rules does not take is left out and named, and the rest is stored, if there is any. */
	public function testATargetThatAListOfAdblockRulesDoesNotTakeIsLeftOut(): void
	{
		$dir = sys_get_temp_dir() . '/pfb_target_' . bin2hex(random_bytes(6));
		mkdir($dir);
		file_put_contents("{$dir}/drill", "#!/bin/sh\nprintf ';; ANSWER SECTION:\\nshop.example.\\t300\\tIN\\tCNAME\\tmy_cdn.example.net.\\nmy_cdn.example.net.\\t300\\tIN\\tCNAME\\tedge.example.net.\\n\\n'\n");
		file_put_contents("{$dir}/timeout", "#!/bin/sh\nshift 5\n\"\$@\"\n");
		array_map(static fn(string $f): bool => chmod("{$dir}/{$f}", 0755), ['drill', 'timeout']);
		$g = $GLOBALS['g'] ?? NULL;
		$GLOBALS['g'] = ['tmp_path' => $dir];
		$GLOBALS['pfb'] = ['extdns' => '127.0.0.1', 'drill' => "{$dir}/drill", 'timeout' => "{$dir}/timeout"] + $GLOBALS['pfb'];
		try {
			self::store(['User_DNSBL_Whitelist' => ['Mine' => ['Permit', '[Adblock Plus]', '']]]);
			$want = ['[Adblock Plus]', '||shop.example^', 'edge.example.net # CNAME for (shop.example)'];
			foreach (['Whitelisted: [ .shop.example | edge.example.net ].', 'Already whitelisted: [ .shop.example | edge.example.net ].'] as $rest) {
				$says = $this->allow('shop.example', ['dnsbl_wildcard' => 'true']);
				$this->assertStringContainsString($rest, $says);
				$this->assertStringContainsString('Not whitelisted: [ my_cdn.example.net ]', $says);
				$this->assertStringContainsString('[ Mine ]', $says);
				$this->assertStringContainsString('can still block [ shop.example ]', $says);
				$this->assertStringNotContainsString('was not added', $says);
				$this->assertSame($want, self::texts()['Mine']);
				$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'the second time there is nothing to store');
			}
		} finally {
			array_map('unlink', glob("{$dir}/*"));
			rmdir($dir);
			$GLOBALS['g'] = $g;
		}
	}

	/** Baseline does not use a group for policies only, one that is off, or an entry that is. */
	public function testOnlyWhatBaselineAllowsIsWhitelisted(): void
	{
		self::store(['A' => ['One' => ['Permit', 'a.example', '']], 'B' => ['Two' => ['Permit', 'b.example', '']], 'C' => ['Three' => ['Permit', 'c.example', '']],
			'D' => ['Four' => ['Permit', 'd.example', ''], 'Five' => ['Deny', 'e.example', '']]]);
		$clients = pfb_core_policy_clients_settings();
		pfb_policy_clients_put($clients, ['policyOnlyGroups' => [['group' => 'B']]] + $clients);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config/2/action', 'Disabled');
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config/3/item/0/state', 'Disabled');
		$this->assertSame(['a.example'], array_keys(pfb_whitelisted()));
	}

	/** The operands of the icons of a dnsbl.log row, decoded, and the title of the first. */
	private static function icons(array $cells): array
	{
		$fields = $cells + [0 => 'DNSBL-python', 1 => '', 3 => '192.0.2.5', 4 => '', 5 => 'TLD', 6 => 'DNSBL_Mine', 8 => 'Mine', 9 => '+'];
		$GLOBALS['clists'] = ['dnsblwhitelist' => ['data' => pfb_whitelisted()], 'dnsblpolicies' => array_map(pfb_whitelisted(...), array_combine($ids = array_keys(pfb_policy_group_takers()), $ids)), 'tld_wildcard_exclusion' => ['data' => ['shop.example' => "shop.example\r\n", 'co.uk' => "co.uk\r\n"]]];
		[$isTLD, , , $isExclusion, , $qdomain] = dnsbl_log_details($fields);
		[$plus, $exclusion, $listed] = dnsbl_whitelist_type($fields, $GLOBALS['clists'], $isExclusion, $isTLD, $qdomain);
		$ids = preg_match_all('/id="DNSBLWT\|([^"]*)"/', $plus . $exclusion, $m) ? $m[1] : [];
		return [$ids, $listed, preg_match('/title="([^"]*)"/', $plus, $t) ? html_entity_decode($t[1]) : ''];
	}

	/** @return array<string, array{array<string, mixed>, string}> groups, the logged name of what blocked */
	public static function ownBlocks(): array
	{
		return ['a list of TLDs that is typed' => [['Mine' => ['Mine' => ['Deny', 'co.uk', 'tlds']]], 'Mine', 'DNSBL_Mine'],
			'domains with a dot before them' => [['Mine' => ['Mine' => ['Deny', '.shop.example', '']]], 'Mine', 'DNSBL_Mine'],
			'a row of the former TLD Blacklist' => [[], 'DNSBL_TLD', 'DNSBL_TLD']];
	}

	/** Wildcard Blocking and its TLD Exclusion List have no part in these rows: "+" offers the name that was asked for, and nothing else. */
	#[DataProvider('ownBlocks')]
	public function testARowThatTheUsersOwnListBlockedOffersTheNameThatWasAskedFor(array $groups, string $feed, string $group): void
	{
		self::store($groups);
		foreach (['TLD' => 'shop.example', 'TLD_CNAME' => 'co.uk'] as $mode => $evaluated) {
			[$ids, $listed, $title] = self::icons([2 => 'Ads.Shop.Example', 5 => $mode, 6 => $group, 7 => $evaluated, 8 => $feed]);
			$this->assertSame(["add|ads.shop.example|{$feed}"], $ids);
			$this->assertFalse($listed);
			$this->assertStringNotContainsString('Wildcard Blocking', $title);
			$this->assertStringContainsString("[ {$evaluated} ]", $title);
		}
	}

	public function testARowOfWildcardBlockingKeepsItsOffers(): void
	{
		self::store(['Ads' => ['Mine' => ['Deny', NULL, '']]]);
		$this->assertSame(['add|tracker.example|Mine|TLD'], self::icons([2 => 'ads.tracker.example', 7 => 'tracker.example'])[0]);
		$this->assertSame(['add|shop.example|Mine', 'delete_exclusion|shop.example'], self::icons([2 => 'ads.shop.example', 7 => 'shop.example'])[0]);
	}

	/** Issue #5904: a row of Wildcard Blocking has the zone, so "+" offers its wildcard or the TLD Exclusion List: an exact entry of the zone lifts no block below it. The prompt says the same. */
	#[TestWith(['TLD', 'ads.tracker.example'])]
	#[TestWith(['TLD', 'tracker.example'])]
	#[TestWith(['TLD_CNAME', 'ads.shop.example.org'])]
	public function testARowOfWildcardBlockingIsAskedAboutItsZone(string $mode, string $asked): void
	{
		self::store(['Ads' => ['Mine' => ['Deny', NULL, '']]]);
		[$ids, , $title] = self::icons([2 => $asked, 5 => $mode, 7 => 'tracker.example']);
		$this->assertSame(['add|tracker.example|Mine|TLD'], $ids);
		$this->assertStringContainsString('[ .tracker.example ]', $title);
		$this->assertStringContainsString('2) Add [ tracker.example ] to the TLD Exclusion list', $title);
		$this->assertStringNotContainsString('Whitelist only', $title);
	}

	/** Issue #5777: the prompt names the domain that "+" adds, which of a CNAME row is the target. */
	public function testThePromptNamesWhatThePlusAdds(): void
	{
		[$ids, , $title] = self::icons([2 => 'ads.shop.example.org', 5 => 'DNSBL_CNAME', 7 => 'x.tracker.example']);
		$this->assertSame(['add|x.tracker.example|Mine'], $ids);
		$this->assertStringContainsString('2) Whitelist only [ x.tracker.example ]', $title);
		$this->assertStringNotContainsString('ads.shop.example.org', $title);
	}

	/** Issue #5904: a row of Confusable blocking has a label with what it looks like as its evaluated domain, which is no name: its icons take the name that was asked for. */
	#[TestWith(['Python'])]
	#[TestWith(['Homoglyph_Alert'])]
	public function testAConfusableRowActsOnTheNameThatWasAskedFor(string $mode): void
	{
		$row = [2 => 'xn--Bnk-1ce.example', 5 => $mode, 6 => 'DNSBL_Homoglyph', 7 => 'xn--bnk-1ce [bаnk] Cyrillic Latin', 8 => 'Homoglyph'];
		[$ids, $listed, $title] = self::icons($row);
		$this->assertSame(['add|xn--bnk-1ce.example|Homoglyph'], $ids);
		$this->assertFalse($listed);
		$this->assertStringContainsString('2) Whitelist only [ xn--bnk-1ce.example ]', $title);
		$this->assertSame('xn--bnk-1ce.example', strtolower(dnsbl_log_details($row)[5]), 'the Threat Lookup');
	}

	/** Whether a row is whitelisted depends on the name that was asked for, in any spelling, or on the CNAME target: a row of a zone has that zone, and not the target below it. */
	#[TestWith(['Ads.Shop.Example', 'TLD', 'shop.example', "ads.shop.example", 'delete_domain|ads.shop.example'])]
	#[TestWith(['www.ads.shop.example', 'TLD', 'shop.example', 'ads.shop.example', 'delete_domain|ads.shop.example'])]
	#[TestWith(['ads.shop.example', 'TLD', 'shop.example', 'WWW.Ads.shop.example', 'delete_domain|ads.shop.example'])]
	#[TestWith(['X.Ads.Shop.Example', 'TLD', 'shop.example', '.ads.shop.example', 'delete_domainwildcard|.ads.shop.example'])]
	#[TestWith(['ads.shop.example', 'DNSBL_CNAME', 'tracker.example', '.shop.example', 'delete_domainwildcard|.shop.example'])]
	#[TestWith(['ads.shop.example', 'DNSBL_CNAME', 'x.tracker.example', '.tracker.example', 'delete_domainwildcard|.tracker.example'])]
	#[TestWith(['ads.shop.example', 'DNSBL_CNAME', 'X.Tracker.example', 'x.tracker.example', 'delete_domain|x.tracker.example'])]
	#[TestWith(['ads.shop.example', 'Python_CNAME', 'xn--pple-43d.com', 'xn--pple-43d.com', 'delete_domain|xn--pple-43d.com'])]
	#[TestWith(['ads.shop.example', 'TLD_CNAME', 'tracker.example', '.tracker.example', 'delete_domainwildcard|.tracker.example'])]
	#[TestWith(['ads.shop.example', 'TLD_CNAME', 'tracker.example', 'tracker.example', ''])]
	#[TestWith(['ads.shop.example', 'DNSBL', 'x.tracker.example', 'x.tracker.example', ''])]
	#[TestWith(['ads.shop.example', 'TLD', 'shop.example', 'shop.example', ''])]
	#[TestWith(['www.shop.example', 'DNSBL', 'www.shop.example', '.www.shop.example', 'delete_domainwildcard|.www.shop.example'])]
	public function testARowIsWhitelistedByTheNameThatWasAskedFor(string $asked, string $mode, string $evaluated, string $entry, string $trash): void
	{
		self::store(['User_DNSBL_Whitelist' => ['User_DNSBL_Whitelist' => ['Permit', "{$entry} # Bob", '']], 'Mine' => ['Mine' => ['Deny', '.shop.example', '']]]);
		[$ids, $listed] = self::icons([2 => $asked, 5 => $mode, 7 => $evaluated]);
		$this->assertSame($trash !== '', $listed);
		if ($trash === '') {
			$this->assertStringStartsWith('add|', $ids[0]);
		} else {
			$this->assertSame([$trash], $ids);
		}
	}

	/** Issue #6618: a DNS Reply row, which has no evaluated domain, has the trash of the name's own entry, a wildcard included, and none of a domain above the name (#6162). */
	#[TestWith(['Shop.example', '.shop.example', 'delete_domainwildcard|.shop.example'])]
	#[TestWith(['www.shop.example', '.shop.example', 'delete_domainwildcard|.shop.example'])]
	#[TestWith(['www.shop.example', '.www.shop.example', 'delete_domainwildcard|.www.shop.example'])]
	#[TestWith(['shop.example', 'shop.example', 'delete_domain|shop.example'])]
	#[TestWith(['shop.example', ".shop.example\r\nshop.example", 'delete_domain|shop.example'])]
	#[TestWith(['www.shop.example', ".shop.example\r\n.www.shop.example", 'delete_domainwildcard|.www.shop.example'])]
	#[TestWith(['a.shop.example', '.shop.example', ''])]
	#[TestWith(['shop.example', '.example', ''])]
	public function testAReplyRowHasTheTrashOfItsOwnEntry(string $asked, string $entry, string $trash): void
	{
		self::store(['User_DNSBL_Whitelist' => ['User_DNSBL_Whitelist' => ['Permit', $entry, '']]]);
		$this->assertSame([$trash === '' ? [] : [$trash], $trash !== ''], array_slice(self::icons([2 => $asked, 5 => '', 6 => 'Unknown', 7 => '', 8 => '']), 0, 2));
	}

	private const KIDS = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001';
	private const GUESTS = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000002';

	/** The Group Policies Kids and Guests, each with the DNSBL groups it uses, and the groups that Baseline leaves out. */
	private static function policies(array $kids, array $guests, array $policyOnly, bool $bypass = FALSE): void
	{
		$groups = static fn(array $names): array => array_map(static fn(string $n): array => ['group' => $n], $names);
		$policy = static fn(string $id, string $name, array $uses): array => ['id' => $id, 'name' => $name, 'description' => '', 'enabled' => TRUE, 'userGroups' => [], 'schedule' => '', 'scheduleLabel' => '',
			'bypassAll' => FALSE, 'dnsblGroups' => $groups($uses), 'tldExclusions' => [], 'tldAllowList' => [], 'top1mCount' => 1000, 'top1mInclusions' => [], 'idnBlockMalicious' => FALSE, 'idnEscalateSuspicious' => FALSE,
			'noAaaaList' => [], 'safeSearchDohList' => [], 'blockResponse' => 'nxdomain', 'logBlocks' => FALSE, 'ztaExempt' => '']
			+ array_fill_keys(['tldWildcard', 'tldAllow', 'top1m', 'idnMode', 'cnameValidation', 'noAaaa', 'safeSearch', 'safeSearchYoutube', 'safeSearchDoh', 'ztaMode'], 'fallthrough');
		$clients = pfb_core_policy_clients_settings();
		pfb_policy_clients_put($clients, ['policyOnlyGroups' => $groups($policyOnly), 'policies' => [['bypassAll' => $bypass] + $policy(self::KIDS, 'Kids & Co', $kids), $policy(self::GUESTS, 'Guests', $guests)]] + $clients);
	}

	/** @return array{used: array<string, list<string>>, only: list<string>} the DNSBL groups that each policy uses, and those that Baseline leaves out */
	private static function uses(): array
	{
		$clients = pfb_core_policy_clients_settings();
		return ['used' => array_map(static fn(array $g): array => array_column($g, 'group'), array_column($clients['policies'], 'dnsblGroups', 'name')), 'only' => array_column($clients['policyOnlyGroups'], 'group')];
	}

	/** Issue #6111: a policy without a Custom Source on Permit gets one in a new group that nobody else uses, and the next domain joins it. */
	public function testThePlusForAPolicyMakesAListThatOnlyThePolicyUses(): void
	{
		self::store(['Ads' => ['EasyList' => ['Deny', NULL, '']], 'User_DNSBL_Whitelist' => ['User_DNSBL_Whitelist' => ['Permit', 'a.example', '']]]);
		self::policies(['Ads'], ['Ads'], []);
		$this->assertSame([], pfb_policy_permit_choices(self::KIDS), 'nothing to ask');

		$this->assertStringContainsString('For the clients of the Group Policy Kids & Co', $this->allow('Shop.Example.com', ['dnsbl_policy' => self::KIDS, 'descr' => 'Bob']));
		$this->allow('cdn.example.net', ['dnsbl_policy' => self::KIDS, 'dnsbl_wildcard' => 'true']);

		$this->assertSame(['User_DNSBL_Whitelist' => ['a.example'], 'Allow_Kids_Co_custom' => ['shop.example.com # Bob', 'www.shop.example.com # Bob', '.cdn.example.net']], self::texts());
		$this->assertSame(['used' => ['Kids & Co' => ['Ads', 'Allow_Kids_Co'], 'Guests' => ['Ads']], 'only' => ['Allow_Kids_Co']], self::uses());
		$this->assertSame(['Permit'], array_column(pfb_shared_feeds_stored('feeds/dnsbl', 1)[2]['item'], 'action'));
		$this->assertCount(2, $GLOBALS['pfb_test_write_config_calls'], 'one write for each');
		$this->assertStringContainsString('Already whitelisted', $this->allow('shop.example.com', ['dnsbl_policy' => self::KIDS]));
	}

	/** Issue #6111: the new group has no name that a policy or Baseline's list still has of a group that is gone, or that policy would allow the domain too. */
	public function testTheNewGroupTakesNoNameThatIsStillReferredTo(): void
	{
		self::store(['Ads' => ['EasyList' => ['Deny', NULL, '']]]);
		self::policies(['Ads'], ['Ads', 'Allow_Kids_Co'], ['Allow_Kids_Co_2']);

		$this->allow('shop.example.com', ['dnsbl_policy' => self::KIDS]);

		$this->assertSame(['used' => ['Kids & Co' => ['Ads', 'Allow_Kids_Co_3'], 'Guests' => ['Ads', 'Allow_Kids_Co']], 'only' => ['Allow_Kids_Co_2', 'Allow_Kids_Co_3']], self::uses());
	}

	/** Issue #6111: the new Custom Source goes to a group that only this policy uses, where there is one. */
	public function testThePlusForAPolicyUsesItsOwnGroup(): void
	{
		self::store(['Ads' => ['EasyList' => ['Deny', NULL, '']], 'Both' => ['Shared' => ['Deny', NULL, '']], 'Strict' => ['Stop' => ['Deny', "ads.example.org\r\nx.example", '']]]);
		self::policies(['Ads', 'Both', 'Strict'], ['Both'], ['Both', 'Strict']);

		$this->allow('ads.example.org', ['dnsbl_policy' => self::KIDS]);

		$this->assertSame(['Stop' => ['ads.example.org', 'x.example'], 'Strict_custom' => ['ads.example.org', 'www.ads.example.org']], self::texts(), 'a Permit beats the Deny, which stays');
		$this->assertSame(['Both', 'Strict'], self::uses()['only']);
	}

	/** Issue #6111: the page asks when an entry could reach others too, and says whom. */
	public function testThePageNamesWhoElseASourceAllowsADomainFor(): void
	{
		$permit = static fn(string $text): array => ['Permit', $text, ''];
		self::store(['Base' => ['Everybody' => $permit('a.example')], 'Both' => ['Shared' => $permit('b.example')], 'Mine' => ['Own' => $permit('c.example')], 'Theirs' => ['Other' => $permit('d.example')]]);
		self::policies(['Base', 'Both', 'Mine'], ['Both', 'Theirs'], ['Both', 'Mine', 'Theirs']);

		$this->assertSame(['DNSBL_Base:Everybody' => '(also allows it for: Baseline)', 'DNSBL_Both:Shared' => '(also allows it for: Guests)', 'DNSBL_Mine:Own' => '', 'DNSBL_Mine:+' => '(new Custom List)'],
			pfb_policy_permit_choices(self::KIDS));
		$this->assertSame(['DNSBL_Both:Shared' => '(also allows it for: Kids & Co)', 'DNSBL_Theirs:Other' => '', 'DNSBL_Theirs:+' => '(new Custom List)'], pfb_policy_permit_choices(self::GUESTS));

		$before = self::texts();
		foreach (['', 'DNSBL_Theirs:Other', 'DNSBL_Mine:Gone', '../etc'] as $option) {
			$this->assertStringContainsString('not added', $this->allow('x.example.com', ['dnsbl_policy' => self::KIDS, 'dnsbl_permitlist' => $option]), $option);
			$this->assertSame($before, self::texts(), $option);
		}
		$this->assertStringContainsString('Kids & Co. (also allows it for: Guests)', $this->allow('x.example.com', ['dnsbl_policy' => self::KIDS, 'dnsbl_permitlist' => 'DNSBL_Both:Shared', 'dnsbl_wildcard' => 'true']));
		$this->assertStringContainsString('For the clients of the Group Policy Kids & Co. It takes effect', $this->allow('y.example.com', ['dnsbl_policy' => self::KIDS, 'dnsbl_permitlist' => 'DNSBL_Mine:+', 'dnsbl_wildcard' => 'true']));
		$this->assertSame(array_replace($before, ['Shared' => ['b.example', '.x.example.com'], 'Mine_custom' => ['.y.example.com']]), self::texts());
	}

	/** Issue #6111: the one source of a policy is asked about when another policy uses it too. */
	public function testASharedSourceIsNeverTakenUnasked(): void
	{
		self::store(['Both' => ['Shared' => ['Permit', 'b.example', '']]]);
		self::policies(['Both'], ['Both'], ['Both']);
		$this->assertSame(['DNSBL_Both:Shared' => '(also allows it for: Guests)', 'DNSBL_Allow_Kids_Co:+' => '(new Custom List)'], pfb_policy_permit_choices(self::KIDS));
		$this->allow('x.example.com', ['dnsbl_policy' => self::KIDS, 'dnsbl_permitlist' => 'DNSBL_Allow_Kids_Co:+', 'dnsbl_wildcard' => 'true']);
		$this->assertSame(['Shared' => ['b.example'], 'Allow_Kids_Co_custom' => ['.x.example.com']], self::texts());
	}

	/** Issue #6111: the policy was deleted since the page was opened. */
	public function testThePlusForAPolicyThatIsGoneSavesNothing(): void
	{
		self::store(['Ads' => ['EasyList' => ['Deny', NULL, '']]]);
		foreach ([self::KIDS, [self::KIDS]] as $policy) {
			$this->assertStringContainsString('no longer exists', $this->allow('x.example.com', ['dnsbl_policy' => $policy]));
		}
		$this->assertSame([[], []], [self::texts(), $GLOBALS['pfb_test_write_config_calls']]);
	}

	/** Issue #6111: "+" offers everyone too unless the user's own list blocked the name, as Baseline does not lift that. */
	#[TestWith(['EasyList', TRUE])]
	#[TestWith(['DNSBL_DoH', TRUE])]
	#[TestWith(['Stop', FALSE])]
	#[TestWith(['Rules#^ads', FALSE])]
	public function testARowOfAPolicyOffersThePolicyAndEveryone(string $feed, bool $everyone): void
	{
		self::store(['Ads' => ['EasyList' => ['Deny', NULL, '']], 'Strict' => ['Stop' => ['Deny', 'shop.example', ''], 'Rules' => ['Deny', '^ads', 'regex']]]);
		self::policies(['Ads', 'Strict'], [], ['Strict']);
		$row = [2 => 'Ads.Shop.Example', 6 => 'Strict', 7 => 'shop.example', 8 => $feed, 14 => self::KIDS];

		[$ids, $listed, $title] = self::icons($row);

		$this->assertSame([[strtr("add|ads.shop.example|{$feed}||", ['%' => '%25']) . self::KIDS . ($everyone ? '|everyone' : '')], FALSE], [$ids, $listed]);
		$this->assertStringContainsString('Kids & Co', $title);
		$this->assertSame([[], FALSE, ''], self::icons([14 => 'aaaaaaaa-aaaa-4aaa-8aaa-000000000009'] + $row), 'a deleted policy');
	}

	/** Issue #6111: trash once the policy allows the name; it leaves the sources of this policy alone, and the page says who else had it from them. */
	public function testTheTrashOfAPolicyTakesTheEntryOutOfItsSources(): void
	{
		$permit = static fn(string $text): array => ['Permit', $text, ''];
		self::store(['Ads' => ['EasyList' => ['Deny', NULL, '']], 'Both' => ['Shared' => $permit(".shop.example\r\nb.example")], 'Theirs' => ['Other' => $permit('.shop.example')], 'Base' => ['Everybody' => $permit('ads.shop.example')]]);
		self::policies(['Ads', 'Both'], ['Both', 'Theirs'], ['Both', 'Theirs']);
		$row = [2 => 'ads.shop.example', 6 => 'Ads', 7 => 'shop.example', 8 => 'EasyList', 14 => self::KIDS];

		[$ids, $listed, $title] = self::icons($row);
		$this->assertSame([['delete_domainwildcard|.shop.example||' . self::KIDS], FALSE], [$ids, $listed], 'its lock icon is for every client, so it stays as for a blocked name');
		$this->assertStringContainsString('(also allows it for: Guests)', $title);

		$this->assertStringContainsString('Removed [ .shop.example ]', $this->trash('.shop.example', 'delete_domainwildcard', ['dnsbl_policy' => self::KIDS]));
		$this->assertSame(['Shared' => ['b.example'], 'Other' => ['.shop.example'], 'Everybody' => ['ads.shop.example']], self::texts());
		$this->assertSame([['delete_domain|ads.shop.example'], TRUE], array_slice(self::icons($row), 0, 2), "Baseline's lifts the block of a feed");
	}

	/** The operands of the icons of a dns_reply.log row, as the page has them. @param list<string> $said its columns after the listener's */
	private static function replyIcons(string $domain, array $said): array
	{
		$globals = ['local_hosts' => ['192.0.2.5' => ''], 'filterfieldsarray' => [], 'counter' => ['DNS' => 0, 'Unified' => 0], 'pfbentries' => 10, 'skipcount' => 0, 'dnsfilterlimit' => FALSE, 'dnsfilterlimitentries' => 0,
			'clists' => ['dnsbl' => ['options' => []], 'dnsblwhitelist' => ['data' => pfb_whitelisted()], 'dnsblpolicies' => array_map(pfb_whitelisted(...), array_combine($ids = array_keys(pfb_policy_group_takers()), $ids)),
				'tld_wildcard_exclusion' => ['data' => []]]];
		$prior = array_intersect_key($GLOBALS, $globals);
		foreach ($globals as $name => $value) {
			$GLOBALS[$name] = $value;
		}
		$GLOBALS['pfb']['filterlogentries'] = FALSE;
		ob_start();
		try {
			convert_dns_reply_log('Reports', ['DNS-reply', '2026-01-01 00:00:00', 'reply', 'A', 'A', '300', $domain, '192.0.2.5', '198.51.100.9', 'US', 'UDP', '192.0.2.1', 'em0', ...$said]);
		} finally {
			$html = (string) ob_get_clean();
			foreach (array_keys($globals) as $name) {
				$GLOBALS[$name] = $prior[$name] ?? NULL;
			}
		}
		return preg_match_all('/id="DNSBLWT\|([^"]*)"/', $html, $m) ? $m[1] : [];
	}

	/** Issue #6531: a DNS Reply row knows its policy, as a DNSBL row does: a name that only the policy allows has the trash for it, and a name that no list allows has the "+" that blocks. */
	public function testAReplyRowOfAPolicyHasTheTrashOfThePolicy(): void
	{
		self::store(['Both' => ['Shared' => ['Permit', "shop.example\r\n.wide.example", '']], 'Base' => ['Everybody' => ['Permit', 'all.example', '']]]);
		self::policies(['Both'], [], ['Both']);

		$this->assertSame(['delete_domain|shop.example||' . self::KIDS], self::replyIcons('Shop.example', [self::KIDS, 'permit', 'shop.example', 'EasyList', 'DNSBL_Ads', 'shop.example']));
		$this->assertSame(['dnsbl_add|a.wide.example'], self::replyIcons('a.wide.example', [self::KIDS, 'permit', '.wide.example']), "only a name's own entry counts, as for Baseline");
		$this->assertSame(['delete_domain|all.example'], self::replyIcons('all.example', [self::KIDS, 'safesearch', 'all.example']), "Baseline's");
		$this->assertSame(['dnsbl_add|free.example'], self::replyIcons('free.example', [self::KIDS, 'noaaaa', 'free.example']), 'nothing blocked it');
		$this->assertSame(['dnsbl_add|shop.example'], self::replyIcons('shop.example', []), 'a row of Baseline');
		$this->assertSame(['dnsbl_add|shop.example'], self::replyIcons('shop.example', ['aaaaaaaa-aaaa-4aaa-8aaa-000000000009', 'permit', 'shop.example']), 'a deleted policy');
		$this->assertSame(['delete_domain|all.example'], self::replyIcons('all.example', ['aaaaaaaa-aaaa-4aaa-8aaa-000000000009', 'permit', 'all.example']), "a deleted policy has Baseline's");
		self::policies([], [], [], TRUE);
		$this->assertSame(['delete_domain|all.example'], self::replyIcons('all.example', [self::KIDS, 'bypass', '']), "a policy with Bypass All has Baseline's");
	}

	#[TestWith(['lan'])]
	#[TestWith(['192.0.2.8'])]
	#[TestWith(['2001:db8::8'])]
	public function testTheReplyTrashRemovesTheOfferedExactPermit(string $name): void
	{
		self::store(['Office' => ['Allow' => ['Permit', "{$name}\r\nkeep.example", '']]]);
		$this->assertSame(["delete_domain|{$name}"], self::replyIcons($name, []));
		$this->assertStringContainsString("Removed [ {$name} ]", $this->trash($name, 'delete_domain', ['table' => '']));
		$this->assertSame(['keep.example'], self::texts()['Allow']);
	}

	public function testEntryDeleteRejectsControlBytesAndTrimsPaddedIps(): void
	{
		self::store(['Office' => ['Allow' => ['Permit', "192.0.2.8\r\nkeep.example", '']]]);
		$this->assertSame(pfb_text('reports.error.delete_value'), $this->trash("lan\x00", 'delete_domain', ['table' => '']));
		$this->assertStringContainsString('Removed [ 192.0.2.8 ]', $this->trash(' 192.0.2.8 ', 'delete_domain', ['table' => '']));
		$this->assertSame(['keep.example'], self::texts()['Allow']);
	}

	/** Issue #6531: an unlock holds for every client, so the "+" of the panel allows the domain in Baseline, and says so where a Group Policy can still block it. */
	public function testThePlusOfAnUnlockedDomainSaysThatItIsForBaseline(): void
	{
		$plus = static fn(): string => pfb_alerts_unlocked_entry_actions('dnsbl', 'ads.example', 'DNSBL', [])['supp'];
		$this->assertStringNotContainsString('Baseline', $plus(), 'no Group Policy');
		self::policies([], [], [], TRUE);
		$clients = pfb_core_policy_clients_settings();
		pfb_policy_clients_put($clients, ['policies' => array_slice($clients['policies'], 0, 1)] + $clients);
		$this->assertStringNotContainsString('Baseline', $plus(), 'a policy with Bypass All blocks nothing');
		self::policies([], [], []);
		$this->assertStringContainsString('allows the domain in Baseline', $plus());
		$this->assertStringContainsString('Custom List', $plus());
		$this->assertStringContainsString('"DNSBLWT|add|ads.example|DNSBL"', $plus());
		$this->assertStringNotContainsString('Baseline', pfb_alerts_unlocked_entry_actions('ip', '192.0.2.1', 'pfB_A_v4', [])['supp'], 'an IP');
	}

	/** Issue #6111: Core refuses a policy with Bypass All that also has a DNSBL group, so an old row of one offers nothing and "+" from an old page saves nothing. */
	public function testAPolicyWithBypassAllGetsNoGroup(): void
	{
		self::store(['Ads' => ['EasyList' => ['Deny', NULL, '']]]);
		self::policies([], [], [], TRUE);
		$this->assertSame([[], FALSE, ''], self::icons([2 => 'ads.shop.example', 6 => 'Ads', 7 => 'shop.example', 8 => 'EasyList', 14 => self::KIDS]));
		$this->assertStringContainsString('not added', $this->allow('x.example.com', ['dnsbl_policy' => self::KIDS]));
		$this->assertSame([[], []], [self::texts(), $GLOBALS['pfb_test_write_config_calls']]);
	}

	/** Issue #6111: everyone gets the domain by Baseline, and no list that blocks it loses it: another policy can use that list. */
	public function testAPolicysRowAllowsEveryoneAndKeepsEveryBlock(): void
	{
		self::store(['Both' => ['Stop' => ['Deny', 'www.shop.example.com', '']], 'Ads' => ['EasyList' => ['Deny', NULL, '']]]);
		self::policies(['Ads'], ['Both'], []);
		$this->allow('shop.example.com', ['dnsbl_policy' => 'everyone']);
		$this->assertSame(['Stop' => ['www.shop.example.com'], 'User_DNSBL_Whitelist' => ['shop.example.com', 'www.shop.example.com']], self::texts());
		$this->assertSame(['Kids & Co' => ['Ads'], 'Guests' => ['Both']], self::uses()['used']);
	}

	/** Issue #6111: the TLD Exclusion List is Baseline's, so a request for a policy never writes it. */
	public function testAPolicyNeverWritesTheTldExclusionList(): void
	{
		self::store(['Ads' => ['EasyList' => ['Deny', NULL, '']]]);
		self::policies(['Ads'], [], []);
		$this->allow('x.example.com', ['dnsbl_policy' => self::KIDS, 'dnsbl_exclude' => 'true']);
		$this->assertSame('', (string) PfbConfig::read('dnsbl/tld_wildcard_exclusion'));
		$this->assertSame(['Allow_Kids_Co_custom'], array_keys(self::texts()));
	}

	/** Issue #6111: what Baseline allows hides no "+" on a row that the user's own list blocked in the policy; the policy's own entry for a CNAME target counts. */
	public function testWhichEntriesCountForARowOfAPolicy(): void
	{
		self::store(['Strict' => ['Stop' => ['Deny', 'shop.example', '']], 'Base' => ['Everybody' => ['Permit', '.shop.example', '']], 'Mine' => ['Own' => ['Permit', '.tracker.example', '']]]);
		self::policies(['Strict', 'Mine'], [], ['Strict', 'Mine']);
		$row = [2 => 'ads.shop.example', 6 => 'Strict', 7 => 'shop.example', 8 => 'Stop', 14 => self::KIDS];
		$this->assertSame(['add|ads.shop.example|Stop||' . self::KIDS], self::icons($row)[0]);
		$this->assertSame(['delete_domainwildcard|.tracker.example||' . self::KIDS], self::icons([5 => 'TLD_CNAME', 7 => 'tracker.example'] + $row)[0]);
	}

	/** Issue #6111: trash also takes out the other forms of the name, so its title names who had one of those, and the answer says what the policy still allows. */
	public function testTheTrashOfAPolicyNamesEveryoneWhoLosesAForm(): void
	{
		self::store(['Mine' => ['Own' => ['Permit', '.mart.example', '']], 'Both' => ['Shared' => ['Permit', "www.mart.example\r\n.example", '']], 'Ads' => ['EasyList' => ['Deny', NULL, '']]]);
		self::policies(['Mine', 'Both', 'Ads'], ['Both'], ['Mine', 'Both']);
		[$ids, , $title] = self::icons([2 => 'ads.mart.example', 6 => 'Ads', 7 => 'mart.example', 8 => 'EasyList', 14 => self::KIDS]);
		$this->assertSame(['delete_domainwildcard|.mart.example||' . self::KIDS], $ids);
		$this->assertStringContainsString('(also allows it for: Guests)', $title);

		$this->assertStringContainsString('still allowed: a Custom List on Permit has [ .example ]', $this->trash('.mart.example', 'delete_domainwildcard', ['dnsbl_policy' => self::KIDS]));
		$this->assertSame(['Own' => [], 'Shared' => ['.example']], self::texts());
	}

	/** Issue #6111: trash also takes out the CNAME targets that "+" added for the name, so its title names who had one of those. */
	public function testTheTrashOfAPolicyNamesEveryoneWhoLosesACnameTarget(): void
	{
		self::store(['Mine' => ['Own' => ['Permit', 'mart.example', '']], 'Both' => ['Shared' => ['Permit', 'edge.example.net # CNAME for (mart.example)', '']]]);
		self::policies(['Mine', 'Both'], ['Both'], ['Mine', 'Both']);
		$this->assertSame('(also allows it for: Guests)', pfb_policy_entry_audience(self::KIDS, 'mart.example'));
		$this->trash('mart.example', 'delete_domain', ['dnsbl_policy' => self::KIDS]);
		$this->assertSame(['Own' => [], 'Shared' => []], self::texts());
	}
}
