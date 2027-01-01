<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #6162: the wizard puts its default whitelist in a Custom Source, as the upgrade does with a DNSBL Whitelist. */
final class WizardWhitelistTest extends TestCase
{
	private const WIZARD = 'src/usr/local/www/wizards/pfblockerng_wizard.inc';

	#[TestWith([TRUE, ['Ads', 'User_DNSBL_Whitelist']])]
	#[TestWith([FALSE, ['Ads']])]
	public function testTheDefaultWhitelistIsACustomSourceOfItsOwn(bool $dns, array $groups): void
	{
		$new_config = ['pfblockerngdnsblsettings' => ['config' => [['pfb_dnsbl' => 'on']]], 'pfblockerngfeedsdnsbl' => ['config' => []],
			'pfblockernggroupsdnsbl' => ['config' => [['aliasname' => 'Ads']]]];
		eval(pfb_test_page_region(self::WIZARD, '// Default DNSBL Whitelist', '// foreign structure: bulk wizard init writes'));
		$this->assertSame(['pfb_dnsbl' => 'on'], $new_config['pfblockerngdnsblsettings']['config'][0]);
		$this->assertSame($groups, array_column($new_config['pfblockernggroupsdnsbl']['config'], 'aliasname'));
		if (!$dns) {
			return;
		}
		$group = $new_config['pfblockernggroupsdnsbl']['config'][1];
		$source = array_column($new_config['pfblockerngfeedsdnsbl']['config'], NULL, 'id')[$group['item'][0]['feed']];
		$this->assertSame(['User_DNSBL_Whitelist', 'Permit', 'Enabled', 'unbound'], [$source['name'], $group['item'][0]['action'], $group['item'][0]['state'], $group['action']]);
		$text = base64_decode($source['text']);
		$this->assertStringContainsString("\ns3-1.amazonaws.com # CNAME for (s3.amazonaws.com)", $text);
		$this->assertSame([], preg_grep('/^\.?[a-z0-9-]+(\.[a-z0-9-]+)+( #.*)?$/', preg_split('/\s*\n/', trim($text)), PREG_GREP_INVERT), 'each line is one that a Custom List reads');
	}
}
