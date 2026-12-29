<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #6162: the wizard puts its default whitelist in a Custom Source, as the upgrade does with a DNSBL Whitelist. */
final class WizardWhitelistTest extends TestCase
{
	private const WIZARD = 'src/usr/local/www/wizards/pfblockerng_wizard.inc';

	#[TestWith(['on', ['ADs_Basic', 'User_DNSBL_Whitelist']])]
	#[TestWith(['', ['ADs_Basic']])]
	public function testTheDefaultWhitelistIsACustomSourceOfItsOwn(string $chosen, array $groups): void
	{
		if (!function_exists('pfb_wizard_group')) {
			eval(pfb_test_page_region(self::WIZARD, 'function pfb_wizard_group(', 'function step3_submitphpaction('));
		}
		$prior = array_intersect_key($GLOBALS, array_flip(['pfb', 'config']));
		try {
			$GLOBALS['config'] = ['pfblockerng_wizard' => ['step3' => ['suppression' => $chosen]]];
			$GLOBALS['pfb']['feeds'] = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/core/share/feeds.bundle';
			$feed_info_raw = pfb_feeds_catalog();
			$new_config = ['pfblockerngdnsblsettings' => ['config' => [['pfb_dnsbl' => 'on']]]];
			eval(pfb_test_page_region(self::WIZARD, "\$new_config['pfblockerngdns']['config'][0]['pfb_dns']", '// foreign structure: bulk wizard init writes'));
		} finally {
			foreach ($prior as $name => $value) {
				$GLOBALS[$name] = $value;
			}
		}
		$this->assertSame(['pfb_dnsbl' => 'on'], $new_config['pfblockerngdnsblsettings']['config'][0]);
		$this->assertSame($groups, array_column($new_config['pfblockernggroupsdnsbl']['config'], 'aliasname'));
		if ($chosen === '') {
			return;
		}
		$group = $new_config['pfblockernggroupsdnsbl']['config'][1];
		$source = array_column($new_config['pfblockerngfeedsdnsbl']['config'], NULL, 'id')[$group['item'][0]['feed']];
		$this->assertSame(['User_DNSBL_Whitelist', 'Permit', 'Enabled', 'unbound'], [$source['name'], $group['item'][0]['action'], $group['item'][0]['state'], $group['action']]);
		$text = base64_decode($source['text']);
		$this->assertStringContainsString("\ns3-1.amazonaws.com # CNAME for (s3.amazonaws.com)", $text);
		$this->assertSame([], preg_grep('/^\.?[a-z0-9-]+(\.[a-z0-9-]+)+( #.*)?$/', preg_split('/\s*\n/', trim($text)), PREG_GREP_INVERT), 'each line is one that a Custom Source reads');
	}
}
