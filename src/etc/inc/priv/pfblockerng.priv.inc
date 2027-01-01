<?php
/*
 * pfblockerng.priv.inc
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2008-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2015-2023 BBcan177@gmail.com
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

global $priv_list;

// Issue #6691: pfSense loads this file on every page of the firewall, so the texts of the language files (i18n/) stand here too, and only
// here are they not read from there. tests/php/PrivilegeTextsTest.php refuses a difference. A language without a row has the English texts.
// config.xml stores the key of a privilege, never its name: do not rename a key.
$priv_list = array_replace($priv_list ?? array(), (static function (): array {
	$texts = array(
		'en' => array(
			'page-firewall-pfblockerng' => array('name' => 'WebCfg - Firewall: pfBlockerNG', 'descr' => 'Allow access to the pages of pfBlockerNG'),
			'page-dashboard-pfblockerng' => array('name' => 'WebCfg - Dashboard Widget (pfBlockerNG)', 'descr' => 'Allow access to the dashboard widget of pfBlockerNG'),
		),
		'fr' => array(
			'page-firewall-pfblockerng' => array('name' => 'WebCfg - Pare-feu : pfBlockerNG', 'descr' => 'Permettre l\'accès aux pages de pfBlockerNG'),
			'page-dashboard-pfblockerng' => array('name' => 'WebCfg - Widget du tableau de bord (pfBlockerNG)', 'descr' => 'Permettre l\'accès au widget de pfBlockerNG sur le tableau de bord'),
		),
		'pt_BR' => array(
			'page-firewall-pfblockerng' => array('name' => 'WebCfg - Firewall: pfBlockerNG', 'descr' => 'Permitir acesso às páginas do pfBlockerNG'),
			'page-dashboard-pfblockerng' => array('name' => 'WebCfg - Widget do painel (pfBlockerNG)', 'descr' => 'Permitir acesso ao widget do pfBlockerNG no painel'),
		),
	);
	$language = (string) config_get_path('system/language', '');
	return $texts[$language] ?? $texts[explode('_', $language)[0]] ?? $texts['en'];
})());

// issue #1669 Part B / ADR-12 post-acceptance addendum (2026-07-24): DELIBERATELY do
// NOT add "pfblockerng/pfblockerng_edit_hooks.php*" to page-firewall-pfblockerng's
// match list below. That page (the gated "Edit Hooks" hook-script authoring editor)
// is guarded by its own in-page isAllowedPage('diag_command.php') check instead --
// only 'page-all' / a full admin can ever reach it, because with no match entry here
// no scoped pfBlockerNG-page privilege routes a request to that URL through pfSense's
// own framework guard at all. This keeps the ADR-12 addendum's picker-trust-boundary
// guarantee: a user holding only the ordinary pfBlockerNG page privileges stays unable
// to author or edit hook content -- they can still PICK a vetted file on the Hooks tab
// (pfblockerng_hooks.php, matched below, unchanged). Pinned by
// EditHooksPageWiringTest::testPrivIncDoesNotMatchThisPage() -- do not "complete" this
// list by adding the edit-hooks page.
$priv_list['page-firewall-pfblockerng']['match'] = array();
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_general.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_ip.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_dnsbl.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_dns.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_dns_general.php*";
// issue #1732: scoped operators need framework reach for lang=regex; the sh/py langs
// are refused by the endpoint's own diag_command.php gate (deliberately unlike
// pfblockerng_edit_hooks.php above, which stays out of this list entirely).
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_lint.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_update.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_software.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_hooks.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_alerts.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_feeds.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_feed_edit.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_credentials.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_user_groups.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_group_policies.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_log.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_diagnostics.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_sync.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_crowdsec.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_crowdsec_status.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_category.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_category_edit.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_reputation.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_Top_Spammers.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_Africa.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_Antarctica.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_Asia.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_Europe.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_North_America.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_Oceania.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_South_America.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_Proxy_and_Satellite.php";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_blacklist.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_threats.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_safesearch.php*";
$priv_list['page-firewall-pfblockerng']['match'][] = "pfblockerng/pfblockerng_dns_status.php*";
// Never list core's wizard.php here, with any query: it is core's page, not package-scoped.
// Operators reach the pfBlockerNG wizard through core's own "WebCfg - Wizard Subsystem"
// privilege; the pages link it only when isAllowedPage() agrees (pfb_wizard_allowed()).
// Pinned by PrivPageMatchesTest::testNoPrivilegeAuthorisesCoreWizard().
$priv_list['page-firewall-pfblockerng']['match'][] = "widgets/widgets/pfblockerng.widget.php*";

$priv_list['page-dashboard-pfblockerng']['match'] = array();
$priv_list['page-dashboard-pfblockerng']['match'][] = "widgets/widgets/pfblockerng.widget.php*";
?>
