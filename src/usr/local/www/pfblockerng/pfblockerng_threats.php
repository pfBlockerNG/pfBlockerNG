<?php
/*
 * pfblockerng_threats.php
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2016-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2015-2024 BBcan177@gmail.com
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the \"License\");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an \"AS IS\" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

require('guiconfig.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');
// head.inc prints the browser title and the breadcrumb, so the request is read first; a refused one ends the page below it
$title = $heading = $host = $domain = $port = '';
$pfb_threat_error = NULL;
if (isset($_REQUEST['host'])) {
	if (!is_ipaddr($_REQUEST['host'])) {
		$pfb_threat_error = pfb_text_html('threats.error.ip');
	} else {
		$title	= pfb_text('threats.title.ip');
		$heading = pfb_text_html('threats.heading.ip');
		$host	= htmlspecialchars($_REQUEST['host']);
	}
}
elseif (isset($_REQUEST['domain'])) {
	// An underscore is valid in a DNS name (_dmarc, _sip._tcp), though not in the name of a host: it is checked as a letter
	if (!is_string($_REQUEST['domain']) || !filter_var(str_replace('_', 'a', $_REQUEST['domain']), FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) {
		$pfb_threat_error = pfb_text_html('threats.error.domain');
	} else {
		$title	= pfb_text('threats.title.domain');
		$heading = pfb_text_html('threats.heading.domain');
		$domain	= htmlspecialchars($_REQUEST['domain']);
	}
}
elseif (isset($_REQUEST['port'])) {
	if (!is_port($_REQUEST['port'])) {
		$pfb_threat_error = pfb_text_html('threats.error.port');
	} else {
		$title	= pfb_text('threats.title.port');
		$heading = pfb_text_html('threats.heading.port');
		$port	= htmlspecialchars($_REQUEST['port']);
	}
}
else {
	$pfb_threat_error = pfb_text_html('threats.error.none');
}

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.reports'));
pfb_global();
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_alerts.php' . pfb_alerts_default_page());
if ($pfb_threat_error === NULL) {
	$pgtitle[] = $title;
	$pglinks[] = '@self';
}
$shortcut_section = 'pfblockerng';
include('head.inc');

if ($pfb_threat_error !== NULL) {
	print_info_box($pfb_threat_error);
	exit;
}
?>

<div class="panel panel-default">
	<div class="panel-heading">
		<h4 class="panel-title"><?=$heading . "&emsp;{$host}{$domain}{$port}"?></h4>
	</div>
	<div>
		<p class="text-center"><br /><?=pfb_text_html('threats.note')?></p>
	</div>
	<div>
		<table class="table table-striped table-hover table-compact">
			<thead>
				<tr>
					<th width="20%"><!-- Icon field --></th>
					<th><!-- Threat Source Link --></th>
				</tr>
			</thead>
			<tbody>
				<?php if (isset($_REQUEST['host'])): ?>
				<!-- IP threat source links -->
				<tr>
					<td><span style="color: blue;"><?=pfb_text_html('threats.group.ip')?></span><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="http://www.ipvoid.com/scan/<?=$host;?>/">
						<?=pfb_text_html('threats.link.ipvoid')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://dnslytics.com/ip/<?=$host;?>/">
						<?=pfb_text_html('threats.link.dnslytics')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>	
					<td><a target="_blank" rel="noopener noreferrer" href="http://www.ip-tracker.org/locator/ip-lookup.php?ip=<?=$host;?>">
						<?=pfb_text_html('threats.link.ip_tracker')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.fortiguard.com/webfilter?q=<?=$host;?>&version=8">
						<?=pfb_text_html('threats.link.fortiguard')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.projecthoneypot.org/ip_<?=$host;?>">
						<?=pfb_text_html('threats.link.project_honeypot')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.virustotal.com/en/ip-address/<?=$host;?>/information">
						<?=pfb_text_html('threats.link.virustotal_info')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.trustedsource.org/en/feedback/url">
						<?=pfb_text_html('threats.link.trusted_score_mcafee')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://opentip.kaspersky.com/<?=$host;?>/">
						<?=pfb_text_html('threats.link.kaspersky_threat_intelligence')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://sitecheck.sucuri.net/results/<?=$host;?>">
						<?=pfb_text_html('threats.link.sucuri_sitecheck')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://isc.sans.edu/ipinfo.html?ip=<?=$host;?>">
						<?=pfb_text_html('threats.link.internet_storm_center')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://isc.sans.edu/api/ip/<?=$host;?>">
						<?=pfb_text_html('threats.link.internet_storm_center_api_summary')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.mywot.com/en/scorecard/<?=$host;?>">
						<?=pfb_text_html('threats.link.web_of_trust_wot_scorecard')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://quttera.com/sitescan/<?=$host;?>">
						<?=pfb_text_html('threats.link.quttera')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.iblocklist.com/search.php?string=<?=$host;?>">
						<?=pfb_text_html('threats.link.i_block_list')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.threatminer.org/host.php?q=<?=$host;?>">
						<?=pfb_text_html('threats.link.threatminer')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.threatcrowd.org/ip.php?ip=<?=$host;?>">
						<?=pfb_text_html('threats.link.threat_crowd')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.shodan.io/search?query=<?=$host;?>">
						<?=pfb_text_html('threats.link.shodan')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="http://viewdns.info/reverseip/?host=<?=$host;?>&t=1">
						<?=pfb_text_html('threats.link.viewdns_info_reverse_ip_lookup')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://support.proofpoint.com/rbl-lookup.cgi?ip=<?=$host;?>">
						<?=pfb_text_html('threats.link.proofpoint_dynamic_reputation_ip_lookup')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="http://www.reputationauthority.org/lookup.php?ip=<?=$host;?>">
						<?=pfb_text_html('threats.link.watchguard_reputation_authority')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.robtex.com/ip-lookup/<?=$host;?>">
						<?=pfb_text_html('threats.link.robtex_ip_blacklists')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.talosintelligence.com/reputation_center/lookup?search=<?=$host;?>">
						<?=pfb_text_html('threats.link.talos_threat_intelligence')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://censys.io/ipv4/<?=$host;?>">
						<?=pfb_text_html('threats.link.censys_search_engine')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://securitytrails.com/list/ip/<?=$host;?>?page=1">
						<?=pfb_text_html('threats.link.securitytrails')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://pulsedive.com/indicator/?ioc=<?=base64_encode($host);?>">
						<?=pfb_text_html('threats.link.pulsedive')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.abuseipdb.com/check/<?=$host;?>">
						<?=pfb_text_html('threats.link.abuseipdb')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://bgp.he.net/ip/<?=$host;?>">
						<?=pfb_text_html('threats.link.hurricane_electric_bgp_toolkit')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://myip.ms/info/whois/<?=$host;?>">
						<?=pfb_text_html('threats.link.myip_ms')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://viz.greynoise.io/query/?gnql=ip%3A<?=$host;?>">
						<?=pfb_text_html('threats.link.grey_noise')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://api.mnemonic.no/pdns/v3/<?=$host;?>">
						<?=pfb_text_html('threats.link.mnemonic_passivedns_api')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://api.stopforumspam.org/api?ip=<?=$host;?>">
						<?=pfb_text_html('threats.link.stop_forum_spam')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://onyphe.io/search/?query=<?=$host;?>">
						<?=pfb_text_html('threats.link.onyphe')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="http://rbluri.interserver.net/ip.php?ip=<?=$host;?>">
						<?=pfb_text_html('threats.link.interserver_net')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://spyse.com/target/ip/<?=$host;?>">
						<?=pfb_text_html('threats.link.spyse_com')?></a></td>
				</tr>

				<br />

				<!-- Mail Server threat source links -->
				<tr>
					<td><span style="color: blue;"><?=pfb_text_html('threats.group.mail')?></span><i class="fa-solid fa-envelope pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://senderscore.org/lookup.php?lookup=<?=$host;?>&ipLookup=Go">
						<?=pfb_text_html('threats.link.senderscore')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-envelope pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.spamhaus.org/query/bl?ip=<?=$host;?>">
						<?=pfb_text_html('threats.link.spamhaus_blocklist')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-envelope pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.spamcop.net/w3m?action=checkblock&ip=<?=$host;?>">
						<?=pfb_text_html('threats.link.spamcop_blocklist')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-envelope pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="http://multirbl.valli.org/lookup/<?=$host;?>.html">
						<?=pfb_text_html('threats.link.multirbl_rbl_lookup')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-envelope pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3a<?=$host;?>&run=toolpage">
						<?=pfb_text_html('threats.link.mxtoolbox')?></a></td>
				</tr>

				<?php elseif ($_REQUEST['domain']): ?>

				<!-- Domain threat source links -->
				<tr>
					<td><?=pfb_text_html('threats.group.domain')?><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.talosintelligence.com/reputation_center/lookup?search=<?=$domain;?>">
						<?=pfb_text_html('threats.link.talos_threat_intelligence')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://safeweb.norton.com/report/show?url=<?=$domain;?>">
						<?=pfb_text_html('threats.link.norton_safe_web')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://opentip.kaspersky.com/<?=$domain;?>/">
						<?=pfb_text_html('threats.link.kaspersky_threat_intelligence')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.herdprotect.com/domain-<?=$domain;?>.aspx">
						<?=pfb_text_html('threats.link.herdprotect')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://sitecheck.sucuri.net/results/<?=$domain;?>">
						<?=pfb_text_html('threats.link.sucuri')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://dnslytics.com/domain/<?=$domain;?>">
						<?=pfb_text_html('threats.link.dnslytics')?></a></td>
				</tr>
				<tr>
                                        <td><i class="fa-solid fa-globe pull-right"></i></td>
                                        <td><a target="_blank" rel="noopener noreferrer" href="https://transparencyreport.google.com/safe-browsing/search?url=<?=$domain;?>">
                                                <?=pfb_text_html('threats.link.google_safebrowsing')?></a></td>
                                </tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://yandex.com/safety/?url=<?=$domain;?>">
						<?=pfb_text_html('threats.link.yandex_safe_browsing')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://toolbar.netcraft.com/site_report?url=<?=$domain;?>">
						<?=pfb_text_html('threats.link.netcraft_site_report')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.threatminer.org/domain.php?q=<?=$domain;?>">
						<?=pfb_text_html('threats.link.threatminer')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.trustedsource.org/en/feedback/url">
						<?=pfb_text_html('threats.link.trusted_score_mcafee')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.threatcrowd.org/domain.php?domain=<?=$domain;?>">
						<?=pfb_text_html('threats.link.threat_crowd')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://api.mnemonic.no/pdns/v3/<?=$domain;?>">
						<?=pfb_text_html('threats.link.mnemonic_passivedns_api')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://urlscan.io/domain/<?=$domain;?>">
						<?=pfb_text_html('threats.link.url_scan')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.virustotal.com/en/domain/<?=$domain;?>/information/">
						<?=pfb_text_html('threats.link.virustotal')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://otx.alienvault.com/browse/pulses/?q=<?=$domain;?>&sort=-modified">
						<?=pfb_text_html('threats.link.otx_alienvault')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="http://viewdns.info/reverseip/?host=<?=$domain;?>&t=1">
						<?=pfb_text_html('threats.link.viewdns_info_reverse_domain_lookup')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="http://viewdns.info/iphistory/?domain=<?=$domain;?>">
						<?=pfb_text_html('threats.link.viewdns_info_domain_ip_history_lookup')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="http://www.reputationauthority.org/domain_lookup.php?ip=<?=$domain;?>">
						<?=pfb_text_html('threats.link.watchguard_reputation_authority')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.robtex.com/dns-lookup/<?=$domain;?>">
						<?=pfb_text_html('threats.link.robtex_summary')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://pgl.yoyo.org/adservers/details.php?hostname=<?=$domain;?>">
						<?=pfb_text_html('threats.link.yoyo_domain_lookup')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://censys.io/domain?q=<?=$domain;?>">
						<?=pfb_text_html('threats.link.censys_search_engine')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://securitytrails.com/domain/<?=$domain;?>/dns">
						<?=pfb_text_html('threats.link.securitytrails')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.google.ca/search?q=site%3A<?=$domain;?>">
						<?=pfb_text_html('threats.link.google_site_search')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://pulsedive.com/indicator/?ioc=<?=base64_encode($domain);?>">
						<?=pfb_text_html('threats.link.pulsedive')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.abuseipdb.com/check/<?=$domain;?>">
						<?=pfb_text_html('threats.link.abuseipdb')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.fortiguard.com/webfilter?q=<?=$domain;?>&version=8">
						<?=pfb_text_html('threats.link.fortiguard')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.shodan.io/search?query=<?=$domain;?>">
						<?=pfb_text_html('threats.link.shodan')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://viz.greynoise.io/query/?gnql=<?=$domain;?>">
						<?=pfb_text_html('threats.link.grey_noise')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://onyphe.io/search/?query=<?=$domain;?>">
						<?=pfb_text_html('threats.link.onyphe')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="http://rbluri.interserver.net/domain.php?domain=<?=$domain;?>">
						<?=pfb_text_html('threats.link.interserver_net')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://spyse.com/target/domain/<?=$domain;?>">
						<?=pfb_text_html('threats.link.spyse_com')?></a></td>
				</tr>

			<?php else: ?>

				<!-- Port threat links -->
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://isc.sans.edu/port.html?port=<?=$port;?>">
						<?=pfb_text_html('threats.link.isc_internet_storm_center')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://www.speedguide.net/port.php?port=<?=$port;?>">
						<?=pfb_text_html('threats.link.speed_guide_port_database')?></a></td>
				</tr>
				<tr>
					<td><i class="fa-solid fa-globe pull-right"></i></td>
					<td><a target="_blank" rel="noopener noreferrer" href="https://en.wikipedia.org/wiki/List_of_TCP_and_UDP_port_numbers">
						<?=pfb_text_html('threats.link.wikipedia_list_of_tcp_udp_ports')?></a></td>
				</tr>

			<?php endif; ?>
			</tbody>
		</table>
	</div>
</div>

<?php include('foot.inc'); ?>
