# Glossary for translators

What the terms of the interface mean **in pfBlockerNG**. Many of them have an everyday meaning that is wrong here. Read this before you
translate `en.json`; [interface-texts.md](interface-texts.md) says how to add a language.

- **Key** is one text of `en.json` that uses the term in this meaning.
- Use one word for one term on every page. The glossary gives no translations, except for
  [what a firewall does with a connection](#what-a-firewall-does-with-a-connection): each language chooses its own words.
- A bold name in a help text is the label of a page, field or button. Translate it exactly as you translate that label.

## Lists

| Term | Meaning here | Do not mix up with | Key |
| --- | --- | --- | --- |
| Feed | A list of addresses or domains that pfBlockerNG downloads and reads again when it changes. | A news feed or a stream. | `feeds.help` |
| Predefined feed | A feed that pfBlockerNG offers. Its address follows the feeds catalog. | A feed that is already in use. | `feed.kind.catalog` |
| Own version | A copy of a predefined feed that the user changed. It no longer follows the catalog. | A version number. | `feed.kind.variant` |
| Feeds catalog | The list of all predefined feeds. pfBlockerNG looks for a new one each day. | The feeds of this firewall. | `feeds.catalog.updates.help` |
| Custom List | A feed whose content the user types. Nothing is downloaded. The code calls it a custom source. | A web address that the user typed: that is an own feed. **Custom Source Address**: that is the source of a firewall rule. | `feeds.help.source` |
| Group | Feeds and other entries that are used together, with one action or one name. There are IP groups and DNSBL groups. | A User Group, which holds clients. | `group.help.entries` |
| Entry | In a group: one feed, country, AS number or category. In a list: one line. | The act of entering. | `group.section.entries` |
| Category | A ready-made set of domains about one subject from a category provider, on **DNSBL Category**. | A group. | `category.providers.help` |
| Credential set | The login, key or token of one feed provider, stored once for all its feeds. | A certificate. | `credentials.help` |
| Pre-Process Script | Changes a downloaded feed before it is read. | A hook. | `feed.script.pre.warning` |
| Post-Process Script | Runs after a feed is read, on a copy. It adds and removes no entries. | A hook. | `feed.script.post` |
| List script | A script for one feed: pre-process or post-process. | A hook. | `hooks.lists.new` |
| Hook | A script of the user that runs at one point of every Update. | A list script. | `hooks.about` |
| TOP1M | A public list of the most visited domains. It keeps feeds from blocking them. | A list to block. | `dnsbl.top1m.help.scope` |

## Blocking and allowing

| Term | Meaning here | Do not mix up with | Key |
| --- | --- | --- | --- |
| Deny | Block. **Inbound**, **Outbound** and **Both** give the direction of the connection. | Refusing a form. | `group.action.help.deny` |
| Permit | Allow, also when another list blocks. | A permission of a user account. | `group.help.permit` |
| Match | An action that only logs the traffic. It blocks and allows nothing. | "Fits", the everyday meaning. | `group.action.help.match` |
| Exempt (action of a group) | Takes the addresses of the group out of the block lists of all IP groups. Creates no rule. | **Permit**, which creates a rule that allows. | `ip.reserved_filter.help.exempt` |
| Exempt (Zero Trust) | A connection that Zero Trust does not look at. | The action **Exempt**. | `dnsbl.zta_mode.help.exempt` |
| Whitelist | To put a domain or address where it is allowed, usually in a Custom List set to **Permit**. | A separate list: there is none with this name. | `reports.whitelist.confirm` |
| Unlock, Block Again | Unlock: stop blocking a domain or address for a short time. Block Again: end that early. | Access to an account or a file. | `reports.unlock.duration.help` |
| Lock | Block a domain for a short time although a Custom List allows it. | A lock on a file. | `reports.icon.end_lock` |
| De-Duplication | An address that several Deny lists have stays in only one of them. | Deleting the address: it stays blocked. | `ip.deduplication.help` |
| Reputation | Can block a whole `/24` range if the lists have more entries in it than the limit. | A score of one address. | `reputation.help` |
| Max, pMax, dMax | The three searches of Reputation: each list alone, all lists together, and all lists with an action of its own for the excluded countries. | A maximum number: that is **Max Setting**. | `reputation.collective.help.block` |
| Placeholder IP | An address that nobody uses, written into a list that would be empty. | The grey example text in a field. | `ip.placeholder.help.purpose` |
| CIDR Limit | The largest range that a downloaded list may block. A broader one is reduced to one address. | A limit on the number of addresses. | `ip.cidr_limit.ipv4.help` |
| Alias | A named list of addresses in pfSense that firewall rules use. | A second name for a person or host. | `group.help.alias` |
| Automatic rule, auto rule | A firewall rule that pfBlockerNG writes itself. | The rules of the user. | `rules.action.help.automatic.label` |
| State | An open connection that the firewall remembers. **Kill States** closes it: on **IP** for all IP groups, and a group can turn it off for itself. | The condition of something, as in `dns.status.state`. | `ip.kill_states.help` |

## DNS

| Term | Meaning here | Do not mix up with | Key |
| --- | --- | --- | --- |
| DNSBL | Blocking by domain name: a blocked name gets no usable answer. | Mail block lists, for which the word is also used. | `dnsbl.block_response.help` |
| DNSBL IPs | The IP addresses found in domain feeds. The firewall can block them. | The IP groups. | `policy.order.firewall_rules` |
| pfB-DNS | The DNS server of pfBlockerNG. The name is not translated. | The DNS Resolver of pfSense. | `dns.mode.help` |
| DNS Resolver, Unbound | The DNS server of pfSense. | pfB-DNS. | `dns.mode.help.unbound` |
| Upstream | The servers that pfB-DNS asks when it does not know the answer itself. | An upload. | `dns.upstreams.none` |
| Upstream block | Another DNS server already blocked the name. | A block by pfBlockerNG. | `dns.mode.help.unbound` |
| Standalone | pfB-DNS answers without the DNS Resolver, which is stopped. | A firewall without a second one. | `dns.mode.help.standalone` |
| Resolver VIP | A virtual IP address only for the DNS service. | An important person. | `dns.listen_vip.help.uses` |
| Block Response | The answer that a client gets for a blocked name. | Whether the block is logged, which is **Log Blocks**. | `dnsbl.block_response.help` |
| Null address | The answer to a blocked name is the address `0.0.0.0` or `::`. | "No address", which is NODATA. | `dnsbl.block_response.null` |
| DNS reply | The answer of a DNS server. | An answer of a person, or of a web server. | `dns.reply_log.help` |
| Wildcard Blocking | Blocks a domain together with all its subdomains. | The character `*`: it is not typed here. | `dnsbl.tld_exclusions.help` |
| TLD Allow | Allows only the domains whose last part is selected, and those of an allowed shared-hosting suffix such as `github.io`. | A list to block. | `dnsbl.tld_allow.help` |
| No AAAA | Leaves the IPv6 addresses out of the DNS answers for the listed domains. | Blocking a domain. | `group.action.no_aaaa` |
| TLD | The last part of a domain name, such as `com` or `uk`. | A domain such as `example.com`. | `dnsbl.tld_allow.help` |
| Shared-hosting suffix, PSL PRIVATE | A domain under which many people have their own names, such as `github.io`. | A private network or private DNS. | `dnsbl.psl_private.include.help.apex` |
| Confusable | A name with letters of several scripts that look alike, made to deceive. | "Unclear". | `dnsbl.idn.help.confusable` |
| SafeSearch | The filter for adult content of a search engine. The name is not translated. | A setting of pfBlockerNG's own search. | `safesearch.enable.help` |
| DNS Bypass Prevention | Keeps clients from using other DNS servers. | **Bypass All**, which is allowed on purpose. | `dnsbl.bypass_prevention.section` |

## Policies and Zero Trust

| Term | Meaning here | Do not mix up with | Key |
| --- | --- | --- | --- |
| Client | A device that uses this firewall. | A customer, or a program. | `policy.user_groups.intro.client` |
| User | A person or a device, with all its addresses. | An account of pfSense. | `policy.user_groups.intro.user` |
| User Group | Users, addresses and networks for which the same policy applies. | An IP group or a DNSBL group. | `policy.user_groups.intro.group` |
| Group Policy | DNS rules for the clients of its User Groups. | The Group Policy of Windows. | `policy.intro` |
| Baseline | The last policy, which applies to every client. | A measurement to compare with. | `policy.order.baseline` |
| Next policy decides | A choice: this policy says nothing about the feature, and the next policy of the client does. | An order to the next policy. | `policy.features.help.fallthrough` |
| Bypass All | No later policy and not Baseline blocks anything for these clients. | **Exempt**. | `dnsbl.bypass_clients.help` |
| Schedule | The times at which a policy applies. | **Default Schedule**, the times of the Updates. | `policy.schedule.help` |
| Zero Trust | A device may connect only to addresses that pfB-DNS gave it. | A lack of trust in a person. | `policy.zta_mode.help.off` |
| Tag only, Log, Reject | The modes of Zero Trust: mark the connections, also log them, also reject them. | **Block**, which drops without an answer. | `dnsbl.zta_mode.help.enforce` |

## Updates, reports and other services

| Term | Meaning here | Do not mix up with | Key |
| --- | --- | --- | --- |
| Update | The run that downloads the feeds, builds the lists and applies saved changes. | A new version of the package, which is on **Software**. | `general.apply` |
| Force Download, Process Again | Download again, or process all lists again, although nothing seems to have changed. | Using force against an error. | `update.download.help.fails` |
| Download once | A feed that is downloaded once and then kept. | A download that is started by hand. | `feed.state.help.hold` |
| Certificate check | Whether the server of a feed proves with its certificate that it is the right one. | A check of the feed's content. | `feed.skip_cert.label` |
| Event | One entry of a report: a block, a permit, a match or a DNS reply. | An appointment. | `reports.event.ip_block` |
| Alerts | The report of the latest events. | A warning that is sent. | `dnsbl.block_log.help` |
| Threat source | A website with information about an address or domain. | The attacker. | `reports.icon.lookup_ip` |
| Sender, receiver | The two firewalls of a sync. Seen from one of them, the other is also called the peer. | The sender of a mail. | `sync.scope.help.dot` |
| Sync Scope | Which settings are copied to the other firewalls. | **Run Scope**, which lists an Update covers. | `dns.pfb_dns.help.ha.scope` |
| Safe mode | pfBlockerNG stopped too often, so it only does DNS now. | A safe way to work. | `general.safe_mode` |
| pfBlockerNG service, Core | The program `pfb_core`, which runs in the background. | The package as a whole. | `core.error.no_answer` |
| Decision (CrowdSec) | What CrowdSec orders for an address: a ban or a captcha. | The **decision cache** of DNSBL, which keeps results for domains. | `crowdsec.lookup.help` |
| Engine, bouncer, LAPI | Parts of CrowdSec: it detects, it blocks, and the interface between them. Use CrowdSec's own words. | An engine of a car, or a door keeper. | `crowdsec.api_key.help` |
| Fail-open, fail-closed | What happens when a check gives no answer: the request passes, or it is refused. | A failure that is open or solved. | `crowdsec.appsec_failure_action.help` |

## What a firewall does with a connection

French and Brazilian Portuguese, from a survey of pfSense, OPNsense, Debian and other technical texts in both languages. A native Brazilian
confirmed "rejeitar" and "bloquear". For another language, look the verbs up in the same way and add them here.

| Verb | What happens | French | Brazilian Portuguese |
| --- | --- | --- | --- |
| Reject | The connection is discarded, and the sender gets an answer. | rejeter, never "refuser" | rejeitar, the opposite of "aceitar" |
| Block, drop | The connection is discarded, and the sender gets no answer. | Label: Bloquer. Explanation: "supprimé silencieusement" or "ignoré silencieusement", never "rejeté" | Label: Bloquear. Explanation: "descartado silenciosamente" |
| Deny | Blocked or rejected, as **Rule Action** says. | refuser | negar |
| Permit, pass, accept | The connection goes through. | autoriser, or "accepter" | permitir, or "aceitar" for a connection |

- Never use one word for both block and reject on one page.
- Where a text names an action of pfSense itself, use the label of pfSense in that language. For Pass, that is "Autoriser" and "Liberar".
- "Refuser" and "recusar" are right for what is not a firewall rule, for example a web request that HAProxy does not let through.

## One word with two meanings

| Word | Meanings | Keys |
| --- | --- | --- |
| source | Where a feed comes from. In firewall rules and reports, the address that starts the connection. | `feed.error.address.not_allowed`, `reports.column.source` |
| bypass | To pass the DNS filter: on purpose (**Bypass All**) or not wanted (**DNS Bypass Prevention**). | `policy.bypass_all.label`, `dnsbl.bypass_prevention.section` |
| state | A connection in the firewall, or the condition of a service. | `group.states.help`, `dns.status.state` |
| exempt | An action of a group, or a connection that Zero Trust leaves alone. | `rules.action.exempt`, `policy.zta_exempt.label` |
| decision | An order of CrowdSec, or a result that DNSBL keeps. | `crowdsec.lookup.help`, `dnsbl.decision_cache.help` |

## Two names for one thing

Use one word for both.

| Names | Keys |
| --- | --- |
| **Zero Trust** and **pfB-ZTA** | `policy.zta.title`, `dnsbl.zta_mode.aria` |

## Words that stay as they are

Do not translate these in any language:

- **Network terms:** IP, IPv4, IPv6, CIDR, ASN, MAC, WAN, LAN, NAT, VIP, VPN, URL, HTTP, TLS.
- **DNS terms:** DNS, DNSBL, DoT, DoH, DoQ, DDR, TLD, IDN, CNAME, PTR, `A`, `AAAA`, NXDOMAIN, NODATA, TTL.
- **Names of products and services:** pfSense, pfBlockerNG, pfB-DNS, pfB-ZTA, CrowdSec, HAProxy, GeoIP, MaxMind, SafeSearch, TOP1M,
  Starlark, Python.
- **Everything in backticks**, and the values of settings that stand in a file or a command.

## Names of pfSense

These are pages, menus and fields of pfSense. Use the words of pfSense's own translation, so that the user finds them. If pfSense shows a name
in English in your language, leave it in English.

| Name | Key |
| --- | --- |
| **DNS Resolver** | `dns.listen_vip.help.uses.resolver` |
| **Firewall Rules**, **Firewall Aliases** | `common.links.rules`, `common.links.aliases` |
| **Firewall Schedules** | `policy.schedule.help.link` |
| **Status > Services** | `dns.not_in_use` |
| **System > General Setup** | `dns.mode.help.fallback.system` |
| **System > High Availability Sync** | `sync.mode.help.auto` |
