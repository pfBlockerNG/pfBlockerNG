# Feeds catalog: credential sets and translations

The feeds catalog lists the feeds that the Feeds page offers. This note covers where it comes from, the credentials that a feed needs
(issue #4983), and its texts.

## The feeds bundle

[pfBlockerNG/feeds](https://github.com/pfBlockerNG/feeds) holds the catalog, the built-in list scripts and the texts, and releases them
as one signed file (issue #5692). The package ships a release as `src/usr/local/pkg/pfblockerng/core/share/feeds.bundle`. Core checks
it, takes the list scripts from it and serves the catalog and the texts through `GetFeedCatalog`
([core-api-protocol.md](core-api-protocol.md#the-feeds-bundle)).

The pages of pfSense get the catalog from `pfb_feeds_catalog()`: the one that Core serves, or the shipped one while Core does not answer and
during an installation, when the Core that runs may still be the former package's.
Its texts are then plain text. The program that Core runs for its settings never asks Core,
which waits for it: the one step of it that needs the catalog, the conversion of groups of an earlier version, reads the shipped one.

Core looks for a newer release once a day, as the **Catalog Updates** setting of the Feeds page says (`gen/pfb_feeds_catalog_updates`:
`notify`, `auto` or `off`). With `notify`, the quarter-hour maintenance files one notice for each release that waits
(`pfb_feeds_catalog_notice()`), and the Feeds page shows it with its changes and the button that accepts it. So the catalog can change between
the page and the request that the page sends: a request must not take a group or feed that its page did not have as one the user removed.

Change a feed, a script or a text in pfBlockerNG/feeds. Its checks refuse a catalog that does not hold together.

To ship a newer release, replace the file with <https://feeds.pfblockerng.com/feeds.bundle>, never by an edit. In `go/`, run
`go test -count=1 ./pfb_core ./pfb_core/feedbundle ./pfb_core/feedparse`: without `-count=1`, Go may answer with the result of the
former file. A pull request that only does this has no new test: give it the `no-test-needed` label, and write
`no-test-needed: a signed release, tested in pfBlockerNG/feeds` on a line of its body.

## Categories and facts

The Feeds page shows the feeds by what they block (issue #6106). The bundle's `categories` lists the categories of IP feeds (`ip`, for IPv4 and
IPv6) and of DNSBL feeds (`dnsbl`), each with an `id`, a `label` and a `description`. Each feed names the IDs of its `categories`, and the page shows
it in every one of them. A feed also has the facts that the
[README of pfBlockerNG/feeds](https://github.com/pfBlockerNG/feeds#facts-about-a-feed) describes. The page shows a missing one as unknown,
except for the languages: a feed without them is for no language in particular.

- `pfb_catalog_offers()` returns the feeds on offer, without the discontinued ones. An alternate has the categories, facts
  and notes of its feed, except where it has its own. The name is one of these facts, and each alternate has its own, so that no two feeds on offer share
  a name. Whether it needs an account, it says itself.
- The pages use the package's own copy of the catalog while the one that Core serves has no `categories`, as that of an earlier version.
- `pfblockerng_feeds_catalog.js` searches, sorts and filters them in the browser. The web page of pfBlockerNG/feeds has a copy of that file:
  change both.
- The catalog's groups, such as `PRI1`, are not shown there. They stay in the catalog, because older versions of pfBlockerNG need them.

A feed's `+` opens the group editor with the feed added (`pfb_group_prefill()`), and nothing is stored until the user saves. At the top of the
page, the user chooses the group: one of theirs, or a new one. At first, it is the group that is named for the category in which the user found
the feed, such as `Attackers` or `Attackers_2`. A group whose action would allow what a blocklist lists, or block what a list says to allow, is
opened only when the user chooses it. So is one with the action Alias Native, as the user's own rules decide what that does.

- `pfb_category_group_name()` makes that name from the ID of the category, so it is the same in every language: `File_sharing` for `cat.ip.file-sharing`.
- `PFB_CATEGORY_ACTIONS` has the action of a new IP group for each category that blocks: inbound for attackers, outbound for malware. A category
  that is not there starts as `Disabled`, such as the ones that allow addresses, and so does a new group for a list to allow. A new DNSBL group is on.
- `pfb_catalog_feed_frequency()` says how often to check the feed: as the catalog's group says, or less often when the feed's `update_frequency` is lower.

## What a feed serves

A feed should be plain text, the same list in text where the provider offers it: the Internet Storm Center's `api/threatlist` answers in
XML unless the URL ends in `?text`. A feed of the catalog that is no plain text names a script that we ship (issue #5136), because it
fails without one while **Require Converter Scripts** is on:

```json
"url": "https://www.projecthoneypot.org/list_of_ips.php?rss=1",
"script": "ip_pre_pfB_ProjectHoneyPot.star"
```

- A feed of the catalog always runs the catalog's script ("A feed's ID" below). A user who wants another one makes their own version of the feed.
- Each feed has its own Pre-Process Script (#5976), so feeds with and without one can share a group. An install upgraded from
  scripts per group has the group's script on each of its feeds, so a script that can tell its own
  provider's document passes other text on, unchanged but for the final line end. Project HoneyPot's refuses whatever else opens with a
  tag. A script reads at most 128 MiB: a larger list beside it fails.
- pfBlockerNG's sync with the scope **Policy and lists** sends a shipped script, and the receiver selects it for a feed that has
  none. An administrator's own script is a file of one firewall and is never sent.
- A script comes with the catalog, in the feeds bundle (above). A new one is named `<type>_pre_pfB_<Name>.star`.
  A script returns one address, domain or rule per row, never the rows of a CSV list: Core reads no columns (#6138), and a row of three or
  more between commas fails, unless it is an Adblock rule, or opens with an address such as `https://` and has no blank. A new `dnsbl_pre_pfB_` script for a CSV list needs its format in Core too
  (`feedparse.CSVScript`), so that a feed without the script fails with an error that names it.

When a feed moves, its former URL goes into `past_urls`. The upgrade from an earlier version (below) recognizes a row with one of them as the feed.

A feed or alternate without a credential set can also have `mirrors`: an optional array of fallback addresses that Core tries in order when `url` fails. No address may be there twice, `url` included, none may hold a login, and a feed whose `url` has a login or `_API_KEY_` has no mirrors: the bundle is refused then. Core follows a catalog feed's `mirrors` together with its `url`. The digest in `<feed ID>.orig.src` tells it which address the saved copy came from.

## A feed's ID

Every feed and alternate of the catalog has an `id`, a UUID, unique within its type (IPv4, IPv6 or DNSBL) and permanent: never change one or give it to another feed.
Its `header` (the name) and `url` can change freely. `legacy_id` is the ID that the feed had in a build before the UUIDs; only the upgrade reads it.

A firewall stores each feed once per type, and its groups refer to feeds by `id` (issue #6119, `pfblockerng_feeds.inc`). There are four kinds:

| Kind | Stored | Its source |
|---|---|---|
| Feed of the catalog | `id` is the catalog's ID | Core takes the address, the mirrors, the way the credentials are sent and the Pre-Process Script from the catalog whenever it checks, downloads or builds the feed |
| Own version of one | An `id` of its own, and `catalog_feed` with the catalog's ID | What the user stored. `catalog_feed` only tells the pages where it came from |
| Own feed | An `id` of its own | What the user stored |
| Custom List | An `id` of its own, and `text`. In DNSBL, `content` when that is no list of domains: `regex` or `tlds` | The typed content |

- So a feed that moves needs only a new `url` in the catalog. No part of pfBlockerNG writes a new address into the configuration by itself.
- A stored feed of the catalog keeps its own `url`, `mirrors`, credential cells and `script_pre` beside the ID. Core uses those when the catalog in use has no
  feed with that ID.
- A feed whose catalog URL holds `_API_KEY_` keeps its stored address and credentials, because the user fills them in. Its script still comes from the catalog.
- The name, state, schedule and Post-Process Script of a feed are the user's. The catalog only gives a new one its name.
- Core records the source that a feed's saved download came from (`<feed ID>.orig.src`, with `-v6` after the ID for IPv6) and sends no `If-None-Match` or `If-Modified-Since` of one source to
  another. So the next check of a feed that moved, on its schedule, downloads the whole list, and so does a forced download that reaches the feed (one on Hold, or
  updated Never, only with all feeds). An Update that does not check the feed uses the list it has, as for any other feed, and a
  changed setting is followed from the download of the former source until then, unless another parser would read that now.
  The first check after an upgrade from a version without the record downloads the whole list too.
- A feed that no longer exists stays in the catalog with the status `discontinued`, and a script that feeds may name stays in the
  bundle. A firewall that uses such a feed goes on downloading it, and Your Feeds marks it as discontinued, with the
  catalog's note if there is one.

How a feed gets its ID:

- **Added** from the Feeds page, a group's page or the setup wizard (`pfb_feed_of_catalog()`): the catalog's.
- **Upgraded** (`pfb_feeds_convert_stored()`): the feed that a row was becomes the catalog's feed if it downloads and reads exactly what the
  catalog says, and otherwise the user's own version of it. A row without a Pre-Process Script counts as one with the catalog's (issue #6138).

The Feeds page finds a feed of the catalog by its ID alone, whatever its address or name. A feed's own page shows the source of a feed of the catalog and
locks it; **Make My Own Version** opens a new feed with the same source, free to change. The pages show the source through `pfb_feed_now()`, by the same
rules as Core (`follow()` in `go/pfb_core/settings/catalog.go`): change both together.

## Credential sets

The top-level `credentials` object declares each provider's set once. A feed, or an alternate of one, names the set and says where its
fields go:

```json
"credentials": {
  "qfeeds": {
    "label": {"i18n": "credentials.qfeeds.label"},
    "register": "https://tip.qfeeds.com/",
    "fields": {
      "api_token": {"label": {"i18n": "credentials.qfeeds.api_token.label"}, "secret": true}
    }
  }
}
```

| Feed key | Meaning |
|---|---|
| `credential` | The ID of the set |
| `url` | May hold `{field}` after the host |
| `basic` | `["username", "password"]`: the fields sent as Basic credentials |
| `headers` | `{"Key": "{api_key}"}`: request headers |

- The Feeds page links such a feed to the set's `register` page, so the feed has no `register` of its own.
- A feed that uses a set must use HTTPS.
- Adding the feed takes them over (`pfb_feed_of_catalog()`). The values come from the set that the user stores on
  **Feeds > Credentials** under the same ID.
- `"secret": false` makes the Credentials page show the stored value. The checks of pfBlockerNG/feeds accept it only for `username`.

## Changing a set

Field IDs are permanent: never reuse one for something else. So are the IDs of the feeds that the setup wizard offers (`PFB_WIZARD_FEEDS` in
`pfblockerng_wizard.inc`): without one of them in the catalog, the wizard refuses to add that feed.

- **Rename:** give the new field the old ID, `"was": ["api_key"]`. Stored sets and feeds keep working by either name, without a
  configuration write: Core reads them so (`settings.Store.UseCatalog`), and the pages (`pfb_credential_sets()`).
  A catalog without the rename, such as the package's after **Off**, knows neither: a set saved, or a feed added, by the new name then needs its
  value entered again.
- **Split:** add the new fields without `was`. They start empty, and the feeds wait for their values.
- **Retire:** remove the field. A stored value stays, marked as not used by the provider's feeds, until the user removes it.

## Feeds stored before their provider had a set

A feed added by an older version has its key or login in its source. The upgrade moves it to the provider's set
(`pfb_feed_credentials_migrate()`):

- Only a source that is exactly a catalog feed's, with a value in place of each field, is moved. Any other stays as it is and keeps
  working.
- A feed with **Skip Certificate Check** or **Allow TLS 1.0 and 1.1** stays as it is, and so does one in the former state FLEX, which had both. A feed
  with a set can have neither, so it could stop downloading.
- A value already in the set stays. A feed with another key keeps that key in its source. Of two keys, an enabled feed's goes first.
- A firewall that sends its feeds by HA sync moves nothing on its own, because an older version on another firewall cannot read the new
  source. **Feeds > Credentials** then lists the feeds and has a button that moves them (`pfb_feed_credentials_move()`). Such a feed keeps its ID.

A changed `url` in the catalog therefore also decides which stored feeds an upgrade recognises.

## Texts

A text of the catalog is `{"i18n": "key"}`: a label of a credential set, a group's `description`, the `label` and `description` of a category, or an entry of
the `info` list of a group or feed. The bundle's `texts` map each key to plain text by locale. Core and `pfb_feeds_catalog()` take the text of the language of
the pfSense interface (`pt_BR`), then of its base language (`pt`), then the English one. The page that shows it escapes it, and shows
each entry of `info` on a line of its own.

To add a translation, add `i18n/<locale>.json` to pfBlockerNG/feeds. A missing key falls back to English.
