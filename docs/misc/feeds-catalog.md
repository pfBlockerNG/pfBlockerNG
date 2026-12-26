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
Its texts are then plain text. The program that Core runs for its settings reads no catalog, because Core waits for it.

Core looks for a newer release once a day, as the **Catalog Updates** setting of the Feeds page says (`gen/pfb_feeds_catalog_updates`:
`notify`, `auto` or `off`). With `notify`, the quarter-hour maintenance files one notice for each release that waits
(`pfb_feeds_catalog_notice()`), and the Feeds page shows it with its changes and the button that accepts it. So the catalog can change between
the page and the request that the page sends: a request must not take a group or feed that its page did not have as one the user removed.

Change a feed, a script or a text in pfBlockerNG/feeds. Its checks refuse a catalog that does not hold together.

To ship a newer release, replace the file with <https://feeds.pfblockerng.com/feeds.bundle>, never by an edit. In `go/`, run
`go test -count=1 ./pfb_core ./pfb_core/feedbundle ./pfb_core/feedparse`: without `-count=1`, Go may answer with the result of the
former file. A pull request that only does this has no new test: give it the `no-test-needed` label, and write
`no-test-needed: a signed release, tested in pfBlockerNG/feeds` on a line of its body.

## What a feed serves

A feed should be plain text, the same list in text where the provider offers it: the Internet Storm Center's `api/threatlist` answers in
XML unless the URL ends in `?text`. A feed of the catalog that is no plain text names a script that we ship (issue #5136), because it
fails without one while **Require Converter Scripts** is on:

```json
"url": "https://www.projecthoneypot.org/list_of_ips.php?rss=1",
"script": "ip_pre_pfB_ProjectHoneyPot.star"
```

- Adding the feed, or its whole group, from the Feeds page selects **Catalog default** as that feed's **Pre-process Script**
  ("A feed's ID" below). A feed that is already in a list keeps its own selection, and its info text on that page names the script it needs.
- Each feed has its own Pre-process Script (#5976), so feeds with and without one can share a group. An install upgraded from
  scripts per group has the group's script on each of its feeds, so a script that can tell its own
  provider's document passes other text on, unchanged but for the final line end. Project HoneyPot's refuses whatever else opens with a
  tag. A script reads at most 128 MiB: a larger list beside it fails.
- pfBlockerNG's sync with the scope **Policy and lists** sends a shipped script, and the receiver selects it for a feed that has
  none. An administrator's own script is a file of one firewall and is never sent.
- A script comes with the catalog, in the feeds bundle (above). A new one is named `<type>_pre_pfB_<Name>.star`.

When a feed moves, its former URL goes into `past_urls`, so that an upgrade still finds the feed of a list that has the old one (below). A row that does not
take its source from the catalog keeps the URL it has, until an administrator changes it.

## A feed's ID

Every feed and alternate of the catalog has an `id`, a random UUID of version 4 that never changes and never goes to another feed (issue #6119). So a feed can get
another name, header or address at any time. pfBlockerNG takes the ID as it is and does not require a UUID.

Every feed of a list has an ID of its own too, and names the catalog's feed that it is or is a variant of (issue #5692), in these cells of its row:

| Cell | Meaning |
|---|---|
| `id` | The row's own ID, a UUID of version 4. A feed that the user adds gets a new one, and it stays when the feed is renamed on the Groups page. Core does not read it yet: its settings write takes a renamed feed for a new one |
| `catalog_feed` | The ID of the catalog's feed; none for a feed that is only the user's |
| `catalog_source` | `on`: Core takes the address and the way the credentials are sent from the catalog whenever it checks or downloads the feed |
| `catalog_script` | `on`: Core takes the Pre-process Script from the catalog whenever it builds the list |

- So a feed that moves needs only a new `url` in the catalog, and nobody edits a list. No part of pfBlockerNG writes a new address into the configuration by itself.
- The row keeps its own `url`, credential cells and `script_pre` beside them. Core uses those when the catalog in use has no feed with that
  ID, and so does an older version of pfBlockerNG, which ignores the cells.
- A row with the format GeoIP, Whois, ASN or RSync always has its own source, and so has a feed whose catalog URL holds `_API_KEY_`, which the user
  fills in.
- Everything else of the row, such as its name, state, format and action, is the user's. The catalog only fills it in when the feed is added.
- Core records the source that a feed's saved download came from (`<header>.orig.src`) and sends no `If-None-Match` or `If-Modified-Since` of one source to
  another. So the next check of a feed that moved, on its schedule, downloads the whole list, and so does a forced download that reaches the feed (one on Hold, or in a
  group updated Never, only with all feeds). An Update that does not check the feed uses the list it has, as for any other feed, and a
  changed setting is followed from the download of the former source until then, unless another parser would read that now.
  The first check after an upgrade from a version without the record downloads the whole list too.
- A feed that no longer exists stays in the catalog with the status `discontinued`, and a script that lists may name stays in the
  bundle.

How a row gets the cells (`pfblockerng_credentials.inc`):

- **Added** from the Feeds page or by the setup wizard (`pfb_catalog_feed_row()`): all, but no
  `catalog_source` for a feed whose address holds `_API_KEY_`, which the user fills in.
- **Saved** on the Groups page (`pfb_catalog_feed_post()`): a row that posts no valid `id`, or that of a row before it, gets a new one.
- **Moved to a credential set** by the button of the Credentials page (`pfb_feed_credentials_convert()`): a row that then has exactly the
  source of its `catalog_feed` takes it from the catalog from then on, also if it had **Use my own source**.
- **Upgraded** (`pfb_feed_row_identify()`): only a row without an `id`, from pfBlockerNG 3.x, a 4.0 beta up to b10 or a sync from one. This is the only place
  where an address or a name says which feed of the catalog a row is:
  1. The feed with exactly the row's address.
  2. Otherwise the feed with that address when a former address (`past_urls`), `http` for `https`, a key and a login do not count.
  3. Otherwise the feed whose `legacy_id` is the row's header in lower case. A feed has a `legacy_id` if it was in the catalog before the UUIDs.

  Where several feeds have the address, the name decides. A row with exactly the source of its feed takes it from the catalog from then on, so the upgrade changes no
  download, and the script too if the row had that one already. Any other row gets only `catalog_feed`: it is a variant with its own source.
  The step reads the catalog of the package, which is the one an installation has at hand: if Core uses a newer one that has moved the feed
  since, the list follows it at the next check.

The alternate that the user chose on the Feeds page is stored as `pfblockerngglobal/feed_alt_<ID of the feed>` with the ID of the alternate. The upgrade
(`pfb_feed_alternates_migrate()`) converts the choices stored by header, and until then `pfb_catalog_feed_chosen()` reads them where there is no choice by ID.

On the Groups page a feed with a `catalog_feed` has a selection of its own. **Use the catalog's source** shows the source and locks it; **Use my own source**
replaces the source as a whole. The row keeps its `catalog_feed` either way, so one click goes back. The pages show such a row through `pfb_catalog_row_now()`, by the same rules
as Core (`settings.Store.UseCatalog`): change both together. The Feeds page finds the lists that have a feed by that ID alone,
whatever the address, and shows a variant as one with its own source.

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
- Adding the feed fills in the group's row (`pfb_catalog_feed_row()`). The values come from the set that the user stores on
  **Feeds > Credentials** under the same ID.
- `"secret": false` makes the Credentials page show the stored value. The checks of pfBlockerNG/feeds accept it only for `username`.

## Changing a set

Field IDs are permanent: never reuse one for something else. So are the groups `PRI1` (IPv4) and `ADs_Basic` (DNSBL), which the setup wizard adds.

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
- A feed in the state FLEX stays as it is. Core never relaxes the certificate check for a feed with a set, so it could stop downloading.
- A value already in the set stays. A feed with another key keeps that key in its source. Of two keys, an enabled feed's goes first.
- A firewall that sends its feeds by HA sync moves nothing on its own, because an older version on another firewall cannot read the new
  source. **Feeds > Credentials** then lists the feeds and has a button that moves them.

A changed `url` in the catalog therefore also decides which stored feeds an upgrade recognises.

## Texts

A text of the catalog is `{"i18n": "key"}`: a label of a credential set, a group's `description`, or an entry of the `info` list of a
group or feed. The bundle's `texts` map each key to plain text by locale. Core and `pfb_feeds_catalog()` take the text of the language of
the pfSense interface (`pt_BR`), then of its base language (`pt`), then the English one. The page that shows it escapes it, and shows
each entry of `info` on a line of its own.

To add a translation, add `i18n/<locale>.json` to pfBlockerNG/feeds. A missing key falls back to English.
