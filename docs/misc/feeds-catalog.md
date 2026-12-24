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

- Adding the feed, or its whole group, from the Feeds page selects the script as the group's **Pre-process Script**. A script that the
  group already has stays, and the feed's info text on that page names the one it needs. When alias names of the Feeds page
  join two catalog groups whose feeds name different scripts, adding the group selects none.
- A group has one Pre-process Script, so its feeds name at most one. It runs on every feed of the group, at every Update. So a feed
  that needs one stands in a group of its own, as Project HoneyPot's and AWS's do: other feeds beside it would be parsed again each time
  and no longer be judged by Require Converter Scripts. An administrator may still mix them, so a script that can tell its own
  provider's document passes other text on, unchanged but for the final line end. Project HoneyPot's refuses whatever else opens with a
  tag. A script reads at most 128 MiB: a larger list beside it fails.
- pfBlockerNG's sync with the scope **Policy and lists** sends a shipped script, and the receiver selects it in a group that has
  none. An administrator's own script is a file of one firewall and is never sent.
- A script comes with the catalog, in the feeds bundle (above). A new one is named `<type>_pre_pfB_<Name>.star`.

When a feed moves, its former URL goes into `past_urls`. The Feeds page takes a source with one of them for the feed: it shows the feed as
present and does not offer it again. The group keeps the URL it has, until an administrator changes it.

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
  configuration write: Core reads them so (`settings.Store.RenameCredentials`), and the pages (`pfb_credential_sets()`).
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
