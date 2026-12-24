# Feeds catalog: credential sets and translations

`src/usr/local/www/pfblockerng/pfblockerng_feeds.json` lists the feeds that the Feeds page offers. This note covers the part added by
issue #4983: the credentials a feed needs, and the texts that name them.

## The feeds bundle

[pfBlockerNG/feeds](https://github.com/pfBlockerNG/feeds) holds the catalog, the built-in list scripts and the texts, and releases them
as one signed file (issue #5692). The package ships a release as `src/usr/local/pkg/pfblockerng/core/share/feeds.bundle`. Core checks
it, takes the list scripts from it and serves the catalog and the texts through `GetFeedCatalog`
([core-api-protocol.md](core-api-protocol.md#the-feeds-bundle)).

The pages of pfSense still read `pfblockerng_feeds.json` and `i18n/`. Until they ask Core, make each change of a feed or a text in both
repositories.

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
- `tests/test_feeds_catalog.py` refuses a script that is not in the feeds bundle (above). A new one is named
  `<type>_pre_pfB_<Name>.star`.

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
- `"secret": false` makes the Credentials page show the stored value. The catalog check accepts it only for `username`
  (`_SHOWN_FIELDS` in `tests/test_feeds_catalog.py`).

## Changing a set

Field IDs are permanent: never reuse one for something else.

- **Rename:** give the new field the old ID, `"was": ["api_key"]`. Stored sets and feeds keep working by either name, without a
  configuration write (`pfb_core_credentials_settings()`).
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

A text of the catalog's credential sets is `{"i18n": "key"}`. `i18n/<locale>.json`, beside the catalog, maps each key to plain text. The
page that shows it escapes it. `pfb_catalog_text()` looks for the key in the language of the pfSense interface (`pt_BR`), then in its
base language (`pt`), then in English (`en`), and falls back to the ID.

To add a translation, copy `i18n/en.json` to the new locale and translate the values. A missing key falls back to English.

`tests/test_feeds_catalog.py` refuses plain text, a key without an English entry, a translation of a key that the catalog does not use,
and a feed that does not match its set.
