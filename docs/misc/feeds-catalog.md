# Feeds catalog: credential sets and translations

`src/usr/local/www/pfblockerng/pfblockerng_feeds.json` lists the feeds that the Feeds page offers. This note covers the part added by
issue #4983: the credentials a feed needs, and the texts that name them.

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

## Texts

A text of the catalog's credential sets is `{"i18n": "key"}`. `i18n/<locale>.json`, beside the catalog, maps each key to plain text. The
page that shows it escapes it. `pfb_catalog_text()` looks for the key in the language of the pfSense interface (`pt_BR`), then in its
base language (`pt`), then in English (`en`), and falls back to the ID.

To add a translation, copy `i18n/en.json` to the new locale and translate the values. A missing key falls back to English.

`tests/test_feeds_catalog.py` refuses plain text, a key without an English entry, a translation of a key that the catalog does not use,
and a feed that does not match its set.
