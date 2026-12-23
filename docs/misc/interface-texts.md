# Interface texts and translations

The texts of pfBlockerNG's pages move into one JSON file per language (issue #2767), so that other interfaces and translators can use
them. The IP page (`pfblockerng_ip.php`) is the first page; the other pages still hold their texts in PHP.

- `src/usr/local/pkg/pfblockerng/i18n/<locale>.json` maps each key to its text. `en.json` is the English that every other language falls
  back to.
- The texts of the feeds catalog are separate: [feeds-catalog.md](feeds-catalog.md).
- The names of the tabs, and texts that a function shared with other pages writes, are still in PHP.

## Use a text

Both functions are in `pfblockerng_extra.inc`:

| Function | Returns | Use it for |
| --- | --- | --- |
| `pfb_text($key, $values)` | Plain text | What pfSense escapes itself: titles and labels of form fields, choices, placeholders, input errors |
| `pfb_text_html($key, $values, $html)` | HTML, with the text and `$values` escaped | Help, and everything else the page prints |

```php
pfb_text('ip.suppression_list.ipv4.error.mask', ['entry' => $entry])
pfb_text_html('ip.attribution.asn', [], ['link' => '<a href="https://ipinfo.io">IPinfo</a>'])
```

`$html` holds values that are already markup, such as a link the page builds. Never put a value from outside in it.

A text is looked up in the language of the pfSense interface (`pt_BR`), then in its base language (`pt`), then in English. A key without a
text is shown itself.

## Add a text

1. Add the key to `en.json`. The file is flat and sorted by key. Name the setting and the purpose, not the place on the page:
   `ip.suppression.label`, `ip.suppression.help`, `ip.placeholder.error.address`. A text for more than one page starts with `common.`.
2. Write whole sentences: one key for a paragraph or a list item, never half a sentence. A value is a named placeholder, such as `{min}`.
3. Write no HTML. `**bold**` and `` `code` `` are the only markup, and only `pfb_text_html()` turns them into HTML. The page adds paragraphs,
   lists and line breaks.
4. Use the key as a string literal in the call, so that the test finds it.

`tests/php/InterfaceTextsTest.php` refuses a key without an English text, a key that no code uses, a call without a value its text takes,
an unsorted file and HTML in `en.json`.

## Add a language

1. Copy `en.json` to `<locale>.json` in the same folder, with the language code pfSense uses: `fr.json`, or `pt_BR.json` for one country's
   variant.
2. Translate the values. Keep the keys, the placeholders and the names in `` `code` ``. Placeholders may change their order.
3. Leave out what is not translated yet: it is shown in English.
4. Open a pull request against `devel`. The test refuses a key that `en.json` does not have and a translation with other placeholders.
