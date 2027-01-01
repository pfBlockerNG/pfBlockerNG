# Interface texts and translations

Scope: the texts a person sees, their language files, and what checks them. Load when: a change adds or changes such a text, or translates one.

The texts of pfBlockerNG's pages, its dashboard widget and its setup wizard are in one JSON file per language (issue #2767), so that other
interfaces and translators can use them.

**The rule for every pull request** (issue #6689): each text that a person can see has a key, and each key has an English text. Tests refuse
most of what breaks it, and a reviewer looks for [the rest](#what-the-check-for-texts-in-the-code-sees). Translations are welcome in the same pull request, but not required: a page shows the English text of a key that has no
translation, and a weekly job lists such keys in an issue for each language.

- `src/usr/local/pkg/pfblockerng/i18n/<locale>.json` maps each key to its text. `en.json` is the English that every other language falls
  back to.
- The texts of the feeds catalog are separate: [feeds-catalog.md](feeds-catalog.md).
- The names of the tabs start with `tab.`. The page titles use them too. `pfb_display_top_tabs()` prints the top row;
  `pfb_display_ip_tabs()` and `pfb_display_dns_tabs()` print it with the row of their pages.
- pfSense shows the setup wizard from an XML file, which holds the fields. `pfb_wizard_texts()` in `pfblockerng_wizard.inc` adds the texts.
  pfSense translates the buttons **Back**, **Next**, **Skip** and **Finish**, because it makes the name of a field from their text.
- The GeoIP and Reputation pages are written on the firewall, with the country data. A written page holds only its countries, and loads its
  body from `pfblockerng_geoip_page.inc` or `pfblockerng_reputation_page.inc`. An upgrade writes the pages again
  from the saved country data. Without that data, the old continent pages keep their old texts until an Update writes the country data.
  The old Reputation page does too, but if the country provider also has no credentials, the upgrade writes that page without countries.
- Core says why it refuses a setting with a code and its values ([core-api-protocol.md](core-api-protocol.md#codes-of-the-settings-checks)).
  `pfb_core_reason_text()` has the text of each code that a save of a page can cause, except those of a typed line of a feed, which are in
  `pfb_feeds_refusals()`. `tests/php/CoreReasonTextTest.php` lists these, and the codes that stay in Core's English. It refuses a new code that is in no
  such place.
- Background jobs store what the panels of the Sync page show (findings, and why a receive, an apply or a send failed) in English. The page looks up
  its text by the stored sentence in `pfb_sync_stored_text()`. A new or changed sentence needs its row there.
- A refusal of Core that a page shows, and that a person can cause and mend, has a code too, `reasonCode` ([core-api-protocol.md](core-api-protocol.md#the-code-of-a-reason)),
  and `pfb_core_why_text()` has its text. Two kinds of errors stay as they are, in English (issue #6462): what comes from outside of pfBlockerNG, which is an error of
  the operating system, the network, a server or a program, and what only a mistake in a client causes, such as a malformed call.
  The same goes for the `detail` that a text shows in brackets: the exact cause, in the words of the system or of Core, for a search or a report.
- The names of the privileges in **System > User Manager** stand twice: in the language files and in `src/etc/inc/priv/pfblockerng.priv.inc`, which pfSense
  loads on every page of the firewall and which therefore reads no file. `tests/php/PrivilegeTextsTest.php` refuses a difference: who translates a
  `privilege.` key adds the text there too.
- HAProxy shows two pages to the visitors of a protected site, `haproxy/ban.html` and `haproxy/captcha.html`. They are in the first language that
  the visitor's browser asks for and that the page has, else in English. HAProxy serves each as one file, so the page holds copies of the
  `visitor.` texts. `tests/js/haproxy_pages.test.js` refuses a difference: when a language file has all texts of a page, they go into the page too. Without
  JavaScript the page is in English.
- **Firewall** in a page title is a menu of pfSense, which pfSense translates: it stays `gettext('Firewall')`.

## Use a text

Both functions are in `pfblockerng_extra.inc`:

| Function | Returns | Use it for |
| --- | --- | --- |
| `pfb_text($key, $values)` | Plain text | What pfSense escapes itself: titles and labels of form fields, choices, placeholders, input errors |
| `pfb_text_html($key, $values, $html)` | HTML, with the text and `$values` escaped | Help, and everything else the page prints |

```php
pfb_text('feed.error.line', ['line' => $line, 'value' => $value])
pfb_text_html('ip.attribution.asn', [], ['link' => '<a href="https://ipinfo.io">IPinfo</a>'])
```

`$html` holds values that are already markup, such as a link the page builds. Never put a value from outside in it.

Logs stay in English. When a log line or a notice shares a text with a page, wrap it in `pfb_text_english(callable $say)`: every text
that `$say` reads is then the English one.

A script of the page gets its texts with `<?=json_encode(pfb_text('key'), JSON_HEX_TAG | JSON_HEX_AMP)?>`. A script in its own `.js` file reads
them from an argument or a JSON block that the page writes.

A text is looked up in the language of the pfSense interface (`pt_BR`), then in its base language (`pt`), then in English. A key without an
English text is shown itself, which the tests do not let happen.

## Add a text

1. Add the key to `en.json`. The file is flat and sorted by key. Name the setting and the purpose, not the place on the page:
   `ip.reserved_filter.label`, `ip.reserved_filter.help`, `ip.placeholder.error.address`. A general text for more than one page,
   such as **Save**, starts with `common.`; the texts of one feature start with its name on every page: `dnsbl.block_response.`, `pending.`.
   English field labels, section headings, columns, tabs and buttons are in title case ("Log Blocks", "Force Download"). Help texts, messages
   and captions beside checkboxes are in sentence case, and so are choices that are no names. A help text writes a name as the page does.
2. Write whole sentences: one key for a paragraph or a list item, never half a sentence. A value is a named placeholder, such as `{min}`.
3. Write no HTML. `**bold**` and `` `code` `` are the only markup, and only `pfb_text_html()` turns them into HTML. The page adds paragraphs,
   lists and line breaks.
4. Use the key as a string literal in the call, so that the test finds it.
5. Leave in PHP what is no wording but a value, such as the suffix `auto rule` that pfBlockerNG puts on its rules.
6. Add the translations if you can. When you change what an English text says, change its translations too, or remove the key from those
   files: no check can see that a translation says something else than the English. Do not remove
   `general.translation.help`: without it a file counts as read by a native speaker. A few tests quote a translated text as an example; when one of
   them quotes yours, give it the new text or another example.

`tests/php/InterfaceTextsTest.php` refuses a key without an English text, a key that no code uses, a call without a value its text takes,
an unsorted `en.json`, a label, section heading or column that is not in title case (only where the key ends in `.label` or `.section`, or
in `.section.`, `.column.` or `.col.` and one more part, and has no `.help.`), and in any language file a key that stands twice, the usual HTML tags and entities, and markup that does not end.
`tests/php/InterfaceLiteralsTest.php` refuses a text that is written in the code.

## What the check for texts in the code sees

It reads every PHP, JavaScript and HTML file below `src/`, except third-party libraries, so a new file is checked from its first commit.
It refuses:

- in every file, also a single word: text between HTML tags, the attributes `title`, `placeholder`, `label` and `aria-label`, titles,
  labels, choices, buttons and help of the form classes, message boxes, `$input_errors`, `$savemsg`, page titles, and `gettext()`,
- in the pages, and in each function of a shared file that calls `pfb_text()` or `pfb_text_html()`: also a sentence anywhere else, which
  is two words of which the first has a capital, or three words,
- in scripts: a sentence.

Exceptions are listed in the test, by file and text. One counts for its text in the whole file:

- `NOT_SHOWN` holds what only looks like a text of a page, such as an entry of the configuration history, each with the reason.

The test refuses an exception that is no longer needed.

It does **not** see everything. When each text of the language files was put back into the code, one at a time, the check found about
four of five; most of the others were single words.
A reviewer has to look for:

- a single word, or two in lower case, that a script writes, that a function returns or that a list holds, such as `'Save'`: the same words
  are also stored values,
- a word of two letters, such as `No`, the `value` of a button written as HTML, and an attribute in markup that a script writes,
- a short sentence that values split, such as `Every {hours} hours`,
- a sentence in a shared file outside the functions that use texts of the language files,
- a reason of Core without a code: it stays in English (above),
- a sentence that a background job stores for the Sync page: `tests/php/SyncStoredTextsTest.php` covers the known ones (above),
- the texts of the feeds catalog, which its own repository checks,
- texts in XML files: the menu entry and the service of pfSense's package file, which are names, and the
  description in pfSense's Package Manager.

Logs, notices, the configuration history and the output of commands and of the installation stay in English on purpose.

## Texts without a translation

The workflow [`missing-translations.yml`](../../.github/workflows/missing-translations.yml) runs every Monday and can be started manually. For
each language file it compares the keys with `en.json`. While some have no translation it keeps one open issue for the language, with the
label `translation` and a list of the keys and their English texts (the first 200), and it closes the issue when the file has them all. It opens no pull
request.

## Translate what is missing

1. Take the keys and their English texts from the issue of your language, or list them all with the command below, with the name of your
   file for `fr.json`.
2. Add them to the language file in the same folder and order as in `en.json`. Steps 2 to 8 of [Add a language](#add-a-language) say how to write
   a text.
3. Run `vendor/bin/phpunit tests/php/InterfaceTextsTest.php` if you can, and open a pull request against `devel`. Its checks run the same test.
   A part of the list is welcome too. Texts whose key starts with `privilege.` or `visitor.` stand in a second file too, which the list at the
   start of this document names: their checks say so.

```sh
cd src/usr/local/pkg/pfblockerng/i18n
jq -r --slurpfile own fr.json 'to_entries[] | select(.key != "general.translation.help" and ($own[0][.key] // "") == "") | "\(.key): \(.value)"' en.json
```

## Merge two branches

Git merges the files of the `i18n` folder by key, not by line (`scripts/merge-i18n.py`, named in `.gitattributes`). Two branches that
add keys at the same place then merge and rebase without a stop, and the result is sorted. A key that both branches gave another text,
or that one changed and the other removed, still stops the merge: Git then merges the file by line and marks the conflict as usual.
A side that is no catalog goes to the line merge too. When the result of that merge is no catalog (a lost comma, a key twice),
the merge stops although the file has no mark: the driver prints the reason; repair the file, then `git add` it.

`sh scripts/setup-hooks.sh` configures the driver in a clone. A clone that was set up earlier gets it at its next commit, from the
pre-commit hook. Without the driver Git merges the file by line, as it does everywhere else. The driver needs `python3`, as the hooks do.
The driver and the hooks are files of the checked-out branch: a rebase, merge or commit in the worktree of another person's branch runs
that branch's copies, so read such a branch before you work in it.

GitHub does not run the driver, so a pull request can still say that it conflicts. `git rebase origin/devel` in a clone with the
driver resolves it.

## Add a language

1. Copy `en.json` to `<locale>.json` in the same folder: `fr.json` for a language, or `pt_BR.json` for the variant of one country.
   For a file named for the language alone, add pfSense's own code, such as `fr_FR`, to `PFSENSE_LANGUAGE`
   in `tests/smoke/ui/test_browser_languages.py`.
2. Read the [glossary](interface-glossary.md): it says what the terms mean here, and which words stay in English.
3. Translate the values. Keep the keys, the placeholders and the names in `` `code` ``. Placeholders may change their order,
   and one may be used again.
4. Leave out what is not translated yet: it is shown in English. Every page needs at least one translated text of more than 12
   characters without an asterisk, code or a placeholder, not counting the tabs, or the browser test reports the page as not translated.
5. Keep `**` and backticks in pairs, and use neither in a label or another text whose English has none.
6. A bold name of a page, field or button that is still shown in English stays in English, so that it matches the screen.
7. Use pfSense's own word for a choice, button or field title that pfSense also has. pfSense translates these again, so a translation
   that is also an English text of pfSense changes on the page: the French "Normal" was shown as "Standard", which is what pfSense
   makes of the English "Normal".
8. Save the file as UTF-8 without a byte order mark. Keep the keys in the order and with the indentation of `en.json`,
   and write letters and `/` as they are, not as `\u00e9` or `\/`.
9. Translate `general.translation.help` too: it says on **General** that no native speaker has read the texts. A native speaker who has
   read the whole file removes the key from it, and the page then no longer says so.
10. To see the result, copy the file to `/usr/local/pkg/pfblockerng/i18n/` on a pfSense test system, choose the language in
    **System > General Setup** and open **Firewall > pfBlockerNG > IP**.
11. Open a pull request against `devel`. The test refuses a file name with other characters than letters and `_`, a key that
    `en.json` does not have or that stands twice, other placeholders, a `|` that the English does not have, the usual HTML tags and
    entities, markup that does not end or stands in a label, and keys in another order or with another indentation. The live
    browser test `tests/smoke/ui/test_browser_languages.py` opens the pages of `PAGE_TABLE` in `test_render_smoke.py`, and one GeoIP page
    for all of them, in every language of the folder: it fails on a page
    that shows no text of the file besides its tabs and on a button, label or heading that no longer fits. Apart from
    the texts that stand in a second file too (`privilege.` and `visitor.`, see the start of this document), the file needs no other test.
