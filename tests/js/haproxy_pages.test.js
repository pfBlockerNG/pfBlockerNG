// Issue #6692: the two pages that HAProxy shows to a visitor are in the language that the browser asks for.
// Run: node --test tests/js/  (from repo root) — no browser needed.
//
// HAProxy serves each page as one file, so the page holds its texts itself. Each test runs the page's own script against a small double of
// the document and compares what a visitor reads with the language files.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const PACKAGE = path.join(__dirname, '../../src/usr/local/pkg/pfblockerng');
const LANGUAGES = Object.fromEntries(fs.readdirSync(`${PACKAGE}/i18n`).map((file) =>
	[path.basename(file, '.json').replace('_', '-'), JSON.parse(fs.readFileSync(`${PACKAGE}/i18n/${file}`, 'utf8'))]));
const PAGES = fs.readdirSync(`${PACKAGE}/haproxy`).filter((file) => file.endsWith('.html'));
assert.ok(PAGES.length >= 2);

/** What a visitor whose browser asks for `languages` reads: the language of the page, and each text by its key. `table` is what the page holds. */
function visit(page, languages) {
	const html = fs.readFileSync(`${PACKAGE}/haproxy/${page}`, 'utf8');
	const nodes = [...html.matchAll(/<\w+ data-text="([^"]+)">([^<]*)</g)].map(([, key, text]) => ({ dataset: { text: key }, textContent: text }));
	assert.equal(nodes.length, html.split('data-text=').length - 1, 'the test sees every text');
	const document = {
		documentElement: { lang: html.match(/<html lang="([^"]+)">/)[1] },
		querySelectorAll: (selector) => selector === '[data-text]' ? nodes : assert.fail(selector),
	};
	const context = vm.createContext({ document, navigator: { languages } });
	for (const script of html.split('<script>').slice(1)) {
		vm.runInContext(script.split('</script>')[0], context);
	}
	for (const node of nodes) {
		assert.match(node.dataset.text, /^visitor\./);
	}
	return { lang: document.documentElement.lang, texts: Object.fromEntries(nodes.map((node) => [node.dataset.text, node.textContent])), table: JSON.parse(JSON.stringify(context.texts)) };
}

/** The same texts from the language file. */
const expected = (language, seen) => Object.fromEntries(Object.keys(seen.texts).map((key) => [key, LANGUAGES[language][key]]));

for (const page of PAGES) {
	test(`${page}: it holds each language that has all its texts, word for word, and no other`, () => {
		const seen = visit(page, []);
		const keys = Object.keys(seen.texts);
		assert.ok(keys.length >= 3);
		const whole = Object.keys(LANGUAGES).filter((language) => language !== 'en' && keys.every((key) => LANGUAGES[language][key]));
		assert.deepEqual(seen.table, Object.fromEntries(whole.map((language) => [language, expected(language, seen)])),
			`${page} holds copies of the "visitor." texts of i18n/: put in a language whose file has all of them, and take out one whose file has not`);
	});

	for (const [languages, lang] of [
		[['fr-FR', 'fr', 'en-US'], 'fr'],
		[['fr-CA'], 'fr'],
		[['pt-BR', 'pt', 'en'], 'pt-BR'],
		[['xx-XX', 'xx', 'fr', 'en'], 'fr'],
		[['en-GB', 'fr'], 'en'],
		[['xx-XX', 'xx'], 'en'],
		[['pt-PT'], 'en'],
		[[], 'en'],
		[undefined, 'en'],
	]) {
		test(`${page}: a browser that asks for ${JSON.stringify(languages)} gets ${lang}`, () => {
			const seen = visit(page, languages);
			assert.equal(seen.lang, lang);
			assert.deepEqual(seen.texts, expected(lang, seen));
		});
	}
}
