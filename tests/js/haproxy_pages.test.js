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
const PAGES = ['ban.html', 'captcha.html'];

/** What a visitor whose browser asks for `languages` reads: the language of the page, and each text by its key. */
function visit(page, languages) {
	const html = fs.readFileSync(`${PACKAGE}/haproxy/${page}`, 'utf8');
	const nodes = [...html.matchAll(/<\w+ data-text="([^"]+)">([^<]*)</g)].map(([, key, text]) => ({ dataset: { text: key }, textContent: text }));
	assert.equal(nodes.length, html.split('data-text=').length - 1, 'the test sees every text');
	const document = {
		documentElement: { lang: html.match(/<html lang="([^"]+)">/)[1] },
		querySelectorAll: (selector) => selector === '[data-text]' ? nodes : assert.fail(selector),
	};
	for (const [, script] of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
		vm.runInNewContext(script, { document, navigator: { languages } });
	}
	for (const node of nodes) {
		assert.match(node.dataset.text, /^visitor\./);
	}
	return { lang: document.documentElement.lang, texts: Object.fromEntries(nodes.map((node) => [node.dataset.text, node.textContent])), count: nodes.length };
}

/** The same texts from the language file. */
const expected = (language, seen) => Object.fromEntries(Object.keys(seen.texts).map((key) => [key, LANGUAGES[language][key]]));

for (const page of PAGES) {
	test(`${page}: every language with all texts of the page is in it, word for word`, () => {
		for (const language of Object.keys(LANGUAGES)) {
			const seen = visit(page, [language]);
			assert.ok(seen.count >= 3);
			const whole = Object.keys(seen.texts).every((key) => LANGUAGES[language][key]);
			assert.equal(seen.lang, whole ? language : 'en');
			assert.deepEqual(seen.texts, expected(whole ? language : 'en', seen), `${language}: put the visitor. texts of the language file into ${page} too`);
		}
	});

	for (const [languages, lang] of [
		[['fr-FR', 'fr', 'en-US'], 'fr'],
		[['fr-CA'], 'fr'],
		[['pt-BR', 'pt', 'en'], 'pt-BR'],
		[['de-DE', 'de', 'fr', 'en'], 'fr'],
		[['en-GB', 'fr'], 'en'],
		[['de-DE', 'de'], 'en'],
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
