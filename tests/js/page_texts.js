// The texts a page's inline script gets from PHP, `var texts = <?=json_encode([...])?>;`, as an object with the English of en.json.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ENGLISH = JSON.parse(fs.readFileSync(path.join(__dirname, '../../src/usr/local/pkg/pfblockerng/i18n/en.json'), 'utf8'));
const TEXTS = /var texts = <\?=json_encode\((\[[\s\S]*?\n\]), .*?\?>;/;

function english(key) {
	if (!(key in ENGLISH)) { throw new Error('no text ' + key); }
	return JSON.stringify(ENGLISH[key]);
}

function pageTexts(source) {
	const found = TEXTS.exec(source);
	if (!found) { throw new Error('the page gives its script no texts'); }
	const literal = found[1].replace(/pfb_text\('([^']+)'(?:, \[[^\]]*\])?\)/g, '@$1@')
		.replace(/\[/g, '{').replace(/\]/g, '}').replace(/'(\w+)'\s*=>/g, '$1:')
		.replace(/@([^@]+)@/g, (call, key) => english(key));
	return vm.runInNewContext('(' + literal + ')');
}

module.exports = { TEXTS, pageTexts };
