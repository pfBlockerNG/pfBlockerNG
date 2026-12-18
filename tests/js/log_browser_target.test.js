// The Log Browser prints the selected file's path above the log text. The path
// comes from the file list, whose names can be set by a feed provider, so it
// must reach the page as text and never as markup.
// Run: node --test tests/js/  (from repo root) -- no browser or jQuery needed.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const PAGE = path.join(__dirname, '../../src/usr/local/www/pfblockerng/pfblockerng_log.php');

// Pull one top-level JS function out of the page's inline script by name.
function extractFunction(source, name) {
	const start = source.indexOf(`function ${name}(`);
	assert.notEqual(start, -1, `function ${name} not found in the page`);
	let depth = 0;
	let seenBrace = false;
	for (let i = source.indexOf('{', start); i < source.length; i++) {
		if (source[i] === '{') { depth++; seenBrace = true; }
		if (source[i] === '}') { depth--; }
		if (seenBrace && depth === 0) {
			return source.slice(start, i + 1);
		}
	}
	throw new Error(`unterminated function ${name}`);
}

// A jQuery double that records, per selector, whether a value was set as markup
// (.html) or as text (.text), and answers #logFile's .val().
function installDom(logFileValue) {
	const calls = [];
	const stub = (sel) => {
		const chain = {
			html: (v) => { calls.push({ sel, kind: 'html', value: v }); return chain; },
			text: (v) => { calls.push({ sel, kind: 'text', value: v }); return chain; },
			val: (v) => (v === undefined ? (sel === '#logFile' ? logFileValue : '') : chain),
			show: () => chain, hide: () => chain, prop: () => chain, css: () => chain,
		};
		return chain;
	};
	global.$ = stub;
	global.window = { atob: (s) => Buffer.from(s, 'base64').toString('binary') };
	global.document = { getElementById: () => ({ scrollIntoView: () => {} }) };
	return calls;
}

function loadComplete(logFileValue, responseText) {
	const calls = installDom(logFileValue);
	const src = fs.readFileSync(PAGE, 'utf8');
	const fn = new Function(`${extractFunction(src, 'loadComplete')}; return loadComplete;`)();
	fn({ responseText });
	delete global.$; delete global.window; delete global.document;
	return calls;
}

const MARKUP = '/var/db/pfblockerng/ut1/<img src=x title=t>';
const OK_RESPONSE = '|0|File successfully loaded: Total Lines: 1|' + Buffer.from('x\n').toString('base64') + '|';
const OK_MARKUP_RESPONSE = '|0|Loaded <b>1</b> line|' + Buffer.from('x\n').toString('base64') + '|';

test('a selected path is written as text, not markup', () => {
	const calls = loadComplete(MARKUP, OK_RESPONSE);
	const target = calls.filter((c) => c.sel === '#fbTarget' && c.value === MARKUP);
	assert.equal(target.length, 1, 'the path must be written to #fbTarget once');
	assert.equal(target[0].kind, 'text', 'the path must be set with .text(), not .html()');
});

test('no markup value reaches an .html() call anywhere in the handler', () => {
	const calls = loadComplete(MARKUP, OK_RESPONSE);
	const asMarkup = calls.filter((c) => c.kind === 'html' && String(c.value).includes('<img'));
	assert.deepEqual(asMarkup, []);
});

test('a server error message is written as text', () => {
	const msg = 'Failed <b>to load</b>';
	const calls = loadComplete(MARKUP, `|2|${msg}|`);
	const status = calls.filter((c) => c.sel === '#fileStatus' && c.value === msg);
	assert.equal(status.length, 1);
	assert.equal(status[0].kind, 'text');
});

test('the status line of a loaded file is written as text', () => {
	const calls = loadComplete(MARKUP, OK_MARKUP_RESPONSE);
	const status = calls.filter((c) => c.sel === '#fileStatus' && c.value === 'Loaded <b>1</b> line');
	assert.equal(status.length, 1);
	assert.equal(status[0].kind, 'text');
});
