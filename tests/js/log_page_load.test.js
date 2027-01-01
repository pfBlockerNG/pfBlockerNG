// Logs: the page shows a file under its own name, whatever the order in which the answers come (issue #6432).
// Run: node --test tests/js/  (from repo root) — no browser / jQuery needed.
//
// Each test loads the page's inline script into a fresh vm context against a recording jQuery double, selects files
// one after the other and answers the requests in a chosen order.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = fs.readFileSync(path.join(__dirname, '../../src/usr/local/www/pfblockerng/pfblockerng_log.php'), 'utf8');
const OPEN = '//<![CDATA[';
const CLOSE = '//]]>';
assert.equal(SOURCE.split(OPEN).length, 2, 'expected exactly one inline page script');
const LOADING = /<\?=pfb_js_string\(pfb_text_html\('logs\.status\.loading'\)\)\?>/;
const PAGE_SCRIPT = SOURCE.slice(SOURCE.indexOf(OPEN) + OPEN.length, SOURCE.indexOf(CLOSE));
assert.match(PAGE_SCRIPT, LOADING);

function loadPage() {
	const page = { '#logFile': { val: '' } };
	const requests = [];
	const asked = [];
	function $(selector) {
		const element = page[selector] = page[selector] || {};
		const chain = {
			html: function(value) { element.html = value; return chain; },
			text: function(value) { element.html = value.replace(/&/g, '&amp;').replace(/</g, '&lt;'); return chain; },
			val: function(value) {
				if (value === undefined) { return element.val; }
				element.val = value;
				return chain;
			},
			on: function() { return chain; },
		};
		['show', 'hide', 'prop', 'css', 'remove', 'removeClass', 'addClass', 'click'].forEach(function(name) {
			chain[name] = function() { return chain; };
		});
		return chain;
	}
	$.ajax = function(options) {
		const request = {};
		asked.push(options.data.file);
		requests.push(function(text) {
			request.responseText = '|0|loaded|' + Buffer.from(text).toString('base64') + '|';
			options.complete(request);
		});
		return request;
	};
	const context = vm.createContext({
		$: $,
		events: [],
		window: { atob: atob },
		Uint8Array: Uint8Array,
		TextDecoder: TextDecoder,
		document: { getElementById: function() { return { scrollIntoView: function() {} }; } },
	});
	vm.runInContext(PAGE_SCRIPT.replace(LOADING, '"Loading"'), context);
	return {
		select: function(file) {
			page['#logFile'].val = file;
			context.loadFile();
		},
		answer: function(index, text) { requests[index](text); },
		asked: function() { return asked; },
		shown: function() { return { name: page['#fbTarget'].html, text: (page['#fileContent'] || {}).val }; },
	};
}

test('one file: its text is shown under its name', () => {
	const page = loadPage();
	page.select('/var/log/pfblockerng/a.log');
	page.answer(0, 'text of a');
	assert.deepEqual(page.shown(), { name: '/var/log/pfblockerng/a.log', text: 'text of a' });
});

test('text that is not ASCII is shown as it was logged, and bytes that are no UTF-8 end nothing', () => {
	const page = loadPage();
	page.select('/var/log/pfblockerng/error.log');
	page.answer(0, 'https://h/…/l.txt é');
	assert.equal(page.shown().text, 'https://h/…/l.txt é');

	page.select('/var/log/pfblockerng/error.log');
	page.answer(1, Buffer.from([0x61, 0xff, 0x62]));
	assert.equal(page.shown().text, 'a\uFFFDb');
});

test('the name of a file is text, also one from the archive of a category', () => {
	const page = loadPage();
	page.select('/var/db/pfblockerng/core/ut1/ut1_<img src=x onerror=alert(1)>');
	page.answer(0, 'x');
	assert.equal(page.shown().name, '/var/db/pfblockerng/core/ut1/ut1_&lt;img src=x onerror=alert(1)>');
});

test('the answer for an earlier selection comes first: it is not shown under the name of the later one', () => {
	const page = loadPage();
	page.select('/var/log/pfblockerng/a.log');
	page.select('/var/log/pfblockerng/b.log');

	page.answer(0, 'text of a');
	assert.deepEqual(page.shown(), { name: '', text: '' }, 'the page still waits for b.log');

	page.answer(1, 'text of b');
	assert.deepEqual(page.shown(), { name: '/var/log/pfblockerng/b.log', text: 'text of b' });
});

test('a new selection takes the text of the earlier file away while its own loads', () => {
	const page = loadPage();
	page.select('/var/log/pfblockerng/a.log');
	page.answer(0, 'text of a');
	page.select('/var/log/pfblockerng/b.log');
	assert.deepEqual(page.shown(), { name: '', text: '' }, 'Download and Clear act on b.log, so the text of a.log is not shown');
});

test('the answer for an earlier selection comes last: the later file stays', () => {
	const page = loadPage();
	page.select('/var/log/pfblockerng/a.log');
	page.select('/var/log/pfblockerng/b.log');

	assert.deepEqual(page.asked(), ['/var/log/pfblockerng/a.log', '/var/log/pfblockerng/b.log']);
	page.answer(1, 'text of b');
	page.answer(0, 'text of a');
	assert.deepEqual(page.shown(), { name: '/var/log/pfblockerng/b.log', text: 'text of b' });
});
