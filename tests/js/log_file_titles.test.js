// Logs: an entry of the file list shown under its feed's name keeps its file name as its tooltip (issue #6518).
// Run: node --test tests/js/  (from repo root) — no browser / jQuery needed.
//
// The test runs the page's ready block against a jQuery double that holds the options of the file list.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = fs.readFileSync(path.join(__dirname, '../../src/usr/local/www/pfblockerng/pfblockerng_log.php'), 'utf8');
const PAGE_SCRIPT = SOURCE.slice(SOURCE.indexOf('//<![CDATA[') + 11, SOURCE.indexOf('//]]>')).replace(/<\?=.*?\?>/g, '""');

test('each file of the list has its file name as its tooltip, and the placeholder has none', () => {
	const options = [{ value: '' }, { value: '/var/db/pfblockerng/dnsbl/11111111-1111-4111-8111-111111111111.txt' }, { value: '/var/log/pfblockerng/error.log' }];
	const events = [];
	function $(selector) {
		const chain = new Proxy({}, {
			get: function(target, name) {
				if (name === 'each') {
					return function(visit) {
						(selector === '#logFile option' ? options : []).forEach(function(option, index) { visit.call(option, index, option); });
						return chain;
					};
				}
				return function() { return chain; };
			},
		});
		return chain;
	}
	vm.runInContext(PAGE_SCRIPT, vm.createContext({ $: $, events: events, window: {}, document: {} }));
	events.forEach(function(ready) { ready(); });

	assert.deepEqual(options.map(function(option) { return option.title; }), [undefined, '11111111-1111-4111-8111-111111111111.txt', 'error.log']);
});
