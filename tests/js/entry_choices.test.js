// Issue #6124: the group editor keeps a country a country and a feed a feed, gives a country ON and OFF only, and shows an Update
// Frequency only where something follows it.
// Run: node --test tests/js/  (from repo root) — no browser needed.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const context = {};
vm.runInNewContext(
	fs.readFileSync(path.join(__dirname, '../../src/usr/local/www/pfblockerng/pfBlockerNG.js'), 'utf8').match(
		/function pfb_entry_choices\([\s\S]*?\n}\n/
	)[0],
	context
);

const select = (value, ...values) => ({ value, options: values.map((v) => ({ value: v, disabled: false, hidden: false })) });
const offered = (sel) => sel.options.filter((o) => !o.disabled && !o.hidden).map((o) => o.value);
const row = (format, url, state = 'Enabled') => ({
	format: select(format, 'auto', 'geoip', 'asn'),
	state: select(state, 'Enabled', 'Disabled', 'Hold', 'Flex'),
	url: { value: url },
});
const country = () => row('geoip', 'NL [ Netherlands ]');
const feed = () => row('auto', 'https://lists.example/a', 'Hold');
const empty = () => row('auto', '', 'Disabled');

test('a country stays a country, on or off, and a feed stays a feed', () => {
	const rows = [country(), feed()];
	context.pfb_entry_choices(rows, false);
	assert.deepEqual([offered(rows[0].format), offered(rows[0].state)], [['geoip'], ['Enabled', 'Disabled']]);
	assert.deepEqual([offered(rows[1].format), offered(rows[1].state)], [['auto', 'asn'], ['Enabled', 'Disabled', 'Hold', 'Flex']]);
	assert.equal(rows[1].state.value, 'Hold');
});

test('a row cloned from a country offers the choices of a feed again', () => {
	const rows = [country()];
	context.pfb_entry_choices(rows, false);
	rows[0].format.value = 'auto';
	context.pfb_entry_choices(rows, false);
	assert.deepEqual([offered(rows[0].format), offered(rows[0].state)], [['auto', 'asn'], ['Enabled', 'Disabled', 'Hold', 'Flex']]);
});

test('only countries: no Update Frequency', () => {
	assert.equal(context.pfb_entry_choices([country()], false), false);
	assert.equal(context.pfb_entry_choices([country(), empty()], false), false, 'the empty row is no feed');
	assert.equal(context.pfb_entry_choices([row('geoip', '')], false), false, 'a country not chosen yet');
	assert.equal(context.pfb_entry_choices([country(), feed()], false), true);
	assert.equal(context.pfb_entry_choices([country()], true), true, 'a Custom List of domains and AS numbers follows it');
	assert.equal(context.pfb_entry_choices([empty()], false), true, 'a new group');
});
