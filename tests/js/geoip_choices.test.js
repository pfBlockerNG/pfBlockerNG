// Issue #5907: MaxMind requires current country data, so the feed group editor offers no HOLD for a GeoIP feed and no Never for a group
// that has only GeoIP feeds.
// Run: node --test tests/js/  (from repo root) — no browser needed.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const context = { window: {} };
vm.runInNewContext(
	fs.readFileSync(path.join(__dirname, '../../src/usr/local/www/pfblockerng/pfBlockerNG.js'), 'utf8').match(
		/function pfb_geoip_choices\([\s\S]*?\n}\n/
	)[0],
	context
);

const select = (value, ...values) => ({ value, options: values.map((v) => ({ value: v, disabled: false, hidden: false })) });
const offered = (sel) => sel.options.filter((o) => !o.disabled && !o.hidden).map((o) => o.value);

function page(cron, ...rows) {
	return {
		cron: select(cron, 'Never', 'EveryDay', 'Weekly'),
		rows: rows.map(([format, state, url]) => ({
			format: { value: format },
			state: select(state, 'Enabled', 'Disabled', 'Hold', 'Flex'),
			url: { value: url },
		})),
	};
}

const sync = (p, other = false) => context.pfb_geoip_choices(p.rows, p.cron, other);

test('a GeoIP feed is not offered HOLD, and one on HOLD shows ON', () => {
	const p = page('Weekly', ['geoip', 'Hold', 'NL Netherlands'], ['auto', 'Hold', 'https://lists.example/a']);
	sync(p);
	assert.deepEqual([p.rows[0].state.value, p.rows[1].state.value], ['Enabled', 'Hold']);
	assert.deepEqual(offered(p.rows[0].state), ['Enabled', 'Disabled', 'Flex']);
	assert.deepEqual(offered(p.rows[1].state), ['Enabled', 'Disabled', 'Hold', 'Flex']);
	p.rows[0].format.value = 'auto';
	sync(p);
	assert.deepEqual(offered(p.rows[0].state), ['Enabled', 'Disabled', 'Hold', 'Flex'], 'HOLD comes back with another format');
});

test('Never is offered only while a feed that is no GeoIP feed can follow it', () => {
	const p = page('Never', ['geoip', 'Enabled', 'NL Netherlands'], ['auto', 'Disabled', '']); // the second row is the empty one
	sync(p);
	assert.equal(p.cron.value, 'EveryDay');
	assert.deepEqual(offered(p.cron), ['EveryDay', 'Weekly']);
	p.rows[1].url.value = 'https://lists.example/a';
	sync(p);
	assert.deepEqual(offered(p.cron), ['Never', 'EveryDay', 'Weekly'], 'a mixed group');
	p.rows.pop();
	sync(p, true);
	assert.deepEqual(offered(p.cron), ['Never', 'EveryDay', 'Weekly'], 'a Custom List of domains and AS numbers follows it too');
});

test('HOLD and Never come back when the change that took them away is undone', () => {
	const p = page('Never', ['auto', 'Hold', 'https://lists.example/a']);
	p.rows[0].format.value = 'geoip';
	sync(p);
	assert.deepEqual([p.rows[0].state.value, p.cron.value], ['Enabled', 'EveryDay']);
	p.rows[0].format.value = 'auto';
	sync(p);
	assert.deepEqual([p.rows[0].state.value, p.cron.value], ['Hold', 'Never']);
	p.rows[0].state.value = 'Enabled';
	p.cron.value = 'EveryDay';
	sync(p);
	assert.deepEqual([p.rows[0].state.value, p.cron.value], ['Enabled', 'EveryDay'], 'given back once, not at each change');
});

test('a choice made meanwhile stays', () => {
	const p = page('Never', ['auto', 'Hold', 'https://lists.example/a']);
	p.rows[0].format.value = 'geoip';
	sync(p);
	p.rows[0].state.value = 'Disabled';
	p.cron.value = 'Weekly';
	p.rows[0].format.value = 'auto';
	sync(p);
	assert.deepEqual([p.rows[0].state.value, p.cron.value], ['Disabled', 'Weekly']);
});

test('a group without a feed keeps its frequency', () => {
	const p = page('Never', ['auto', 'Disabled', '']);
	sync(p);
	assert.equal(p.cron.value, 'Never');
	assert.deepEqual(offered(p.cron), ['Never', 'EveryDay', 'Weekly']);
});
