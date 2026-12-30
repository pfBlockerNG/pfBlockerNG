// The Event Timeline of the Stats views, sliced out of pfblockerng_stats.js and run against a double of nv and d3 that takes every call.
// Run: node --test tests/js/  (from repo root)

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = fs.readFileSync(path.join(__dirname, '../../src/usr/local/www/pfblockerng/pfblockerng_stats.js'), 'utf8');

test('an empty timeline shows the text of the page, not the English of the chart library', () => {
	const from = SOURCE.indexOf('\tfunction renderTimeline()');
	const to = SOURCE.indexOf('\n\t}\n', from);
	assert.ok(from >= 0 && to > from, 'renderTimeline() not found');

	const said = [];
	const double = new Proxy(function () {}, {
		get: (target, name) => name === Symbol.toPrimitive ? () => 0 : name === 'noData' ? (text) => { said.push(text); return double; } : double,
		apply: () => double,
	});
	vm.runInNewContext(SOURCE.slice(from, to) + '\n\t}\nrenderTimeline();', {
		nv: double, d3: double, config: {}, timeline: null, destroyTimeline() {},
		document: { getElementById: () => ({}) },
		payload: { timeline: [] },
		texts: { no_data: 'Sem dados.', timeline_x: '{count}', timeline_y: '' },
	});
	assert.deepEqual(said, ['Sem dados.']);
});
