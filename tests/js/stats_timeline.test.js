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

// Issue #6452: a timeline of fewer than 24 hours is filled up with bars that have no name to print under the axis.
test('the bars that fill up a short timeline have no visible name', () => {
	const from = SOURCE.indexOf('\tfunction renderTimeline()');
	const to = SOURCE.indexOf('\n\t}\n', from);
	let drawn;
	const double = new Proxy(function () {}, {
		get: (target, name) => name === Symbol.toPrimitive ? () => 0 : name === 'datum' ? (series) => { drawn = series[0].values; return double; } : double,
		apply: () => double,
	});
	vm.runInNewContext(SOURCE.slice(from, to) + '\n\t}\nrenderTimeline();', {
		nv: double, d3: double, config: {}, timeline: null, destroyTimeline() {},
		document: { getElementById: () => ({}) },
		payload: { timeline: [{edate: '2026-12-30 (10)', ecount: 3, series: 0}, {edate: '2026-12-30 (11)', ecount: 1, series: 0}] },
		texts: { no_data: '', timeline_x: '{count}', timeline_y: '' },
	});
	const names = drawn.map((point) => point.edate);
	assert.equal(names.length, 24);
	assert.equal(new Set(names).size, 24, 'the chart keys its bars by name');
	assert.deepEqual(names.slice(2).filter((name) => /[^\u200b]/.test(name)), []);
});

// Issue #6452: when the page answers with an error that has a reason, the user reads the reason.
test('statistics that fail say why when the answer has a reason', async () => {
	const from = SOURCE.indexOf('\tasync function load()');
	const to = SOURCE.indexOf('\n\t}\n', from);
	assert.ok(from >= 0 && to > from, 'load() not found');
	const said = async (status, body) => {
		const shown = { textContent: '' };
		const context = vm.createContext({
			request: null, generation: 0, loading: { setAttribute() {} }, status: shown, retry: {}, config: { url: '/x' }, AbortController, accept() {},
			texts: { loading: '', expired: 'Expirou.', failed: 'Falhou.' },
			fetch: async () => ({ ok: status === 200, headers: { get: () => 'application/json' }, text: async () => body }),
		});
		await vm.runInContext(SOURCE.slice(from, to) + '\n\t}\nload();', context);
		return shown.textContent;
	};
	assert.equal(await said(503, JSON.stringify({error: {code: 'unavailable', message: 'the log dns_reply.log cannot be read'}})), 'Falhou. the log dns_reply.log cannot be read');
	assert.equal(await said(503, '{}'), 'Falhou.');
	assert.equal(await said(500, 'not json'), 'Falhou.');
});
