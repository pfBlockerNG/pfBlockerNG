// Reports: a pie chart is drawn once when its panel is expanded before it was
// drawn, and drawn again when a panel with a pie is expanded (issue #4730).
// Run: node --test tests/js/  (from repo root) -- no browser or jQuery needed.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const SCRIPT = path.join(__dirname, '../../src/usr/local/www/pfblockerng/pfblockerng_stats.js');
const PANEL = 'Alert_Stats_replytld_panel-body';
const PIE = 'pieChart_replytld';

function element(extra) {
	return Object.assign({
		style: {}, children: [], classList: { add: () => {} }, value: '', textContent: '', className: '',
		setAttribute: () => {}, getAttribute: () => null, removeAttribute: () => {}, addEventListener: () => {},
		querySelector: () => null, querySelectorAll: () => [], closest: () => null,
		appendChild(child) { this.children = this.children.filter((c) => c !== child).concat(child); },
	}, extra);
}

// Runs the shipped script with a loaded DNS Reply Stats answer of one pie panel. Returns what the page can do to it:
// scroll the panel into view, and expand it. `drawn` logs every build and redraw of a pie.
async function page() {
	const drawn = [];
	let slices = false;	// d3pie draws the slices in a timer, some time after the build or the redraw
	const pieBox = element({ parentElement: element(), querySelector: (what) => (slices && what === 'path' ? {} : null) });
	const body = element({ id: PANEL, getClientRects: () => [{}] });
	const ids = {
		Alert_Stats_Config: element({ textContent: JSON.stringify({ url: '/stats' }) }),
		Alert_Stats_Range: element(), Alert_Stats_Loading: element(), Alert_Stats_Status: element(),
		Alert_Stats_Retry: element(), Alert_Stats_Total: element(), [PANEL]: body, [PIE]: pieBox,
	};
	const answer = { total: 3, timeline: [], panels: [{ id: 'replytld', html: '', pie: { id: PIE, content: [{ label: 'com', value: 3 }] } }] };
	const handlers = {};
	let seen = null;
	class Pie {
		constructor(id) { drawn.push(`build ${id}`); }
		redraw() { drawn.push('redraw'); pieBox.children = []; slices = false; }
	}
	class Observer {
		constructor(callback) { seen = () => callback([{ isIntersecting: true, target: body }]); }
		observe() {} unobserve() {} disconnect() {}
	}
	const document = { getElementById: (id) => ids[id] || null, createElement: () => element(), querySelectorAll: () => [] };
	const $ = () => ({ on: (event, selector, handler) => { handlers[event] = handler; }, off: () => {} });
	const fetch = async () => ({ ok: true, headers: { get: () => 'application/json' }, text: async () => JSON.stringify(answer) });
	new Function('document', 'window', '$', 'fetch', 'IntersectionObserver', 'd3pie', fs.readFileSync(SCRIPT, 'utf8'))(
		document, { addEventListener: () => {} }, $, fetch, Observer, Pie);
	await new Promise((resolve) => setImmediate(resolve));
	assert.equal(ids.Alert_Stats_Status.textContent, 'Statistics loaded.');
	return {
		drawn, zoomButtons: () => pieBox.children.length, seen: () => seen(), finish: () => { slices = true; },
		expand: () => handlers['shown.bs.collapse.pfbStats']({ target: { id: PANEL } }),
	};
}

test('expanding a panel whose pie was not drawn yet draws it once', async () => {
	const p = await page();
	p.expand();
	assert.deepEqual(p.drawn, [`build ${PIE}`]);
	assert.equal(p.zoomButtons(), 1);
});

test('expanding a panel with a pie draws the pie again and keeps its zoom button', async () => {
	const p = await page();
	p.seen();
	p.finish();
	assert.deepEqual(p.drawn, [`build ${PIE}`]);
	p.expand();
	assert.deepEqual(p.drawn, [`build ${PIE}`, 'redraw']);
	assert.equal(p.zoomButtons(), 1);
	p.finish();
	p.expand();
	assert.deepEqual(p.drawn, [`build ${PIE}`, 'redraw', 'redraw']);
	assert.equal(p.zoomButtons(), 1);
});

test('a pie whose slices are not drawn yet is not drawn again', async () => {
	const p = await page();
	p.seen();
	p.expand();
	assert.deepEqual(p.drawn, [`build ${PIE}`]);
	assert.equal(p.zoomButtons(), 1);
	p.finish();
	p.expand();
	p.expand();
	assert.deepEqual(p.drawn, [`build ${PIE}`, 'redraw']);
});
