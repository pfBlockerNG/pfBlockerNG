// Reports: a second press of a pie's zoom button must not open a second dialog (issue #6256).
// The guard at the top of zoomPie looks for .pfb-pie-zoom-dialog. These tests ask why a
// second press can miss the dialog that is already opening, and what must stay possible after a close.
// Run: node --test tests/js/stats_pie_zoom_guard.test.js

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
		style: {}, classList: { add() {} }, className: '', textContent: '', hidden: false, value: '',
		setAttribute() {}, getAttribute() { return null; }, removeAttribute() {},
		addEventListener() {}, querySelector() { return null; }, querySelectorAll() { return []; },
		closest() { return null; }, getClientRects() { return [{}]; },
		appendChild(child) { this.children = (this.children || []).filter((item) => item !== child).concat(child); },
	}, extra);
}

// Loads the shipped script and opens the pie the way the page does. `show` is what modal('show') does
// with the dialog node: 'stay' leaves it in the page (Bootstrap 3.4.1, which appends only when the
// node has no parent), 'detach' takes it out until some later callback.
async function chart(options) {
	const modals = [];
	let opened = 0;
	let stopCalls = 0;
	const button = element({
		listeners: {},
		setAttribute(name, value) { this.attrs = Object.assign(this.attrs || {}, { [name]: value }); },
		getAttribute(name) { return (this.attrs || {})[name] || null; },
		addEventListener(type, fn) { this.listeners[type] = fn; },
		focus() { if (options.focusClicks) { this.listeners.click(); } },
	});
	const refreshParent = element();
	const refresh = element({ parentNode: refreshParent, remove() {} });
	const pie = element({ parentElement: element() });
	const body = element({ id: PANEL });
	const ids = {
		Alert_Stats_Config: element({ textContent: JSON.stringify({ url: '/stats' }) }),
		Alert_Stats_Range: element(),
		Alert_Stats_Loading: element(),
		Alert_Stats_Status: element(),
		Alert_Stats_Retry: element(),
		Alert_Stats_Total: element(),
		AlertRefresh: refresh,
		[PANEL]: body,
		[PIE]: pie,
	};
	const answer = { total: 3, timeline: [], panels: [{ id: 'replytld', html: '', pie: { id: PIE, content: [{ label: 'com', value: 3 }] } }] };

	function modalNode() {
		opened += 1;
		const node = {
			attached: false,
			handlers: {},
			attr() { return this; },
			find() { return this; },
			text() { return this; },
			on(event, fn) { this.handlers[event] = fn; return this; },
			remove() { this.attached = false; },
			modal(action) {
				if (action !== 'show') { return this; }
				if (options.show === 'detach') { this.attached = false; }
				return this;
			},
		};
		modals.push(node);
		return node;
	}

	const document = {
		getElementById: (id) => ids[id] || null,
		createElement: (tag) => (tag === 'button' ? button : element()),
		querySelector(selector) {
			if (selector !== '.pfb-pie-zoom-dialog') { return null; }
			return modals.some((node) => node.attached) ? { className: 'pfb-pie-zoom-dialog' } : null;
		},
		querySelectorAll: () => [],
	};
	let reentered = false;
	const window = {
		addEventListener() {},
		removeEventListener() {},
		stop() {
			stopCalls += 1;
			if (!options.stopReenters || reentered) { return; }
			reentered = true;
			button.listeners.click();
		},
	};
	const $ = (arg) => {
		if (typeof arg === 'string' && arg.charAt(0) === '<') { return modalNode(); }
		if (arg === 'body') {
			return { append(node) { node.attached = true; } };
		}
		return { on() {}, off() {}, append() {} };
	};
	const fetch = async () => ({ ok: true, headers: { get: () => 'application/json' }, text: async () => JSON.stringify(answer) });
	class Observer {
		constructor(callback) { this.callback = callback; }
		observe() {}
		unobserve() {}
		disconnect() {}
	}
	let observer = null;
	const RealObserver = function (callback) { observer = new Observer(callback); return observer; };
	new Function('document', 'window', '$', 'fetch', 'IntersectionObserver', 'd3pie', fs.readFileSync(SCRIPT, 'utf8'))(
		document, window, $, fetch, RealObserver, class { constructor() {} redraw() {} destroy() {} });
	await new Promise((resolve) => setImmediate(resolve));
	observer.callback([{ isIntersecting: true, target: body }]);

	return {
		click() { button.listeners.click(); },
		opened: () => opened,
		attached: () => modals.filter((node) => node.attached).length,
		stopCalls: () => stopCalls,
		close() {
			const node = modals[modals.length - 1];
			node.handlers['hidden.bs.modal']();
		},
	};
}

test('a backdrop beside an attached dialog does not let a second click open another', async () => {
	const pie = await chart({ show: 'stay' });
	pie.click();
	assert.equal(pie.attached(), 1, 'before-state: the dialog is in the page');
	pie.click();
	assert.equal(pie.opened(), 1, `a second click opened ${pie.opened()} dialogs`);
});

test('a show that leaves the dialog in the page blocks a second click', async () => {
	// Bootstrap 3.4.1 does not move a dialog that already has a parent. The guard can see it.
	const pie = await chart({ show: 'stay' });
	pie.click();
	pie.click();
	assert.equal(pie.opened(), 1, `a second click opened ${pie.opened()} dialogs`);
	assert.equal(pie.attached(), 1);
});

test('a show that takes the dialog out of the page lets a second click open another', async () => {
	// If show() removed the node until a later callback, the class check would miss it.
	const pie = await chart({ show: 'detach' });
	pie.click();
	assert.equal(pie.attached(), 0, 'before-state: the dialog is not in the page yet');
	pie.click();
	assert.equal(pie.opened(), 1, `a second click opened ${pie.opened()} dialogs`);
});

test('window.stop running the click again before the dialog is added opens one dialog', async () => {
	// stop() is called before the dialog is appended. A click it runs then cannot see the dialog.
	const pie = await chart({ show: 'stay', stopReenters: true });
	pie.click();
	assert.ok(pie.stopCalls() >= 1, 'the opening did not reach window.stop()');
	assert.equal(pie.opened(), 1, `the click inside window.stop() opened ${pie.opened()} dialogs`);
	assert.equal(pie.attached(), 1);
});

test('a click while the dialog is open does not open another, and the focus after close does', async () => {
	const pie = await chart({ show: 'stay', focusClicks: true });
	pie.click();
	pie.click();
	assert.equal(pie.opened(), 1, 'a click while the dialog is in the page opened another');
	pie.close();
	assert.equal(pie.attached(), 1, 'the focus that follows the close did not open the dialog again');
	assert.equal(pie.opened(), 2);
});

test('a dialog closed while it is still opening can be opened again', async () => {
	const pie = await chart({ show: 'stay' });
	pie.click();
	pie.close();
	assert.equal(pie.attached(), 0, 'before-state: closing removed the dialog');
	pie.click();
	assert.equal(pie.opened(), 2);
	assert.equal(pie.attached(), 1, `after a close during opening, ${pie.attached()} dialogs are open`);
});
