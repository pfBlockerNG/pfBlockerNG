// Issue #5490: the Hooks page's credential sets column under pfSense's row helper (pfSenseHelpers.js).
// Run: node --test tests/js/  (from repo root) — no browser needed.
//
// The page's inline script runs in a vm context against a small DOM double of the rows. The row helper's own steps are
// copied in effect: add_row() clones the last row, keeps its selected options and its disabled state, and bumps the first
// number of each name ("hook_credentials-1[]" becomes "hook_credentials-2[]"); renumber(), after a row is deleted, puts the
// row's number in place of a name's last digits, or after a name that does not end in one ("hook_credentials-2[]1").

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = fs.readFileSync(
	path.join(__dirname, '../../src/usr/local/www/pfblockerng/pfblockerng_hooks.php'),
	'utf8'
);
const from = SOURCE.indexOf('(function () {\n\tvar HOOK_SCRIPTS');
const to = SOURCE.indexOf('})();', from);
assert.ok(from >= 0 && to > from, 'the Hooks page script was not found');
const SCRIPT = SOURCE.slice(from, to + 5).replace('<?=$pfb_hook_scripts_json?>',
	JSON.stringify({ pre: { '': 'None', 'hook_pre_a.star': 'a', 'hook_pre_b.sh': 'b' } }));

function select(name, value, options) {
	const el = {
		id: name, name, value, disabled: false, options: [], row: null,
		remove(i) { el.options.splice(i, 1); },
		appendChild(o) { el.options.push(o); },
		closest(sel) { return sel === '.repeatable' ? el.row : null; },
	};
	for (const v of options) {
		el.options.push({ value: v, selected: v === value });
	}
	Object.defineProperty(el, 'selectedIndex', { set() { el.options.forEach((o) => { o.selected = false; }); } });
	return el;
}

// A page of rows: each [script, the chosen sets].
function loadPage(rows) {
	const listeners = {};
	const form = { listeners: {}, addEventListener(t, fn) { form.listeners[t] = fn; } };
	const page = { rows: [], form };
	const addRow = (n, script, chosen) => {
		const row = { selects: [select(`hook_when-${n}`, 'pre', ['pre']), select(`hook_script-${n}`, script, ['', 'hook_pre_a.star', 'hook_pre_b.sh']),
			select(`hook_credentials-${n}[]`, null, ['telegram', 'other'])] };
		row.selects[2].options.forEach((o) => { o.selected = chosen.includes(o.value); });
		row.selects[2].disabled = !script.endsWith('.star'); // as the server renders it
		row.querySelector = (sel) => (sel === 'select[id^="hook_credentials-"]' ? row.selects[2] : null);
		row.selects.forEach((s) => { s.row = row; s.form = form; });
		page.rows.push(row);
		return row;
	};
	rows.forEach(([script, chosen], n) => addRow(n, script, chosen));
	const all = () => page.rows.flatMap((r) => r.selects);
	const add = { addEventListener(t, fn) { add.click = fn; } };
	const document = {
		getElementById: (id) => (id === 'addrow' ? add : all().find((s) => s.id === id) || null),
		getElementsByName: (name) => all().filter((s) => s.name === name),
		querySelectorAll(sel) {
			if (sel === '.repeatable') return page.rows;
			const prefix = /^select\[id\^="([^"]+)"\]$/.exec(sel);
			assert.ok(prefix, `unexpected selector ${sel}`);
			return all().filter((s) => s.id.startsWith(prefix[1]));
		},
		createElement: () => ({}),
		addEventListener(t, fn) { listeners[t] = fn; },
	};
	vm.runInNewContext(SCRIPT, { document, setTimeout: (fn) => fn() });
	listeners.DOMContentLoaded();
	page.change = (el) => listeners.change({ target: el });
	page.sets = (n) => page.rows[n].selects[2];
	page.chosen = (n) => page.sets(n).options.filter((o) => o.selected).map((o) => o.value);
	// add_row(): the clone of the last row, its names bumped, then the page's click handler
	page.addRow = () => {
		const last = page.rows[page.rows.length - 1];
		const n = page.rows.length;
		const row = addRow(n, last.selects[1].value, page.chosen(n - 1));
		row.selects[2].disabled = last.selects[2].disabled;
		row.selects[2].id = row.selects[2].name = last.selects[2].name.replace(/\d+/, (d) => String(Number(d) + 1));
		add.click();
	};
	// delete_row() and renumber()
	page.deleteRow = (n) => {
		page.rows.splice(n, 1);
		page.rows.forEach((row, idx) => row.selects.forEach((s) => { s.id = s.name = s.name.replace(/\d+$/, '') + idx; }));
	};
	page.submit = () => form.listeners.submit && form.listeners.submit();
	return page;
}

test('a row whose script is not Starlark has its sets disabled, and a Starlark script enables them', () => {
	const page = loadPage([['hook_pre_a.star', ['telegram']], ['hook_pre_b.sh', []]]);
	assert.equal(page.sets(0).disabled, false);
	assert.equal(page.sets(1).disabled, true);
	page.rows[1].selects[1].value = 'hook_pre_a.star';
	page.change(page.rows[1].selects[1]);
	assert.equal(page.sets(1).disabled, false);
});

test('a new row chooses no set, though the row it was cloned from did', () => {
	const page = loadPage([['hook_pre_a.star', ['telegram', 'other']]]);
	page.addRow();
	assert.deepEqual(page.chosen(0), ['telegram', 'other']);
	assert.deepEqual(page.chosen(1), []);
	assert.equal(page.sets(1).disabled, false);
});

test('after a row is deleted, each row posts its sets under its own number', () => {
	const page = loadPage([['hook_pre_b.sh', []], ['hook_pre_a.star', ['telegram']], ['hook_pre_a.star', ['other']]]);
	page.deleteRow(0);
	assert.equal(page.sets(0).name, 'hook_credentials-1[]0', 'before-state: renumber() garbles a name ending in []');
	page.submit();
	assert.equal(page.sets(0).name, 'hook_credentials-0[]');
	assert.equal(page.sets(1).name, 'hook_credentials-1[]');
	assert.equal(page.rows[0].selects[1].name, 'hook_script-0');
});
