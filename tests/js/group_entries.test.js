'use strict';

// Issue #6119: what the group editor's search field puts in the table of entries.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../../src/usr/local/www/pfblockerng/pfBlockerNG.js'), 'utf8');
const from = source.indexOf('function pfb_group_entry_add(');
const context = vm.createContext({});
vm.runInContext(source.slice(from, source.indexOf('\n}\n', from) + 3), context);

/** A field or a cell: the attributes and the few lookups that the function uses. */
function element(attributes, tr) {
	return {
		...attributes,
		textContent: '',
		hasAttribute(name) { return name in attributes; },
		getAttribute(name) { return this[name]; },
		setAttribute(name, value) { this[name] = value; },
		closest() { return tr; },
	};
}

function row(n, value, named) {
	const tr = {};
	const entry = element({ name: `entry-${n}`, value }, tr);
	const state = element({ name: `state-${n}`, id: `state-${n}`, value: 'Enabled' }, tr);
	const name = named ? element({ name: `name-${n}`, id: `name-${n}`, value: '' }, tr) : element({}, tr);
	const kind = element({}, tr);
	const fields = [entry, state, ...(named ? [name] : [])];
	const actions = ['Deny', 'Permit', 'NoAAAA'];
	const option = { remove: () => actions.splice(actions.indexOf('NoAAAA'), 1) };
	return Object.assign(tr, {
		entry, state, name, kind, actions,
		cloneNode: () => row(n, value, named),
		querySelectorAll: () => fields,
		querySelector: (selector) => ({ '[name^="entry-"]': entry, '[name^="name-"]': name, '.pfb-entry-name': name, '.pfb-entry-kind': kind, 'option[value="NoAAAA"]': option })[selector],
	});
}

function page(...rows) {
	const body = { rows, appendChild: (tr) => rows.push(tr), querySelectorAll: () => rows.map((tr) => tr.entry) };
	return {
		rows,
		querySelector: () => body,
		getElementById: (id) => ({ content: { querySelector: () => row('N', '', id === 'pfb_entry_named') } }),
	};
}

test('a found entry gets fields of its own, after the highest number in use', () => {
	const document = page(row(0, 'feed|a', false), row(7, 'feed|b', false));
	const added = context.pfb_group_entry_add(document, { value: 'feed|c', name: '<b>C</b>', label: 'Feed: <b>C</b>' });
	assert.deepEqual([added.entry.name, added.state.name, added.state.id, added.entry.value], ['entry-8', 'state-8', 'state-8', 'feed|c']);
	assert.deepEqual([added.name.textContent, added.kind.textContent], ['<b>C</b>', 'Feed: <b>C</b>']);
	assert.equal(document.rows.length, 3);
});

test('a country gets a name that can be changed, also as the first entry', () => {
	const document = page();
	const added = context.pfb_group_entry_add(document, { value: 'country|DE', name: 'DE', label: 'Country: Germany (DE)' });
	assert.deepEqual([added.entry.name, added.name.name, added.name.value], ['entry-0', 'name-0', 'DE']);
});

test('an entry that is there already is not added again', () => {
	const document = page(row(0, 'feed|a', false));
	assert.equal(context.pfb_group_entry_add(document, { value: 'feed|a', name: 'A', label: 'A' }), document.rows[0]);
	assert.equal(document.rows.length, 1);
});

test('only an entry that can have the action No AAAA keeps it as a choice', () => {
	const document = page();
	const actions = (item) => context.pfb_group_entry_add(document, { name: 'A', label: 'A', ...item }).actions;
	assert.deepEqual(actions({ value: 'feed|a', noaaaa: true }), ['Deny', 'Permit', 'NoAAAA']);
	assert.deepEqual(actions({ value: 'feed|b', noaaaa: false }), ['Deny', 'Permit']);
	assert.deepEqual(actions({ value: 'category|ut1/adult' }), ['Deny', 'Permit']);
});
