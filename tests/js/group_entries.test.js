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

function row(n, value, named, dnsbl) {
	const tr = {};
	const entry = element({ name: `entry-${n}`, value }, tr);
	const state = element({ name: `state-${n}`, id: `state-${n}`, value: 'Enabled' }, tr);
	const name = named ? element({ name: `name-${n}`, id: `name-${n}`, value: '' }, tr) : element({}, tr);
	const kind = element({}, tr);
	const ref = element({}, tr);
	const action = dnsbl ? element({ name: `action-${n}`, id: `action-${n}`, value: 'Deny' }, tr) : null;
	const fields = [entry, state, ...(named ? [name] : []), ...(dnsbl ? [action] : [])];
	const actions = ['Deny', 'Permit', 'NoAAAA'];
	const option = { remove: () => actions.splice(actions.indexOf('NoAAAA'), 1) };
	const scripts = named ? [element({}, tr), element({}, tr)] : [];
	scripts.forEach((cell) => { cell.textContent = 'a list of scripts'; });
	return Object.assign(tr, {
		scripts, entry, state, name, kind, ref, action, actions,
		cloneNode: () => row(n, value, named, dnsbl),
		querySelectorAll: (selector) => (selector === '.pfb-entry-script' ? scripts : fields),
		querySelector: (selector) => ({ '[name^="entry-"]': entry, '[name^="name-"]': name, '.pfb-entry-name': name, '.pfb-entry-kind': kind, '.pfb-entry-ref': ref, '[name^="action-"]': action, 'option[value="NoAAAA"]': option })[selector],
	});
}

function page(...rows) {
	return pageOf(false, ...rows);
}

function pageOf(dnsbl, ...rows) {
	const body = { rows, appendChild: (tr) => rows.push(tr), querySelectorAll: (selector) => rows.map((tr) => (selector === '[name^="action-"]' ? tr.action : tr.entry)).filter(Boolean) };
	return {
		rows,
		querySelector: () => body,
		getElementById: (id) => ({ content: { querySelector: () => row('N', '', id === 'pfb_entry_named', dnsbl) } }),
	};
}

test('a found entry gets fields of its own, after the highest number in use', () => {
	const document = page(row(0, 'feed|a', false), row(7, 'feed|b', false));
	const added = context.pfb_group_entry_add(document, { value: 'feed|c', name: '<b>C</b>', kind: '<i>Feed</i>' });
	assert.deepEqual([added.entry.name, added.state.name, added.state.id, added.entry.value], ['entry-8', 'state-8', 'state-8', 'feed|c']);
	assert.deepEqual([added.name.textContent, added.kind.textContent], ['<b>C</b>', '<i>Feed</i>']);
	assert.equal(document.rows.length, 3);
});

test('a country gets a name that can be changed, also as the first entry', () => {
	const document = page();
	const added = context.pfb_group_entry_add(document, { value: 'country|DE', name: 'DE', kind: 'Country', ref: 'Germany (DE)' });
	assert.deepEqual([added.entry.name, added.name.name, added.name.value], ['entry-0', 'name-0', 'DE']);
	assert.deepEqual([added.kind.textContent, added.ref.textContent], ['Country', 'Germany (DE)'], 'which country it is stands with its name');
});

test('an entry that is there already is not added again', () => {
	const document = page(row(0, 'feed|a', false));
	assert.equal(context.pfb_group_entry_add(document, { value: 'feed|a', name: 'A', kind: 'Feed' }), document.rows[0]);
	assert.equal(document.rows.length, 1);
});

test('two new Custom Lists with the same lines are two lists', () => {
	const document = page(row(0, 'new|domains|MQ==', true));
	context.pfb_group_entry_add(document, { value: 'new|domains|MQ==', name: 'Lab', kind: 'New Custom List', ref: '1' });
	assert.equal(document.rows.length, 2);
});

test('a found feed starts with its action, where the table has one (#6558)', () => {
	const document = pageOf(true);
	const add = (value, action) => context.pfb_group_entry_add(document, { value, name: 'A', kind: 'Feed', action });
	const allowed = add('feed|a', 'Permit');
	assert.deepEqual([allowed.action.name, allowed.action.value], ['action-0', 'Permit']);
	assert.equal(add('feed|b', 'Deny').action.value, 'Deny');
	assert.equal(add('category|ut1/adult').action.value, 'Deny', 'a category has none of its own');
	assert.equal(context.pfb_group_entry_add(page(), { value: 'feed|a', name: 'A', kind: 'Feed', action: 'Permit' }).entry.value, 'feed|a', 'the table of an IP group has no actions');
});

test('a Custom List starts with the action that all entries of the group have (#6571)', () => {
	const start = (noaaaa, ...actions) => startOf('new|domains|MQ==', noaaaa, ...actions);
	const startOf = (value, noaaaa, ...actions) => {
		const document = pageOf(true, ...actions.map((action, n) => row(n, `feed|${n}`, false, true)));
		actions.forEach((action, n) => { document.rows[n].action.value = action; });
		return context.pfb_group_entry_add(document, { value, name: 'Lab', kind: 'Custom List', noaaaa }).action.value;
	};
	assert.equal(start(true, 'Permit', 'Permit'), 'Permit', 'a group that only allows must not block');
	assert.equal(startOf('feed|lab', true, 'Permit'), 'Permit', 'a stored one too');
	assert.equal(startOf('category|ut1/adult', false, 'Permit'), 'Deny', 'a category is there to block');
	assert.equal(start(true, 'Permit', 'Deny'), 'Deny');
	assert.equal(start(true), 'Deny');
	assert.deepEqual([start(true, 'NoAAAA'), start(false, 'NoAAAA')], ['NoAAAA', 'Deny'], 'not one that it cannot have');
	assert.equal(context.pfb_group_entry_add(page(row(0, 'feed|a', false)), { value: 'new|domains|MQ==', name: 'Lab', kind: 'New Custom List' }).entry.value, 'new|domains|MQ==', 'the table of an IP group has no actions');
});

test('only an entry that can have the action No AAAA keeps it as a choice', () => {
	const document = page();
	const actions = (item) => context.pfb_group_entry_add(document, { name: 'A', kind: 'Feed', ...item }).actions;
	assert.deepEqual(actions({ value: 'feed|a', noaaaa: true }), ['Deny', 'Permit', 'NoAAAA']);
	assert.deepEqual(actions({ value: 'feed|b', noaaaa: false }), ['Deny', 'Permit']);
	assert.deepEqual(actions({ value: 'category|ut1/adult' }), ['Deny', 'Permit']);
});

test('a new Custom List gets a name that can be changed, and no scripts (#6714)', () => {
	const added = context.pfb_group_entry_add(page(), { value: 'new|domains|MQ==', name: 'Mine', kind: 'New Custom List', ref: '1' });
	assert.deepEqual([added.name.name, added.name.value, added.ref.textContent], ['name-0', 'Mine', '1']);
	assert.deepEqual(added.scripts.map((cell) => cell.textContent), ['', '']);
	const country = context.pfb_group_entry_add(page(), { value: 'country|DE', name: 'DE', kind: 'Country' });
	assert.deepEqual(country.scripts.map((cell) => cell.textContent), ['a list of scripts', 'a list of scripts']);
});

test('what does not work yet is said in the row too (#6714)', () => {
	const added = context.pfb_group_entry_add(page(), { value: 'category|ut1/adult', name: 'Adult', kind: 'Category of UT1', warning: '(off)' });
	assert.equal(added.kind.textContent, 'Category of UT1 (off)');
});
