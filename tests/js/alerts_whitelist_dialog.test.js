// Issue #3647: the Reports > Alerts whitelist-icon dialog for a TLD-blocked domain.
// Run: node --test tests/js/  (from repo root) — no browser / jQuery needed.
//
// The page's inline script is not a module, so each test loads a fresh "page": the PRODUCTION
// DNSBLWT click handler plus the add_description()/dnsbl_whitelist() helpers it hands off to are
// sliced out of pfblockerng_alerts.php and run in their own vm context against a recording jQuery
// double. A fresh context per test is a fresh page load; clicks inside one test share globals the
// way real clicks on one page do. The real jQuery UI rendering is Tier B
// (tests/smoke/ui/test_alerts_tld_whitelist_dialog.py).

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { pageTexts } = require('./page_texts.js');

const SOURCE = fs.readFileSync(
	path.join(__dirname, '../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php'),
	'utf8'
);

function between(start, end) {
	const from = SOURCE.indexOf(start);
	const to = SOURCE.indexOf(end, from);
	assert.ok(from >= 0 && to > from, 'source marker not found: ' + (from < 0 ? start : end));
	return SOURCE.slice(from, to);
}

function topLevelFunction(name) {
	return between('function ' + name + '(', '\n}\n') + '\n}\n';
}

const HANDLER = between("\t$('[id^=DNSBLWT]').click(", "\t$('[id^=PFBIPSUP]').click(");
const HELPERS = topLevelFunction('add_description') + topLevelFunction('dnsbl_whitelist')
	+ topLevelFunction('select_source') + topLevelFunction('select_policy') + topLevelFunction('open_dialog') + topLevelFunction('pfb_alerts_id_operands');

const TLD_ICON = 'DNSBLWT|add|bad.example|FeedB';
const ADD_ICON = 'DNSBLWT|add|bad.example|FeedA|DNSBL';
const DNSBL_ADD_ICON = 'DNSBLWT|dnsbl_add|bad.example';
// Rows that a Group Policy blocked (issue #6111): a feed did, or the user's own list, which Baseline does not lift.
const KIDS_ICON = 'DNSBLWT|add|bad.example|FeedA||kids|everyone';
const KIDS_OWN_ICON = 'DNSBLWT|add|bad.example|Mine||guests';
const WHITELIST_BUTTONS = ['1. Wildcard Whitelist', '2. Whitelist', 'Cancel'];
const BLOCK_BUTTONS = ['1. Wildcard Block', '2. Block', 'Cancel'];

function loadPage(texts = pageTexts(SOURCE), permit = []) {
	const vals = {};
	const dialogs = [];
	const submits = [];
	const selectWhitelist = [];
	const stops = [];
	let handler;

	function $(selector) {
		const el = {
			click(fn) { handler = fn; return el; },
			val(v) { if (v === undefined) return vals[selector]; vals[selector] = v; return el; },
			appendTo() { return el; },
			append() { return el; },
			text() { return el; },
			html(h) { el.markup = h; return el; },
			// $(this).dialog('close') passes a string; only an options object opens a dialog.
			dialog(opts) { if (typeof opts === 'object') dialogs.push({ markup: el.markup, opts }); return el; },
			css() { return el; },
			find() { return el; },
			addClass() { return el; },
			remove() { return el; },
			submit() { submits.push(Object.assign({}, vals)); return el; },
		};
		return el;
	}

	// In a browser `domain` and `table` resolve to the form inputs of the same id (truthy elements).
	const context = vm.createContext({
		$, domain: {}, table: {},
		window: { stop: () => stops.push(true) },
		confirm: () => true,
		prompt: () => '',
		texts,
		source_choices: { Permit: permit, Deny: { ListA: '', ListB: '' }, policies: {
			kids: { name: 'Kids', choices: { 'DNSBL_K:K': '', 'DNSBL_K:+': '' } }, guests: { name: 'Guests', choices: { 'DNSBL_G:G': '(also allows it for: Kids)', 'DNSBL_G:+': '' } } } },
		select_whitelist: (mode, list) => selectWhitelist.push({ mode, list: Array.from(list) }),
	});
	vm.runInContext(HELPERS, context);
	vm.runInContext(HANDLER, context);

	const newest = () => dialogs[dialogs.length - 1];
	return {
		submits,
		selectWhitelist,
		stops,
		describe(mode) {
			vm.runInContext('add_description(' + JSON.stringify(mode) + ')', context);
			return newest();
		},
		click(id) {
			handler.call({ id }, { target: { title: 'confirm text' } });
			return newest();
		},
		press(label) {
			const button = newest().opts.buttons.find((candidate) => candidate.text === label);
			assert.ok(button, 'no button ' + label + ' in ' + newest().opts.buttons.map((candidate) => candidate.text));
			button.click.call({});
			return newest();
		},
		labels: (dialog) => Array.from(dialog.opts.buttons, (button) => button.text),
		vals,
	};
}

test('TLD dialog on a fresh page is labelled and whitelists the domain', () => {
	const page = loadPage();

	const opened = page.click(TLD_ICON);
	assert.deepEqual(page.labels(opened), WHITELIST_BUTTONS);
	assert.equal(opened.opts.title, 'Domain Whitelisting:');
	assert.deepEqual(page.submits, [], 'nothing is submitted before the description step is answered');

	const described = page.press('2. Whitelist');
	assert.equal(described.opts.title, 'Whitelist description:');
	page.press('No');

	assert.equal(page.submits.length, 1);
	assert.equal(page.submits[0]['#addwhitelistdom'], 'true');
	assert.equal(page.submits[0]['#domain'], 'bad.example');
	assert.equal(page.submits[0]['#table'], 'FeedB');
	assert.ok(['', 'false'].includes(page.submits[0]['#dnsbl_exclude'] || ''), 'the whitelist choice must not request the TLD exclusion');
	assert.ok(['', 'false'].includes(page.submits[0]['#dnsbl_wildcard'] || ''), 'exact choice must not request the wildcard');
	assert.equal(page.submits[0]['#dnsbl_add'], undefined);
	assert.equal(page.submits[0]['#ip_white'], undefined);
});

test('TLD wildcard button whitelists the wildcard', () => {
	const page = loadPage();
	page.click(TLD_ICON);
	page.press('1. Wildcard Whitelist');
	page.press('No');

	assert.equal(page.submits[0]['#dnsbl_wildcard'], 'true');
	assert.equal(page.submits[0]['#addwhitelistdom'], 'true');
	assert.equal(page.submits[0]['#domain'], 'bad.example');
	assert.equal(page.submits[0]['#table'], 'FeedB');
	assert.ok(['', 'false'].includes(page.submits[0]['#dnsbl_exclude'] || ''), 'the whitelist choice must not request the TLD exclusion');
});

test('add dialog keeps its whitelist labels and feed target', () => {
	const page = loadPage();
	const opened = page.click(ADD_ICON);
	assert.deepEqual(page.labels(opened), WHITELIST_BUTTONS);
	assert.equal(opened.opts.title, 'Domain Whitelisting:');
	page.press('2. Whitelist');
	page.press('No');

	assert.equal(page.submits[0]['#addwhitelistdom'], 'true');
	assert.equal(page.submits[0]['#table'], 'FeedA');
});

test('dnsbl_add dialog keeps its block labels and customlist target', () => {
	const page = loadPage();
	const opened = page.click(DNSBL_ADD_ICON);
	assert.deepEqual(page.labels(opened), BLOCK_BUTTONS);
	assert.equal(opened.opts.title, 'Domain Blocking:');
	page.press('2. Block');

	assert.deepEqual(page.selectWhitelist, [{ mode: 'dns_reply', list: ['ListA', 'ListB'] }]);
	assert.deepEqual(page.submits, []);
});

for (const [name, icon, title] of [
	['add', ADD_ICON, 'Domain Whitelisting:'],
	['dnsbl_add', DNSBL_ADD_ICON, 'Domain Blocking:'],
]) {
	test('TLD dialog keeps its own label after a ' + name + ' dialog ran', () => {
		const page = loadPage();
		assert.equal(page.click(icon).opts.title, title, 'before-state: the earlier dialog really ran');

		const tld = page.click(TLD_ICON);
		assert.deepEqual(page.labels(tld), WHITELIST_BUTTONS);
		assert.equal(tld.opts.title, 'Domain Whitelisting:');
	});
}

test('a dialog keeps every button when a language has the same word for two of them', () => {
	const texts = pageTexts(SOURCE);
	texts.no = texts.cancel;
	texts.whitelist.only = texts.whitelist.wildcard;
	const page = loadPage(texts);

	assert.deepEqual(page.labels(page.click(ADD_ICON)), ['1. Wildcard Whitelist', '1. Wildcard Whitelist', 'Cancel']);
	assert.deepEqual(page.labels(page.press('1. Wildcard Whitelist')), ['Yes', 'Cancel', 'Cancel']);
});

// Issue #6452: the browser keeps a reload that it has scheduled when its tag is removed; only window.stop() cancels it.
test('opening a dialog stops the automatic refresh that the browser has scheduled', () => {
	const page = loadPage();
	page.click(TLD_ICON);
	assert.equal(page.stops.length, 1);

	const removals = SOURCE.split("$('meta[http-equiv=refresh]').remove();").length - 1;
	const stopped = SOURCE.split(/\$\('meta\[http-equiv=refresh\]'\)\.remove\(\);\n\s*window\.stop\(\);/).length - 1;
	assert.ok(removals >= 4, 'the dialogs remove the refresh tag');
	assert.equal(stopped, removals, 'each place that removes the refresh tag stops the scheduled reload');
});

// Issue #6441: an IP address added to a Permit alias is whitelisted, not blocked.
test('the description of a whitelisted IP address is a Whitelist description', () => {
	const page = loadPage();
	assert.equal(page.describe('ip').opts.title, 'Whitelist description:');
	assert.equal(pageTexts(SOURCE).describe.ip.prompt, 'Please enter Whitelist description');
	assert.equal(page.describe('exempt').opts.title, 'Exempt description:');
	assert.equal(page.describe('customlist').opts.title, 'Block description:');
});

for (const [who, policy, list] of [['Group Policy Kids', 'kids', ['DNSBL_K:K', 'DNSBL_K:+']], ['Everyone', 'everyone', ['DNSBL_W:W', 'DNSBL_W:+']]]) {
	test('a row that a Group Policy blocked asks for whom, answered with ' + who, () => {
		const page = loadPage(undefined, { 'DNSBL_W:W': '', 'DNSBL_W:+': '' });
		const asked = page.click(KIDS_ICON);
		assert.deepEqual(page.labels(asked), ['Group Policy Kids', 'Everyone', 'Cancel']);
		assert.deepEqual(page.labels(page.press(who)), WHITELIST_BUTTONS, 'never the TLD Exclusion List');
		page.press('2. Whitelist');

		assert.deepEqual(page.selectWhitelist, [{ mode: 'dnsbl', list }]);
		assert.equal(page.vals['#dnsbl_policy'], policy);
		assert.equal(page.vals['#domain'], 'bad.example');
		assert.equal(page.vals['#dnsbl_exclude'], 'false');
	});
}

test('a row that the user blocked in a Group Policy allows it for that policy, in one of its sources', () => {
	const page = loadPage();
	assert.deepEqual(page.labels(page.click(KIDS_OWN_ICON)), WHITELIST_BUTTONS);
	page.press('1. Wildcard Whitelist');

	assert.deepEqual(page.selectWhitelist, [{ mode: 'dnsbl', list: ['DNSBL_G:G', 'DNSBL_G:+'] }]);
	assert.equal(page.vals['#dnsbl_policy'], 'guests');
});

test('a Group Policy never carries over to the next row', () => {
	const page = loadPage();
	page.click(KIDS_ICON);
	page.click(ADD_ICON);
	page.press('2. Whitelist');
	page.press('No');
	assert.equal(page.submits[0]['#dnsbl_policy'], '');
});

test('trash of a row of a Group Policy names the policy', () => {
	const page = loadPage();
	page.click('DNSBLWT|delete_domain|bad.example||kids');
	page.click('DNSBLWT|delete_domain|bad.example');
	assert.deepEqual(page.submits.map((posted) => [posted['#entry_delete'], posted['#domain'], posted['#dnsbl_policy']]),
		[['delete_domain', 'bad.example', 'kids'], ['delete_domain', 'bad.example', '']]);
});
