// Reports > Alerts action icons: every click handler acts on exactly the operands its icon carries.
// Run: node --test tests/js/  (from repo root) — no browser / jQuery needed.
//
// An icon id is `ACTION|operand|...`; the server writes '%' and '|' inside an operand as %25 and %7C, so a logged
// name holding '|' stays one field (tests/php/AlertsActionIconOperandsTest.php pins the writers). Each test loads the
// page's whole inline script (every top-level helper plus the events.push() wiring) into a fresh vm context against a
// recording jQuery double, clicks one icon and follows its dialogs to the form submit. The real jQuery UI rendering is
// Tier B (tests/smoke/ui/test_alerts_row_operands.py).

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { TEXTS, pageTexts } = require('./page_texts.js');

const SOURCE = fs.readFileSync(
	path.join(__dirname, '../../src/usr/local/www/pfblockerng/pfblockerng_alerts.php'),
	'utf8'
);
const OPEN = '//<![CDATA[';
const CLOSE = '//]]>';
assert.equal(SOURCE.split(OPEN).length, 2, 'expected exactly one inline page script');
const PAGE_SCRIPT = SOURCE.slice(SOURCE.indexOf(OPEN) + OPEN.length, SOURCE.indexOf(CLOSE));
// The one value that PHP writes as an object: what stands beside a choice of Custom Source.
const NOTES = /<\?=json_encode\(\(object\) \$pfb_source_notes,.*?\?>/;
assert.match(PAGE_SCRIPT, NOTES);
// The Custom Sources that the page asks about: none for IPv4 and for a domain, two to Exempt an IPv6 address, and for a domain two of each when asked.
const CHOICES = /<\?=json_encode\(\$pfb_source_choices,.*?\?>/;
assert.match(PAGE_SCRIPT, CHOICES);
const script = (domains) => PAGE_SCRIPT.replace(TEXTS, () => 'var texts = ' + JSON.stringify(pageTexts(SOURCE)) + ';').replace(NOTES, () => '{"pfB_Q": "(also changes Other)", "pfB_Q:+": "(new Custom List)"}')
	.replace(CHOICES, () => '{"4": [], "6": {"Mine:Typed": "(also changes Other)", "Mine:+": "(new Custom List)"}, ' + (domains
		? '"Permit": {"DNSBL_W:W": "", "DNSBL_W:+": "(new Custom List)"}, "Deny": {"DNSBL_B:+": "(new Custom List)", "DNSBL_G:G": "(also changes Other)"}}'
		: '"Permit": [], "Deny": []}'));

function loadPage(domains = false) {
	const vals = {};
	const submits = [];
	const dialogs = [];
	const handlers = {};
	const htmlSinks = [];
	const notices = [];
	const ready = [];

	function element(selector) {
		const el = {
			selector,
			children: [],
			click(fn) { handlers[selector] = fn; return el; },
			on() { return el; },
			val(v) { if (v === undefined) return vals[selector]; vals[selector] = v; return el; },
			appendTo() { return el; },
			append(child) { el.children.push(child); return el; },
			html(markup) { htmlSinks.push(String(markup)); el.markup = String(markup); return el; },
			text(value) { el.textValue = String(value); return el; },
			// $(this).dialog('close') passes a string; only an options object opens a dialog.
			dialog(opts) { if (typeof opts === 'object') dialogs.push({ el, opts }); return el; },
			css() { return el; },
			find() { return el; },
			addClass() { return el; },
			removeClass() { return el; },
			attr() { return el; },
			remove() { return el; },
			submit() { submits.push(Object.assign({}, vals)); return el; },
		};
		return el;
	}
	function $(selector) { return element(typeof selector === 'string' ? selector : '(element)'); }
	$.each = (list, fn) => Array.from(list).forEach((value, index) => fn(index, value));

	// In a browser `domain`, `table` and `ip` resolve to the form inputs of the same id (truthy elements).
	const context = vm.createContext({
		$,
		domain: {}, table: {}, ip: {},
		window: {}, clearTimeout() {},	// a dialog stops the refresh (issue #6743)
		events: { push: (fn) => ready.push(fn) },
		document: { querySelectorAll: () => [], addEventListener: () => {} },
		confirm: () => true,
		prompt: () => '',
		alert: (message) => notices.push(message),
	});
	vm.runInContext(script(domains), context);
	ready.forEach((fn) => fn());

	const newest = () => dialogs[dialogs.length - 1];
	return {
		vals, submits, dialogs, htmlSinks, notices,
		click(id) {
			const action = id.split('|')[0];
			const handler = handlers['[id^=' + action + ']'];
			assert.ok(handler, 'no click handler for ' + action + ' in ' + Object.keys(handlers));
			handler.call({ id }, { target: { title: 'confirm text' } });
			return newest();
		},
		press(label) {
			const dialog = newest();
			assert.ok(dialog, 'no dialog is open to press ' + label);
			const button = dialog.opts.buttons.find((candidate) => candidate.text === label);
			assert.ok(button, 'no button ' + label + ' in ' + dialog.opts.buttons.map((candidate) => candidate.text));
			button.click.call({});
			return newest();
		},
		labels: (dialog) => Array.from(dialog.opts.buttons, (button) => button.text),
	};
}

function onlySubmit(page) {
	assert.equal(page.submits.length, 1, 'expected exactly one form submit, saw ' + JSON.stringify(page.submits));
	return page.submits[0];
}

for (const [action, verb] of [
	['DNSBL_ULCK', 'unlock'],
	['DNSBL_LCK', 'lock'],
	['DNSBL_RELCK', 'relock'],
	['DNSBL_REULCK', 'reunlock'],
]) {
	test(action + ' posts the whole logged name, not the part before a |', () => {
		const page = loadPage();
		page.click(action + '|a%7Cb.example|python');

		const sent = onlySubmit(page);
		assert.equal(sent['#domain'], 'a|b.example');
		assert.equal(sent['#dnsbl_type'], 'python');
		assert.equal(sent['#dnsbl_remove'], verb);
	});
}

test('a literal %7C in a logged name is posted as written', () => {
	const page = loadPage();
	page.click('DNSBL_ULCK|a%257Cb.example|python');

	assert.equal(onlySubmit(page)['#domain'], 'a%7Cb.example');
});

for (const [action, verb] of [['IPULCK', 'unlock'], ['IPLCK', 'lock']]) {
	test(action + ' posts the whole stored table name', () => {
		const page = loadPage();
		page.click(action + '|192.0.2.1|pfB_A%7CB');

		const sent = onlySubmit(page);
		assert.equal(sent['#ip'], '192.0.2.1');
		assert.equal(sent['#table'], 'pfB_A|B');
		assert.equal(sent['#ip_remove'], verb);
	});
}

test('DNSBLWT delete posts the whole whitelisted name', () => {
	const page = loadPage();
	page.click('DNSBLWT|delete_domain|a%7Cb.example');

	const sent = onlySubmit(page);
	assert.equal(sent['#domain'], 'a|b.example');
	assert.equal(sent['#entry_delete'], 'delete_domain');
});

test('DNSBLWT delete_ip posts the whole table name', () => {
	const page = loadPage();
	page.click('DNSBLWT|delete_ip|192.0.2.1|pfB_A%7CB');

	const sent = onlySubmit(page);
	assert.equal(sent['#domain'], '192.0.2.1');
	assert.equal(sent['#table'], 'pfB_A|B');
	assert.equal(sent['#entry_delete'], 'delete_ip');
});

test('DNSBLWT add whitelists the whole name into the whole feed', () => {
	const page = loadPage();
	const opened = page.click('DNSBLWT|add|a%7Cb.example|Feed%7CA');
	assert.deepEqual(page.labels(opened), ['1. Wildcard Whitelist', '2. Whitelist', 'Cancel']);
	page.press('2. Whitelist');
	page.press('No');

	const sent = onlySubmit(page);
	assert.equal(sent['#addwhitelistdom'], 'true');
	assert.equal(sent['#domain'], 'a|b.example');
	assert.equal(sent['#table'], 'Feed|A');
});

test('a new Custom List is a choice beside the ones that are there', () => {
	const page = loadPage();
	const chooser = page.click('PFBIPWHITE|192.0.2.1|pfB_Q|pfB_Q:+');
	assert.deepEqual(page.labels(chooser), ['0) pfB_Q (also changes Other)', '1) pfB_Q (new Custom List)', 'Cancel']);
	page.press('1) pfB_Q (new Custom List)');
	page.press('No');

	assert.equal(onlySubmit(page)['#table'], 'pfB_Q:+');
});

test('PFBIPSUP keeps the whole table and offers each whole permit alias', () => {
	const page = loadPage();
	page.click('PFBIPSUP|add|192.0.2.1|pfB_A%7CB|pfB_P%7C1');
	const chooser = page.press('2) Whitelist');
	assert.deepEqual(page.labels(chooser), ['0) pfB_P|1', 'Cancel']);
	page.press('0) pfB_P|1');
	page.press('No');

	const sent = onlySubmit(page);
	assert.equal(sent['#ip_white'], 'true');
	assert.equal(sent['#ip'], '192.0.2.1');
	assert.equal(sent['#table'], 'pfB_P|1');
});

test('PFBIPSUP exempts an address, with the whole table name, without asking when one Custom List fits', () => {
	const page = loadPage();
	page.click('PFBIPSUP|add|192.0.2.1|pfB_A%7CB|pfB_P');
	page.press('1) Exempt');
	page.press('No');

	const sent = onlySubmit(page);
	assert.equal(sent['#addexempt'], 'true');
	assert.equal(sent['#ip'], '192.0.2.1');
	assert.equal(sent['#table'], 'pfB_A|B');
	assert.equal(sent['#exempt_list'] ?? '', '');
});

test('PFBIPSUP asks which Exempt Custom List gets the address when several fit', () => {
	const page = loadPage();
	page.click('PFBIPSUP|add|2001:db8::1|pfB_A_v6|pfB_P');
	const chooser = page.press('1) Exempt');
	assert.deepEqual(page.labels(chooser), ['0) Mine:Typed (also changes Other)', '1) Mine (new Custom List)', 'Cancel']);
	page.press('1) Mine (new Custom List)');
	page.press('Yes');

	const sent = onlySubmit(page);
	assert.equal(sent['#addexempt'], 'true');
	assert.equal(sent['#exempt_list'], 'Mine:+');
	assert.equal(sent['#table'], 'pfB_A_v6');
});

test('PFBIPWHITE offers each whole permit alias', () => {
	const page = loadPage();
	const chooser = page.click('PFBIPWHITE|192.0.2.1|pfB_P%7C1|pfB_Q');
	assert.deepEqual(page.labels(chooser), ['0) pfB_P|1', '1) pfB_Q (also changes Other)', 'Cancel']);
	page.press('0) pfB_P|1');
	page.press('No');

	const sent = onlySubmit(page);
	assert.equal(sent['#ip_white'], 'true');
	assert.equal(sent['#ip'], '192.0.2.1');
	assert.equal(sent['#table'], 'pfB_P|1');
});

test('PFBIPWHITE posts the plain name of a source that other groups have too', () => {
	const page = loadPage();
	page.click('PFBIPWHITE|192.0.2.1|pfB_P%7C1|pfB_Q');
	page.press('1) pfB_Q (also changes Other)');
	page.press('No');

	assert.equal(onlySubmit(page)['#table'], 'pfB_Q');
});

test('PFBIPWHITE names the whitelist it would create and posts its marker', () => {
	assert.match(SOURCE, /\['options'\]\[\] = 'NEW_pfB_Whitelist_' \. substr\(\$gtype, 2\);/);
	const page = loadPage();
	const chooser = page.click('PFBIPWHITE|192.0.2.1|NEW_pfB_Whitelist_v4');
	assert.deepEqual(page.labels(chooser), ['0) Create new pfB_Whitelist_v4', 'Cancel']);
	page.press('0) Create new pfB_Whitelist_v4');
	page.press('No');

	assert.equal(onlySubmit(page)['#table'], 'NEW_pfB_Whitelist_v4');
});

// The text a dialog shows: what .text() put into it and its children (markup set through .html() is not text).
function dialogText(el) {
	return (el.textValue || '') + el.children.map(dialogText).join('');
}

for (const [kind, icon, shown] of [
	['add', 'DNSBLWT|add|a<b>.example|FeedA', 'Do you wish to Wildcard Whitelist [ .a<b>.example ] or only Whitelist [ a<b>.example ]?'],
	['TLD-wildcard add', 'DNSBLWT|add|a<b>.example|FeedA|TLD',
		'Do you wish to Wildcard Whitelist [ .a<b>.example ] or add it to the TLD Exclusion list?'],
	['dnsbl_add', 'DNSBLWT|dnsbl_add|a<b>.example', 'Do you wish to Wildcard Block [ .a<b>.example ] or only Block [ a<b>.example ]?'],
]) {
	test('DNSBLWT ' + kind + ' dialog shows the logged name as text, never as markup', () => {
		const page = loadPage();
		const opened = page.click(icon);

		assert.deepEqual(page.htmlSinks.filter((markup) => markup.includes('a<b>')), [], 'the name reached an HTML sink');
		assert.equal(dialogText(opened.el), shown);
	});
}

// The wildcard and exclude choices are hidden form inputs: each whitelist dialog starts from neither, so a choice made in
// a dialog that was then cancelled never carries over to the next row's whitelist.
test('a cancelled wildcard choice does not carry over to the next row', () => {
	const page = loadPage();
	page.click('DNSBLWT|add|a.example|FeedA');
	page.press('1. Wildcard Whitelist');
	page.press('Cancel');
	assert.equal(page.submits.length, 0, 'the cancelled dialog submitted the form');

	page.click('DNSBLWT|add|b.example|FeedB');
	page.press('2. Whitelist');
	page.press('No');

	const sent = onlySubmit(page);
	assert.equal(sent['#domain'], 'b.example');
	assert.equal(sent['#dnsbl_wildcard'], 'false');
	assert.equal(sent['#dnsbl_exclude'], 'false');
});

test('a cancelled exclude choice does not carry over to the next row', () => {
	const page = loadPage();
	page.click('DNSBLWT|add|a.example|FeedA|TLD');
	page.press('2. Exclude');
	page.press('Cancel');
	assert.equal(page.submits.length, 0, 'the cancelled dialog submitted the form');

	page.click('DNSBLWT|add|b.example|FeedB');
	page.press('2. Whitelist');
	page.press('No');

	const sent = onlySubmit(page);
	assert.equal(sent['#dnsbl_wildcard'], 'false');
	assert.equal(sent['#dnsbl_exclude'], 'false');
});

test('a wildcard choice still posts the wildcard whitelist', () => {
	const page = loadPage();
	page.click('DNSBLWT|add|a.example|FeedA');
	page.press('1. Wildcard Whitelist');
	page.press('No');

	const sent = onlySubmit(page);
	assert.equal(sent['#domain'], 'a.example');
	assert.equal(sent['#dnsbl_wildcard'], 'true');
	assert.notEqual(sent['#dnsbl_exclude'], 'true');
});

test('an exclude choice still posts the TLD exclusion', () => {
	const page = loadPage();
	page.click('DNSBLWT|add|a.example|FeedA|TLD');
	page.press('2. Exclude');
	page.press('No');

	const sent = onlySubmit(page);
	assert.equal(sent['#dnsbl_exclude'], 'true');
	assert.notEqual(sent['#dnsbl_wildcard'], 'true');
});

test('DNSBLWT add and dnsbl_add ask for no Custom List when one fits', () => {
	for (const [icon, button, flag] of [['DNSBLWT|add|a.example|FeedA', '2. Whitelist', '#addwhitelistdom'], ['DNSBLWT|dnsbl_add|a.example', '2. Block', '#dnsbl_add']]) {
		const page = loadPage();
		page.click(icon);
		page.press(button);
		page.press('No');

		const sent = onlySubmit(page);
		assert.equal(sent[flag], 'true');
		assert.equal(sent['#domain'], 'a.example');
		assert.equal((sent['#dnsbl_permitlist'] ?? '') + (sent['#dnsbl_customlist'] ?? ''), '');
	}
});

test('DNSBLWT add asks which Custom List on Permit gets the domain when several fit', () => {
	const page = loadPage(true);
	page.click('DNSBLWT|add|a.example|FeedA');
	const chooser = page.press('1. Wildcard Whitelist');
	assert.deepEqual(page.labels(chooser), ['0) DNSBL_W:W', '1) DNSBL_W (new Custom List)', 'Cancel']);
	page.press('0) DNSBL_W:W');
	page.press('Yes');

	const sent = onlySubmit(page);
	assert.equal(sent['#addwhitelistdom'], 'true');
	assert.equal(sent['#dnsbl_permitlist'], 'DNSBL_W:W');
	assert.equal(sent['#dnsbl_wildcard'], 'true');
});

test('DNSBLWT dnsbl_add asks which Custom List blocks the domain when several fit', () => {
	const page = loadPage(true);
	page.click('DNSBLWT|dnsbl_add|a%7Cb.example');
	const chooser = page.press('2. Block');
	assert.deepEqual(page.labels(chooser), ['0) DNSBL_B (new Custom List)', '1) DNSBL_G:G (also changes Other)', 'Cancel']);
	page.press('0) DNSBL_B (new Custom List)');
	page.press('No');

	const sent = onlySubmit(page);
	assert.equal(sent['#dnsbl_add'], 'true');
	assert.equal(sent['#domain'], 'a|b.example');
	assert.equal(sent['#dnsbl_customlist'], 'DNSBL_B:+');
});

test('the TLD Exclusion choice asks for no Custom List', () => {
	const page = loadPage(true);
	page.click('DNSBLWT|add|a.example|FeedA|TLD');
	page.press('2. Exclude');
	page.press('No');
	assert.equal(onlySubmit(page)['#dnsbl_exclude'], 'true');
});
