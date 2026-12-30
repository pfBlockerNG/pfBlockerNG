'use strict';

// Issue #6464: Save on the lists of IP and DNSBL groups says so when its request fails or its answer cannot be read.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ENGLISH = JSON.parse(fs.readFileSync(path.join(__dirname, '../../src/usr/local/pkg/pfblockerng/i18n/en.json'), 'utf8'));
const PAGE = fs.readFileSync(path.join(__dirname, '../../src/usr/local/www/pfblockerng/pfblockerng_category.php'), 'utf8');
const UNKNOWN = 'The result of the save is not known: the request failed, or its answer could not be read. Reload the page to see what was saved.';

/** The page's save function with the texts of en.json in place of its PHP, and what it does to the page after one answer. */
function save(answer) {
	const from = PAGE.indexOf('\tfunction save_new_changes() {');
	const source = PAGE.slice(from, PAGE.indexOf('\n\t}\n', from) + 4)
		.replace(/<\?=pfb_js_string\(pfb_text(_html)?\('([^']+)'\)( \. '<br \/>')?\)\?>/g, (tag, html, key, br) => JSON.stringify(ENGLISH[key] + (br ? '<br />' : '')))
		.replace('<?=$gtype?>', 'dnsbl');
	assert.ok(from >= 0 && !source.includes('<?'), 'save_new_changes() not found, or it has PHP that the test does not know');

	const box = { shown: false, classes: [], content: null };
	const page = { box, submitted: 0, scrolled: 0 };
	const handlers = {};
	const el = {
		length: 0,
		serialize: () => '',
		submit() { page.submitted++; return el; },
		show() { box.shown = true; return el; },
		addClass(name) { box.classes.push(name); return el; },
		html(markup) { box.content = { html: markup }; return el; },
		text(plain) { box.content = { text: plain }; return el; },
	};
	const $ = Object.assign(() => el, {
		ajax: () => ({ done(fn) { handlers.done = fn; return this; }, fail(fn) { handlers.fail = fn; return this; } }),
		each: (list, fn) => Object.entries(list).forEach(([key, value]) => fn(key, value)),
	});
	vm.runInNewContext(source + '\nsave_new_changes();', {
		$, jQuery: { parseJSON: JSON.parse }, confirm: () => true, pfb_reorder_read_order: () => '',
		document: { getElementById: () => ({ scrollIntoView() { page.scrolled++; } }) },
	});
	answer(handlers);
	return page;
}

test('an empty answer reloads the page', () => {
	const page = save((handlers) => handlers.done(''));
	assert.equal(page.submitted, 1);
	assert.equal(page.box.shown, false);
});

test('the errors of a refused save are listed', () => {
	const page = save((handlers) => handlers.done('["first", "second"]'));
	assert.deepEqual(page.box.content, { html: 'Could not save, Errors Found:<br />first<br />second<br />' });
	assert.equal(page.submitted, 0);
});

test('a request that fails says that the result is not known', () => {
	const page = save((handlers) => handlers.fail());
	assert.deepEqual(page.box.content, { text: UNKNOWN });
	assert.deepEqual([page.box.shown, page.box.classes, page.submitted, page.scrolled], [true, ['alert-danger'], 0, 1]);
});

test('an answer that is not JSON, such as the login page, says that the result is not known', () => {
	const page = save((handlers) => handlers.done('<!DOCTYPE html><html><body>Login</body></html>'));
	assert.deepEqual(page.box.content, { text: UNKNOWN });
	assert.deepEqual([page.box.shown, page.submitted], [true, 0]);
});
