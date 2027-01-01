// Issue #6162: the editor of a DNSBL Custom Source checks regular expressions while they are typed, for the content that is selected now.
// Run: node --test tests/js/  (from repo root). The PRODUCTION syncContent() of pfblockerng_feed_edit.php runs against a small double of jQuery and
// of the editor bundle; tests/smoke/ui/test_browser_lint.py has the real ones.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = fs.readFileSync(path.join(__dirname, '../../src/usr/local/www/pfblockerng/pfblockerng_feed_edit.php'), 'utf8');

test('the check follows the content that is selected, and one editor is there', () => {
	const from = SOURCE.indexOf('\tfunction syncContent() {');
	const script = SOURCE.slice(from, SOURCE.indexOf('\n\t}\n', from) + 3)
		.replace(/<\?=pfb_editor_mount_regex\([^?]*\?>/, "editors.push('regex');")
		.replace(/<\?=pfb_editor_mount_custom_list\([^?]*\?>/, "editors.push('list');");
	const editors = [];
	const page = { content: 'domains' };
	function $(selector) {
		return {
			each() {},
			val: () => page.content,
			prev(which) {
				assert.deepEqual([selector, which], ['#text', '.cm-editor']);
				return { remove: () => editors.pop() };
			},
		};
	}
	const context = vm.createContext({ $, editors });
	vm.runInContext(script, context);
	for (const [content, editor] of [['domains', 'list'], ['regex', 'regex'], ['tlds', 'list'], ['regex', 'regex'], [undefined, 'list']]) {
		page.content = content;
		vm.runInContext('syncContent()', context);
		assert.deepEqual(editors, [editor], 'content ' + content);
	}
});
