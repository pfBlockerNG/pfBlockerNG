// The icon that clears the failed downloads of the dashboard widget (issue #6434) asks first, and a declined question clears nothing.
// Run: node --test tests/js/  (from repo root)

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { pfBlockerNG_ackFailed } = require('../../src/usr/local/www/widgets/javascript/pfblockerng.js');

function press(answer) {
	const page = { asked: [], ack: undefined, submitted: 0 };
	global.pfBlockerNG_ackText = 'Clear the failed downloads?';
	global.confirm = function(question) { page.asked.push(question); return answer; };
	global.$ = function(selector) {
		return {
			val: function(value) { assert.equal(selector, '#pfblockerngack'); page.ack = value; },
			submit: function() { assert.equal(selector, '#formicons'); page.submitted++; },
		};
	};
	try {
		pfBlockerNG_ackFailed();
	} finally {
		delete global.pfBlockerNG_ackText;
		delete global.confirm;
		delete global.$;
	}
	return page;
}

test('an accepted question clears the failed downloads', () => {
	assert.deepEqual(press(true), { asked: ['Clear the failed downloads?'], ack: 'true', submitted: 1 });
});

test('a declined question clears nothing', () => {
	assert.deepEqual(press(false), { asked: ['Clear the failed downloads?'], ack: undefined, submitted: 0 });
});
