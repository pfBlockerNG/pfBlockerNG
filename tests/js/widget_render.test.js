// Unit coverage for the Dashboard widget's client-side render helpers.
// Run: node --test tests/js/  (from repo root) — no browser / jQuery needed.
//
// These pin the escaping contract: col1 (count), col3 (update) and col5 (group) are
// escaped by the client before DOM insertion; col0 (alias), col2 (packets), and col4 (img)
// are server-rendered markup that passes through unescaped.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
	pfBlockerNG_clearDialog,
	pfBlockerNG_escapeHtml,
	pfBlockerNG_buildWidgetRow,
	pfBlockerNG_fetch_new_widget_callback,
	pfBlockerNG_onWidgetSorted,
} = require('../../src/usr/local/www/widgets/javascript/pfblockerng.js');

// ── jQuery test double for pfBlockerNG_fetch_new_widget_callback ──────────────
//
// A minimal chainable stub: $(sel).attr(name, val).prop(name, val) records the
// last class/title set for the given selector. Installed on global.$/jQuery
// (the widget JS calls the bare `$` form) only for the lifetime of a test, and
// removed afterwards so it cannot leak into a sibling test.
function installJQueryStub() {
	var state = {};
	function stub(sel) {
		if (!state[sel]) {
			state[sel] = { class: null, title: null, closest: null, cellTitle: null, html: null };
		}
		var record = state[sel];
		var chain = {
			attr: function(name, val) {
				if (name === 'class') {
					record.class = val;
				}
				return chain;
			},
			prop: function(name, val) {
				if (name === 'title') {
					record.title = val;
				}
				return chain;
			},
			html: function(val) {
				record.html = val;
				return chain;
			},
			popover: function() {
				return chain;
			},
			// The element .closest() would reach, recorded with the title written onto it
			closest: function(ancestor) {
				record.closest = ancestor;
				var cell = {
					attr: function(name, val) {
						if (name === 'title') {
							record.cellTitle = val;
						}
						return cell;
					},
				};
				return cell;
			},
		};
		return chain;
	}
	global.$ = stub;
	global.jQuery = stub;
	return state;
}

function uninstallJQueryStub() {
	delete global.$;
	delete global.jQuery;
}

// ── pfBlockerNG_escapeHtml ────────────────────────────────────────────────────

test('pfBlockerNG_escapeHtml: escapes & to &amp;', () => {
	assert.equal(pfBlockerNG_escapeHtml('a&b'), 'a&amp;b');
});

test('pfBlockerNG_escapeHtml: escapes < to &lt;', () => {
	assert.equal(pfBlockerNG_escapeHtml('<script>'), '&lt;script&gt;');
});

test('pfBlockerNG_escapeHtml: escapes > to &gt;', () => {
	assert.equal(pfBlockerNG_escapeHtml('x>y'), 'x&gt;y');
});

test('pfBlockerNG_escapeHtml: escapes " to &quot;', () => {
	assert.equal(pfBlockerNG_escapeHtml('say "hi"'), 'say &quot;hi&quot;');
});

test("pfBlockerNG_escapeHtml: escapes ' to &#39;", () => {
	assert.equal(pfBlockerNG_escapeHtml("it's"), 'it&#39;s');
});

test('pfBlockerNG_escapeHtml: leaves a plain string untouched', () => {
	assert.equal(pfBlockerNG_escapeHtml('hello world'), 'hello world');
});

test('pfBlockerNG_escapeHtml: coerces non-string input via String()', () => {
	// Numbers and booleans must not throw; they stringify cleanly.
	assert.equal(pfBlockerNG_escapeHtml(42), '42');
	assert.equal(pfBlockerNG_escapeHtml(true), 'true');
	assert.equal(pfBlockerNG_escapeHtml(null), 'null');
});

// ── pfBlockerNG_buildWidgetRow ────────────────────────────────────────────────

// Scenario: a row whose data columns contain HTML metacharacters.
//
// Given cols where col1 (count) and col3 (update) contain raw < > characters,
// When pfBlockerNG_buildWidgetRow renders the row,
// Then col1 and col3 appear HTML-escaped in the output (proving they cannot
//   inject markup), AND col0 / col2 / col4 pass through verbatim (they are
//   server-rendered markup — escaping them would corrupt the intentional HTML).

test('pfBlockerNG_buildWidgetRow: col1 (count) is HTML-escaped before render', () => {
	// Given: col1 contains a raw < character.
	var cols = ['SafeAlias', '<b>1,234</b>', '0', 'Jan 01 00:00', '<i class="fa"></i>'];

	// Before (regression anchor): verify the raw value is NOT already escaped in cols[1].
	assert.ok(cols[1].includes('<'), 'precondition: col1 contains raw HTML metachar');

	// When
	var row = pfBlockerNG_buildWidgetRow(cols);

	// Then: the output must contain the escaped form, not the raw tag.
	assert.ok(row.includes('&lt;b&gt;'), 'col1 metachar must be escaped in output');
	assert.ok(!row.includes('<b>'), 'col1 raw tag must NOT appear in output');
});

test('pfBlockerNG_buildWidgetRow: col3 (update) is HTML-escaped before render', () => {
	// Given: col3 contains a raw " character (e.g. a malformed timestamp).
	var cols = ['SafeAlias', '999', '0', '"<script>alert(1)</script>"', '<i class="fa"></i>'];

	// Before (regression anchor): verify the raw value is NOT already escaped in cols[3].
	assert.ok(cols[3].includes('<'), 'precondition: col3 contains raw HTML metachar');

	// When
	var row = pfBlockerNG_buildWidgetRow(cols);

	// Then
	assert.ok(row.includes('&lt;script&gt;'), 'col3 metachar must be escaped in output');
	assert.ok(!row.includes('<script>'), 'col3 raw tag must NOT appear in output');
});

test('pfBlockerNG_buildWidgetRow: col0 (alias) passes through as server-rendered markup', () => {
	// Given: col0 is a server-built anchor (popup enabled path).
	var anchorHtml = '<a href="/firewall_aliases_edit.php?id=5" data-popover="true">pfB_Deny_v4</a>';
	var cols = [anchorHtml, '1,234', '<a href="/alerts">500</a>', 'Jan 01 00:00', '<i class="fa-solid fa-turn-up"></i>'];

	// When
	var row = pfBlockerNG_buildWidgetRow(cols);

	// Then: the anchor in col0 must survive verbatim.
	assert.ok(row.includes(anchorHtml), 'col0 server-rendered anchor must pass through unescaped');
});

test('pfBlockerNG_buildWidgetRow: col2 (packets) passes through as server-rendered markup', () => {
	// Given: col2 is a server-built alerts link.
	var packetLink = '<a href="/pfblockerng/pfblockerng_alerts.php?filterip=pfB_Deny_v4">500</a>';
	var cols = ['pfB_Deny_v4', '1,234', packetLink, 'Jan 01 00:00', '<i class="fa-solid fa-turn-up"></i>'];

	// When
	var row = pfBlockerNG_buildWidgetRow(cols);

	// Then: the link in col2 must survive verbatim.
	assert.ok(row.includes(packetLink), 'col2 server-rendered link must pass through unescaped');
});

test('pfBlockerNG_buildWidgetRow: col4 (img) passes through as server-rendered markup', () => {
	// Given: col4 is a server-built icon.
	var iconHtml = '<i class="fa-solid fa-turn-up text-success"></i>';
	var cols = ['pfB_Deny_v4', '1,234', '500', 'Jan 01 00:00', iconHtml];

	// When
	var row = pfBlockerNG_buildWidgetRow(cols);

	// Then: the icon in col4 must survive verbatim.
	assert.ok(row.includes(iconHtml), 'col4 server-rendered icon must pass through unescaped');
});

test('pfBlockerNG_buildWidgetRow: plain row (no metacharacters) renders correctly', () => {
	// Given: a normal row with no special characters.
	var cols = ['pfB_Deny_v4', '1,234', '0', 'Jun 01 12:00', '<i class="fa-solid fa-turn-down"></i>', 'ip'];

	// When
	var row = pfBlockerNG_buildWidgetRow(cols);

	// Then: all five columns appear in the expected td structure, wrapped in a
	// complete <tr>...</tr> tagged with the row's group (the row owns both tags).
	assert.ok(row.startsWith('<tr data-pfb-group="ip">'), 'row starts with opening <tr> carrying its group');
	assert.ok(row.endsWith('</td></tr>'), 'row ends with closing </td></tr>');
	assert.ok(row.includes('<td><small>pfB_Deny_v4</small></td>'), 'col0 present');
	assert.ok(row.includes('<td><small>1,234</small></td>'), 'col1 present');
	assert.ok(row.includes('<td><small>0</small></td>'), 'col2 present');
	assert.ok(row.includes('<td><small>Jun 01 12:00</small></td>'), 'col3 present');
	assert.ok(row.includes('<td><i class="fa-solid fa-turn-down"></i></td></tr>'), 'col4 present');
});

// Scenario: the server tags each row ip or dnsbl; the header-sort handler groups by that tag
// (issue #3602), so it must survive the AJAX rebuild, escaped like the other data columns.
test('pfBlockerNG_buildWidgetRow: col5 (group) tags the row and is HTML-escaped', () => {
	var row = pfBlockerNG_buildWidgetRow(['Upstream', '1', '0', '', '<i></i>', 'dnsbl']);
	assert.ok(row.startsWith('<tr data-pfb-group="dnsbl">'), row);
	var hostile = pfBlockerNG_buildWidgetRow(['x', '1', '0', '', '<i></i>', '"><script>']);
	assert.ok(hostile.startsWith('<tr data-pfb-group="&quot;&gt;&lt;script&gt;">'), hostile);
});

// Scenario: the row is self-contained — exactly one <tr>/</tr> pair, no nesting.
//
// Given any row built by the helper,
// When its tag occurrences are counted,
// Then there is exactly one opening <tr> and one closing </tr> (so the caller
//   must NOT add its own wrapping tags — issue #288).

test('pfBlockerNG_buildWidgetRow: emits exactly one <tr>/</tr> pair', () => {
	var cols = ['pfB_Deny_v4', '1,234', '0', 'Jun 01 12:00', '<i class="fa"></i>', 'ip'];

	var row = pfBlockerNG_buildWidgetRow(cols);

	assert.equal(row.split('<tr').length - 1, 1, 'exactly one opening <tr>');
	assert.equal(row.split('</tr>').length - 1, 1, 'exactly one closing </tr>');
});

// Scenario: multi-row assembly matches the caller's join('') (issue #288).
//
// Given several rows accumulated in an array (as the AJAX callback does),
// When they are concatenated the way the caller now does — join('') —
// Then the markup carries no stray comma (the old '<tr>' + array coercion
//   inserted commas via Array.prototype.toString()) and contains exactly one
//   <tr>/</tr> pair per row, with no leftover trailing tag.

test('pfBlockerNG_buildWidgetRow: rows join into well-formed markup with no stray commas', () => {
	// Given: two distinct rows.
	var rowA = pfBlockerNG_buildWidgetRow(['AliasA', '1', '0', 'Jun 01 12:00', '<i></i>', 'ip']);
	var rowB = pfBlockerNG_buildWidgetRow(['AliasB', '2', '0', 'Jun 02 12:00', '<i></i>', 'dnsbl']);

	// When: assembled the way the AJAX callback inserts them.
	var assembled = [rowA, rowB].join('');

	// Then: no comma artifact, and exactly one <tr>/</tr> per row (no extra trailing tag).
	assert.ok(!assembled.includes(','), 'no stray comma between rows');
	assert.equal(assembled.split('<tr').length - 1, 2, 'one opening <tr> per row');
	assert.equal(assembled.split('</tr>').length - 1, 2, 'one closing </tr> per row');
});

// ── pfBlockerNG_clearDialog: the texts come from the widget, the buttons set the hidden inputs ──

test('pfBlockerNG_clearDialog: shows the texts of the widget, and a button clears its counters', () => {
	var texts = { title: 'Limpar', help: '<p>Escolha</p>', all: 'Todos', cancel: 'Cancelar' };
	var dialog = pfBlockerNG_clearDialog(texts);

	assert.equal(dialog.title, 'Limpar');
	assert.deepEqual(dialog.buttons.map((button) => button.text), ['Todos', 'IP', 'DNSBL', 'Cancelar']);

	var calls = [];
	global.$ = (sel) => ({ val: (v) => calls.push([sel, v]), dialog: (v) => calls.push(['dialog', v]), submit: () => calls.push([sel, 'submit']) });
	try {
		dialog.buttons.forEach((button) => button.click());
	} finally {
		delete global.$;
	}
	assert.deepEqual(calls, [
		['#pfblockerngclearall', true], ['dialog', 'close'], ['#formicons', 'submit'],
		['#pfblockerngclearip', true], ['dialog', 'close'], ['#formicons', 'submit'],
		['#pfblockerngcleardnsbl', true], ['dialog', 'close'], ['#formicons', 'submit'],
		['dialog', 'close'],
	]);
});

// ── pfBlockerNG_fetch_new_widget_callback: status-icon anchor class ───────────
//
// Scenario: the status icon must stay pollable across repeated AJAX refreshes.
//
// Given the initial server render anchors the status <i> with the class
//   "PFBSTATUS <icon-classes>" (widget PHP php:906/912), and the AJAX payload
//   sends only the icon classes (no anchor) as row_split[1],
// When pfBlockerNG_fetch_new_widget_callback applies the payload,
// Then the element's class is set back to "PFBSTATUS <icon-classes>" (anchor
//   preserved) so a LATER poll's $('.PFBSTATUS') selector still matches it
//   (issue #714: overwriting the whole class attribute with just the icon
//   classes drops the anchor and freezes the icon after the first poll).

test('pfBlockerNG_fetch_new_widget_callback: PFBSTATUS payload preserves the PFBSTATUS anchor class', () => {
	var state = installJQueryStub();
	try {
		pfBlockerNG_fetch_new_widget_callback('PFBSTATUS||fa-solid fa-check-circle text-success||pfBlockerNG is Active.\n');

		assert.equal(
			state['.PFBSTATUS'].class,
			'PFBSTATUS fa-solid fa-check-circle text-success',
			'the PFBSTATUS anchor class must survive the AJAX class update',
		);
		assertCellTitle(state['.PFBSTATUS'], 'pfBlockerNG is Active.');
	} finally {
		uninstallJQueryStub();
	}
});

test('pfBlockerNG_fetch_new_widget_callback: DNSBLSTATUS payload preserves the DNSBLSTATUS anchor class', () => {
	var state = installJQueryStub();
	try {
		pfBlockerNG_fetch_new_widget_callback('DNSBLSTATUS||fa-solid fa-exclamation-circle text-warning||DNSBL is Inactive.\n');

		assert.equal(
			state['.DNSBLSTATUS'].class,
			'DNSBLSTATUS fa-solid fa-exclamation-circle text-warning',
			'the DNSBLSTATUS anchor class must survive the AJAX class update',
		);
		assertCellTitle(state['.DNSBLSTATUS'], 'DNSBL is Inactive.');
	} finally {
		uninstallJQueryStub();
	}
});

// The renderer puts each status's hover title on its <td>, around the icon and the label; a poll must
// rewrite that same title (Codex review on #3589), never a second one on the icon that the cell's
// stale title would contradict everywhere but over the icon itself.
function assertCellTitle(record, title) {
	assert.equal(record.closest, 'td', 'the title is written onto the icon\'s cell');
	assert.equal(record.cellTitle, title);
	assert.equal(record.title, null, 'and not onto the icon, where it would shadow the cell\'s');
}

// Scenario: the pfB-DNS status row (issue #3588) polls like the IP and DNSBL rows.
//
// Given the widget renders one icon per pfB-DNS cell anchored "PFBDNSSTATUS_<cell>",
// When the AJAX payload carries only the icon classes and the title for a cell,
// Then the anchor class is re-applied and the cell's title set, as for PFBSTATUS (issue #714);
// and a status anchor outside the known set is ignored, so a payload never picks the selector.

test('pfBlockerNG_fetch_new_widget_callback: PFBDNSSTATUS payload preserves the cell anchor class and sets the title', () => {
	var state = installJQueryStub();
	try {
		pfBlockerNG_fetch_new_widget_callback('PFBDNSSTATUS_dot||fa-solid fa-exclamation-circle text-warning||DoT: 1 of 2 listener rows are not listening\n');

		assert.equal(
			state['.PFBDNSSTATUS_dot'].class,
			'PFBDNSSTATUS_dot fa-solid fa-exclamation-circle text-warning',
			'the PFBDNSSTATUS_dot anchor class must survive the AJAX class update',
		);
		assertCellTitle(state['.PFBDNSSTATUS_dot'], 'DoT: 1 of 2 listener rows are not listening');
	} finally {
		uninstallJQueryStub();
	}
});

test('pfBlockerNG_fetch_new_widget_callback: a status anchor outside the known set selects nothing', () => {
	var state = installJQueryStub();
	try {
		pfBlockerNG_fetch_new_widget_callback('x,body||fa-solid fa-check-circle text-success||hijack\n');
		pfBlockerNG_fetch_new_widget_callback('PFBDNSSTATUS_a b||fa-solid fa-check-circle text-success||hijack\n');

		assert.deepEqual(Object.keys(state), [], 'no selector was built from the payload');
	} finally {
		uninstallJQueryStub();
	}
});

// ── pfBlockerNG_onWidgetSorted: header-click sort honours "Combined sort" (issues #3600, #3602) ──
//
// pfSense's sortable.js re-sorts every row of #pfb-tbl on a header click and then fires
// 'Sortable.sorted'. With Combined sort off, IP rows must stay ahead of DNSBL rows, each
// group keeping the order the click produced; with it on, the mixed order stands. A row's
// group is the data-pfb-group tag the server sets, never inferred from its name.

// A tbody double: appendChild moves an existing row to the end, as the DOM does.
function sortedEvent(id, sortmix, rows) {
	var tbody = {
		rows: rows.map(function(r) {
			return {
				cells: [{ textContent: r[0] }],
				getAttribute: function(name) { return name === 'data-pfb-group' ? r[1] : null; },
			};
		}),
		appendChild: function(row) {
			this.rows.splice(this.rows.indexOf(row), 1);
			this.rows.push(row);
		},
	};
	var table = {
		id: id,
		tBodies: [tbody],
		getAttribute: function(name) { return name === 'data-pfb-sortmix' ? sortmix : null; },
	};
	return { target: table, order: function() { return tbody.rows.map(function(r) { return r.cells[0].textContent; }); } };
}

var MIXED = [['DNSBL_Ads', 'dnsbl'], ['pfB_PRI1_v4', 'ip'], ['Upstream', 'dnsbl'], ['pfB_Top_v4', 'ip'], ['DNSBL_Mal', 'dnsbl']];
var MIXED_NAMES = MIXED.map(function(r) { return r[0]; });

test('pfBlockerNG_onWidgetSorted: Combined sort off keeps IP rows before DNSBL rows, each in clicked order', () => {
	var ev = sortedEvent('pfb-tbl', 'off', MIXED);
	pfBlockerNG_onWidgetSorted(ev);
	assert.deepEqual(ev.order(), ['pfB_PRI1_v4', 'pfB_Top_v4', 'DNSBL_Ads', 'Upstream', 'DNSBL_Mal']);
});

test('pfBlockerNG_onWidgetSorted: Combined sort on leaves the mixed header-click order', () => {
	var ev = sortedEvent('pfb-tbl', 'on', MIXED);
	pfBlockerNG_onWidgetSorted(ev);
	assert.deepEqual(ev.order(), MIXED_NAMES);
});

test('pfBlockerNG_onWidgetSorted: another sortable table on the dashboard is left alone', () => {
	var ev = sortedEvent('other-widget-tbl', 'off', MIXED);
	pfBlockerNG_onWidgetSorted(ev);
	assert.deepEqual(ev.order(), MIXED_NAMES);
});

test('pfBlockerNG_onWidgetSorted: the row group tag decides, not the row name', () => {
	var ev = sortedEvent('pfb-tbl', 'off', [['DNSBL_named_alias', 'ip'], ['pfB_named_group', 'dnsbl'], ['LAN_peers', 'ip']]);
	pfBlockerNG_onWidgetSorted(ev);
	assert.deepEqual(ev.order(), ['DNSBL_named_alias', 'LAN_peers', 'pfB_named_group']);
});

// The 15 s AJAX refresh rebuilds every row; the group must survive it or the next header click
// regroups nothing (issue #3602).
test('pfBlockerNG_fetch_new_widget_callback: a refreshed row keeps the group the server sent', () => {
	var state = installJQueryStub();
	try {
		pfBlockerNG_fetch_new_widget_callback('Upstream||1||0||t||<i></i>||dnsbl\npfB_Top_v4||2||0||t||<i></i>||ip\n');
		var html = state['#pfBNG-table'].html;
		assert.ok(html.startsWith('<tr data-pfb-group="dnsbl"><td><small>Upstream</small></td>'), html);
		assert.ok(html.includes('<tr data-pfb-group="ip"><td><small>pfB_Top_v4</small></td>'), html);
	} finally {
		uninstallJQueryStub();
	}
});
