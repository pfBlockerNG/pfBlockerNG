/*
 * pfBlockerNG.js
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2016-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2015-2024 BBcan177@gmail.com
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Called by CustomList anchors and links to a section
// Scroll to page anchor and open collapsed window
window.onload = function() {
	if (location.hash) {
		// Queued behind pfSense.js's own ready handler, which focuses the first field and so scrolls to the top.
		$(function() {
			var elId = location.hash.replace('#','');
			var scrollToEl = document.getElementById(elId);

			// Open the collapsed windows first: they change how far the page can scroll.
			$("[id$='customlist_panel-body']").add(document.getElementById(elId + '_panel-body')).removeClass('out').addClass('in')
				.trigger('shown.bs.collapse');	// pfSense switches the heading's icon on this event

			// A hash naming no element (bad/stale bookmark) must not crash onload (#714).
			if (scrollToEl) {
				scrollToEl.scrollIntoView(true);
			}
		});
	}
}

// Issue #6119: put an item of pfb_group_entry_search() or pfb_group_new_list() in the table of the group editor, and give its row. An entry that
// is there already stays the only one of its kind, but two new Custom Lists may have the same lines.
function pfb_group_entry_add(document, item) {
	var body = document.querySelector('#pfb_entries tbody');
	var inputs = Array.from(body.querySelectorAll('[name^="entry-"]'));
	var there = inputs.find(function(input) { return input.value === item.value && !/^new\|/.test(item.value); });
	if (there) {
		return there.closest('tr');
	}
	var n = 1 + Math.max(-1, ...inputs.map(function(input) { return Number(input.name.split('-')[1]); }));
	var named = /^(country|asn|new)\|/.test(item.value);
	var row = document.getElementById(named ? 'pfb_entry_named' : 'pfb_entry_plain').content.querySelector('tr').cloneNode(true);
	row.querySelectorAll('[name], [id]').forEach(function(field) {
		['name', 'id'].forEach(function(attribute) {
			if (field.hasAttribute(attribute)) {
				field.setAttribute(attribute, field.getAttribute(attribute).replace(/-N$/, '-' + n));
			}
		});
	});
	row.querySelector('[name^="entry-"]').value = item.value;
	row.querySelector('.pfb-entry-kind').textContent = item.kind + (item.warning ? ' ' + item.warning : '');
	if (named) {
		row.querySelector('[name^="name-"]').value = item.name;
		row.querySelector('.pfb-entry-ref').textContent = item.ref || '';
		if (/^new\|/.test(item.value)) {	// a Custom List has its scripts on its own page
			row.querySelectorAll('.pfb-entry-script').forEach(function(cell) { cell.textContent = ''; });
		}
	} else {
		row.querySelector('.pfb-entry-name').textContent = item.name;
	}
	var noaaaa = item.noaaaa ? null : row.querySelector('option[value="NoAAAA"]');
	if (noaaaa) {
		noaaaa.remove();
	}
	var action = row.querySelector('[name^="action-"]');
	if (action && item.action) {
		action.value = item.action;
	} else if (action && /^(feed|new)\|/.test(item.value)) {	// issue #6571: a Custom List in a group that only allows must not block
		var actions = Array.from(body.querySelectorAll('[name^="action-"]'), function(select) { return select.value; });
		if (actions.length && actions.every(function(start) { return start === actions[0]; }) && (item.noaaaa || actions[0] !== 'NoAAAA')) {
			action.value = actions[0];
		}
	}
	body.appendChild(row);
	return row;
}

// Greyout 'Disabled' State fields
// Greyout selects whose value is 'Disabled' (live on change + on initial load).
function pfb_greyout(sel) {

	$(sel).click(function() {
		if ($(this).val() == 'Disabled') {
			$(this).css({'background-color': 'lightgrey', 'color': '#212121'});
		} else {
			$(this).css({'background-color': '', 'color': ''});
		}
	});
	$(sel).each(function() {
		if ($(this).val() == 'Disabled') {
			$(this).css({'background-color': 'lightgrey', 'color': '#212121'});
		}
	});
}

function pfb_chg_state_bkgd() {
	pfb_greyout("select[id^='state-']");
}

// ADR-63: shared drag+anchor-click reorder component, wired into
// pfblockerng_category.php and pfblockerng_category_edit.php (sort=='no-sort').
// Row identity for anchor-click move logic is resolved via DOM traversal
// (closest()/find()), never by parsing an injected control's own id: core's
// add_row() (pfSenseHelpers.js) only renumbers <input>/<select>/[id^=deleterow],
// not a generic <button>, so an anchor button's own id can go briefly stale.
function pfb_reorder_init(container, rowSelector, onAfterMove, dragEnabled, texts) {
	var $container = $(container);
	var anchorClass = 'pfb-reorder-anchor';
	var chkClass = 'pfb-reorder-chk';

	// The injected control (a <span>) is inline/static; inside a float-based
	// Form_Group (.form-group.repeatable, category_edit.php) it paints BEHIND the
	// page container and becomes visible-but-unclickable. Lift the <span> into its
	// own paint layer so the checkbox/anchor receive pointer events. A <tr> row
	// (category.php) instead gets a real <td> (a natural cell needs no lift).
	if (!document.getElementById('pfb-reorder-style')) {
		$('head').append(
			'<style id="pfb-reorder-style">' +
			'.pfb-reorder-ctl{white-space:nowrap}' +
			'span.pfb-reorder-ctl{position:relative;z-index:5;display:inline-block;margin-left:4px}' +
			'.pfb-reorder-ctl .' + chkClass + '{margin:0 3px;vertical-align:middle}' +
			'</style>'
		);
	}

	function fire() {
		if (typeof onAfterMove === 'function') {
			onAfterMove();
		}
	}

	$container.find(rowSelector).each(function(i) {
		if ($(this).find('.' + chkClass).length) {
			return;
		}
		// A <tr> must carry a <td> (valid table markup + aligns under the header
		// column); other row shapes get a <span>.
		var tag = this.tagName === 'TR' ? 'td' : 'span';
		$(this).append(
			'<' + tag + ' class="pfb-reorder-ctl">' +
			'<input type="checkbox" class="' + chkClass + '" id="pfb_reorder_chk-' + i + '">' +
			'<button type="button" class="' + anchorClass + '" id="pfb_reorder_anchor-' + i + '">&#8645;</button>' +
			'</' + tag + '>'
		);
		$(this).find('.' + chkClass).attr('aria-label', texts.select);
		// aria-label: the arrow glyph alone has no accessible name.
		$(this).find('.' + anchorClass).attr({'aria-label': texts.move, title: texts.title});
	});

	// Delegated (container-level): survives renumber()'s id/name rewrite of
	// per-row controls, unlike a per-element binding (ADR-63 S2 Decision 1).
	$container.off('click.pfb_reorder').on('click.pfb_reorder', '.' + anchorClass, function(e) {
		var anchorRow = $(this).closest(rowSelector);
		var rows = $container.find(rowSelector);
		var checked = rows.filter(function() {
			return $(this).find('.' + chkClass).is(':checked');
		}).not(anchorRow).toArray();

		// Preserve the checked rows' relative order: "before" walks top-to-bottom
		// inserting each just before the anchor; "after" walks bottom-to-top
		// inserting each just after it (reversing the walk keeps insertion order).
		if (e.shiftKey) {
			for (var i = checked.length - 1; i >= 0; i--) {
				$(checked[i]).insertAfter(anchorRow);
			}
		} else {
			for (var j = 0; j < checked.length; j++) {
				$(checked[j]).insertBefore(anchorRow);
			}
		}
		fire();
	});

	if (dragEnabled) {
		$container.sortable({
			items: rowSelector,
			cursor: 'move',
			distance: 10,
			opacity: 0.8,
			helper: function(e, ui) {
				ui.children().each(function() {
					$(this).width($(this).width());
				});
				return ui;
			},
			stop: fire
		});
	}
}

// Sortable-independent DOM-order read, byte-format-identical to
// $(container).sortable('serialize', {key:'ids[]'}) -- works even when
// .sortable() was never initialised (ADR-63 S1.8's serialize trap).
function pfb_reorder_read_order(container, rowSelector) {
	var parts = [];
	$(container).find(rowSelector).each(function() {
		var m = /(.+)[-=_](.+)/.exec(this.id);
		if (m) {
			parts.push('ids[]=' + encodeURIComponent(m[2]));
		}
	});
	return parts.join('&');
}


events.push(function() {

	// Greyout 'Disabled' Action fields
	pfb_greyout("select[id^='action']");

	// Greyout 'Disabled' State fields
	pfb_chg_state_bkgd();
	if (pagetype == 'advanced') {

		// Lock user-input when Disabled
		function enable_change_port_in() {
			var endis = ! $('#autoports_in').prop('checked');
			document.getElementById('aliasports_in').disabled = endis;
		}
		function enable_change_port_out() {
			var endis = ! $('#autoports_out').prop('checked');
			document.getElementById('aliasports_out').disabled = endis;
		}

		function enable_change_in() {
			var endis = ! $('#autoaddr_in').prop('checked');
			document.getElementById('aliasaddr_in').disabled = endis;
			document.getElementById('autonot_in').disabled = endis;
		}
		function enable_change_out() {
			var endis = ! $('#autoaddr_out').prop('checked');
			document.getElementById('aliasaddr_out').disabled = endis;
			document.getElementById('autonot_out').disabled = endis;
		}

		$('#autoports_in').click(function() {
			enable_change_port_in();
		});
		$('#autoports_out').click(function() {
			enable_change_port_out();
		});

		$('#autoaddr_in').click(function() {
			enable_change_in();
		});
		$('#autoaddr_out').click(function() {
			enable_change_out();
		});

		enable_change_in();
		enable_change_out();
		enable_change_port_in();
		enable_change_port_out();

		// Auto-Complete for Adv. In/Out Ports Select boxes
		$('#aliasports_in').autocomplete( {
			source: portsarray
		})
		$('#aliasports_out').autocomplete( {
			source: portsarray
		})

		// Auto-Complete for Adv. In/Out Address Select boxes
		$('#aliasaddr_in').autocomplete( {
			source: networksarray
		})
		$('#aliasaddr_out').autocomplete( {
			source: networksarray
		})
	}
});
