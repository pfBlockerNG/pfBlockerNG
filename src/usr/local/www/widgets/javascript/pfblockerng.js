/*
 * pfblockerng.js
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2016-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2015-2024 BBcan177@gmail.com
 * All rights reserved.
 *
 * Javascript and Integration modifications by J. Nieuwenhuizen and J. Van Breedam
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

var pfBlockerNGFailedTimer;
var pfBlockerNGWidgetTimer;

/**
 * HTML-escape a value so it renders as text in an HTML context.
 * Replaces the five HTML metacharacters (& < > " ') with their entities;
 * non-string input is coerced with String().
 *
 * @param {*} s - value to escape.
 * @returns {string} the escaped string.
 */
function pfBlockerNG_escapeHtml(s) {
	var map = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
	return String(s).replace(/[&<>"']/g, function(c) { return map[c]; });
}

/**
 * Build the table-row cells for one widget alias/group from the AJAX columns.
 * The data columns (count, updated, group) are HTML-escaped here; the server-rendered
 * markup columns (alias cell, packets pivot link, status icon) pass through
 * verbatim. Mirrors the per-column escaping contract in pfblockerng.widget.php.
 *
 * @param {string[]} cols - [alias, count, packets, updated, img, group ('ip'|'dnsbl')].
 * @returns {string} a complete <tr>...</tr> table row; the caller concatenates
 *   the rows with join('') (no separator), so the markup stays well-formed.
 */
function pfBlockerNG_buildWidgetRow(cols) {
	var line = '<tr data-pfb-group="' + pfBlockerNG_escapeHtml(cols[5]) + '"><td><small>' + cols[0] + '</small></td>';
	line += '<td><small>' + pfBlockerNG_escapeHtml(cols[1]) + '</small></td>';
	line += '<td><small>' + cols[2] + '</small></td>';
	line += '<td><small>' + pfBlockerNG_escapeHtml(cols[3]) + '</small></td>';
	line += '<td>' + cols[4] + '</td></tr>';
	return line;
}

/**
 * 'Sortable.sorted' handler: sortable.js re-sorts every #pfb-tbl row on a header click, so with
 * Combined sort (IP/DNSBL) off, move the rows the server tagged dnsbl back behind the IP rows,
 * keeping the clicked order inside each group (issues #3600, #3602).
 *
 * @param {Event} event - the bubbling 'Sortable.sorted' event; event.target is the table.
 */
function pfBlockerNG_onWidgetSorted(event) {
	var table = event.target;
	if (table.id !== 'pfb-tbl' || table.getAttribute('data-pfb-sortmix') === 'on') {
		return;
	}
	var tbody = table.tBodies[0];
	Array.prototype.filter.call(tbody.rows, function(row) {
		return row.getAttribute('data-pfb-group') === 'dnsbl';
	}).forEach(function(row) {
		tbody.appendChild(row);
	});
}

/**
 * The dialog of the trash icon: which packet counters to clear.
 *
 * @param {{title: string, all: string, cancel: string}} texts - from the widget, in the language of the interface.
 * @returns {Object} the options of the jQuery UI dialog.
 */
function pfBlockerNG_clearDialog(texts) {
	function clear(input) {
		return function() {
			$(input).val(true);
			$(this).dialog("close");
			$('#formicons').submit();
		};
	}
	return {
		modal: true,
		autoOpen: true,
		resizable: false,
		closeOnEscape: true,
		width: 'auto',
		title: texts.title,
		position: { my: 'top+50px', at: 'top' },
		buttons: [
			{ text: texts.all, click: clear('#pfblockerngclearall') },
			{ text: 'IP', click: clear('#pfblockerngclearip') },
			{ text: 'DNSBL', click: clear('#pfblockerngcleardnsbl') },
			{ text: texts.cancel, click: function() { $(this).dialog("close"); } }
		]
	};
}

/* update timers (10000 ms = 10 seconds, 60000 ms = 1 minute, 300000 ms = 5 mins) */
var pfBlockerNGupdateFailedDelay	= 300000;
var pfBlockerNGupdateWidgetDelay	= 15000;

function pfBlockerNG_fetch_new_failed_callback(callback_data) {
	if (callback_data.length > 0) {
		var divfailed = jQuery('#pfBNG-failed');
		divfailed.html(callback_data);
	}
}

function pfBlockerNG_fetch_new_widget_callback(callback_data) {
	var data_split;
	var data = callback_data;
	data_split = data.split("\n");
	var new_data_to_add = Array();

	// Loop through rows and generate replacement HTML
	if (data_split.length > 1) {
		for (var x=0; x < data_split.length-1; x++) {
			row_split = data_split[x].split("||");
			var row_cnt = row_split.length;
			if (row_cnt < 4) {
				if (row_split[2] == '-') {
					$('.pfb_' + row_split[0]).html(row_split[1]);
				} else if (row_split[2] == 'title') {
					row_split[1] = row_split[1].replaceAll('_BR_', '\n');
					$('.pfb_title_' + row_split[0]).attr('title', row_split[1]);
				} else if (/^(PFBSTATUS|DNSBLSTATUS|PFBDNSSTATUS_[a-z]+)$/.test(row_split[0])) {
					// The anchor class must be re-applied, not just the icon class: the AJAX
					// payload carries only the icon class, and overwriting the whole class
					// attribute would drop the anchor so the NEXT poll's selector matches
					// nothing (issue #714). The regex keeps payload text out of the selector.
					// The title lives on the icon's cell, where the widget renders it.
					$('.' + row_split[0]).attr('class', row_split[0] + ' ' + row_split[1]).closest('td').attr('title', row_split[2]);
				}
			}
			else if (row_cnt > 4) {
				new_data_to_add[new_data_to_add.length] = pfBlockerNG_buildWidgetRow(row_split);
			}
		}

		if (new_data_to_add.length > 0) {
			var tbody = $('#pfBNG-table');
			tbody.html(new_data_to_add.join(''));
			$('body').popover({ selector: '[data-popover]', trigger: 'click hover', placement: 'right', delay: {show: 50, hide: 400}});
			$('#pfB_col1, #pfB_col2, #pfB_col3, #pfB_col4').attr("data-sorted", false);
		}
	}
}


// The widget asks by itself: a declined question of pfSense does not stop a click, and pfSense asks nothing after a refresh of the list
function pfBlockerNG_ackFailed() {
	if (confirm(pfBlockerNG_ackText)) {
		$('#pfblockerngack').val('true');
		$('#formicons').submit();
	}
}

function fetch_new_pfBlockerNG_failed() {
	$.ajax({
		url: '/widgets/widgets/pfblockerng.widget.php?getNewFailed=' + new Date().getTime(),
		type: 'GET',
		dataType: 'text',
		success: function(data) {
			pfBlockerNG_fetch_new_failed_callback(data);

			$('[id^=pfblockerngackicon]').click(pfBlockerNG_ackFailed);
		}
	});
}

function fetch_new_pfBlockerNG_widget() {
	$.ajax({
		url: '/widgets/widgets/pfblockerng.widget.php?getNewWidget=' + new Date().getTime(),
		type: 'GET',
		dataType: 'text',
		success: function(data) {
			pfBlockerNG_fetch_new_widget_callback(data);
		}
	});
}

if (typeof window !== 'undefined') {
	// Document-level: event.target scopes it to #pfb-tbl, so no table lookup is needed.
	document.addEventListener('Sortable.sorted', pfBlockerNG_onWidgetSorted);

	/* start local AJAX engine */
	pfBlockerNGFailedTimer	= setInterval('fetch_new_pfBlockerNG_failed()', pfBlockerNGupdateFailedDelay);
	pfBlockerNGWidgetTimer	= setInterval('fetch_new_pfBlockerNG_widget()', pfBlockerNGupdateWidgetDelay);

	events.push(function() {

		// Keep popover open on mouseover
		// Reference: http://jsfiddle.net/wojtekkruszewski/zf3m7/22/
		var originalLeave = $.fn.popover.Constructor.prototype.leave;
		$.fn.popover.Constructor.prototype.leave = function(obj) {
			var self = obj instanceof this.constructor ?
				obj : $(obj.currentTarget)[this.type](this.getDelegateOptions()).data('bs.' + this.type)
			var container, timeout;

			originalLeave.call(this, obj);

			if (obj.currentTarget) {
				container = $(obj.currentTarget).siblings('.popover')
				timeout = self.timeout;
				container.one('mouseenter', function() {

					// We entered the actual popover - call off the dogs
					clearTimeout(timeout);

					// Increase pfBNG refresh intervals
					var pfBlockerNGupdateFailedDelay	= 90000;
					var pfBlockerNGupdateWidgetDelay	= 90000;

					clearInterval(pfBlockerNGFailedTimer);
					clearInterval(pfBlockerNGWidgetTimer);

					// Let's monitor popover content instead
					container.one('mouseleave', function(){
						$.fn.popover.Constructor.prototype.leave.call(self, self);

						// Reset pfBNG refresh intervals
						var pfBlockerNGupdateFailedDelay	= 300000;
						var pfBlockerNGupdateWidgetDelay	= 15000;

						clearInterval(pfBlockerNGFailedTimer);
						clearInterval(pfBlockerNGWidgetTimer);

						pfBlockerNGFailedTimer	= setInterval('fetch_new_pfBlockerNG_failed()', pfBlockerNGupdateFailedDelay);
						pfBlockerNGWidgetTimer	= setInterval('fetch_new_pfBlockerNG_widget()', pfBlockerNGupdateWidgetDelay);
					});
				})
			}
		};
		$('body').popover({ selector: '[data-popover]', trigger: 'click hover', placement: 'right', delay: {show: 50, hide: 400}});

		$('[id^=pfblockerngackicon]').click(pfBlockerNG_ackFailed);

		$('[id^=pfblockerngclearicon]').click(function(event) {
			$('<div></div>').appendTo('body')
			.html(pfBlockerNG_clearTexts.help)
			.dialog(pfBlockerNG_clearDialog(pfBlockerNG_clearTexts))
			.css({'background-color': '#ffd700', 'color': '#000000'});
			$("div[role=dialog]").find('button').addClass('btn-info btn-xs');
		});
	});
}

if (typeof module !== 'undefined' && module.exports) {
	module.exports = {
		pfBlockerNG_ackFailed: pfBlockerNG_ackFailed,
		pfBlockerNG_clearDialog: pfBlockerNG_clearDialog,
		pfBlockerNG_escapeHtml: pfBlockerNG_escapeHtml,
		pfBlockerNG_buildWidgetRow: pfBlockerNG_buildWidgetRow,
		pfBlockerNG_fetch_new_widget_callback: pfBlockerNG_fetch_new_widget_callback,
		pfBlockerNG_onWidgetSorted: pfBlockerNG_onWidgetSorted
	};
}
