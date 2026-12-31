/*
 * The search, sorting and filters of the feeds catalog (issue #6106).
 * The web page of pfBlockerNG/feeds has a copy of this file.
 *
 * Copyright (c) 2015-2026 Rubicon Communications, LLC (Netgate)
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

/** Whether text holds word, or with one mistake in it: a wrong, missing or extra letter, or two swapped ones. */
function pfbHoldsSimilar(text, word) {
	const near = (a, b) => {	// at most one mistake apart
		let i = 0;
		while (i < a.length && a[i] === b[i]) {
			i++;
		}
		const [x, y] = [a.slice(i), b.slice(i)];
		return x.slice(1) === y.slice(1) || x.slice(1) === y || x === y.slice(1) || (x[0] === y[1] && x[1] === y[0] && x.slice(2) === y.slice(2));
	};
	for (let from = 0; from < text.length; from++) {
		for (const length of [word.length - 1, word.length, word.length + 1]) {
			if (from + length <= text.length && near(word, text.slice(from, from + length))) {
				return true;
			}
		}
	}
	return false;
}

/** The words of text in lower case, with one space between them and without punctuation. */
function pfbPlain(text) {
	return text.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
}

/** Which of names the search query finds, and whether these are only similar to it. */
function pfbFeedSearch(query, names) {
	const words = pfbPlain(query).split(' ');
	const texts = names.map((name) => pfbPlain(name).replaceAll(' ', ''));
	const hits = texts.map((text) => words.every((word) => text.includes(word)));
	if (hits.includes(true)) {
		return { hits, similar: false };
	}
	const near = texts.map((text) => words.every((word) => text.includes(word) || (word.length >= 5 && pfbHoldsSimilar(text, word))));
	return { hits: near, similar: near.includes(true) };
}

/** The day that a first publication stands for, as a number to sort by: 2010-05, ca. 2010, or < 2010, which is just before that year. */
function pfbFeedDate(written) {
	const [, before, date] = /^(<)?\D*([\d-]+)$/.exec(written) || [];
	return date === undefined ? Infinity : Date.parse(date) - (before ? 1 : 0);
}

/** feeds in the order of by: 'name', or 'first' for the first publication, where those without a date come last. */
function pfbFeedSort(feeds, by) {
	const names = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
	const date = (feed) => (by === 'first' ? pfbFeedDate(feed.first) : 0);
	return [...feeds].sort((a, b) => date(a) - date(b) || names.compare(a.name, b.name));
}

/** Whether feed has each value of wanted that is not ''. A feed can have several languages. */
function pfbFeedMatches(feed, wanted) {
	return Object.entries(wanted).every(([fact, value]) => value === '' || feed[fact].split(' ').includes(value));
}

/**
 * Have the search box, the sorting and the filters in root work on its categories: each is a <details> with a table, whose rows name their feed's
 * facts as data attributes. The names of languages are in that of its data-locale. The first choice of a filter is the one that the page starts with.
 */
function pfbFeedCatalog(root) {
	const one = (selector) => root.querySelector(selector);
	const [find, sort, filters] = [one('[data-find]'), one('[data-sort]'), [...root.querySelectorAll('[data-filter]')]];
	const categories = [...root.querySelectorAll('details')].map((box) => ({ box, body: box.querySelector('tbody'), rows: [...box.querySelectorAll('tbody tr')] }));
	const rows = categories.flatMap((category) => category.rows);
	if (rows.length === 0) {
		return;
	}
	const languages = new Intl.DisplayNames([root.dataset.locale], { type: 'language' });
	for (const filter of filters) {	// the values of the page's feeds that the select does not have yet
		const [fact, known] = [filter.dataset.filter, [...filter.options].map((option) => option.value)];
		const values = new Set(rows.flatMap((row) => row.dataset[fact].split(' ')).filter((value) => value !== 'OR' && !known.includes(value)));
		const choices = [...values].map((value) => new Option(fact === 'languages' ? languages.of(value) : value, value));
		filter.append(...choices.sort((a, b) => a.text.localeCompare(b.text)));
		filter.closest('.form-group, label').hidden = filter.options.length < 2;	// no feed on the page has this fact
	}
	let narrow = false;	// whether the search or a filter is in use
	const show = (event) => {
		const wanted = Object.fromEntries(filters.map((filter) => [filter.dataset.filter, filter.value]));
		const { hits, similar } = pfbFeedSearch(find.value, rows.map((row) => `${row.dataset.name} ${row.dataset.short}`));
		const shown = new Set(rows.filter((row, n) => hits[n] && pfbFeedMatches(row.dataset, wanted)));
		const was = narrow;
		narrow = pfbPlain(find.value) !== '' || filters.some((filter) => filter.selectedIndex > 0);
		for (const { box, body, rows: all } of categories) {
			const count = all.filter((row) => shown.has(row)).length;
			all.forEach((row) => { row.hidden = !shown.has(row); });
			body.append(...pfbFeedSort(all.map((row) => ({ row, name: row.dataset.name, first: row.dataset.first })), sort.value).map((feed) => feed.row));
			box.querySelector('.pfb-count').textContent = count;
			box.hidden = count === 0;
			if ((narrow || was) && event.target !== sort) {
				box.open = narrow;
			}
		}
		one('[data-similar]').hidden = !similar || shown.size === 0;
		one('[data-none]').hidden = shown.size > 0;
	};
	root.addEventListener('input', show);
	root.addEventListener('click', (event) => {	// the info button in a category's <summary>, and its text, do not open or close the category
		if (event.target.closest('.icon-pointer, .pfb-cat-info')) {
			event.preventDefault();
		}
	});
	addEventListener('pageshow', show);	// after Back, the browser fills the search and the filters again
	one('.pfb-finder').hidden = false;
	show({});
}

if (typeof module !== 'undefined') {
	module.exports = { pfbFeedSearch, pfbFeedDate, pfbFeedSort, pfbFeedMatches };
}
