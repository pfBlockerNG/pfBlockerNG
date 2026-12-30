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

/** Which of names the search query finds, and whether these are only similar to it. */
function pfbFeedSearch(query, names) {
	const plain = (text) => text.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
	const words = plain(query).split(' ');
	const texts = names.map((name) => plain(name).replaceAll(' ', ''));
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
	return [...feeds].sort((a, b) => (date(a) === date(b) ? 0 : date(a) - date(b)) || names.compare(a.name, b.name));
}

/** Whether feed has each value of wanted that is not ''. A feed can have several languages. */
function pfbFeedMatches(feed, wanted) {
	return Object.entries(wanted).every(([fact, value]) => value === '' || feed[fact].split(' ').includes(value));
}

if (typeof module !== 'undefined') {
	module.exports = { pfbFeedSearch, pfbFeedDate, pfbFeedSort, pfbFeedMatches };
}
