// The Feeds page's search, sorting and filters of the catalog (issue #6106). Run: node --test tests/js/
'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { pfbFeedSearch, pfbFeedDate, pfbFeedSort, pfbFeedMatches } = require('../../src/usr/local/www/pfblockerng/pfblockerng_feeds_catalog.js');

const NAMES = ['AdGuard DNS Filter AdGuard_DNS', 'AdGuard DNS Filter (Firebog) Firebog_AdGuard', 'Steven Black StevenBlack_ADs', 'Prigent Malware (Firebog) Firebog_Prigent_Malware',
	'ET ET_Block', 'ISC ISC_Block', 'SWC SWC'];
const found = (query) => {
	const { hits, similar } = pfbFeedSearch(query, NAMES);
	return { names: NAMES.filter((_, i) => hits[i]), similar };
};

test('case, spaces, punctuation and the order of the words do not matter', () => {
	assert.deepEqual(found('ad guard'), { names: NAMES.slice(0, 2), similar: false });
	assert.deepEqual(found('  STEVEN-black '), { names: [NAMES[2]], similar: false });
	assert.deepEqual(found('malware prigent'), { names: [NAMES[3]], similar: false });
	assert.deepEqual(found('firebog adguard'), { names: [NAMES[1]], similar: false });
});

test('an empty search, or one of punctuation alone, finds every feed', () => {
	assert.deepEqual(found(''), { names: NAMES, similar: false });
	assert.deepEqual(found(' -_ '), { names: NAMES, similar: false });
});

test('only a search that finds nothing allows one mistake in each long word', () => {
	for (const query of ['firebgo', 'firbog', 'firebbog', 'firevog']) {	// swapped, missing, extra, wrong
		assert.deepEqual(found(query), { names: [NAMES[1], NAMES[3]], similar: true }, query);
	}
	assert.deepEqual(found('firebgo pirgent'), { names: [NAMES[3]], similar: true });
	assert.deepEqual(found('firebog'), { names: [NAMES[1], NAMES[3]], similar: false });
	assert.deepEqual(found('frbgo'), { names: [], similar: false }, 'two mistakes');
	assert.deepEqual(found('iscc'), { names: [], similar: false }, 'a word of four letters');
	assert.deepEqual(found('firebgo xyz'), { names: [], similar: false }, 'a short word has to match');
});

test('first published sorts by the date it stands for', () => {
	const written = ['', '2010-05-14', '< 2010', 'ca. 2010', '2010-05', '2009-12-31', '< 2010-05', '2011'];
	assert.deepEqual(pfbFeedSort(written.map((first) => ({ name: 'x', first })), 'first').map((f) => f.first),
		['2009-12-31', '< 2010', 'ca. 2010', '< 2010-05', '2010-05', '2010-05-14', '2011', '']);
	assert.equal(pfbFeedDate('2010'), pfbFeedDate('ca. 2010'));
	assert.equal(pfbFeedDate(''), Infinity);
});

test('names sort without a look at case, with numbers by value, and break the tie of a date', () => {
	const names = (list, by) => pfbFeedSort(list, by).map((f) => f.name);
	assert.deepEqual(names([{ name: 'list 10', first: '' }, { name: 'Beta', first: '' }, { name: 'List 9', first: '' }, { name: 'alpha', first: '' }], 'name'), ['alpha', 'Beta', 'List 9', 'list 10']);
	assert.deepEqual(names([{ name: 'b', first: '2010' }, { name: 'a', first: 'ca. 2010' }], 'first'), ['a', 'b']);
});

test('a filter shows only what is known to fit it', () => {
	const feed = { languages: 'nb da', license: 'MIT', commercial: 'yes', account: 'no' };
	assert.ok(pfbFeedMatches(feed, { languages: '', license: '', commercial: '', account: '' }));
	assert.ok(pfbFeedMatches(feed, { languages: 'da', license: 'MIT', commercial: 'yes', account: 'no' }));
	for (const wanted of [{ languages: 'de' }, { languages: 'n' }, { license: 'custom' }, { commercial: 'no' }, { account: 'yes' }]) {
		assert.ok(!pfbFeedMatches(feed, wanted), JSON.stringify(wanted));
	}
	assert.ok(!pfbFeedMatches({ ...feed, commercial: 'unknown' }, { commercial: 'yes' }));
	assert.ok(!pfbFeedMatches({ ...feed, commercial: '' }, { commercial: 'yes' }));
});
