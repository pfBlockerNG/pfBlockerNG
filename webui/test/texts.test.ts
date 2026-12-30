import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { readdirSync, readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import english from '../../src/usr/local/pkg/pfblockerng/i18n/en.json';
import { loadTexts, pfbText, pfbTextNodes, setTexts, type TextKey } from '../src/texts.ts';
import { textFaults } from './textFaults.ts';

test('the language files of the package are the ones that are shown', async () => {
	await loadTexts('xx_YY');
	expect(pfbText('common.save')).toBe(english['common.save']);
});

test('a value may be an element, and stays one inside bold', () => {
	setTexts('', { en: { 'a.link': 'See **the {link}**, {name}.' } });
	const link = createElement('a', { href: '/x' }, 'page');
	expect(renderToStaticMarkup(pfbTextNodes('a.link' as TextKey, { link, name: '<b>' }))).toBe('See <strong>the <a href="/x">page</a></strong>, &lt;b&gt;.');
});

test('a key that does not exist does not compile', () => {
	setTexts('', { en: {} });
	// @ts-expect-error -- `npm run check` fails here when any string is accepted
	expect(pfbText('common.no_such_key')).toBe('common.no_such_key');
});

test('the front end shows no text of its own and gives every text its values', () => {
	const src = `${import.meta.dirname}/../src`;
	const files = readdirSync(src, { recursive: true, encoding: 'utf8' }).filter((file) => /\.tsx?$/.test(file));
	expect(files).toContain('main.tsx');
	expect(files.flatMap((file) => textFaults(file, readFileSync(`${src}/${file}`, 'utf8'), english))).toEqual([]);
});

test.each([
	["pfbText('a.range', { min: 1, max })", []],
	["pfbTextNodes('a.range', { 'min': 1, max: <b /> })", []],
	["pfbText('a.plain')", []],
	["<p>{pfbText('a.plain')} – 5</p>", []],
	["throw new Error('Not for the user')", []],
	["import { pfbText } from './texts.ts'", []],
	["pfbText('a.range', { min: 1 })", ['a.range: no value for {max}']],
	["pfbText('a.range', values)", ['a.range: no value for {min}', 'a.range: no value for {max}']],
	["pfbText('a.range', { [min]: 1, max: 2 })", ['a.range: no value for {min}']],
	["throw new Error(pfbText('a.none'))", ['a.none: no English text']],
	["pfbText ('a.plain')", ['a.plain: InterfaceTextsTest.php does not see this call']],
	["// pfbText('a.plain')", ['a.plain: InterfaceTextsTest.php takes this for a call']],
	["pfbText('a.none')", ['a.none: no English text']],
	["pfbText('a.' + name)", ['pfbText: the key must be a string literal']],
	["pfbText(`a.plain`)", ['pfbText: the key must be a string literal']],
	["const t = pfbText", ['pfbText: only call it, so that its key is seen']],
	["import { pfbText as t } from './texts.ts'", ['pfbText: only call it, so that its key is seen']],
	["texts.pfbText('a.plain')", ['pfbText: only call it, so that its key is seen']],
	["<p>Save</p>", ['text in the code: Save']],
	["<p>{'Save'}</p>", ['text in the code: Save']],
	["<p>{busy ? 'Wait' : <b />}</p>", ['text in the code: Wait']],
	["<p>{busy && `Wait`}</p>", ['text in the code: Wait']],
	['<input aria-label="Search" />', ['text in the code: Search']],
	["<Button title={busy ? 'Wait' : undefined} />", ['text in the code: Wait']],
	["<p>{kind === 'dns' && <b />}</p>", []],
	["<p>{'Save ' + name}</p>", ['text in the code: Save ']],
	["<p>{busy && ('Save' as string)}</p>", ['text in the code: Save']],
	["<Select data={['All', none]} />", ['text in the code: All']],
	["<Select data={[{ value: 'a', label: 'All' }]} />", ['text in the code: All']],
	["<Fieldset legend='Networks' />", ['text in the code: Networks']],
	["notify({ message: 'änderung' })", ['text in the code: änderung']],
	["const message = 'Nothing was found'", ['text in the code: Nothing was found']],
	["const message = `Found ${count} of all. Try again`", ['text in the code:  of all. Try again']],
	['<div className="card" data-kind="dns" />', []],
])('%s', (code, faults) => {
	expect(textFaults('sample.tsx', code, { 'a.range': 'From {min} to {max}', 'a.plain': 'Plain' })).toEqual(faults);
});
