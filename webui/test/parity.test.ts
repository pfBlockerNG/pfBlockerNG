import { execFileSync } from 'node:child_process';
import { renderToStaticMarkup } from 'react-dom/server';
import { expect, test } from 'vitest';
import english from '../../src/usr/local/pkg/pfblockerng/i18n/en.json';
import { pfbText, pfbTextNodes, setTexts, type TextKey } from '../src/texts.ts';

interface Call {
	language: string;
	key: string;
	values: Record<string, string>;
}

const SAMPLES = {
	en: {
		'a.values': 'From {min} to {max}: {other} {min}',
		'a.markup': '**One** `two` and **three `<x>` {min}** `{min}` {max}',
		'a.escape': `a <b> & "c" 'd' &amp; {min}`,
		'a.alone': 'a * b ** c ` d',
		'a.stars': '`*.example.com` and `a*b`, **`x`**',
		'a.glob': 'Use `**/*.json` or `**/*.php`, `**x**` and **`a**` b**',
		'a.tick': '**a ` b** c',
		'a.base': 'English base',
		'a.english': 'Only English',
	},
	pt: { 'a.base': 'Base', 'a.english': '', 'a.values': 'De {min}' },
	pt_BR: { 'a.values': 'Até {max}, de {min}' },
};
const VALUES = { min: '<i> "`**" **x** {max}', max: "it's & 5" };

function php(files: Record<string, Record<string, string>>, calls: Call[]): [string, string][] {
	const answer = execFileSync('php', [`${import.meta.dirname}/pfb_text.php`], { input: JSON.stringify({ files, calls }), encoding: 'utf8', maxBuffer: 2 ** 26 });
	return JSON.parse(answer) as [string, string][];
}

function typescript(files: Record<string, Record<string, string>>, calls: Call[]): [string, string][] {
	return calls.map(({ language, key, values }) => {
		setTexts(language, files);
		// PHP writes an apostrophe as &#039;, React as &#x27;.
		const html = renderToStaticMarkup(pfbTextNodes(key as TextKey, values)).replaceAll('&#x27;', '&#039;');
		return [pfbText(key as TextKey, values), html];
	});
}

test('a text is the same in PHP and here, in every language and with values that look like markup', () => {
	const calls = ['', 'en_US', 'pt', 'pt_BR', 'fr', '../pt'].flatMap((language) =>
		[...Object.keys(SAMPLES.en), 'a.no_such_key'].map((key) => ({ language, key, values: VALUES })));
	const expected = php(SAMPLES, calls);
	expect(expected).toHaveLength(calls.length);
	expect(typescript(SAMPLES, calls)).toEqual(expected);
});

test('every English text is the same in PHP and here', () => {
	const calls = Object.entries(english).map(([key, text]) => ({
		language: '',
		key,
		values: Object.fromEntries([...text.matchAll(/\{(\w+)\}/g)].map(([, name = '']) => [name, `<${name}>`])),
	}));
	expect(typescript({ en: english }, calls)).toEqual(php({ en: english }, calls));
});
