import { createElement, Fragment, type ReactNode } from 'react';
import type english from '../../src/usr/local/pkg/pfblockerng/i18n/en.json';

/*
 * The texts of the interface, from the same files and with the same rules as pfb_text() and pfb_text_html() in pfblockerng_extra.inc
 * (docs/misc/interface-texts.md). test/parity.test.ts compares them.
 */

export type TextKey = keyof typeof english;
type Texts = Record<string, unknown>;

const FILES = import.meta.glob<Texts>('../../src/usr/local/pkg/pfblockerng/i18n/*.json', { import: 'default' });
const CODE_OR_BOLD = /`([^`]+)`|\*\*((?:`[^`]+`|[^`])+?)\*\*/g;
const PLACEHOLDER = /\{(\w+)\}/;

/** The files to look a text up in, the first one first. */
let texts: Texts[] = [];

/** The language of the user, then its base language (`pt` for `pt_BR`), then English. */
function locales(language: string): string[] {
	return [language, language.split('_')[0] ?? '', 'en'].filter((locale) => /^[A-Za-z_]+$/.test(locale));
}

export function setTexts(language: string, files: Record<string, Texts>): void {
	texts = locales(language).map((locale) => files[locale] ?? {});
}

/** Loads the files that `language` needs. A file that cannot be read holds no text, as in PHP. */
export async function loadTexts(language: string): Promise<void> {
	const files: Record<string, Texts> = {};
	await Promise.all(locales(language).map(async (locale) => {
		const load = Object.entries(FILES).find(([path]) => path.endsWith(`/${locale}.json`))?.[1];
		files[locale] = (await load?.().catch(() => undefined)) ?? {};
	}));
	setTexts(language, files);
}

function find(key: string): string {
	for (const file of texts) {
		const text = Object.hasOwn(file, key) ? file[key] : '';
		if (typeof text === 'string' && text !== '') {
			return text;
		}
	}
	return key;
}

/** `text` in parts, each `{name}` replaced by its value; one without a value stays. */
function fill<Value>(text: string, values: Record<string, Value>): (string | Value)[] {
	return text.split(PLACEHOLDER).map((part, i) => {
		if (i % 2 === 0) {
			return part;
		}
		return Object.hasOwn(values, part) ? (values[part] as Value) : `{${part}}`;
	});
}

/** A text as a string, for a label, a placeholder or a title. A key without a text is shown itself. */
export function pfbText(key: TextKey, values: Record<string, string | number> = {}): string {
	return fill(find(key), values).join('');
}

function markup(text: string, values: Record<string, ReactNode>): ReactNode {
	const parts: ReactNode[] = [];
	let end = 0;
	for (const match of text.matchAll(CODE_OR_BOLD)) {
		const [whole, code, bold = ''] = match;
		parts.push(...fill(text.slice(end, match.index), values));
		parts.push(code === undefined ? createElement('strong', null, markup(bold, values)) : createElement('code', null, ...fill(code, values)));
		end = match.index + whole.length;
	}
	return createElement(Fragment, null, ...parts, ...fill(text.slice(end), values));
}

/** The same text for the page: `**bold**` and `code` in backticks become markup. A value may be an element, such as a link. React escapes the rest. */
export function pfbTextNodes(key: TextKey, values: Record<string, ReactNode> = {}): ReactNode {
	return markup(find(key), values);
}
