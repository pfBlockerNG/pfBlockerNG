import { expect, test } from 'vitest';
import { dark, light } from '../src/theme.ts';

/** The contrast of two colours as WCAG 2 counts it. */
function contrast(one: string, two: string): number {
	const [darker = 0, lighter = 0] = [one, two].map((color) => {
		const [red = 0, green = 0, blue = 0] = [1, 3, 5].map((at) => {
			const part = Number.parseInt(color.slice(at, at + 2), 16) / 255;
			return part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4;
		});
		return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
	}).toSorted((a, b) => a - b);
	return (lighter + 0.05) / (darker + 0.05);
}

test.each([['light', light], ['dark', dark]])('in %s, every colour of words can be read on every background', (_, colors) => {
	expect(contrast('#ffffff', '#000000')).toBeCloseTo(21);
	const poor = (['text', 'dim', 'link', 'ok-text', 'warn-text', 'bad-text'] as const).flatMap((words) =>
		(['ground', 'card', 'raise'] as const).filter((back) => contrast(colors[words], colors[back]) < 4.5).map((back) => `${words} on ${back}`));
	expect(poor).toEqual([]);
});

test.each([['light', light], ['dark', dark]])('in %s, a kind of event never looks like a state', (_, colors) => {
	const states = [colors.ok, colors.warn, colors.bad, colors['ok-text'], colors['warn-text'], colors['bad-text']];
	expect([colors.dns, colors.ip, colors.other].filter((color) => states.includes(color))).toEqual([]);
});
