import { luminance } from '@mantine/core';
import { expect, test } from 'vitest';
import { dark, light } from '../src/theme.ts';

/** The contrast of two colours as WCAG 2 counts it. */
function contrast(one: string, two: string): number {
	const [darker = 0, lighter = 0] = [luminance(one), luminance(two)].toSorted((a, b) => a - b);
	return (lighter + 0.05) / (darker + 0.05);
}

test.each([['light', light], ['dark', dark]])('in %s, every colour of words can be read on every background', (_, colors) => {
	expect(contrast('#ffffff', '#000000')).toBeCloseTo(21);
	const poor = (['text', 'dim', 'link', 'ok-text', 'warn-text', 'bad-text'] as const).flatMap((words) =>
		(['ground', 'card', 'raise'] as const).filter((back) => contrast(colors[words], colors[back]) < 4.5).map((back) => `${words} on ${back}`));
	expect(poor).toEqual([]);
});

test.each([['light', light], ['dark', dark]])('in %s, a kind of event shares no colour with a state', (_, colors) => {
	const states = [colors.ok, colors.warn, colors.bad, colors['ok-text'], colors['warn-text'], colors['bad-text']];
	expect([colors.dns, colors.ip, colors.other].filter((color) => states.includes(color))).toEqual([]);
});
