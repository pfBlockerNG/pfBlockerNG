// @vitest-environment jsdom
import { Button } from '@mantine/core';
import { act, useEffect, useState } from 'react';
import { beforeAll, expect, test } from 'vitest';
import english from '../../src/usr/local/pkg/pfblockerng/i18n/en.json';
import { useHost } from '../src/host.ts';
import { mount } from '../src/main.tsx';
import { pfbText } from '../src/texts.ts';
import { dark } from '../src/theme.ts';
import { fakeHost } from './fakeHost.ts';

function Page() {
	const host = useHost();
	const [answer, setAnswer] = useState('');
	useEffect(() => {
		host.read('names').then((names) => setAnswer(String(names)), (error: Error) => setAnswer(error.message));
	}, [host]);
	return <Button onClick={() => void host.change('names', { add: 'b' })}>{pfbText('common.save')}: {answer}</Button>;
}

beforeAll(() => {
	Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
	window.matchMedia ??= () => ({ matches: false, addEventListener() {}, removeEventListener() {} }) as unknown as MediaQueryList;
});

test('a page is shown with its texts, in the colours of the host, and gets its data from the host', async () => {
	const changes: unknown[] = [];
	const host = fakeHost({ read: { names: () => 'a' }, change: { names: (params) => changes.push(params) } }, { colorScheme: 'dark' });
	const element = document.body.appendChild(document.createElement('div'));
	const root = await act(() => mount(element, host, <Page />));

	expect(element.querySelector('button')?.textContent).toBe(`${english['common.save']}: a`);
	expect(document.documentElement.dataset['mantineColorScheme']).toBe('dark');
	expect(getComputedStyle(document.documentElement).getPropertyValue('--pfb-dns')).toBe(dark.dns);
	await act(async () => element.querySelector('button')?.click());
	expect(changes).toEqual([{ add: 'b' }]);
	act(() => root.unmount());
});

test('the host of the tests refuses what the test did not expect', async () => {
	await expect(fakeHost({ read: { names: () => 'a' } }).change('names')).rejects.toThrow('no answer for change names');
});
