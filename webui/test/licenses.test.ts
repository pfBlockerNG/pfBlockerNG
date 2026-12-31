import { build } from 'vite';
import { expect, test } from 'vitest';
import { licenseFaults, licenses, LICENSES } from '../licenses.ts';

const root = `${import.meta.dirname}/..`;

test('a package whose license does not go with Apache-2.0, is not known or has no text is refused', () => {
	const text = 'Permission is granted';
	expect(licenseFaults([
		{ name: 'good', version: '1.0.0', license: 'MIT', text },
		{ name: 'copyleft', version: '1.0.0', license: 'AGPL-3.0-or-later', text },
		{ name: 'choice', version: '1.0.0', license: '(MIT OR GPL-3.0)', text },
		{ name: 'silent', version: '1.0.0', text },
		{ name: 'bare', version: '1.0.0', license: 'MIT' },
	])).toEqual([
		'copyleft@1.0.0: license AGPL-3.0-or-later',
		'choice@1.0.0: license (MIT OR GPL-3.0)',
		'silent@1.0.0: license unknown',
		'bare@1.0.0: no license text',
	]);
});

test('the build lists the license of every package it may hold', async () => {
	const result = await build({ root, logLevel: 'silent', build: { write: false } });
	const files = 'output' in result ? result.output : [];
	const list = files.find((file) => file.fileName === LICENSES);
	const names = (JSON.parse(String(list?.type === 'asset' && list.source)) as { name: string }[]).map(({ name }) => name);
	expect(names).toEqual(expect.arrayContaining(['@mantine/core', 'react', 'react-dom', 'rolldown', 'scheduler', 'vite']));
	expect(names).not.toContain('vitest');
});

test.each([
	['a license that is not allowed', licenses(['ISC']), '/src/theme.ts', /react@.*: license MIT/],
	['a package that is only for development', licenses(), '/node_modules/vitest/dist/config.js', /vitest is not in the dependencies/],
])('%s stops the build', async (_, plugin, input, message) => {
	await expect(build({ root, configFile: false, logLevel: 'silent', plugins: [plugin], build: { write: false, rolldownOptions: { input: root + input, external: /^(?:node:|vite)/ } } }))
		.rejects.toThrow(message);
});
