import { expect, test } from 'vitest';
import { licenseFaults } from '../licenses.ts';

test('a package whose license does not go with Apache-2.0, is not known or has no text is refused', () => {
	const text = 'Permission is granted';
	expect(licenseFaults([
		{ name: 'good', version: '1.0.0', identifier: 'MIT', text },
		{ name: 'copyleft', version: '1.0.0', identifier: 'AGPL-3.0-or-later', text },
		{ name: 'choice', version: '1.0.0', identifier: '(MIT OR GPL-3.0)', text },
		{ name: 'silent', version: '1.0.0', text },
		{ name: 'bare', version: '1.0.0', identifier: 'MIT' },
	])).toEqual([
		'copyleft@1.0.0: license AGPL-3.0-or-later',
		'choice@1.0.0: license (MIT OR GPL-3.0)',
		'silent@1.0.0: license unknown',
		'bare@1.0.0: no license text',
	]);
});
