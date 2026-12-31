import type { Host } from '../src/host.ts';

type Answer = (params: Record<string, unknown>) => unknown;

/** The host of the tests: it answers what the test gives it, and refuses everything else. */
export function fakeHost(answers: { read?: Record<string, Answer>; change?: Record<string, Answer> } = {}, settings: Partial<Pick<Host, 'language' | 'colorScheme'>> = {}): Host {
	const ask = (kind: 'read' | 'change') => async (name: string, params: Record<string, unknown> = {}) => {
		const answer = answers[kind]?.[name];
		if (!answer) {
			throw new Error(`the test has no answer for ${kind} ${name}`);
		}
		return answer(params);
	};
	return { language: '', colorScheme: 'light', ...settings, read: ask('read'), change: ask('change') };
}
