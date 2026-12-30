import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';
import { licenses } from './licenses.ts';

export default defineConfig({
	// The host decides the folder that the files are served from.
	base: './',
	plugins: [react(), licenses()],
	build: {
		manifest: 'manifest.json',
		rolldownOptions: {
			input: 'src/main.tsx',
			// The host page imports mount() from the built file.
			preserveEntrySignatures: 'strict',
		},
	},
	test: {
		allowOnly: false,
		// Some tests run the whole build.
		testTimeout: 60_000,
		include: ['test/**/*.test.{ts,tsx}'],
	},
});
