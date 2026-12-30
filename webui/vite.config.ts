import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';
import { checkLicenses, LICENSES } from './licenses.ts';

export default defineConfig({
	// The host decides the folder that the files are served from.
	base: './',
	plugins: [react(), checkLicenses()],
	build: {
		license: { fileName: LICENSES },
		manifest: 'manifest.json',
		rolldownOptions: {
			input: 'src/main.tsx',
			// The host page imports mount() from the built file.
			preserveEntrySignatures: 'strict',
		},
	},
	test: {
		allowOnly: false,
		include: ['test/**/*.test.{ts,tsx}'],
	},
});
