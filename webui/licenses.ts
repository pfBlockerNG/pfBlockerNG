import { existsSync, readdirSync, readFileSync } from 'node:fs';
import type { Plugin } from 'vite';

/** The licenses of packages that may be part of the shipped files, which are Apache-2.0. Any other one stops the build. */
const ALLOWED = ['0BSD', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'MIT', '(MIT OR CC0-1.0)'];

/** The file with the name, version, license and license text of every package that may be in the shipped files. */
export const LICENSES = 'licenses.json';

interface PackageLicense {
	name: string;
	version: string;
	license?: string;
	text?: string;
}

/** Why each of `packages` cannot be shipped. Their licenses ask for the license text, so one without it cannot either. */
export function licenseFaults(packages: PackageLicense[], allowed = ALLOWED): string[] {
	return packages.flatMap(({ name, version, license, text }) => {
		if (!license || !allowed.includes(license)) {
			return [`${name}@${version}: license ${license ?? 'unknown'}`];
		}
		return text ? [] : [`${name}@${version}: no license text`];
	});
}

/** Without the licenses of what Vite bundles for itself, which no page gets. */
function ownLicense(text: string): string {
	return text.split('\n# Licenses of bundled dependencies')[0]?.trim() ?? '';
}

/**
 * The dependencies of the lock file, with theirs, and Vite and Rolldown, which add a few lines of their own. Vite's `build.license` would leave out what
 * comes in through a CSS file or a worker, and those two.
 */
function shippedPackages(): PackageLicense[] {
	const lock = JSON.parse(readFileSync(`${import.meta.dirname}/package-lock.json`, 'utf8')) as {
		packages: Record<string, { version: string; license?: string; dev?: boolean; devOptional?: boolean }>;
	};
	return Object.entries(lock.packages)
		.filter(([path, entry]) => ['node_modules/rolldown', 'node_modules/vite'].includes(path) || (path !== '' && !entry.dev && !entry.devOptional))
		.map(([path, { version, license }]) => {
			const folder = `${import.meta.dirname}/${path}`;
			const file = existsSync(folder) ? readdirSync(folder).find((name) => /^(?:licen[cs]e|copying)/i.test(name)) : undefined;
			return { name: path.replace(/^.*node_modules\//, ''), version, license, text: file && ownLicense(readFileSync(`${folder}/${file}`, 'utf8')) };
		});
}

export function licenses(allowed = ALLOWED): Plugin {
	return {
		name: 'pfb-licenses',
		generateBundle(_, bundle) {
			const packages = shippedPackages();
			const faults = licenseFaults(packages, allowed);
			const names = new Set(packages.map(({ name }) => name));
			for (const file of Object.values(bundle)) {
				for (const id of file.type === 'chunk' ? file.moduleIds : []) {
					const name = /^.*\/node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(id)?.[1];
					if (name && !names.has(name)) {
						names.add(name);
						faults.push(`${name} is not in the dependencies of package.json`);
					}
				}
			}
			if (faults.length > 0) {
				this.error(`cannot be shipped under Apache-2.0:\n${faults.join('\n')}`);
			}
			this.emitFile({ type: 'asset', fileName: LICENSES, source: JSON.stringify(packages, null, '\t') });
		},
	};
}
