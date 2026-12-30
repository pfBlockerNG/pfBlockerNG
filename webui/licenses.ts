import type { Plugin } from 'vite';

/** The licenses of packages that may be part of the shipped files, which are Apache-2.0. Any other one stops the build. */
const ALLOWED = ['0BSD', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'MIT'];

/** The file with the name, version, license and license text of every package in the shipped files. Vite writes it. */
export const LICENSES = 'licenses.json';

export interface PackageLicense {
	name: string;
	version: string;
	identifier?: string;
	text?: string;
}

/** Why each of `packages` cannot be shipped. Their licenses ask for the license text, so one without it cannot either. */
export function licenseFaults(packages: PackageLicense[]): string[] {
	return packages.flatMap(({ name, version, identifier, text }) => {
		if (!identifier || !ALLOWED.includes(identifier)) {
			return [`${name}@${version}: license ${identifier ?? 'unknown'}`];
		}
		return text ? [] : [`${name}@${version}: no license text`];
	});
}

export function checkLicenses(): Plugin {
	return {
		name: 'pfb-licenses',
		writeBundle(_, bundle) {
			const list = bundle[LICENSES];
			if (list?.type !== 'asset') {
				this.error(`the build wrote no ${LICENSES}`);
			}
			const packages = JSON.parse(String(list.source)) as PackageLicense[];
			const faults = packages.length === 0 ? [`${LICENSES} is empty`] : licenseFaults(packages);
			if (faults.length > 0) {
				this.error(`cannot be shipped under Apache-2.0:\n${faults.join('\n')}`);
			}
		},
	};
}
