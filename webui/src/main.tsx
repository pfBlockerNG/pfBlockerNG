import '@mantine/core/styles.css';
import './theme.css';
import { MantineProvider } from '@mantine/core';
import { StrictMode, type ReactNode } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { type Host, HostProvider } from './host.ts';
import { loadTexts } from './texts.ts';
import { cssVariables, theme } from './theme.ts';

/**
 * Shows `page` in `element`. The host decides the language and the colours. Its document holds nothing else: the styles reach all of it.
 */
export async function mount(element: HTMLElement, host: Host, page: ReactNode): Promise<Root> {
	await loadTexts(host.language);
	const root = createRoot(element);
	root.render(
		<StrictMode>
			<MantineProvider theme={theme} cssVariablesResolver={cssVariables} forceColorScheme={host.colorScheme}>
				<HostProvider value={host}>{page}</HostProvider>
			</MantineProvider>
		</StrictMode>,
	);
	return root;
}
