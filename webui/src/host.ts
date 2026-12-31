import { createContext, useContext } from 'react';

/**
 * The place where the pages run: pfSense or Andaru. Each has one adapter with this interface. A page gets everything from it and calls
 * neither of them directly.
 */
export interface Host {
	/** The language of the user as pfSense writes it, such as `pt_BR`; empty for English. */
	readonly language: string;
	readonly colorScheme: 'light' | 'dark';
	/** Asks for data and changes nothing. */
	read(name: string, params?: Record<string, unknown>): Promise<unknown>;
	/** Changes something. It fails unless the change is done. */
	change(name: string, params?: Record<string, unknown>): Promise<unknown>;
}

const HostContext = createContext<Host | null>(null);

export const HostProvider = HostContext.Provider;

export function useHost(): Host {
	const host = useContext(HostContext);
	if (!host) {
		throw new Error('useHost() outside of mount()');
	}
	return host;
}
