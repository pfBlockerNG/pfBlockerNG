import { createTheme, type CSSVariablesResolver, rem } from '@mantine/core';

/** Colours by meaning; `eventColors` and `stateColors` are how a page uses them. */
interface Colors {
	ground: string;
	card: string;
	raise: string;
	text: string;
	dim: string;
	line: string;
	link: string;
	tint: string;
	dns: string;
	ip: string;
	other: string;
	ok: string;
	warn: string;
	bad: string;
	'ok-text': string;
	'warn-text': string;
	'bad-text': string;
}

export const light: Colors = {
	ground: '#f2f4f6', card: '#ffffff', raise: '#f1f3f5', text: '#17212c', dim: '#526171', line: '#c9d0d8', link: '#17577d', tint: '#cfe4f0',
	dns: '#2a78a3', ip: '#7048e8', other: '#868e96',
	ok: '#2f9e44', warn: '#e67700', bad: '#e03131', 'ok-text': '#22702f', 'warn-text': '#9a3d00', 'bad-text': '#c92a2a',
};

export const dark: Colors = {
	ground: '#1f1f1f', card: '#242424', raise: '#2e2e2e', text: '#d3d3d3', dim: '#a3a3a3', line: '#424242', link: '#72afcf', tint: '#143446',
	dns: '#3e97c6', ip: '#9775fa', other: '#828282',
	ok: '#40c057', warn: '#fab005', bad: '#fa5252', 'ok-text': '#8ce99a', 'warn-text': '#ffc078', 'bad-text': '#ffa8a8',
};

/** Kinds of events: what blocked it, or that nothing did. Never a state. */
export const eventColors = { dns: 'var(--pfb-dns)', ip: 'var(--pfb-ip)', other: 'var(--pfb-other)' };

/** State only: it works, it needs a look, it failed. `mark` is for icons and borders, `text` for words. */
export const stateColors = {
	ok: { mark: 'var(--pfb-ok)', text: 'var(--pfb-ok-text)' },
	warn: { mark: 'var(--pfb-warn)', text: 'var(--pfb-warn-text)' },
	bad: { mark: 'var(--pfb-bad)', text: 'var(--pfb-bad-text)' },
};

function variables(colors: Colors): Record<string, string> {
	return {
		...Object.fromEntries(Object.entries(colors).map(([name, color]) => [`--pfb-${name}`, color])),
		'--mantine-color-body': colors.ground,
		'--mantine-color-text': colors.text,
		'--mantine-color-dimmed': colors.dim,
		'--mantine-color-placeholder': colors.dim,
		'--mantine-color-anchor': colors.link,
		'--mantine-color-error': colors['bad-text'],
		'--mantine-color-default': colors.card,
		'--mantine-color-default-hover': colors.raise,
		'--mantine-color-default-border': colors.line,
	};
}

export const cssVariables: CSSVariablesResolver = () => ({ variables: {}, light: variables(light), dark: variables(dark) });

const card = { defaultProps: { withBorder: true }, styles: { root: { backgroundColor: 'var(--pfb-card)' } } };

export const theme = createTheme({
	colors: {
		pfb: ['#eef6fa', '#cfe4f0', '#a6cce0', '#72afcf', '#56a2cb', '#3e97c6', '#2a78a3', '#17577d', '#134a6b', '#143446'],
	},
	primaryColor: 'pfb',
	primaryShade: { light: 7, dark: 6 },
	defaultRadius: 'sm',
	fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif',
	fontFamilyMonospace: 'ui-monospace, Menlo, Consolas, "DejaVu Sans Mono", monospace',
	fontSizes: { xs: rem(12), sm: rem(13), md: rem(14), lg: rem(15), xl: rem(17) },
	spacing: { xs: rem(8), sm: rem(12), md: rem(16), lg: rem(20), xl: rem(24) },
	// sm is a phone, md a tablet: theme.css uses the same widths.
	breakpoints: { xs: '30em', sm: '37.5em', md: '56.25em', lg: '75em', xl: '90em' },
	headings: {
		fontWeight: '700',
		sizes: {
			h1: { fontSize: rem(26), lineHeight: '1.3' },
			h2: { fontSize: rem(16), lineHeight: '1.4' },
			h3: { fontSize: rem(14), lineHeight: '1.5' },
		},
	},
	components: { Card: card, Paper: card },
});
