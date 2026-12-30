import { parseSync } from 'vite';

/** A node of the syntax tree, which this check only walks through. */
type Node = { type: string } & Record<string, any>; // oxlint-disable-line typescript/no-explicit-any

const FUNCTIONS = ['pfbText', 'pfbTextNodes'];
/** The attributes whose value a user reads or hears. */
const SHOWN = /^(?:alt|aria-(?:description|label|placeholder|roledescription|valuetext)|description|error|label|placeholder|title)$/;
const LETTER = /\p{L}/u;
/** As in tests/php/InterfaceTextsTest.php: two words of which the first has a capital. */
const WORDS = /[A-Z][A-Za-z0-9]* [a-z]{2,}/;

/** The string literals that `node` may stand for. */
function strings(node: Node | null | undefined): string[] {
	switch (node?.type) {
		case 'Literal': return typeof node.value === 'string' ? [node.value] : [];
		case 'TemplateLiteral': return node.quasis.map((quasi: Node) => quasi.value.cooked);
		case 'ConditionalExpression': return [...strings(node.consequent), ...strings(node.alternate)];
		case 'LogicalExpression': return [...strings(node.left), ...strings(node.right)];
		case 'JSXExpressionContainer': return strings(node.expression);
		default: return [];
	}
}

/**
 * What is wrong with the texts of `code`: a text that is not from the language files, a key without an English text, and a call without a
 * value that its text takes. InterfaceTextsTest.php looks for keys that nothing uses, because PHP uses the same files.
 */
export function textFaults(file: string, code: string, english: Record<string, string>): string[] {
	const { program, errors } = parseSync(file, code);
	if (errors.length > 0) {
		return errors.map((error) => `${file}: ${error.message}`);
	}
	const faults = new Set<string>();
	const literal = (text: string, pattern: RegExp) => pattern.test(text) && faults.add(`text in the code: ${text}`);

	function call(name: string, [key, values]: Node[]): void {
		if (key?.type !== 'Literal' || typeof key.value !== 'string') {
			faults.add(`${name}: the key must be a string literal`);
			return;
		}
		const text = Object.hasOwn(english, key.value) ? english[key.value] : undefined;
		if (text === undefined) {
			faults.add(`${key.value}: no English text`);
			return;
		}
		const given = values?.type === 'ObjectExpression' ? values.properties.map((property: Node) => property.key?.name ?? property.key?.value) : [];
		for (const [, placeholder] of text.matchAll(/\{(\w+)\}/g)) {
			if (!given.includes(placeholder)) {
				faults.add(`${key.value}: no value for {${placeholder}}`);
			}
		}
	}

	function visit(node: Node, parent?: Node): void {
		if (node.type === 'Identifier' && FUNCTIONS.includes(node.name)) {
			const allowed = (parent?.type === 'CallExpression' && parent.callee === node)
				|| (parent?.type === 'ImportSpecifier' && parent.local.name === node.name)
				|| (parent?.type === 'FunctionDeclaration' && parent.id === node);
			if (!allowed) {
				faults.add(`${node.name}: only call it, so that its key is seen`);
			}
		}
		if (node.type === 'CallExpression' && FUNCTIONS.includes(node.callee.name)) {
			call(node.callee.name, node.arguments);
		}
		if (node.type === 'JSXText') {
			literal(node.value.trim(), LETTER);
		} else if (node.type === 'JSXExpressionContainer' && parent?.type !== 'JSXAttribute') {
			strings(node).forEach((text) => literal(text, LETTER));
		} else if (node.type === 'JSXAttribute' && SHOWN.test(node.name.name)) {
			strings(node.value).forEach((text) => literal(text, LETTER));
		} else if (node.type === 'Literal' || node.type === 'TemplateLiteral') {
			strings(node).forEach((text) => literal(text, WORDS));
		}
		// The message of an error is for whoever reads the console.
		if (node.type === 'NewExpression' && node.callee.name === 'Error') {
			return;
		}
		for (const child of Object.values(node).flat()) {
			if (typeof child?.type === 'string') {
				visit(child as Node, node);
			}
		}
	}

	visit(program as unknown as Node);
	return [...faults];
}
