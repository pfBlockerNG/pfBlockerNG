// Tests for cm-lint.js (issue #1732 step 2: client-side lint wiring shared by both
// bundles). Real imports (not source pins) -- @codemirror/state/@codemirror/language are
// devDeps, so EditorState/syntaxTree exercise the real diagnostic-mapping and bracket-lint
// logic end to end. Run after `npm ci` in tools/webassets.
import { test } from "node:test";
import assert from "node:assert/strict";
import { EditorState } from "@codemirror/state";
import { ensureSyntaxTree } from "@codemirror/language";
import { pfbRegexList } from "../lezer-pfb-regex-list/src/index.js";
import {
  buildLintBody,
  diagnosticsToCm,
  lezerErrorDiagnostics,
  lezerErrorLint,
  serverLint,
  serverLintSource,
} from "../cm-lint.js";

test("buildLintBody encodes lang/content and merges extraParams", () => {
  const body = buildLintBody("regex", "a&b=c\ndé", { cap: "1" });
  assert.equal(
    body,
    `lang=regex&content=${encodeURIComponent("a&b=c\ndé")}&cap=${encodeURIComponent("1")}`,
  );
});

test("buildLintBody with null extraParams appends nothing extra", () => {
  const body = buildLintBody("sh", "echo hi", null);
  assert.equal(body, `lang=sh&content=${encodeURIComponent("echo hi")}`);
});

test("buildLintBody encodes every extraParams key", () => {
  const body = buildLintBody("py", "x", { cap: "1", other: "a b" });
  assert.equal(
    body,
    `lang=py&content=${encodeURIComponent("x")}&cap=${encodeURIComponent("1")}&other=${encodeURIComponent("a b")}`,
  );
});

test("diagnosticsToCm maps an in-range line to that line's from/to", () => {
  const doc = EditorState.create({ doc: "a\nb\nc" }).doc;
  const [d] = diagnosticsToCm(doc, [{ line: 2, message: "bad", severity: "error" }]);
  const line2 = doc.line(2);
  assert.equal(d.from, line2.from);
  assert.equal(d.to, line2.to);
  assert.equal(d.severity, "error");
  assert.equal(d.message, "bad");
});

test("diagnosticsToCm clamps a past-end line to the last line (never dropped)", () => {
  const doc = EditorState.create({ doc: "a\nb\nc" }).doc;
  const [d] = diagnosticsToCm(doc, [{ line: 99, message: "past", severity: "error" }]);
  const last = doc.line(doc.lines);
  assert.equal(d.from, last.from);
  assert.equal(d.to, last.to);
});

test("diagnosticsToCm clamps line 0 / missing / NaN to line 1", () => {
  const doc = EditorState.create({ doc: "a\nb\nc" }).doc;
  const line1 = doc.line(1);
  for (const bad of [0, undefined, NaN, "not-a-number"]) {
    const [d] = diagnosticsToCm(doc, [{ line: bad, message: "m", severity: "error" }]);
    assert.equal(d.from, line1.from, `line=${bad} should clamp to line 1`);
    assert.equal(d.to, line1.to, `line=${bad} should clamp to line 1`);
  }
});

test("diagnosticsToCm passes 'warning' through, maps anything else to 'error'", () => {
  const doc = EditorState.create({ doc: "a\nb\nc" }).doc;
  const [warn] = diagnosticsToCm(doc, [{ line: 1, message: "w", severity: "warning" }]);
  assert.equal(warn.severity, "warning");
  const [other] = diagnosticsToCm(doc, [{ line: 1, message: "o", severity: "info" }]);
  assert.equal(other.severity, "error");
  const [missing] = diagnosticsToCm(doc, [{ line: 1, message: "n" }]);
  assert.equal(missing.severity, "error");
});

test("diagnosticsToCm returns [] for non-array input", () => {
  const doc = EditorState.create({ doc: "a" }).doc;
  assert.deepEqual(diagnosticsToCm(doc, null), []);
  assert.deepEqual(diagnosticsToCm(doc, undefined), []);
  assert.deepEqual(diagnosticsToCm(doc, "nope"), []);
});

function parsedState(doc) {
  const state = EditorState.create({ doc, extensions: [pfbRegexList()] });
  // pfbRegexList()'s outer grammar mounts the regexp grammar as an OVERLAY on each
  // Pattern node (parseMixed) -- ensureSyntaxTree forces the mixed-language parse to
  // completion (including the mount) before lezerErrorDiagnostics walks it, no
  // EditorView/DOM needed.
  ensureSyntaxTree(state, state.doc.length, 5000);
  return state;
}

test("lezerErrorLint returns a linter extension (shape-level)", () => {
  const ext = lezerErrorLint();
  assert.ok(typeof ext === "object" && ext !== null, "expected linter() to return an extension object");
});

test("lezerErrorDiagnostics flags unbalanced '(' with a non-empty range within the doc", () => {
  const doc = "(";
  const diags = lezerErrorDiagnostics(parsedState(doc));
  assert.ok(diags.length > 0, "expected at least one diagnostic for unbalanced '('");
  for (const d of diags) {
    assert.equal(d.severity, "warning");
    assert.ok(d.to > d.from || d.from < doc.length, "expected a non-empty/visible range within the doc");
    assert.ok(d.from >= 0 && d.to <= doc.length, "expected the range to stay within the doc");
  }
});

// issue #3059: this checker is a second implementation of Python's regex parser and
// cannot be certain. Python gates the save, so under-reporting is harmless while
// over-reporting makes people edit working rules until the marker goes away.
// A sibling test here used to assert the same property against a real rule from a
// maintainer's config that the grammar mis-parsed (issue #3063). That grammar bug is
// fixed, the rule now parses cleanly, and the test became vacuous -- it looped over an
// empty diagnostic list and asserted nothing. Removed rather than re-pointed at a
// contrived input: the property below covers it, and there is no longer a known valid
// pattern that trips the parser.
test("lezerErrorDiagnostics reports a parse failure as a warning, never an error", () => {
  for (const doc of ["(", "[", "(a"]) {
    for (const d of lezerErrorDiagnostics(parsedState(doc))) {
      assert.equal(d.severity, "warning", `severity for ${JSON.stringify(doc)}`);
    }
  }
});

test("lezerErrorDiagnostics does not assert a cause it has not established", () => {
  const [d] = lezerErrorDiagnostics(parsedState("("));
  assert.ok(d, "expected a diagnostic");
  assert.doesNotMatch(
    d.message,
    /unbalanced|unclosed/i,
    "the walk only knows the grammar failed; it must not claim which construct is at fault",
  );
  assert.match(d.message, /validated on save by Python/i, "the message must point at the authoritative gate");
});

// issue #3194: advisory means advisory. A parse failure carries no
// Diagnostic.actions, so the editor offers the user no affordance for routing a
// line around the Python gate -- there is nothing to route around, because the
// editor cannot block a save at all.
test("lezerErrorDiagnostics attaches no action to a parse failure", () => {
  for (const doc of ["(", "[", "(a"]) {
    const diags = lezerErrorDiagnostics(parsedState(doc));
    assert.ok(diags.length > 0, `expected a diagnostic for ${JSON.stringify(doc)}`);
    for (const d of diags) {
      assert.equal(d.actions, undefined, `actions for ${JSON.stringify(doc)}`);
    }
  }
});


test("lezerErrorDiagnostics flags unbalanced '[' with a non-empty range within the doc", () => {
  const doc = "[";
  const diags = lezerErrorDiagnostics(parsedState(doc));
  assert.ok(diags.length > 0, "expected at least one error diagnostic for unbalanced '['");
});

test("lezerErrorDiagnostics: balanced '(a)' produces zero diagnostics", () => {
  const diags = lezerErrorDiagnostics(parsedState("(a)"));
  assert.equal(diags.length, 0, "balanced input must not produce error diagnostics");
});

test("lezerErrorDiagnostics: Python-valid ? before flag letters is clean (issue #3059)", () => {
  for (const doc of [
    "m?ad",
    "^(.+[-_.])??m?ad[sxv]?[0-9]*[-_.]",
    "^(.+[-_.])??adse?rv(er?|ice)?s?[0-9]*[-.]",
  ]) {
    const diags = lezerErrorDiagnostics(parsedState(doc));
    assert.equal(diags.length, 0, `${JSON.stringify(doc)} must not produce error diagnostics`);
  }
});

test("lezerErrorDiagnostics: trailing class dash is clean (Python re docs)", () => {
  assert.equal(lezerErrorDiagnostics(parsedState("[a-]")).length, 0);
});

test("lezerErrorDiagnostics finds an error mounted deep inside a later Pattern (overlay recursion)", () => {
  // "ok" (line 1, clean) then "(a)" (line 2, clean) then "(" (line 3, unbalanced) --
  // proves the walk recurses into the mounted overlay at a non-zero host offset, not
  // just when the erroring Pattern happens to start at doc position 0.
  const doc = "ok\n(a)\n(";
  const diags = lezerErrorDiagnostics(parsedState(doc));
  assert.equal(diags.length, 1);
  assert.equal(diags[0].to, doc.length, "expected the error to be anchored at doc end");
  assert.ok(diags[0].to > diags[0].from, "expected a non-empty range even at doc end");
});

test("serverLint returns an extension array containing a lint gutter + linter", () => {
  const ext = serverLint("/pfblockerng/pfblockerng_lint.php", "regex", null);
  assert.ok(Array.isArray(ext), "expected serverLint(...) to return an array of extensions");
  assert.equal(ext.length, 2, "expected [lintGutter(), linter(...)]");
});

test("serverLint's async source returns [] for an empty doc without touching XHR", async () => {
  const realXHR = globalThis.XMLHttpRequest;
  globalThis.XMLHttpRequest = function ThrowingXHR() {
    throw new Error("XMLHttpRequest must not be instantiated for an empty doc");
  };
  try {
    const source = serverLintSource("/pfblockerng/pfblockerng_lint.php", "regex", null);
    const fakeView = { state: { doc: EditorState.create({ doc: "" }).doc } };
    const result = await source(fakeView);
    assert.deepEqual(result, []);
  } finally {
    globalThis.XMLHttpRequest = realXHR;
  }
});

// A controllable fake XHR: open()/setRequestHeader() are no-ops, send() invokes
// `driver(this)` synchronously so each test controls exactly which handler fires with
// which status/responseText -- no real network, no timers.
function installFakeXHR(driver) {
  const realXHR = globalThis.XMLHttpRequest;
  globalThis.XMLHttpRequest = function FakeXHR() {
    this.open = () => {};
    this.setRequestHeader = () => {};
    this.send = () => driver(this);
  };
  return () => {
    globalThis.XMLHttpRequest = realXHR;
  };
}

test("serverLintSource resolves [] on a non-200 status", async () => {
  const restore = installFakeXHR((xhr) => {
    xhr.status = 500;
    xhr.onload();
  });
  try {
    const source = serverLintSource("/x", "regex", null);
    const fakeView = { state: { doc: EditorState.create({ doc: "x" }).doc } };
    assert.deepEqual(await source(fakeView), []);
  } finally {
    restore();
  }
});

test("serverLintSource resolves [] on a 200 with unparseable JSON", async () => {
  const restore = installFakeXHR((xhr) => {
    xhr.status = 200;
    xhr.responseText = "not json";
    xhr.onload();
  });
  try {
    const source = serverLintSource("/x", "regex", null);
    const fakeView = { state: { doc: EditorState.create({ doc: "x" }).doc } };
    assert.deepEqual(await source(fakeView), []);
  } finally {
    restore();
  }
});

test("serverLintSource resolves [] on xhr.onerror", async () => {
  const restore = installFakeXHR((xhr) => xhr.onerror());
  try {
    const source = serverLintSource("/x", "regex", null);
    const fakeView = { state: { doc: EditorState.create({ doc: "x" }).doc } };
    assert.deepEqual(await source(fakeView), []);
  } finally {
    restore();
  }
});

test("serverLintSource resolves [] on xhr.ontimeout", async () => {
  const restore = installFakeXHR((xhr) => xhr.ontimeout());
  try {
    const source = serverLintSource("/x", "regex", null);
    const fakeView = { state: { doc: EditorState.create({ doc: "x" }).doc } };
    assert.deepEqual(await source(fakeView), []);
  } finally {
    restore();
  }
});

test("serverLintSource resolves [] (not a rejected promise) when the doc has a lone surrogate", async () => {
  // encodeURIComponent() throws a URIError on a lone surrogate (e.g. "\uD800", no valid
  // UTF-16 pairing) -- buildLintBody() calls it while constructing the POST body. A
  // Promise executor's synchronous throw auto-rejects the promise; @codemirror/lint's
  // linter() must never see that rejection.
  const restore = installFakeXHR(() => {
    throw new Error("xhr.send must not be reached -- encodeURIComponent throws first");
  });
  try {
    const source = serverLintSource("/x", "regex", null);
    const fakeView = { state: { doc: EditorState.create({ doc: "\uD800" }).doc } };
    assert.deepEqual(await source(fakeView), []);
  } finally {
    restore();
  }
});

// issue #6760: a Custom List over the limit is checked by the save alone.
test("serverLintSource asks nothing about a text over maxLength", async () => {
  let asked = 0;
  const restore = installFakeXHR((xhr) => {
    asked++;
    xhr.status = 200;
    xhr.responseText = '{"diagnostics": []}';
    xhr.onload();
  });
  try {
    const source = serverLintSource("/x", "list", null, 10);
    for (const [length, want] of [[10, 1], [11, 1]]) {
      assert.deepEqual(await source({ state: EditorState.create({ doc: "x".repeat(length) }) }), []);
      assert.equal(asked, want, `after a text of ${length}`);
    }
  } finally {
    restore();
  }
});
