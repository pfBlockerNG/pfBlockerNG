// Runtime test for pfbPlainListLanguage (issue #1875) -- proves plain-list mode really
// dropped the parseMixed regex overlay, not just that its export exists. If someone later
// wires mixedParser into pfbPlainListLanguage (e.g. copy-paste from pfbRegexListLanguage),
// this test goes red: the whole point of a plain-list mode is that a domain/TLD/IP entry
// like "bad(regex" is never handed to the Python-re grammar.
import { test } from "node:test";
import assert from "node:assert/strict";
import { highlightTree } from "@lezer/highlight";
import { defaultHighlightStyle } from "@codemirror/language";
import { pfbPlainListLanguage, pfbRegexListLanguage } from "../lezer-pfb-regex-list/src/index.js";
import { pfbDomainListLanguage } from "../domain-list-language.js";
import { pfbHighlightStyle } from "../pfb-highlight-style.js";

const input = "bad(regex\n# comment";

// tree.iterate() doesn't follow parseMixed overlay mounts (see
// lezer-pfb-regex-list/test/parse.test.js's chainAt() comment) -- resolveInner() walks
// position-based through the mount, which is what a real syntax-highlighting/lint consumer
// does too.
function chainAt(tree, pos) {
  const chain = [];
  let node = tree.resolveInner(pos, 1);
  while (node) {
    chain.push(node.name);
    node = node.parent;
  }
  return chain;
}

test("both languages split the same input into a top-level Pattern and Comment", () => {
  for (const language of [pfbPlainListLanguage, pfbRegexListLanguage]) {
    const names = [];
    language.parser.parse(input).iterate({
      enter(node) {
        names.push(node.name);
      },
    });
    assert.deepEqual(names, ["RegexList", "Pattern", "Comment"]);
  }
});

test("plain mode: a position inside the Pattern resolves directly to Pattern -- no mounted regex subtree", () => {
  const tree = pfbPlainListLanguage.parser.parse(input);
  for (const pos of [1, 2, 3, 5]) {
    assert.deepEqual(chainAt(tree, pos), ["Pattern", "RegexList"], `pos ${pos} must resolve to bare Pattern, no descendants`);
  }
});

test("mixed (regex-list) mode: the same positions resolve THROUGH a mounted RegExp subtree", () => {
  const tree = pfbRegexListLanguage.parser.parse(input);
  for (const pos of [1, 2, 3, 5]) {
    const chain = chainAt(tree, pos);
    assert.ok(chain.includes("RegExp"), `pos ${pos}: expected the chain to pass through a mounted RegExp node, got ${JSON.stringify(chain)}`);
    assert.ok(chain.includes("Pattern"), `pos ${pos}: expected the chain to still reach Pattern above the mount, got ${JSON.stringify(chain)}`);
    assert.notEqual(chain[0], "Pattern", `pos ${pos}: expected the innermost node to be a mounted descendant, not Pattern itself`);
  }
});

// Runtime test of the highlighting of a Custom List of domains (issue #6760): each part of a line is told apart, in a mixed list without a header.
const COLORS = { mark: "#708", name: "#1a56b0", options: "#164", regex: "#a11", comment: "#940" };

// The colour that either highlight style gives each part of doc, as cm-shell.js installs both.
function parts(doc) {
  const colorOf = (style) => new Map(style.specs.flatMap((s) => [].concat(s.tag).map((tag) => [style.style([tag]), s.color])));
  const colors = new Map([...colorOf(defaultHighlightStyle), ...colorOf(pfbHighlightStyle)]);
  const out = [];
  highlightTree(pfbDomainListLanguage.parser.parse(doc), [defaultHighlightStyle, pfbHighlightStyle], (from, to, classes) => {
    const color = classes.split(" ").map((c) => colors.get(c)).find(Boolean);
    out.push([doc.slice(from, to), Object.keys(COLORS).find((k) => COLORS[k] === color) ?? color]);
  });
  return out;
}

for (const [line, want] of [
  ["example.com", [["example.com", "name"]]],
  ["example.com # note", [["example.com", "name"], ["# note", "comment"]]],
  [".example.net", [[".", "mark"], ["example.net", "name"]]],
  ["||example.org^", [["||", "mark"], ["example.org", "name"], ["^", "mark"]]],
  ["  @@||ok.example.org^$important", [["@@||", "mark"], ["ok.example.org", "name"], ["^", "mark"], ["$important", "options"]]],
  ["||*.ads.example^ # note", [["||*.", "mark"], ["ads.example", "name"], ["^", "mark"], ["# note", "comment"]]],
  ["@@||*.ads.example^", [["@@||*.", "mark"], ["ads.example", "name"], ["^", "mark"]]],
  ["/^ads[0-9]+\\./", [["/^ads[0-9]+\\./", "regex"]]],
  ["/^a b#c$/", [["/^a b#c$/", "regex"]]],
  ["@@/^ok[0-9]/$important", [["@@", "mark"], ["/^ok[0-9]/", "regex"], ["$important", "options"]]],
  ["/^ads #[0-9]/ # see /b/ # c", [["/^ads #[0-9]/", "regex"], ["# see /b/ # c", "comment"]]],
  ["@@/^ok\\/[0-9]/$important\t# of /b/", [["@@", "mark"], ["/^ok\\/[0-9]/", "regex"], ["$important", "options"], ["# of /b/", "comment"]]],
  ["# note", [["# note", "comment"]]],
  ["! note", [["! note", "comment"]]],
  ["[Adblock Plus 2.0]", [["[Adblock Plus 2.0]", "comment"]]],
  ["// note", [["// note", "comment"]]],
  ["[2001:db8::1]", [["[2001:db8::1]", "name"]]],
  ["[abc", [["[abc", "name"]]],
  ["0.0.0.0 ads.example", [["0.0.0.0", "name"], ["ads.example", "name"]]],
  ["", []],
]) {
  test(`the parts of ${JSON.stringify(line)}, alone and in a mixed list`, () => {
    assert.deepEqual(parts(line), want);
    assert.deepEqual(parts(`||before.example^\n${line}\nafter.example`).slice(3, -1), want);
  });
}

// WCAG AA: 4.5 to 1 on the white pane, which the editor has in every theme, and on the line of the cursor.
test("each colour can be read on the pane of the editor", () => {
  const light = (hex) => {
    const [r, g, b] = (hex.length === 4 ? [...hex.slice(1)].map((c) => c + c) : hex.slice(1).match(/../g)).map((c) => {
      const v = parseInt(c, 16) / 255;
      return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  for (const [part, color] of Object.entries(COLORS)) {
    for (const pane of ["#ffffff", "#f5f5f5"]) {
      assert.ok((light(pane) + 0.05) / (light(color) + 0.05) >= 4.5, `${part} ${color} on ${pane}`);
    }
  }
});
