// Highlighting of a Custom List of domains (issue #6760): plain names, names with a leading dot, Adblock rules and comments, mixed in any order.
// Display only: whether a line is valid is the save's check alone, which serverLint() asks.
import { StreamLanguage } from "@codemirror/language";

// Each has a colour of its own in the highlight styles that cm-shell.js installs.
const MARK = "keyword";
const NAME = "variableName";
const OPTIONS = "number";
const REGEX = "string";
const COMMENT = "comment";

export const pfbDomainListLanguage = StreamLanguage.define({
  name: "pfb-domain-list",
  token(stream) {
    const before = stream.string.slice(0, stream.pos);
    const start = before.trim() === "";
    if (stream.eatSpace()) return null;
    if (stream.match(start ? /^[#![].*/ : /^#.*/, false) && (start || /\s$/.test(before))) { // [ is the header of an Adblock list
      stream.skipToEnd();
      return COMMENT;
    }
    if (start && stream.match("@@")) return MARK;
    if (/^\s*(@@)?$/.test(before) && stream.match(/^\/.+?\/(?=(\$\S*)?(\s+#.*|\s*)$)/)) return REGEX;
    if (stream.match(/^\$\S*/)) return OPTIONS;
    if (stream.match(/^\s*(@@)?$/.test(before) ? /^[|^*.]+/ : /^[|^*]+/)) return MARK;
    stream.match(/^[^\s|^*$]+/); // what is left
    return NAME;
  },
});
