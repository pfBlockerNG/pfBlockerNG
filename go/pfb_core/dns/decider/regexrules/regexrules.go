// Package regexrules decides whether a DNSBL regex pattern is served, for the decider when it builds and for the save-time
// check (pfb-core --check-regex) and Core's load: a pattern is served when RE2 compiles it, case-insensitively (#4322), to a
// program within REGEX_MAX_PROGRAM instructions and REGEX_MAX_RANGES range entries, from a pattern of at most
// REGEX_MAX_PATTERN_BYTES bytes, REGEX_MAX_CLASS_ESCAPES Unicode class escapes and REGEX_MAX_RANGE_WIDTH of case folding.
// Each rule is judged on its own, never against the rules before it. RE2 matches in time linear in
// the name (no backtracking) times the program's size, so the caps bound each rule's share of a query's regex work. It also
// holds the per-feed regex count limits, the log excerpt and the pattern/description line splitter.
package regexrules

import (
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/pysem"
)

// REGEX_STATIC_LEN_CAP is the opt-in length cap: with "Limit regex length to 200 characters" on, a longer pattern is not
// served. Length is a convenience cap, not a safety gate.
const REGEX_STATIC_LEN_CAP = 200

const _EXCERPT_CHARS = 32

// REGEX_MAX_PROGRAM is the most instructions a served rule's compiled program holds (a hundred eight-letter words in an
// anchored alternation are about 1,000, a host name of up to eight labels about 1,040: the cap leaves them five times over);
// REGEX_MAX_RANGES the most rune-range entries its instructions, or their one-pass copy, hold in all. The range cap is the
// bound on a rule's memory: a folded `\pL` holds 1,370 entries, and the one-pass copy of `^\pL{40}$` (44 instructions)
// keeps about 380 KiB; at the cap a rule keeps about what a plain rule at the instruction cap does (about 240 KiB). Realistic
// rules hold far fewer: an IDN rule of three Unicode classes 7,250 in its one-pass copy, the host-name rule 6,059, and real
// feeds' rules at most 1,352. REGEX_MAX_CLASS_ESCAPES is the most `\p` and `\P` escapes a rule holds: parsing one builds its
// whole rune table (about 20 KB for a folded `\pL`, up to about a fifth of a millisecond to parse) before any other bound
// can be checked, so a rule of more is refused unparsed. A realistic IDN rule holds 3; no regex rule RE2 accepts in the
// catalog's feeds and the common ad-block lists holds one.
const (
	REGEX_MAX_PROGRAM       = 5000
	REGEX_MAX_RANGES        = 32_768
	REGEX_MAX_CLASS_ESCAPES = 4
)

// _FOLD_LO and _FOLD_HI are the first and the last rune whose case folds to another (minFold and maxFold in Go's
// regexp/syntax). Parsing a rule case-insensitively walks every rune of a character range between them one by one, so a
// short class such as `[B-\x{1E942}]` costs milliseconds to parse while it compiles to a few instructions.
const (
	_FOLD_LO = 0x0041
	_FOLD_HI = 0x1E943
)

// REGEX_MAX_PATTERN_BYTES is the longest pattern, in bytes, that is read at all. RE2's parse of a rule costs time in its
// length whatever it compiles to, and more than linearly for some constructs, so the length is what bounds the parse of
// every rule. It is checked before anything else reads the pattern (after the opt-in 200-character cap, when that is on).
// The longest regex rule RE2 accepts in the catalog's feeds and the common ad-block lists is 268 bytes (the longest of any
// kind, 14,021, is a lookahead RE2 refuses), so the cap leaves about four times that. With this cap, REGEX_MAX_CLASS_ESCAPES
// and REGEX_MAX_RANGE_WIDTH, Core's load of the served rules of one feed at the caps on its rules and instructions
// takes at most about 10 s on a review worker, whatever its rules hold. That is per feed: each feed at the caps adds as
// much, and no cap bounds the feeds together.
const REGEX_MAX_PATTERN_BYTES = 1_024

// REGEX_MAX_RANGE_WIDTH is the most runes the parse of one rule may walk to case-fold its character ranges and classes
// (rangeWidth). It is checked before parsing. A rune that folds costs several times one that does not, and a rule is parsed
// twice when it is judged and served (Go's regexp builds a Regexp only from the pattern text). The widest regex rule RE2
// accepts in the catalog's feeds and the common ad-block lists walks 468 runes; the cap is about four times that, rounded
// to a power of two. A Unicode script is matched by its class escape (`\p{Han}`), which this cap does not count.
const REGEX_MAX_RANGE_WIDTH = 2_048

// Every query walks every regex rule served, so the count of a feed's rules is its cost per query. A download of more
// than REGEX_FEED_MAX_RULES regex rules is refused whole, and the feed keeps its last version; a feed that serves more than
// REGEX_FEED_WARN_RULES regex rules, or more than REGEX_FEED_WARN_INSTS instructions of them, is warned of and served. A
// download whose regex rules hold more than REGEX_FEED_MAX_INSTS instructions in all is refused whole the same way: no rule
// is dropped for the rules before it. The largest real feeds measured serve 22 rules of at most 1,944 instructions in all.
const (
	REGEX_FEED_MAX_RULES  = 10_000
	REGEX_FEED_MAX_INSTS  = 50_000
	REGEX_FEED_WARN_RULES = 1_000
	REGEX_FEED_WARN_INSTS = 10_000
)

// OverBound is the reason a rule is not served for its size (the length cap, a program bound, the class escapes), not for
// its syntax. Program is set for a bound on the compiled program, which no check of a stored list may refuse a rule for.
type OverBound struct {
	reason  string
	Program bool
}

func (e *OverBound) Error() string { return e.reason }

func overBound(format string, args ...any) error {
	return &OverBound{reason: fmt.Sprintf(format, args...)}
}

func overProgram(format string, args ...any) error {
	return &OverBound{reason: fmt.Sprintf(format, args...), Program: true}
}

// Program is the size of a served rule's compiled program: its instructions, the rune-range entries they hold (Ranges, the
// capped measure), those entries once per array however many instructions share it (Unique), and for an anchored rule the
// entries RE2's one-pass copy may hold (OnePass: each instruction gets its own copy of the ranges it leads to).
type Program struct{ Insts, Ranges, Unique, OnePass, PatternLen int }

// REGEX_SERVED_FLAGS are the flags every served rule is compiled with: case-insensitive, with '.' matching a newline (a
// name label may hold any octet). The caps measure the program these flags give.
const REGEX_SERVED_FLAGS = "(?is)"

// Compile is pattern as the decider serves it: compiled by RE2 with REGEX_SERVED_FLAGS, or the reason it is not served
// (empty, over the length cap while capped is on, refused by RE2, whose message quotes the construct it refuses, or over a
// program bound).
func Compile(pattern string, capped bool) (*regexp.Regexp, error) {
	_, re, err := measure(pattern, capped)
	if err != nil || re != nil {
		return re, err
	}
	if re, err = compileRE2(REGEX_SERVED_FLAGS + pattern); err != nil {
		return nil, refusal(err)
	}
	return re, nil
}

// compileRE2 is RE2's compile, run once per served rule.
var compileRE2 = regexp.Compile

// Measure is the program Compile serves for pattern, or the reason it is not served. A bounded repeat that would expand
// past the instruction cap is refused before it is expanded.
func Measure(pattern string, capped bool) (Program, error) {
	p, _, err := measure(pattern, capped)
	return p, err
}

// measure is Measure, and the rule RE2 compiled to read its one-pass copy, if it compiled it.
func measure(pattern string, capped bool) (Program, *regexp.Regexp, error) {
	var re *regexp.Regexp
	if pattern == "" {
		return Program{}, nil, errors.New("empty pattern")
	}
	if capped && utf8.RuneCountInString(pattern) > REGEX_STATIC_LEN_CAP {
		return Program{}, nil, overBound(`over the %d-character length cap ("Limit regex length to 200 characters")`, REGEX_STATIC_LEN_CAP)
	}
	if n := len(pattern); n > REGEX_MAX_PATTERN_BYTES {
		return Program{}, nil, overProgram("is %d bytes long, over the %d-byte length cap", n, REGEX_MAX_PATTERN_BYTES)
	}
	if n := classEscapes(pattern); n > REGEX_MAX_CLASS_ESCAPES {
		return Program{}, nil, overProgram(`holds %d Unicode class escapes (\p, \P), over the %d-escape cap`, n, REGEX_MAX_CLASS_ESCAPES)
	}
	if n := rangeWidth(pattern); n > REGEX_MAX_RANGE_WIDTH {
		return Program{}, nil, overProgram("its character ranges and classes hold %d characters to case-fold, over the %d-character cap", n,
			REGEX_MAX_RANGE_WIDTH)
	}
	// Parsed with the flags REGEX_SERVED_FLAGS sets, so that a refusal quotes the pattern as written
	parsed, err := syntax.Parse(pattern, syntax.Perl|syntax.FoldCase|syntax.DotNL)
	if err != nil {
		return Program{}, nil, refusal(err)
	}
	if mostInsts(parsed) > _EXPAND_LIMIT {
		return Program{}, nil, overProgram("compiles to more instructions than allowed, over the %d-instruction cap", REGEX_MAX_PROGRAM)
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return Program{}, nil, refusal(err)
	}
	p := Program{Insts: len(prog.Inst), PatternLen: len(pattern)}
	arrays := map[*rune]int{} // a rune array by its last element, and its capacity
	for i := range prog.Inst {
		r := prog.Inst[i].Rune
		p.Ranges += len(r)
		if cap(r) > 0 {
			end := &r[:cap(r)][cap(r)-1]
			arrays[end] = max(arrays[end], cap(r))
		}
	}
	for _, n := range arrays {
		p.Unique += n
	}
	if len(prog.Inst) < _ONE_PASS_MAX_INSTS && prog.StartCond()&syntax.EmptyBeginText != 0 {
		// The bound is what RE2 builds of a loop-free rule that it copies at all. It builds no copy of a rule whose branches it
		// cannot tell apart by their next rune (an alternation of words sharing first letters), and merges an alternation in
		// a loop again once the loop's body is built (up to about twice the bound). So a rule is judged by the copy RE2
		// builds, once its bound shows building it costs little; Compile serves the program built here, so a rule costs one
		// RE2 compile.
		if p.OnePass = onePassRanges(prog); p.OnePass <= _ONE_PASS_BUILD_LIMIT {
			p.OnePass, re = builtOnePass(pattern, p.OnePass)
		}
	}
	switch {
	case p.Insts > REGEX_MAX_PROGRAM:
		return Program{}, nil, overProgram("compiles to %d instructions, over the %d-instruction cap", p.Insts, REGEX_MAX_PROGRAM)
	case p.Ranges > REGEX_MAX_RANGES:
		return Program{}, nil, overProgram("holds %d character-range entries, over the %d-entry cap", p.Ranges, REGEX_MAX_RANGES)
	case p.OnePass > REGEX_MAX_RANGES:
		return Program{}, nil, overProgram("its one-pass form holds %d character-range entries, over the %d-entry cap", p.OnePass,
			REGEX_MAX_RANGES)
	}
	return p, re, nil
}

// classEscapes is the count of `\p` and `\P` escapes in pattern; an escaped backslash is not one.
func classEscapes(pattern string) int {
	n := 0
	for i := 0; i+1 < len(pattern); i++ {
		if pattern[i] == '\\' {
			if next := pattern[i+1]; next == 'p' || next == 'P' {
				n++
			}
			i++
		}
	}
	return n
}

// rangeWidth is the runes the case-insensitive parse of pattern walks one by one: in each character class, the part of each
// range and single rune inside the fold span (none for a range that holds the whole span, which RE2 keeps as it is), and the
// runes of each Perl or POSIX class, in a class or not. A literal outside a class counts nothing: within
// REGEX_MAX_PATTERN_BYTES its parse costs little. A Unicode class escape is bounded by REGEX_MAX_CLASS_ESCAPES. A pattern RE2 refuses is counted up to where it reads wrong; the parse
// refuses it.
func rangeWidth(pattern string) int {
	n := 0
	for i := 0; i < len(pattern); {
		switch pattern[i] {
		case '\\':
			if strings.HasPrefix(pattern[i+1:], "Q") {
				end := strings.Index(pattern[i+2:], `\E`)
				if end < 0 {
					return n
				}
				i += 2 + end + 2
				continue
			}
			if i+1 >= len(pattern) {
				return n
			}
			if w, ok := perlClassWidth[pattern[i+1]]; ok {
				n, i = n+w, i+2
				continue
			}
			if c := pattern[i+1]; c == 'p' || c == 'P' {
				i = afterUnicodeClass(pattern, i)
				continue
			}
			if _, next, ok := classChar(pattern, i); ok {
				i = next
				continue
			}
			i += 2
		case '[':
			var w int
			w, i = classWidth(pattern, i+1)
			n += w
		default:
			_, size := utf8.DecodeRuneInString(pattern[i:])
			i += size
		}
	}
	return n
}

// afterUnicodeClass is the index after the Unicode class escape (`\pL`, `\p{Greek}`, `\P...`) at s[j].
func afterUnicodeClass(s string, j int) int {
	j += 2
	if j < len(s) && s[j] == '{' {
		if end := strings.IndexByte(s[j:], '}'); end >= 0 {
			return j + end + 1
		}
		return len(s)
	}
	_, size := utf8.DecodeRuneInString(s[j:])
	return j + size
}

// classWidth is rangeWidth of the class whose text starts at s[j], after its `[`, and the index after its `]`.
func classWidth(s string, j int) (int, int) {
	n := 0
	if j < len(s) && s[j] == '^' {
		j++
	}
	for first := true; j < len(s); first = false {
		if s[j] == ']' && !first {
			return n, j + 1
		}
		if strings.HasPrefix(s[j:], "[:") {
			if end := strings.Index(s[j+2:], ":]"); end >= 0 {
				if w, ok := posixClassWidth[strings.TrimPrefix(s[j+2:j+2+end], "^")]; ok {
					n, j = n+w, j+2+end+2
					continue
				}
			}
		}
		if s[j] == '\\' && j+1 < len(s) {
			if c := s[j+1]; c == 'p' || c == 'P' {
				j = afterUnicodeClass(s, j)
				continue
			}
			if w, ok := perlClassWidth[s[j+1]]; ok {
				n, j = n+w, j+2
				continue
			}
		}
		lo, next, ok := classChar(s, j)
		if !ok {
			return n, len(s)
		}
		hi := lo
		if next+1 < len(s) && s[next] == '-' && s[next+1] != ']' {
			if hi, next, ok = classChar(s, next+1); !ok {
				return n, len(s)
			}
		}
		n, j = n+foldWidth(lo, hi), next
	}
	return n, len(s)
}

// classChar is the rune of a class's single character or escape at s[j], as RE2 reads it, and the index after it.
func classChar(s string, j int) (rune, int, bool) {
	if j >= len(s) {
		return 0, j, false
	}
	if s[j] != '\\' {
		r, size := utf8.DecodeRuneInString(s[j:])
		return r, j + size, true
	}
	if j+1 >= len(s) {
		return 0, j, false
	}
	c, k := s[j+1], j+2
	switch {
	case c >= '0' && c <= '7':
		// RE2 reads up to three octal digits; a lone digit other than 0 is a backreference, which it refuses
		if c != '0' && (k >= len(s) || s[k] < '0' || s[k] > '7') {
			return 0, k, false
		}
		r := rune(c - '0')
		for d := 0; d < 2 && k < len(s) && s[k] >= '0' && s[k] <= '7'; d++ {
			r, k = r*8+rune(s[k]-'0'), k+1
		}
		return r, k, true
	case c == 'x':
		digits, end := "", k+2
		if k < len(s) && s[k] == '{' {
			close := strings.IndexByte(s[k:], '}')
			if close < 0 {
				return 0, k, false
			}
			digits, end = s[k+1:k+close], k+close+1
		} else if end <= len(s) {
			digits = s[k:end]
		}
		// RE2 reads hex digits only: a sign, which ParseInt takes, makes the escape invalid, so it is no endpoint
		if strings.TrimLeft(digits, "0123456789abcdefABCDEF") != "" {
			return 0, k, false
		}
		v, err := strconv.ParseInt(digits, 16, 32)
		if err != nil || v < 0 || v > unicode.MaxRune {
			return 0, k, false
		}
		return rune(v), end, true
	case strings.IndexByte("afnrtv", c) >= 0:
		return rune("\a\f\n\r\t\v"[strings.IndexByte("afnrtv", c)]), k, true
	case c < utf8.RuneSelf && !('0' <= c && c <= '9' || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z'):
		return rune(c), k, true
	}
	return 0, k, false
}

// foldWidth is the runes of lo-hi that RE2 case-folds one by one: those inside the fold span, or none when the range holds
// the whole span.
func foldWidth(lo, hi rune) int {
	if lo > hi || lo <= _FOLD_LO && hi >= _FOLD_HI || hi < _FOLD_LO || lo > _FOLD_HI {
		return 0
	}
	return int(min(hi, _FOLD_HI) - max(lo, _FOLD_LO) + 1)
}

// classesWidth is foldWidth of each range, pairs of lo and hi.
func classesWidth(ranges ...rune) int {
	n := 0
	for i := 0; i+1 < len(ranges); i += 2 {
		n += foldWidth(ranges[i], ranges[i+1])
	}
	return n
}

// perlClassWidth and posixClassWidth are the runes RE2 walks to case-fold each Perl and POSIX class (a negated one is
// folded as the class it negates), from the tables of Go's regexp/syntax.
var (
	perlClassWidth = map[byte]int{
		'd': 0, 'D': 0, 's': 0, 'S': 0,
		'w': classesWidth('0', '9', 'A', 'Z', '_', '_', 'a', 'z'), 'W': classesWidth('0', '9', 'A', 'Z', '_', '_', 'a', 'z'),
	}
	posixClassWidth = map[string]int{
		"alnum":  classesWidth('0', '9', 'A', 'Z', 'a', 'z'),
		"alpha":  classesWidth('A', 'Z', 'a', 'z'),
		"ascii":  classesWidth(0x00, 0x7F),
		"blank":  0,
		"cntrl":  classesWidth(0x00, 0x1F, 0x7F, 0x7F),
		"digit":  0,
		"graph":  classesWidth('!', '~'),
		"lower":  classesWidth('a', 'z'),
		"print":  classesWidth(' ', '~'),
		"punct":  classesWidth('!', '/', ':', '@', '[', '`', '{', '~'),
		"space":  0,
		"upper":  classesWidth('A', 'Z'),
		"word":   classesWidth('0', '9', 'A', 'Z', '_', '_', 'a', 'z'),
		"xdigit": classesWidth('0', '9', 'A', 'F', 'a', 'f'),
	}
)

// _EXPAND_LIMIT is how large mostInsts may say a rule is before it is simplified: well above REGEX_MAX_PROGRAM, so a rule
// the estimate overstates is still compiled and measured, and small enough that simplifying it stays cheap.
const _EXPAND_LIMIT = 4 * REGEX_MAX_PROGRAM

// mostInsts is about the most instructions re compiles to once simplified, held at _EXPAND_LIMIT+1: a bounded repeat makes
// as many copies of its operand as its upper bound (its lower bound and one more when it has none), every branch of an
// alternation is compiled, and each node adds one.
func mostInsts(re *syntax.Regexp) int {
	over := _EXPAND_LIMIT + 1
	switch re.Op {
	case syntax.OpLiteral:
		return min(len(re.Rune)+1, over)
	case syntax.OpRepeat:
		copies := re.Max
		if copies < 0 {
			copies = re.Min + 1
		}
		if copies == 0 {
			return 1
		}
		sub := mostInsts(re.Sub[0]) + 1
		if sub > over/copies {
			return over
		}
		return min(copies*sub, over)
	}
	n := 1
	for _, sub := range re.Sub {
		n = min(n+mostInsts(sub)+1, over)
	}
	return n
}

// _ONE_PASS_MAX_INSTS is the program size from which RE2 builds no one-pass copy (makeOnePass in Go's regexp/onepass.go
// declines a program of 1,000 instructions or more), so a longer program is charged none.
const _ONE_PASS_MAX_INSTS = 1000

// onePassRanges bounds the rune-range entries RE2's one-pass form of a loop-free prog holds, as makeOnePass in Go's
// regexp/onepass.go builds it: an instruction that matches runes holds its ranges, a single rune as a range of two entries, a case-folded one
// as one range per rune it folds to; an alternation holds its branches'
// side by side (mergeRuneSets joins them, never coalesces them); a capture, an empty-width or a no-op instruction a copy of
// what the next instruction holds.
func onePassRanges(prog *syntax.Prog) int {
	memo := make([]int, len(prog.Inst))
	state := make([]byte, len(prog.Inst)) // 0 new, 1 in progress (a loop: counted where it starts), 2 done
	var held func(pc uint32) int
	held = func(pc uint32) int {
		if int(pc) >= len(prog.Inst) || state[pc] == 1 {
			return 0
		}
		if state[pc] == 2 {
			return memo[pc]
		}
		state[pc] = 1
		inst := &prog.Inst[pc]
		n := 0
		switch inst.Op {
		case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			// the compiler keeps any rune's ranges in Rune too: 2 entries, 4 without a newline
			if n = len(inst.Rune); n == 1 {
				n = foldedRanges(inst.Rune[0], syntax.Flags(inst.Arg)&syntax.FoldCase != 0)
			}
		case syntax.InstAlt, syntax.InstAltMatch:
			n = held(inst.Out) + held(inst.Arg)
		case syntax.InstCapture, syntax.InstEmptyWidth, syntax.InstNop:
			n = held(inst.Out)
		}
		memo[pc], state[pc] = min(n, _ONE_PASS_BUILD_LIMIT+1), 2
		return memo[pc]
	}
	total := 0
	for pc := range prog.Inst {
		total += held(uint32(pc))
	}
	return total
}

// _ONE_PASS_BUILD_LIMIT is the most entries a rule's one-pass bound may hold for Measure to build the copy to judge it: a
// few MiB, built and freed. A rule whose bound is larger is refused on the bound, even one RE2 would build no copy of.
const _ONE_PASS_BUILD_LIMIT = 8 * REGEX_MAX_RANGES

// builtOnePass is the rune entries of the one-pass copy RE2 builds for pattern, 0 when it builds none, or bound when the
// copy cannot be read (regexp keeps it unexported; a Go release that renames it keeps the bound), and the rule RE2
// compiled, which Compile serves.
func builtOnePass(pattern string, bound int) (int, *regexp.Regexp) {
	re, err := compileRE2(REGEX_SERVED_FLAGS + pattern)
	if err != nil {
		return bound, nil
	}
	onePass := reflect.ValueOf(re).Elem().FieldByName("onepass")
	if !onePass.IsValid() || onePass.Kind() != reflect.Pointer {
		return bound, re
	}
	if onePass.IsNil() {
		return 0, re
	}
	insts := onePass.Elem().FieldByName("Inst")
	if !insts.IsValid() || insts.Kind() != reflect.Slice {
		return bound, re
	}
	n := 0
	for i := range insts.Len() {
		runes := insts.Index(i).FieldByName("Rune")
		if !runes.IsValid() || runes.Kind() != reflect.Slice {
			return bound, re
		}
		n += runes.Len()
	}
	return n, re
}

// foldedRanges is the entries the one-pass form gives a single rune r: a range of two, and with folding one per rune of its
// case-fold orbit.
func foldedRanges(r rune, fold bool) int {
	n := 2
	if fold {
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			n += 2
		}
	}
	return n
}

// Bytes is about the most a served rule of this program keeps on the heap, its pattern of PatternLen bytes included: a
// base for the Regexp and its machines, twice the pattern text (the Regexp keeps it, and capture names), and twice the
// program: 128 bytes per instruction (its own, a one-pass copy, a capture slot), 8 per range array entry, and 8 per entry
// of the one-pass copy (the range and the next-instruction table). Measured on go1.27, it covers literal, class-heavy,
// repetition-heavy, anchored and capture-heavy rules within the bounds.
func (p Program) Bytes() uint64 {
	return REGEX_RULE_BASE_BYTES + 2*uint64(p.PatternLen) + 2*(128*uint64(p.Insts)+8*uint64(p.Unique)+8*uint64(p.OnePass))
}

// REGEX_RULE_BASE_BYTES is what a served rule keeps beside its program and pattern: the Regexp, its prefix and its machine
// pool.
const REGEX_RULE_BASE_BYTES = 4096

// RetainedBytes is what the RAM gate charges a regex rule of pattern: Program.Bytes as Compile serves it, or 0 when it is not
// served (over the length cap while capped is on included).
func RetainedBytes(pattern string, capped bool) uint64 {
	p, err := Measure(pattern, capped)
	if err != nil {
		return 0
	}
	return p.Bytes()
}

// refusal is RE2's reason, its quote of the pattern kept short and printable: a long or non-printable quote becomes Excerpt.
func refusal(err error) error {
	var parse *syntax.Error
	if !errors.As(err, &parse) {
		return fmt.Errorf("RE2 refuses it: %s", Excerpt(err.Error()))
	}
	expr := parse.Expr
	if utf8.RuneCountInString(expr) > _EXCERPT_CHARS || strings.IndexFunc(expr, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		expr = Excerpt(expr)
	}
	return fmt.Errorf("RE2 refuses it: error parsing regexp: %s: `%s`", parse.Code, expr)
}

// Check reads a regex list (the DNSBL page's) and writes `line <n>: <excerpt>: <reason>` to w for each pattern Compile
// does not serve; it reports whether every pattern is served. Blank lines and lines starting with `#` are comments, and
// what follows a pattern's unescaped `#` is its description.
func Check(r io.Reader, capped bool, w io.Writer) (bool, error) { return check(r, capped, false, w) }

// CheckSyntax is Check without the bounds of the compiled program: it reports what RE2 refuses and the
// opt-in length cap, never a rule for its size. The package upgrade, which comments out what it reports, uses it. A rule
// longer than REGEX_MAX_PATTERN_BYTES, or of more than REGEX_MAX_CLASS_ESCAPES escapes or REGEX_MAX_RANGE_WIDTH of case
// folding, is skipped unparsed (parsing it
// is what the caps avoid), so a syntax error in one is not reported: the decider does not serve such a rule either way.
func CheckSyntax(r io.Reader, capped bool, w io.Writer) (bool, error) {
	return check(r, capped, true, w)
}

func check(r io.Reader, capped, syntaxOnly bool, w io.Writer) (bool, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return false, err
	}
	// Rows end at CRLF, CR or LF (PHP's \R, which the upgrade numbers rows by; the decider splits at CR and LF too)
	text := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r", "\n")
	ok := true
	for index, line := range strings.Split(text, "\n") {
		// Trimmed as the decider trims (Python's whitespace, U+001C to U+001F included)
		line = strings.TrimFunc(line, pysem.IsSpace)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pattern, _ := SplitRegexLine(line)
		if pattern = strings.TrimRightFunc(pattern, pysem.IsSpace); pattern == "" {
			continue
		}
		_, err := Compile(pattern, capped)
		var over *OverBound
		if errors.As(err, &over) && over.Program && syntaxOnly {
			continue
		}
		if err != nil {
			ok = false
			if _, err := fmt.Fprintf(w, "line %d: %s: %v\n", index+1, Excerpt(pattern), err); err != nil {
				return false, err // a partial report must not pass for a complete one
			}
		}
	}
	return ok, nil
}

// Excerpt is pfb_regex_excerpt, the log form of a pattern: ascii() of its first 32 characters, plus its length when
// longer. Keeps feed-supplied text short and free of raw control characters.
func Excerpt(pattern string) string {
	length := utf8.RuneCountInString(pattern)
	head := pattern
	if length > _EXCERPT_CHARS {
		characters := 0
		for index := range pattern {
			if characters == _EXCERPT_CHARS {
				head = pattern[:index]
				break
			}
			characters++
		}
	}
	excerpt := ascii(head)
	if length <= _EXCERPT_CHARS {
		return excerpt
	}
	return fmt.Sprintf("%s ... (%d chars)", excerpt, length)
}

// ascii is Python's ascii(s): repr(s) with every non-ASCII character escaped as \xNN, \uNNNN or \UNNNNNNNN.
func ascii(s string) string {
	var out strings.Builder
	for _, char := range pysem.Repr(s) {
		switch {
		case char < 0x80:
			out.WriteRune(char)
		case char < 0x100:
			fmt.Fprintf(&out, `\x%02x`, char)
		case char < 0x10000:
			fmt.Fprintf(&out, `\u%04x`, char)
		default:
			fmt.Fprintf(&out, `\U%08x`, char)
		}
	}
	return out.String()
}

// SplitRegexLine is pfb_split_regex_line: split a regex-list line into (pattern, description) at the first UNESCAPED
// '#'.
//
// issue #1867: a '#' preceded by an ODD number of backslashes is escaped and belongs to the pattern; an EVEN run
// (including none) leaves it as the description marker. The escaped form is returned verbatim -- `\#` is a literal '#'
// to the regex engine already, so no unescaping step is needed.
//
// Returns (line, nil) when the line carries no description marker at all; the caller distinguishes that from an empty
// description ("pattern#").
//
// The PHP twin is pfb_split_regex_line() in pfblockerng_extra.inc and the editor twin is the Pattern/Comment token
// pair in tools/webassets/lezer-pfb-regex-list/src/pfb-regex-list.grammar -- all three implement this one rule.
func SplitRegexLine(line string) (pattern string, label *string) {
	backslashes := 0
	// Bytes, not characters: '\\' and '#' are ASCII, and no byte of a multi-byte UTF-8 sequence is one.
	for index := range len(line) {
		switch line[index] {
		case '\\':
			backslashes++
			continue
		case '#':
			if backslashes%2 == 0 {
				description := line[index+1:]
				return line[:index], &description
			}
		}
		backslashes = 0
	}
	return line, nil
}
