package output

import (
	"bytes"
	"encoding/base64"
	"io"
	"maps"
	"math"
	"net/url"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"go.starlark.net/syntax"
)

const (
	lineMax    = 4000     // of an entry's text: one write of a pipe's PIPE_BUF (4096), and far below where journald splits a line
	partialMax = 64 << 10 // what a stream keeps of a line that has not ended
)

// Entry is text as one line of the service's output (#5010): the part of Core it is from, then the text with every line break and
// control character escaped, cut at 4000 bytes. A failure starts with <3>, which a service manager reads as the priority of an error.
func Entry(part string, failure bool, text string) string {
	text = strings.Trim(text, "\r\n")
	line := OneLine(text, lineMax+utf8.UTFMax*4) // room for the longest escape, so that a text too long shows as one
	if len(line) > lineMax {
		line = OneLine(text, lineMax) + "…"
	}
	priority := ""
	if failure {
		priority = "<3>"
	}
	return priority + part + ": " + line + "\n"
}

// Service writes the lines of Core's logs to the service's output, for a Core without a log folder (#5010). Its writers may be
// used at the same time.
type Service struct {
	mu      sync.Mutex
	w       io.Writer
	hide    *strings.Replacer
	partial []byte // the line the stream from has not ended
	from    *stream
}

func NewService(w io.Writer) *Service { return &Service{w: w, hide: strings.NewReplacer()} }

// Hide has every later line show, for each text secrets names, what stands for it there: for the text as it is, and as a program's
// output or an error holds it, already escaped.
func (s *Service) Hide(secrets map[string]string) {
	secrets = maps.Clone(secrets)
	for _, secret := range slices.Collect(maps.Keys(secrets)) {
		secrets[OneLine(secret, math.MaxInt)] = secrets[secret]
	}
	longestFirst := slices.SortedFunc(maps.Keys(secrets), func(a, b string) int { return len(b) - len(a) }) // the Replacer takes the first that matches
	var pairs []string
	for _, secret := range longestFirst {
		pairs = append(pairs, secret, secrets[secret])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hide = strings.NewReplacer(pairs...)
}

// Redact is text as a line shows it, before it is escaped and cut.
func (s *Service) Redact(text string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hide.Replace(text)
}

// Close writes the line that has not ended.
func (s *Service) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flush()
}

// Stream is a log written in pieces: each of its lines is an entry of part, but for blank ones. What it gets goes to tee as well,
// as it is; nil: nowhere else.
func (s *Service) Stream(part string, tee io.Writer) io.Writer {
	return &stream{svc: s, part: part, tee: orDiscard(tee)}
}

// Entries is a log written an entry at a time: each write is one line, whatever it holds.
func (s *Service) Entries(part string, failure bool) io.Writer { return entries{s, part, failure} }

type entries struct {
	svc     *Service
	part    string
	failure bool
}

func (e entries) Write(p []byte) (int, error) {
	e.svc.mu.Lock()
	defer e.svc.mu.Unlock()
	e.svc.flush()
	return len(p), e.svc.entry(e.part, e.failure, string(p))
}

type stream struct {
	svc  *Service
	part string
	tee  io.Writer
}

func (t *stream) Write(p []byte) (int, error) {
	s := t.svc
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.from != t {
		s.flush()
		s.from = t
	}
	var err error
	for rest := p; len(rest) > 0; {
		line, after, ended := bytes.Cut(rest, []byte{'\n'})
		s.partial = append(s.partial, line[:min(len(line), partialMax-len(s.partial))]...)
		if rest = after; ended {
			if e := s.flush(); err == nil {
				err = e
			}
			s.from = t
		}
	}
	if _, e := t.tee.Write(p); err == nil {
		err = e
	}
	return len(p), err
}

// flush writes the line that has not ended as one that has.
func (s *Service) flush() error {
	text, from := string(s.partial), s.from
	s.partial, s.from = s.partial[:0], nil
	if from == nil {
		return nil
	}
	return s.entry(from.part, false, text)
}

func (s *Service) entry(part string, failure bool, text string) error {
	if text = strings.TrimSpace(text); text == "" {
		return nil
	}
	_, err := io.WriteString(s.w, Entry(part, failure, s.hide.Replace(text)))
	return err
}

// Program is the log a program's output goes to where a runner writes its own lines to log: the service's output names it apart,
// so that nothing a program prints passes for a line of Core's.
func Program(log io.Writer) io.Writer {
	if t, ok := log.(*stream); ok {
		return &stream{svc: t.svc, part: "script", tee: t.tee}
	}
	return log
}

// SecretForms are the forms a text may hold secret in: raw, as it travels in a URL (url.PathEscape, url.QueryEscape and PHP's
// rawurlencode()) and as a failed request prints it in a URL's path or as a URL's user, or in the Basic authorization it makes
// with user. One under six bytes is in its authorization alone.
func SecretForms(user, secret string) []string {
	if secret == "" {
		return nil
	}
	var forms []string
	if len(secret) >= 6 {
		forms = []string{secret, strings.ReplaceAll(url.QueryEscape(secret), "+", "%20"), url.QueryEscape(secret), url.PathEscape(secret),
			(&url.URL{Path: secret}).EscapedPath(), url.User(secret).String()}
	}
	// A password alone is still sent, as Basic ":<password>".
	if auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + secret)); len(auth) >= 8 {
		forms = append(forms, auth)
	}
	return forms
}

// HiddenForms are the forms a stored secret is hidden in, by Core and by a Starlark hook alike: those of SecretForms, with the
// spaces around it and without (a line, a header and many a script take those away), and the inside of a Starlark string's
// repr, which escapes a quote and a backslash.
func HiddenForms(secret string) []string {
	var forms []string
	for _, text := range []string{secret, strings.TrimSpace(secret)} {
		forms = append(forms, SecretForms("", text)...)
		if quoted := syntax.Quote(text, false); len(text) >= 6 {
			forms = append(forms, quoted[1:len(quoted)-1])
		}
	}
	return forms
}
