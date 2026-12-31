package settings

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

const (
	protocolVersion = 1
	maxReply        = 32 << 20         // the stdout a call accepts: the feed projections carry custom lists
	maxStderr       = 4 << 10          // the stderr tail kept for an error message
	waitDelay       = time.Second      // how long a grandchild holding the adapter's pipes may keep a call waiting
	readTimeout     = 10 * time.Second // under the API's 25 s method deadline
	writeTimeout    = 20 * time.Second
)

// AdapterBackend keeps the configuration in another program's store (on pfSense, config.xml, through a PHP adapter) and
// reaches it by running Path once per call: one JSON request on stdin, one JSON reply on stdout, exit status 0.
//
//	request {"version":1,"op":"read"} or {"version":1,"op":"write","expectedRevision":N,"settings":{<projection>:{<field>:<value>}}}
//	        (N: the revision of the last read)
//	reply   {"version":1,"revision":N,"settings":{...},"platform":{"pendingToken":...,"pendingApply":bool,"applySettings":...}} for a read, {"version":1,"revision":N} for a write, or
//	        {"version":1,"error":{"code":"conflict"|"invalid_argument"|"unavailable","message":"...","fieldErrors":[{"field","message"}]}}
//
// Its settings always exist, so Read is always Initialized. Every failure is a *BackendError: a non-zero exit (with the
// adapter's stderr tail), its own deadline, a reply that is not exactly one such object. ReadTimeout and WriteTimeout default
// to 10 s and 20 s and never outlast the context of the call: when that ends first the call returns its error, not a
// *BackendError. The end of every call, a deadline or not, kills the adapter's whole process group.
type AdapterBackend struct {
	Path                      string
	ReadTimeout, WriteTimeout time.Duration
	Link                      *process.Link // nil: this process's own
}

type request struct {
	Version          int                       `json:"version"`
	Op               string                    `json:"op"`
	ExpectedRevision *uint64                   `json:"expectedRevision,omitempty"`
	Settings         map[string]map[string]any `json:"settings,omitempty"`
	Renamed          Renamed                   `json:"renamed,omitempty"`
	Faults           *[]string                 `json:"faults,omitempty"` // notify only: present, an empty list included
	Text             *string                   `json:"text,omitempty"`   // dns_notice, zta_notice and dnsbl_notice only: "" closes the notice
}

type replyError struct {
	Code        string       `json:"code"`
	Message     string       `json:"message"`
	FieldErrors []FieldError `json:"fieldErrors"`
}

type reply struct {
	Version  int                                   `json:"version"`
	Revision uint64                                `json:"revision"`
	Settings map[string]map[string]json.RawMessage `json:"settings"`
	Platform *struct {
		PendingToken  json.RawMessage        `json:"pendingToken"`
		PendingApply  json.RawMessage        `json:"pendingApply"`  // absent is false; present, a JSON bool (null is no bool)
		ApplySettings []byte                 `json:"applySettings"` // base64 in the reply
		FeedIDs       map[string][][2]string `json:"feedIds"`       // absent: no feed has another ID than before
		Lifecycle     *struct {
			Lifecycle string `json:"lifecycle"`
			PkgOp     string `json:"pkgOp"`
		} `json:"lifecycle"` // absent: no install lifecycle waits for an apply (issue #4599)
	} `json:"platform"`
	Error *replyError `json:"error"`
}

func (a *AdapterBackend) Read(ctx context.Context) (Stored, error) {
	r, err := a.call(ctx, cmp.Or(a.ReadTimeout, readTimeout), request{Version: protocolVersion, Op: "read"})
	if err == nil && r.Revision == 0 {
		err = backendErr("the reply has no revision")
	}
	if err != nil {
		return Stored{}, err
	}
	if r.Settings == nil {
		return Stored{}, backendErr("the reply to a read holds no settings")
	}
	stored := Stored{Initialized: true, Revision: r.Revision, Projections: r.Settings}
	if r.Platform != nil {
		stored.PendingToken, stored.ApplySettings = r.Platform.PendingToken, r.Platform.ApplySettings
		stored.FeedIDs = r.Platform.FeedIDs
		switch string(r.Platform.PendingApply) {
		case "", "false":
		case "true":
			stored.PendingApply = true
		default:
			return Stored{}, backendErr("platform.pendingApply is not a JSON bool")
		}
		if l := r.Platform.Lifecycle; l != nil {
			stored.Lifecycle, stored.PkgOp = l.Lifecycle, l.PkgOp
		}
	}
	return stored, nil
}

func (a *AdapterBackend) Write(ctx context.Context, expected uint64, values map[string]map[string]any, renamed Renamed) (uint64, error) {
	r, err := a.call(ctx, cmp.Or(a.WriteTimeout, writeTimeout),
		request{Version: protocolVersion, Op: "write", ExpectedRevision: &expected, Settings: withoutKillOptions(values), Renamed: renamed})
	if err == nil && r.Revision == 0 {
		err = backendErr("the reply has no revision")
	}
	if err != nil {
		return 0, err
	}
	return r.Revision, nil
}

// withoutKillOptions is values without the Kill States options that are at their defaults: pfSense's adapter has neither, and
// refuses a write that names a field it does not know. One that is set goes out, so its refusal tells that pfSense has none.
func withoutKillOptions(values map[string]map[string]any) map[string]map[string]any {
	out := maps.Clone(values)
	if p := out["policy/ip"]; p["killStates"] == false {
		out["policy/ip"] = without(p, "killStates")
	}
	for _, id := range []string{"feeds/ipv4", "feeds/ipv6", "feeds/geoip"} {
		groups, ok := out[id]["groups"].([]any)
		if !ok {
			continue
		}
		kept := slices.Clone(groups)
		for i, g := range kept {
			if group, _ := g.(map[string]any); group["statesRemoval"] == true {
				kept[i] = without(group, "statesRemoval")
			}
		}
		out[id] = maps.Clone(out[id])
		out[id]["groups"] = kept
	}
	return out
}

func without(m map[string]any, key string) map[string]any {
	m = maps.Clone(m)
	delete(m, key)
	return m
}

// AdapterNotifier is the pfSense notification driver: the same adapter program as AdapterBackend, asked to notify, files the
// faults as a pfSense notice and closes it once none stands. It reaches pfSense the way the settings do, as a separate driver.
type AdapterNotifier struct {
	Path    string
	Timeout time.Duration // 0: the write timeout
}

func (n *AdapterNotifier) Notify(ctx context.Context, faults []string) error {
	list := append([]string{}, faults...) // an empty list, never null: no fault closes the notice
	_, err := (&AdapterBackend{Path: n.Path}).call(ctx, cmp.Or(n.Timeout, writeTimeout), request{Version: protocolVersion, Op: "notify", Faults: &list})
	return err
}

// AdapterDNS files pfB-DNS's notices on pfSense (#4298, #4303) through the same adapter program again ({"op":"dns_notice","text":...},
// "" closes it).
type AdapterDNS struct{ Path string }

// The notices of pfB-DNS: its own, pfB-ZTA's (#5744), and that the DNSBL served is not what the last Update built (#4986)
const (
	NoticeDNS   = "dns_notice"
	NoticeZTA   = "zta_notice"
	NoticeDNSBL = "dnsbl_notice"
)

// Notice files text as the notice which, or closes it when text is "".
func (a *AdapterDNS) Notice(ctx context.Context, which, text string) error {
	_, err := (&AdapterBackend{Path: a.Path}).call(ctx, writeTimeout, request{Version: protocolVersion, Op: which, Text: &text})
	return err
}

func backendErr(format string, args ...any) *BackendError {
	return &BackendError{Err: fmt.Errorf(format, args...)}
}

// call runs the adapter with req and returns its reply: a whole one with a revision, or the error its refusal maps to.
func (a *AdapterBackend) call(parent context.Context, timeout time.Duration, req request) (*reply, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, &BackendError{Err: err}
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	out, errTail := &capped{limit: maxReply, stop: cancel}, &tail{limit: maxStderr}
	cmd := process.CommandContext(ctx, a.Path) // an Outpost job (#4303) or the program itself
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(body), out, errTail
	// One process group for the adapter and whatever it starts, so that no child outlives the call. On pfSense that group is
	// the Outpost stand-in alone: the settings job it asked for is never killed and may still land after a deadline (#4303).
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = waitDelay
	defer a.Link.WithLink(cmd)()
	err = cmd.Run()
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // whatever the adapter left behind dies with the call (ESRCH: nothing left)
	}
	switch {
	case out.over:
		return nil, backendErr("the reply is over 32 MiB")
	case err != nil && parent.Err() != nil:
		return nil, fmt.Errorf("the adapter call was cut off: %w", parent.Err())
	case err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		return nil, backendErr("timed out after %s", timeout)
	case errors.Is(err, exec.ErrWaitDelay):
		// The adapter exited 0 and a child it left behind holds the pipes: the reply it wrote is whole.
	case err != nil:
		if msg := strings.TrimSpace(string(errTail.buf)); msg != "" {
			return nil, backendErr("%v: %s", err, msg)
		}
		return nil, &BackendError{Err: err}
	}
	return parseReply(out.buf)
}

// parseReply accepts exactly one JSON object of protocol version 1 and nothing after it.
func parseReply(out []byte) (*reply, error) {
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.DisallowUnknownFields()
	var r reply
	if err := dec.Decode(&r); err != nil {
		return nil, backendErr("the reply is not one JSON object: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, backendErr("the reply is not one JSON object: it has data after the first")
	}
	switch {
	case r.Version != protocolVersion:
		return nil, backendErr("the reply speaks version %d, not %d", r.Version, protocolVersion)
	case r.Error != nil:
		return nil, r.Error.refusal()
	}
	return &r, nil
}

// refusal maps the adapter's error onto the store's: a conflict and an invalid request refuse the call, anything else is a failure.
func (e *replyError) refusal() error {
	switch e.Code {
	case "conflict":
		return &ConflictError{Message: cmp.Or(e.Message, "the adapter holds the settings at another revision")}
	case "invalid_argument":
		if len(e.FieldErrors) == 0 {
			e.FieldErrors = []FieldError{{Field: "settings", Message: e.Message}}
		}
		fields := make([]FieldError, len(e.FieldErrors))
		for i, f := range e.FieldErrors {
			fields[i] = at(f.Field, platformRefused.With(f.Message))
		}
		return &ValidationError{Fields: fields}
	}
	return backendErr("the adapter answered %s: %s", e.Code, e.Message)
}

// capped keeps the stdout written to it; past limit it stops the adapter instead of buffering more.
type capped struct {
	buf   []byte
	limit int
	over  bool
	stop  func()
}

func (c *capped) Write(p []byte) (int, error) {
	if len(c.buf)+len(p) <= c.limit {
		c.buf = append(c.buf, p...)
	} else if !c.over {
		c.over = true
		c.stop()
	}
	return len(p), nil
}

// tail keeps the last limit bytes written to it.
type tail struct {
	buf   []byte
	limit int
}

func (t *tail) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.limit {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.limit:]...)
	}
	return len(p), nil
}
