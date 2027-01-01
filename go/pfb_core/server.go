package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/peercred"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/unixsock"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/applied"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

// docs/misc/core-api-protocol.md is the contract this file serves: POST /v1/<Method>, one JSON object in and out (a
// GetResourceBody success is plain text), the error envelope and its HTTP statuses, requestId replay, the limits, and who
// may call.

const (
	apiVersion               = "v1"
	defaultMaxBody           = 16 << 20 // a check of settings has the texts of all Custom Lists of a type (issue #6793)
	defaultMaxHeaderBytes    = 16 << 10
	defaultReadHeaderTimeout = 5 * time.Second
	defaultReadTimeout       = 10 * time.Second
	defaultWriteTimeout      = 45 * time.Second // runs from the end of the header: above the body read plus the method
	defaultIdleTimeout       = 60 * time.Second
	defaultMethodTimeout     = 25 * time.Second
	maxRequestIDLength       = 128
)

// The error codes and their HTTP statuses: the closed set the protocol note documents.
const (
	codeInvalidArgument  = "invalid_argument"
	codeUnauthenticated  = "unauthenticated"
	codeNotFound         = "not_found"
	codeMethodNotAllowed = "method_not_allowed"
	codeConflict         = "conflict"
	codePayloadTooLarge  = "payload_too_large"
	codeInternal         = "internal"
	codeUnavailable      = "unavailable"
)

var statusOf = map[string]int{
	codeInvalidArgument:  http.StatusBadRequest,
	codeUnauthenticated:  http.StatusUnauthorized,
	codeNotFound:         http.StatusNotFound,
	codeMethodNotAllowed: http.StatusMethodNotAllowed,
	codeConflict:         http.StatusConflict,
	codePayloadTooLarge:  http.StatusRequestEntityTooLarge,
	codeInternal:         http.StatusInternalServerError,
	codeUnavailable:      http.StatusServiceUnavailable,
}

type fieldError = applied.FieldError

// apiError is what a method returns to answer with the error envelope; any other error is answered as internal.
type apiError struct {
	Code        string       `json:"code"`
	Message     string       `json:"message"`
	FieldErrors []fieldError `json:"fieldErrors,omitempty"`
	reason.Why
}

func (e *apiError) Error() string { return e.Code + ": " + e.Message }

func newError(code, message string, fields ...fieldError) *apiError {
	return &apiError{Code: code, Message: message, FieldErrors: fields}
}

// because is e with the reason why and its values, for a program that shows its own text.
func (e *apiError) because(why reason.Kind, values ...any) *apiError {
	e.Why = why.With(values...).Why()
	return e
}

// method is one API method. params is the request body, a JSON object; mutating methods carry a requestId in it and
// run at most once per requestId (replay.go). Only the admitted uids are served.
type method struct {
	mutating bool
	call     func(ctx context.Context, params []byte) (any, error)
}

func productionMethods() map[string]method {
	return map[string]method{
		"GetVersion": {call: func(_ context.Context, params []byte) (any, error) {
			if err := decodeParams(params, &struct{}{}); err != nil {
				return nil, err
			}
			return map[string]string{"service": "pfblockerng-core", "apiVersion": apiVersion, "version": coreVersion(), "status": "serving"}, nil
		}},
	}
}

// decodeParams reads params into v strictly: an unknown field or a value of the wrong type is a field error.
func decodeParams(params []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(params))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		return nil
	}
	var typeErr *json.UnmarshalTypeError
	switch {
	case errors.As(err, &typeErr):
		return newError(codeInvalidArgument, "a parameter has the wrong type",
			fieldError{Field: typeErr.Field, Message: "must be a JSON " + typeErr.Type.Kind().String()})
	case strings.HasPrefix(err.Error(), `json: unknown field "`):
		name := strings.TrimSuffix(strings.TrimPrefix(err.Error(), `json: unknown field "`), `"`)
		return newError(codeInvalidArgument, "the request has a parameter this method does not take",
			fieldError{Field: name, Message: "unknown parameter"})
	}
	return newError(codeInvalidArgument, "the parameters cannot be read: "+err.Error())
}

type options struct {
	socket            string
	socketGID         *int         // --socket-group's gid: the socket 0660 and its folder 0750, the group's (nil: 0600 and 0700)
	ln                net.Listener // set: serve it instead of listening on socket (#4303: the Outpost's link)
	allowUIDs         []uint32     // the privileged callers' uids (default root): the kernel's credential of the connecting process
	maxBody           int64        // 0: defaultMaxBody
	readHeaderTimeout time.Duration
	readTimeout       time.Duration
	writeTimeout      time.Duration
	idleTimeout       time.Duration
	maxHeaderBytes    int
	methods           map[string]method
	logf              func(format string, args ...any)
	peerUID           func(*net.UnixConn) (uint32, error) // nil: the kernel's credential (a test replaces it)
}

type server struct {
	o      options
	ln     net.Listener
	http   *http.Server
	replay *replayCache
}

type peerKey struct{}

type peer struct {
	uid uint32
	err error
}

// listen makes the socket's directory private (0700, the server's own), replaces a socket an earlier server left, and listens
// with the socket itself 0600: only the server's user can connect, and it is still checked by its kernel credential. With
// --socket-group the group's members can connect too (0750, 0660), each checked by its uid the same way.
func listen(o options) (*server, error) {
	if o.maxBody == 0 {
		o.maxBody = defaultMaxBody
	}
	if o.peerUID == nil {
		o.peerUID = peercred.UID
	}
	if o.readHeaderTimeout == 0 {
		o.readHeaderTimeout = defaultReadHeaderTimeout
	}
	if o.readTimeout == 0 {
		o.readTimeout = defaultReadTimeout
	}
	if o.writeTimeout == 0 {
		o.writeTimeout = defaultWriteTimeout
	}
	if o.idleTimeout == 0 {
		o.idleTimeout = defaultIdleTimeout
	}
	if o.maxHeaderBytes == 0 {
		o.maxHeaderBytes = defaultMaxHeaderBytes
	}
	ln, err := o.ln, error(nil)
	if ln == nil {
		gid := -1
		if o.socketGID != nil {
			gid = *o.socketGID
		}
		if ln, err = unixsock.Listen(o.socket, gid); err != nil {
			return nil, err
		}
	}
	s := &server{o: o, ln: ln, replay: newReplayCache(replayEntries)}
	s.http = &http.Server{
		Handler:           http.HandlerFunc(s.handle),
		ReadHeaderTimeout: o.readHeaderTimeout,
		ReadTimeout:       o.readTimeout,
		WriteTimeout:      o.writeTimeout,
		IdleTimeout:       o.idleTimeout,
		MaxHeaderBytes:    o.maxHeaderBytes,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if lc, ok := c.(*link.Conn); ok {
				return context.WithValue(ctx, peerKey{}, peer{uid: lc.UID()})
			}
			uc, ok := c.(*net.UnixConn)
			if !ok {
				return context.WithValue(ctx, peerKey{}, peer{err: errors.New("not a Unix socket connection")})
			}
			uid, err := o.peerUID(uc)
			return context.WithValue(ctx, peerKey{}, peer{uid: uid, err: err})
		},
	}
	return s, nil
}

// serve answers requests until shutdown; it returns nil then.
func (s *server) serve() error {
	if err := s.http.Serve(s.ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// shutdown stops taking connections and waits for the requests in flight (up to ctx, then closes them); closing the
// listener removes the socket.
func (s *server) shutdown(ctx context.Context) error {
	err := s.http.Shutdown(ctx)
	if err != nil {
		_ = s.http.Close()
	}
	return err
}

// response is one complete answer, kept as bytes so that a replay sends exactly what the first request got; or, from a
// read-only method, a body streamed from a file (never replayed).
type response struct {
	status      int
	body        []byte
	contentType string // "": body is JSON
	stream      *bodyStream
}

// textResult is the result of a read-only method that answers text of its own media type in place of JSON.
type textResult struct{ contentType, text string }

// errorResponse is the envelope of e; a code outside the table is answered as internal (an incomplete status is never sent).
func errorResponse(e *apiError) response {
	status, ok := statusOf[e.Code]
	if !ok {
		e, status = newError(codeInternal, "the method failed"), http.StatusInternalServerError
	}
	body, _ := json.Marshal(struct {
		Error *apiError `json:"error"`
	}{e})
	return response{status: status, body: body}
}

func (s *server) write(w http.ResponseWriter, r response) {
	if b := r.stream; b != nil {
		defer b.f.Close()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.FormatInt(b.size, 10))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(r.status)
		// the write timeout bounds a stall, not the whole copy: a long file to a slow reader keeps moving (#4453)
		rc, buf, body := http.NewResponseController(w), make([]byte, 64<<10), io.LimitReader(b.f, b.size) // a growing file: its length at open
		for {
			n, err := body.Read(buf)
			if n > 0 {
				_ = rc.SetWriteDeadline(time.Now().Add(s.o.writeTimeout))
				if _, werr := w.Write(buf[:n]); werr != nil {
					return // a caller that went away, or stalled, ends the copy
				}
			}
			if err != nil {
				return
			}
		}
	}
	w.Header().Set("Content-Type", cmp.Or(r.contentType, "application/json"))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(r.status)
	_, _ = w.Write(r.body) // shared by every replay: never appended to
	if r.contentType == "" {
		_, _ = w.Write([]byte{'\n'})
	}
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	p, _ := r.Context().Value(peerKey{}).(peer)
	if p.err != nil || !slices.Contains(s.o.allowUIDs, p.uid) {
		if p.err != nil {
			s.o.logf("refused a caller whose credential cannot be read: %v", p.err)
		} else {
			s.o.logf("refused a caller of uid %d: it is not one of the privileged uids %v", p.uid, s.o.allowUIDs)
		}
		s.write(w, errorResponse(newError(codeUnauthenticated, "the caller is not the local privileged process this API serves")))
		return
	}
	name, ok := strings.CutPrefix(r.URL.Path, "/"+apiVersion+"/")
	m, known := s.o.methods[name]
	if !ok || !known {
		s.write(w, errorResponse(newError(codeNotFound, "no such method: "+r.URL.Path)))
		return
	}
	replay, key := s.replay, name
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.write(w, errorResponse(newError(codeMethodNotAllowed, "methods are called with POST")))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.o.maxBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.write(w, errorResponse(newError(codePayloadTooLarge, fmt.Sprintf("the request body is larger than %d bytes", s.o.maxBody))))
			return
		}
		s.write(w, errorResponse(newError(codeInvalidArgument, "the request body cannot be read: "+err.Error())))
		return
	}
	if len(bytes.TrimSpace(body)) == 0 {
		body = []byte("{}")
	}
	if e := checkObject(body); e != nil {
		s.write(w, errorResponse(e))
		return
	}
	if !m.mutating {
		ctx, cancel := context.WithTimeout(r.Context(), defaultMethodTimeout)
		defer cancel()
		s.write(w, s.call(ctx, name, m, body))
		return
	}
	id, e := requestID(body)
	if e != nil {
		s.write(w, errorResponse(e))
		return
	}
	// A mutating method runs to its end even when its caller goes away: its result is what a retry of the requestId gets
	run := func() response {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), defaultMethodTimeout)
		defer cancel()
		return s.call(ctx, name, m, body)
	}
	s.write(w, replay.do(r.Context(), key, id, sha256.Sum256(body), run))
}

// checkObject accepts exactly one JSON object and nothing after it.
func checkObject(body []byte) *apiError {
	dec := json.NewDecoder(bytes.NewReader(body))
	var obj map[string]json.RawMessage
	if err := dec.Decode(&obj); err != nil || obj == nil {
		reason := "null"
		if err != nil {
			reason = err.Error()
		}
		return newError(codeInvalidArgument, "the request body is not a JSON object: "+reason)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return newError(codeInvalidArgument, "the request body has data after its JSON object")
	}
	return nil
}

// requestID is the mutating request's requestId: 1 to 128 printable ASCII characters.
func requestID(body []byte) (string, *apiError) {
	var head struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	_ = json.Unmarshal(body, &head) // checkObject already proved it an object
	bad := func(why string) (string, *apiError) {
		return "", newError(codeInvalidArgument, "a mutating method needs a valid requestId",
			fieldError{Field: "requestId", Message: why})
	}
	var id string
	if head.RequestID == nil {
		return bad("required")
	}
	if err := json.Unmarshal(head.RequestID, &id); err != nil {
		return bad("must be a JSON string")
	}
	if id == "" || len(id) > maxRequestIDLength {
		return bad(fmt.Sprintf("must be 1 to %d characters", maxRequestIDLength))
	}
	for _, c := range []byte(id) {
		if c < 0x21 || c > 0x7e {
			return bad("must be printable ASCII without spaces")
		}
	}
	return id, nil
}

// call runs the method and turns its outcome into the response; a panic is an internal error, never a dropped connection.
func (s *server) call(ctx context.Context, name string, m method, params []byte) (r response) {
	defer func() {
		if p := recover(); p != nil {
			s.o.logf("%s panicked: %v", name, p)
			r = errorResponse(newError(codeInternal, "the method failed"))
		}
	}()
	result, err := m.call(ctx, params)
	if b, ok := result.(*bodyStream); ok && err == nil {
		return response{status: http.StatusOK, stream: b}
	}
	if t, ok := result.(textResult); ok && err == nil {
		return response{status: http.StatusOK, body: []byte(t.text), contentType: t.contentType}
	}
	var e *apiError
	switch {
	case errors.As(err, &e):
		return errorResponse(e)
	case err != nil:
		s.o.logf("%s failed: %v", name, err)
		return errorResponse(newError(codeInternal, "the method failed"))
	}
	body, err := json.Marshal(result)
	if err != nil {
		s.o.logf("%s: cannot encode its result: %v", name, err)
		return errorResponse(newError(codeInternal, "the method failed"))
	}
	return response{status: http.StatusOK, body: body}
}
