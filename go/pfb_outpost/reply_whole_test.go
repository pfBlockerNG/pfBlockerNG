package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// lateBody is a request body whose reader comes back for more only once the reply has started.
type lateBody struct {
	io.ReadCloser
	size    int
	replied <-chan struct{}
	ended   <-chan struct{} // the test: nothing may hang once it is over
	again   func()          // the reader came back
}

func (b *lateBody) Read(p []byte) (int, error) {
	if b.size == 0 {
		select {
		case <-b.replied:
		case <-b.ended:
		}
		defer b.again()
	}
	n, err := b.ReadCloser.Read(p)
	b.size -= n
	return n, err
}

// startedReply says when the reply to the caller has started.
type startedReply struct {
	http.ResponseWriter
	started func()
}

func (w startedReply) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w startedReply) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	w.started()
	return err
}

// Scenario: Core answers a call before the Outpost is done with the request (issue #5818)
//
//	Given Core has the whole request, and its reply has started to reach the caller
//	When the Outpost reads the request once more, to find its end, before the rest of the reply comes
//	Then the caller still gets the whole reply
func TestAReplyIsWholeWhenCoreAnswersBeforeTheRequestIsDone(t *testing.T) {
	const request = `{"next":"0"}`
	reply := bytes.Repeat([]byte("x"), 8<<20)
	replied, again := make(chan struct{}), make(chan struct{})
	l, coreEnd, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := link.Listen(coreEnd, func() {})
	if err != nil {
		t.Fatal(err)
	}
	core := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, err := io.ReadAll(r.Body); err != nil || string(got) != request {
			t.Errorf("Core got %q (%v), want %q", got, err, request)
		}
		_ = http.NewResponseController(w).Flush()
		select {
		case <-again:
		case <-t.Context().Done():
		}
		_, _ = w.Write(reply)
	})}
	go func() { _ = core.Serve(ln) }()
	t.Cleanup(func() { _ = core.Close(); _ = l.Close() })

	s := &supervisor{logf: t.Logf}
	s.link.Store(l)
	proxy := s.proxy()
	outpost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), callerKey{}, caller{uid: 0}))
		r.Body = &lateBody{ReadCloser: r.Body, size: len(request), replied: replied, ended: t.Context().Done(), again: sync.OnceFunc(func() { close(again) })}
		proxy.ServeHTTP(startedReply{w, sync.OnceFunc(func() { close(replied) })}, r)
	}))
	t.Cleanup(outpost.Close)

	client := &http.Client{Timeout: watchdog}
	resp, err := client.Post(outpost.URL+"/v1/GetUpdate", "application/json", strings.NewReader(request))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil || !bytes.Equal(got, reply) {
		t.Errorf("the caller got %d bytes (%v), want all %d", len(got), err, len(reply))
	}
}
