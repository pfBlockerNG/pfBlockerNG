package dns

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync"
	"testing"
	"time"
)

// A DoH request is judged on its headers before its body is read: a denied client's request is aborted unread. The
// gateway asks for a body (100 Continue) only once the request is admitted.

// pendingPOST is a POST whose body the client holds back until the gateway asks for it with 100 Continue.
type pendingPOST struct {
	body      *io.PipeWriter
	continued chan struct{} // closed by the gateway's 100 Continue
	done      chan struct{} // closed when the exchange ended; resp and err are then set
	resp      *http.Response
	err       error
}

// startPOST sends the headers of a POST of size bytes (Content-Length; -1 for none) with Expect: 100-continue.
func startPOST(t *testing.T, c *dohClient, size int64, headers ...string) *pendingPOST {
	t.Helper()
	if tr := c.http.Transport.(*http.Transport); tr.ExpectContinueTimeout != time.Hour { // set once: the client's earlier requests read it
		tr.ExpectContinueTimeout = time.Hour // the body goes only after the gateway's 100 Continue
	}
	pr, pw := io.Pipe()
	p := &pendingPOST{body: pw, continued: make(chan struct{}), done: make(chan struct{})}
	t.Cleanup(func() { _ = pw.CloseWithError(errors.New("test over")) })
	var once sync.Once
	trace := &httptrace.ClientTrace{Got100Continue: func() { once.Do(func() { close(p.continued) }) }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodPost, c.url(dohPath), pr)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", dohMediaType)
	req.Header.Set("Expect", "100-continue")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	go func() {
		defer close(p.done)
		p.resp, p.err = c.http.Do(req)
		if p.resp != nil {
			_, _ = io.Copy(io.Discard, p.resp.Body)
			_ = p.resp.Body.Close()
		}
	}()
	return p
}

// awaitContinue waits for the gateway to ask for the body.
func (p *pendingPOST) awaitContinue(t *testing.T, what string) {
	t.Helper()
	select {
	case <-p.continued:
	case <-p.done:
		t.Fatalf("%s ended before the gateway asked for its body: status %v, err %v", what, p.status(), p.err)
	case <-time.After(watchdog):
		t.Fatalf("STUCK/ENVIRONMENT: the gateway never asked for the body of %s", what)
	}
}

// requireUnread waits for the exchange to end and requires that the gateway never asked for the body.
func (p *pendingPOST) requireUnread(t *testing.T, what string) {
	t.Helper()
	select {
	case <-p.continued:
		t.Fatalf("the gateway asked for the body of %s (100 Continue): it must judge the request before reading it", what)
	case <-p.done:
	case <-time.After(watchdog):
		t.Fatalf("STUCK/ENVIRONMENT: %s neither ended nor had its body asked for", what)
	}
	select {
	case <-p.continued:
		t.Fatalf("the gateway asked for the body of %s (100 Continue) and then ended it: it must judge the request before reading it", what)
	default:
	}
}

func (p *pendingPOST) status() any {
	if p.resp == nil {
		return "none"
	}
	return p.resp.StatusCode
}

func requireRetryLater(t *testing.T, what string, resp *http.Response) {
	t.Helper()
	if resp == nil || resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		status, retry := any("none"), ""
		if resp != nil {
			status, retry = resp.StatusCode, resp.Header.Get("Retry-After")
		}
		t.Fatalf("%s: status %v, Retry-After %q; want 503 with a Retry-After", what, status, retry)
	}
}

func TestDoHAbortsADeniedClientsPOSTWithoutReadingItsBody(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2), func(t *testing.T) {
			r, m, addr := newDoHRig(t, "127.0.0.1")
			r.autoAnswer(echoAnswer)
			query := buildQuery(t, 0, "example.", true)

			allowed := startPOST(t, newDoHClient(t, addr, m, dohOptions{h2: h2}), int64(len(query)), "X-Forwarded-For", clientAllowed)
			allowed.awaitContinue(t, "an allowed client's POST")
			if _, err := allowed.body.Write(query); err != nil {
				t.Fatal(err)
			}
			_ = allowed.body.Close()
			<-allowed.done
			if allowed.status() != 200 {
				t.Fatalf("an allowed client's POST: status %v (err %v), want 200", allowed.status(), allowed.err)
			}
			r.nextQuery()

			denied := startPOST(t, newDoHClient(t, addr, m, dohOptions{h2: h2}), int64(len(query)), "X-Forwarded-For", clientDenied)
			denied.requireUnread(t, "a denied client's POST")
			if denied.resp != nil {
				t.Fatalf("a denied client's POST got status %d: the request must be aborted", denied.resp.StatusCode)
			}
			r.requireNoOtherQuery()
		})
	}
}
