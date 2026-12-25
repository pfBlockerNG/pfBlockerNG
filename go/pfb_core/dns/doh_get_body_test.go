package dns

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"testing"
	"time"
)

// A DoH GET carries its query in the URL (RFC 8484 4.1): a body a client sends with one is never used, and the answer
// does not wait for it. Over HTTP/1.1 the connection goes on with the next request once the body has arrived.
func TestDoHGETWithABodyIsAnsweredOverHTTP1WithoutWaitingForTheBody(t *testing.T) {
	next := buildQuery(t, 0, "next.example.", true)
	for _, q := range []struct {
		name   string
		wire   []byte
		status int
	}{
		{name: "a query", wire: buildQuery(t, 0, "body.example.", true), status: http.StatusOK},
		{name: "a message shorter than a DNS header", wire: make([]byte, 11), status: http.StatusBadRequest},
	} {
		for _, b := range []struct{ framing, body string }{
			{framing: "Content-Length: 1000", body: strings.Repeat("x", 1000)},
			{framing: "Transfer-Encoding: chunked", body: "0\r\n\r\n"},
		} {
			t.Run(q.name+", "+b.framing, func(t *testing.T) {
				r, m, addr := newDoHRig(t)
				r.autoAnswer(echoAnswer)
				if r.g.tcpIdle <= watchdog {
					t.Fatalf("the gateway's read limit %v must outlast the wait for the answer %v", r.g.tcpIdle, watchdog)
				}
				c := dialDoHHTTP1(t, addr, m, clientAllowed)
				br := bufio.NewReader(c)
				answer := func(what string, want int) {
					t.Helper()
					_ = c.SetReadDeadline(time.Now().Add(watchdog))
					resp, err := http.ReadResponse(br, nil)
					if err != nil {
						t.Fatalf("no answer to %s: %v", what, err)
					}
					if _, err := io.Copy(io.Discard, resp.Body); err != nil {
						t.Fatalf("reading the answer to %s: %v", what, err)
					}
					if resp.StatusCode != want {
						t.Fatalf("%s: status %d, want %d", what, resp.StatusCode, want)
					}
				}
				if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: localhost\r\n%s\r\n\r\n", dnsParam(q.wire), b.framing); err != nil {
					t.Fatal(err)
				}
				answer("a GET whose body is still to come", q.status)
				if _, err := fmt.Fprintf(c, "%sGET %s HTTP/1.1\r\nHost: localhost\r\n\r\n", b.body, dnsParam(next)); err != nil {
					t.Fatalf("sending the body and the next GET: %v", err)
				}
				answer("the next GET on the connection", http.StatusOK)
			})
		}
	}
}

// unsized hides how long a body is, so that the client sends no Content-Length and ends the request with its last DATA.
type unsized struct{ io.Reader }

// Over HTTP/2 the requests of one connection share its flow-control window, which is one DNS message. The body of a GET
// does not keep it: the POST of another client of the same front end is answered while the name the GET asks for is slow,
// and the GET gets its own answer too.
func TestDoHGETWithABodyDoesNotHoldBackAPOSTOnTheSameHTTP2Connection(t *testing.T) {
	full := strings.Repeat("x", maxWire)
	for _, tc := range []struct {
		name string
		body io.Reader
	}{
		{name: "Content-Length", body: strings.NewReader(full)},
		{name: "no Content-Length", body: unsized{strings.NewReader(full)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, m, addr := newDoHRig(t, "127.0.0.1")
			slow := buildQuery(t, 0, "slow.example.", true)
			release := make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			t.Cleanup(free) // before the rig's own clean-up, which waits for the query
			r.autoAnswer(func(q decidedQuery) []byte {
				if bytes.Equal(q.wire, slow) {
					<-release
				}
				return echoAnswer(q)
			})
			front := newDoHClient(t, addr, m, dohOptions{h2: true})
			first := front.get(dnsParam(buildQuery(t, 0, "first.example.", true)), "X-Forwarded-For", clientAllowed)
			if resp, _ := front.do(first); resp.StatusCode != http.StatusOK {
				t.Fatalf("a GET with no body: status %d, want 200", resp.StatusCode)
			}

			req, err := http.NewRequest(http.MethodGet, front.url(dnsParam(slow)), tc.body)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Forwarded-For", clientAllowed)
			sent := make(chan struct{})
			wrote := sync.OnceFunc(func() { close(sent) })
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
				WroteRequest: func(httptrace.WroteRequestInfo) { wrote() }}))
			status := make(chan int, 1)
			go func() {
				resp, err := front.http.Do(req)
				if err != nil {
					status <- 0
					return
				}
				_ = resp.Body.Close()
				status <- resp.StatusCode
			}()
			select {
			case <-sent:
			case <-time.After(watchdog):
				t.Fatal("STUCK/ENVIRONMENT: the GET and its body were never sent")
			}

			reused := false
			post := front.post(dohPath, dohMediaType, buildQuery(t, 0, "other.example.", true), "X-Forwarded-For", clientAllowed)
			post = post.WithContext(httptrace.WithClientTrace(post.Context(), &httptrace.ClientTrace{
				GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}))
			if resp, _ := front.do(post); resp.StatusCode != http.StatusOK {
				t.Fatalf("the POST after the GET with a body: status %d, want 200", resp.StatusCode)
			}
			if !reused {
				t.Fatal("the POST went over a new connection: it says nothing about the one the GET is on")
			}
			free()
			select {
			case got := <-status:
				if got != http.StatusOK {
					t.Fatalf("the GET with a body: status %d, want 200", got)
				}
			case <-time.After(watchdog):
				t.Fatal("STUCK/ENVIRONMENT: the GET with a body never ended")
			}
		})
	}
}

// A front end may end a GET that has no body with an empty DATA frame instead of on its headers, so the gateway sees a
// request of unknown length (an HTTP/3 front end that passes requests on over HTTP/2 does). It is a query as any other.
func TestDoHGETEndedByAnEmptyDATAFrameIsAnswered(t *testing.T) {
	r, m, addr := newDoHRig(t)
	r.autoAnswer(echoAnswer)
	c := newDoHClient(t, addr, m, dohOptions{h2: true})
	req, err := http.NewRequest(http.MethodGet, c.url(dnsParam(buildQuery(t, 0, "empty.example.", true))), unsized{strings.NewReader("")})
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	if resp, _ := c.do(req); resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
		t.Fatalf("status %d over HTTP/%d, want 200 over HTTP/2", resp.StatusCode, resp.ProtoMajor)
	}
}
