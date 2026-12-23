package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"
)

// An HTTP/1.1 request refused with nothing of its body left unread keeps its connection: the next request on it is
// answered. Only a refusal that leaves a body unread ends the connection
// (TestDoHRefusalOfAnHTTP1POSTOnItsHeadersIsAnsweredWithoutWaitingForTheBody).
func TestDoHRefusalOverHTTP1KeepsTheConnectionWhenNoBodyIsLeftUnread(t *testing.T) {
	const share = 2
	query := buildQuery(t, 0, "keep.example.", true)
	valid := "GET " + dnsParam(query) + " HTTP/1.1\r\nHost: localhost\r\n\r\n"
	for _, tc := range []struct {
		name   string
		req    string
		before func(t *testing.T, c *dohClient)
		status int
		next   int // the status of the valid GET sent next on the connection
	}{
		{name: "GET not on the DoH path", req: "GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n", status: http.StatusNotFound, next: http.StatusOK},
		{name: "GET without dns", req: "GET /dns-query HTTP/1.1\r\nHost: localhost\r\n\r\n", status: http.StatusBadRequest, next: http.StatusOK},
		{name: "GET with bad base64", req: "GET /dns-query?dns=!!! HTTP/1.1\r\nHost: localhost\r\n\r\n", status: http.StatusBadRequest, next: http.StatusOK},
		{name: "DELETE without a body", req: "DELETE /dns-query HTTP/1.1\r\nHost: localhost\r\n\r\n", status: http.StatusMethodNotAllowed, next: http.StatusOK},
		{name: "POST of no body not on the DoH path", req: "POST /other HTTP/1.1\r\nHost: localhost\r\nContent-Type: " + dohMediaType +
			"\r\nContent-Length: 0\r\n\r\n", status: http.StatusNotFound, next: http.StatusOK},
		{name: "POST of no body with the wrong type", req: "POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\n" +
			"Content-Length: 0\r\n\r\n", status: http.StatusUnsupportedMediaType, next: http.StatusOK},
		{name: "POST whose body is read and is shorter than a DNS header", req: "POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: " +
			dohMediaType + "\r\nContent-Length: 11\r\n\r\n" + string(query[:11]), status: http.StatusBadRequest, next: http.StatusOK},
		{name: "GET over the address's share", req: valid, status: http.StatusServiceUnavailable, next: http.StatusServiceUnavailable,
			before: func(t *testing.T, c *dohClient) {
				for i := range share {
					startPOST(t, c, 100).awaitContinue(t, fmt.Sprintf("POST %d of the address's share of %d", i+1, share))
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, rigConfig{acl: aclMixed, perAddr: share})
			r.autoAnswer(echoAnswer)
			m := newTLSMaterial(t)
			addr := r.serveDoH(m)
			if tc.before != nil {
				tc.before(t, newDoHClient(t, addr, m, dohOptions{source: clientAllowed, h2: true}))
			}

			c := dialDoHHTTP1(t, addr, m, clientAllowed)
			br := bufio.NewReader(c)
			ask := func(what, req string, want int) {
				t.Helper()
				if _, err := io.WriteString(c, req); err != nil {
					t.Fatalf("%s: sending it: %v", what, err)
				}
				_ = c.SetReadDeadline(time.Now().Add(watchdog))
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatalf("%s: no answer on the connection: %v", what, err)
				}
				if _, err := io.Copy(io.Discard, resp.Body); err != nil {
					t.Fatalf("%s: reading the answer's body: %v", what, err)
				}
				if resp.StatusCode != want || resp.Close {
					t.Fatalf("%s: status %d, connection closing %v; want %d and the connection kept", what, resp.StatusCode, resp.Close, want)
				}
			}
			ask("the refused request", tc.req, tc.status)
			ask("the valid GET after it", valid, tc.next)
			if tc.next == http.StatusOK {
				if q := r.nextQuery(); !bytes.Equal(q.wire, query) {
					t.Fatalf("the decider's first query is %d bytes, want the valid GET's: the refused request reached it", len(q.wire))
				}
			}
			r.requireNoOtherQuery()
		})
	}
}
