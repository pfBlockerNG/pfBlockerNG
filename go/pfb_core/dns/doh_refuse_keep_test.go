package dns

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"testing"
	"time"
)

// An HTTP/1.1 request refused with nothing of its body left unread keeps its connection: the next request on it is
// answered. Only a refusal that leaves a body unread ends the connection
// (TestDoHRefusalOfAnHTTP1POSTOnItsHeadersIsAnsweredWithoutWaitingForTheBody).
func TestDoHRefusalOverHTTP1KeepsTheConnectionWhenNoBodyIsLeftUnread(t *testing.T) {
	query := buildQuery(t, 0, "keep.example.", true)
	valid := "GET " + dnsParam(query) + " HTTP/1.1\r\nHost: localhost\r\n\r\n"
	for _, tc := range []struct {
		name   string
		req    string
		status int
	}{
		{name: "GET not on the DoH path", req: "GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n", status: http.StatusNotFound},
		{name: "GET without dns", req: "GET /dns-query HTTP/1.1\r\nHost: localhost\r\n\r\n", status: http.StatusBadRequest},
		{name: "GET with bad base64", req: "GET /dns-query?dns=!!! HTTP/1.1\r\nHost: localhost\r\n\r\n", status: http.StatusBadRequest},
		{name: "DELETE without a body", req: "DELETE /dns-query HTTP/1.1\r\nHost: localhost\r\n\r\n", status: http.StatusMethodNotAllowed},
		{name: "POST of no body not on the DoH path", req: "POST /other HTTP/1.1\r\nHost: localhost\r\nContent-Type: " + dohMediaType +
			"\r\nContent-Length: 0\r\n\r\n", status: http.StatusNotFound},
		{name: "POST of no body with the wrong type", req: "POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\n" +
			"Content-Length: 0\r\n\r\n", status: http.StatusUnsupportedMediaType},
		{name: "POST whose body is read and is shorter than a DNS header", req: "POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: " +
			dohMediaType + "\r\nContent-Length: 11\r\n\r\n" + string(query[:11]), status: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, m, addr := newDoHRig(t)
			r.autoAnswer(echoAnswer)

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
			ask("the valid GET after it", valid, http.StatusOK)
			if q := r.nextQuery(); !bytes.Equal(q.wire, query) {
				t.Fatalf("the decider's first query is %d bytes, want the valid GET's: the refused request reached it", len(q.wire))
			}
			r.requireNoOtherQuery()
		})
	}
}
