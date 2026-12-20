package main

import (
	"net/http"
	"testing"
)

// An HTTP/1.1 client refused on its headers while it is still sending a large body gets the refusal, not a reset: the
// gateway does not read the body, yet it must not end the connection in a way that throws away the answer it sent.
func TestDoHRefusalOfAnHTTP1POSTReachesAClientStillSendingItsBody(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed})
	m := newTLSMaterial(t)
	c := newDoHClient(t, r.serveDoH(m), m, dohOptions{source: clientAllowed}) // no ALPN h2: HTTP/1.1
	body := make([]byte, 1<<20)                                               // far more than the socket buffers hold
	for i := range 10 {
		for _, tc := range []struct {
			name   string
			path   string
			status int
		}{
			{"a POST over 65535 bytes", dohPath, http.StatusRequestEntityTooLarge},
			{"a POST off the DoH path", "/other", http.StatusNotFound},
		} {
			resp, _ := c.do(c.post(tc.path, dohMediaType, body)) // a transport error fails the test
			if resp.StatusCode != tc.status {
				t.Fatalf("try %d, %s: status %d, want %d", i+1, tc.name, resp.StatusCode, tc.status)
			}
		}
	}
	r.requireNoOtherQuery()
}
