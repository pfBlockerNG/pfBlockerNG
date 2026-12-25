package main

import (
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/digest"
)

// GetResourceBody streams one resource part as plain text (docs/misc/core-api-protocol.md, "Resources").

func bodyParams(id, g, part, from string) string {
	if from == "" {
		return fmt.Sprintf(`{"id":%q,"generation":%q,"part":%q}`, id, g, part)
	}
	return fmt.Sprintf(`{"id":%q,"generation":%q,"part":%q,"from":%q}`, id, g, part, from)
}

// body is the lines GetResourceBody serves for a part; the reply must be a plain-text 200 of exactly its bytes.
func (r *resRig) body(id, g, part, from string) []string {
	r.t.Helper()
	rep := r.core.post("GetResourceBody", bodyParams(id, g, part, from))
	if rep.status != 200 {
		r.t.Fatalf("GetResourceBody(%s, %s, %s, %s) status = %d (body %s)", id, g, part, from, rep.status, rep.body)
	}
	for k, want := range map[string]string{"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store",
		"Content-Length": fmt.Sprint(len(rep.body))} {
		if got := rep.header.Get(k); got != want {
			r.t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if len(rep.body) == 0 {
		return []string{}
	}
	if rep.body[len(rep.body)-1] != '\n' {
		r.t.Fatalf("body does not end in a newline: %q", rep.body)
	}
	return strings.Split(strings.TrimSuffix(string(rep.body), "\n"), "\n")
}

func wantLines(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s = %q, want %q", what, got, want)
	}
}

func TestGetResourceBodyServesTheCanonicalBytes(t *testing.T) {
	r := newResRig(t)
	const id = "ip-set/B/ipv4"
	r.pub(id, nil, "10.0.0.3", "10.0.0.1", "10.0.0.2")
	r.applied(id, 1)
	r.pub(id, nil, "10.0.0.2", "10.0.0.3", "10.0.0.4")
	rep := r.core.post("GetResourceBody", bodyParams(id, "2", "members", ""))
	canonical, err := os.ReadFile(filepath.Join(r.dir, "ip-set~B~ipv4.2.body"))
	if err != nil || string(rep.body) != string(canonical) || digest.Bytes(rep.body) != r.digest(id) {
		t.Fatalf("body %q (digest %s); want the canonical file %q (digest %s): %v", rep.body, digest.Bytes(rep.body), canonical, r.digest(id), err)
	}
	wantLines(t, "members of 2", r.body(id, "2", "members", ""), "10.0.0.2", "10.0.0.3", "10.0.0.4")
	wantLines(t, "members of the applied 1", r.body(id, "1", "members", ""), "10.0.0.1", "10.0.0.2", "10.0.0.3")
	wantLines(t, "add from 1", r.body(id, "2", "add", "1"), "10.0.0.4")
	wantLines(t, "remove from 1", r.body(id, "2", "remove", "1"), "10.0.0.1")
	wantLines(t, "add from 1, generation as 0-padded digits", r.body(id, "002", "add", "01"), "10.0.0.4")
}

func TestGetResourceBodyAnswersNotFoundForWhatTheStoreNoLongerHolds(t *testing.T) {
	r := newResRig(t)
	const id = "dnsbl/main"
	r.pub(id, nil, "a.example")
	r.applied(id, 1)
	r.pub(id, nil, "b.example")
	r.applied(id, 2)
	r.pub(id, nil, "c.example")
	for _, p := range [][4]string{
		{id, "1", "members", ""}, {id, "2", "add", "1"}, {id, "3", "add", "1"}, {id, "4", "members", ""},
		{"dnsbl/never", "1", "members", ""},
	} {
		wantError(t, r.core.post("GetResourceBody", bodyParams(p[0], p[1], p[2], p[3])), 404, "not_found")
	}
	wantLines(t, "add from 2", r.body(id, "3", "add", "2"), "c.example")
	resJSONEqual(t, r.call(map[string]string{id: cur(1, digest.Bytes([]byte("a.example\n")))}),
		map[string]any{id: full("3", r.digest(id), 1, map[string]any{})})
}

func TestGetResourceBodyNeverServesADamagedBody(t *testing.T) {
	r := newResRig(t)
	const id = "dnsbl/main"
	r.pub(id, nil, "a.example", "b.example")
	p := filepath.Join(r.dir, "dnsbl~main.1.body")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	b[0] ^= 1
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	wantError(t, r.core.post("GetResourceBody", bodyParams(id, "1", "members", "")), 503, "unavailable")
}

func TestGetResourceBodyRefusesABadRequestNamingTheField(t *testing.T) {
	r := newResRig(t)
	r.pub("dnsbl/main", nil, "a.example")
	for name, tc := range map[string]struct{ body, field string }{
		"no id":                  {`{"generation":"1","part":"members"}`, "id"},
		"an invalid id":          {`{"id":"settings/dns","generation":"1","part":"members"}`, "id"},
		"an id that is a number": {`{"id":5,"generation":"1","part":"members"}`, "id"},
		"no generation":          {`{"id":"dnsbl/main","part":"members"}`, "generation"},
		"a negative generation":  {`{"id":"dnsbl/main","generation":"-1","part":"members"}`, "generation"},
		"a numeric generation":   {`{"id":"dnsbl/main","generation":1,"part":"members"}`, "generation"},
		"no part":                {`{"id":"dnsbl/main","generation":"1"}`, "part"},
		"an unknown part":        {`{"id":"dnsbl/main","generation":"1","part":"body"}`, "part"},
		"add without from":       {`{"id":"dnsbl/main","generation":"1","part":"add"}`, "from"},
		"remove without from":    {`{"id":"dnsbl/main","generation":"1","part":"remove"}`, "from"},
		"members with from":      {`{"id":"dnsbl/main","generation":"1","part":"members","from":"1"}`, "from"},
		"a from too large":       {`{"id":"dnsbl/main","generation":"1","part":"add","from":"18446744073709551616"}`, "from"},
		"an unknown parameter":   {`{"id":"dnsbl/main","generation":"1","part":"members","x":1}`, "x"},
	} {
		t.Run(name, func(t *testing.T) {
			wantError(t, r.core.post("GetResourceBody", tc.body), 400, "invalid_argument", tc.field)
		})
	}
}

// Every body read closes its file, whether the caller read it all or went away.
func TestGetResourceBodyClosesItsFile(t *testing.T) {
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skip("no /proc/self/fd to count open files")
	}
	r := newResRig(t)
	members := make([]string, 50_000)
	for j := range members {
		members[j] = fmt.Sprintf("10.0.%d.%d", j/256, j%256)
	}
	r.pub("dnsbl/main", nil, members...)
	dir, err := filepath.EvalSymlinks(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	open := func() int {
		ents, _ := os.ReadDir("/proc/self/fd")
		n := 0
		for _, e := range ents {
			if to, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && strings.HasPrefix(to, dir+"/") {
				n++
			}
		}
		return n
	}
	// The count sees a body while it streams: 700 kB fill the socket, so the server still holds the file.
	held, err := r.core.client.Post("http://pfb-core/v1/GetResourceBody", "application/json",
		strings.NewReader(bodyParams("dnsbl/main", "1", "members", "")))
	if err != nil {
		t.Fatal(err)
	}
	if n := open(); n == 0 {
		t.Fatal("no store file open while a body streams: the count cannot see one")
	}
	held.Body.Close()
	for range 5 {
		r.body("dnsbl/main", "1", "members", "")
		resp, err := r.core.client.Post("http://pfb-core/v1/GetResourceBody", "application/json",
			strings.NewReader(bodyParams("dnsbl/main", "1", "members", "")))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close() // gone before the end of the body
	}
	deadline := time.Now().Add(watchdog)
	for open() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond) // the server notices the closed connection
	}
	if n := open(); n != 0 {
		t.Fatalf("%d store files still open", n)
	}
}

func TestGetResourceBodyWithoutAStoreIsUnavailable(t *testing.T) {
	c := startCore(t, scratchDir(t))
	wantError(t, c.post("GetResourceBody", bodyParams("dnsbl/main", "1", "members", "")), 503, "unavailable")
}

// Neither call holds a body in memory: GetResources over 16 large resources, and a body read of one, allocate a small
// constant, far below the bodies' size.
func TestResourceCallsAllocateAConstant(t *testing.T) {
	// 16 bodies of about 600 kB each; G0, the one read, is 200,000 members (about 2.6 MB), larger than the budget.
	const n, budget = 40_000, 2 << 20
	r := newResRig(t)
	req := map[string]string{}
	for i := range 16 {
		members := make([]string, n)
		if i == 0 {
			members = make([]string, 5*n)
		}
		for j := range members {
			members[j] = fmt.Sprintf("%d.%d.%d.%d", 10+i, j>>16, j>>8&255, j&255)
		}
		id := fmt.Sprintf("ip-set/G%d/ipv4", i)
		r.pub(id, nil, members...)
		req[id] = `{}`
	}
	discard := func(method, body string) {
		resp, err := r.core.client.Post("http://pfb-core/v1/"+method, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		n, err := io.Copy(io.Discard, resp.Body)
		if err != nil || resp.StatusCode != 200 || resp.ContentLength != n {
			t.Fatalf("%s: status %d, %d bytes of a Content-Length of %d: %v", method, resp.StatusCode, n, resp.ContentLength, err)
		}
	}
	for what, call := range map[string]func(){
		"GetResources of 16": func() { r.call(req) },
		"GetResourceBody":    func() { discard("GetResourceBody", bodyParams("ip-set/G0/ipv4", "1", "members", "")) },
	} {
		call() // warm the connection
		// The count is the whole process's, and what else runs in it only adds to it (#5894): the smallest of a few calls tells.
		least := uint64(math.MaxUint64)
		for range 5 {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			call()
			runtime.ReadMemStats(&after)
			least = min(least, after.TotalAlloc-before.TotalAlloc)
		}
		if least > budget {
			t.Errorf("%s allocated %d bytes at least; want at most %d", what, least, budget)
		}
	}
}

// A field that is null is absent: a members request with "from": null is served, an add request with it lacks from.
func TestGetResourceBodyTakesANullFieldAsAbsent(t *testing.T) {
	r := newResRig(t)
	r.pub("dnsbl/main", nil, "a.example")
	rep := r.core.post("GetResourceBody", `{"id":"dnsbl/main","generation":"1","part":"members","from":null}`)
	if rep.status != 200 || string(rep.body) != "a.example\n" {
		t.Fatalf("status %d, body %q; want 200 and the body", rep.status, rep.body)
	}
	wantError(t, r.core.post("GetResourceBody", `{"id":"dnsbl/main","generation":"1","part":"add","from":null}`),
		400, "invalid_argument", "from")
}
