package forward

import (
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Scenario (#6316, #6319): a reply is cached no longer than its shortest-lived record, in whichever section that is. The OPT record's TTL field
// is not a TTL, and does not count.
func TestAReplyIsCachedNoLongerThanAnyOfItsRecords(t *testing.T) {
	name, mail := dnsmessage.MustNewName("example."), dnsmessage.MustNewName("mail.example.")
	header := func(n dnsmessage.Name, ttl uint32) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: ttl}
	}
	mx := dnsmessage.Resource{Header: header(name, 600), Body: &dnsmessage.MXResource{Pref: 10, MX: mail}}
	ns := dnsmessage.Resource{Header: header(name, 30), Body: &dnsmessage.NSResource{NS: mail}}
	addr := dnsmessage.Resource{Header: header(mail, 30), Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 8}}}
	alias := dnsmessage.Resource{Header: header(name, 30), Body: &dnsmessage.CNAMEResource{CNAME: mail}}
	soa := dnsmessage.Resource{Header: header(name, 600), Body: &dnsmessage.SOAResource{NS: mail, MBox: mail, MinTTL: 600}}
	long := dnsmessage.Resource{Header: header(name, 600), Body: &dnsmessage.CNAMEResource{CNAME: mail}}
	brief := dnsmessage.Resource{Header: header(name, 600), Body: &dnsmessage.SOAResource{NS: mail, MBox: mail, MinTTL: 30}}
	opt := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: 1232}, Body: &dnsmessage.OPTResource{}}

	for _, c := range []struct {
		what  string
		reply dnsmessage.Message
		keeps time.Duration
	}{
		{"an additional record", dnsmessage.Message{Answers: []dnsmessage.Resource{mx}, Additionals: []dnsmessage.Resource{addr, opt}}, 30 * time.Second},
		{"an authority record", dnsmessage.Message{Answers: []dnsmessage.Resource{mx}, Authorities: []dnsmessage.Resource{ns}}, 30 * time.Second},
		{"the alias of a name that does not exist", dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeNameError},
			Answers: []dnsmessage.Resource{alias}, Authorities: []dnsmessage.Resource{soa}}, 30 * time.Second},
		{"the MINIMUM of the SOA, for an alias of a name without the record asked for (RFC 2308 2.2)", dnsmessage.Message{
			Answers: []dnsmessage.Resource{long}, Authorities: []dnsmessage.Resource{brief}}, 30 * time.Second},
		{"an alias that the server does not follow", dnsmessage.Message{Answers: []dnsmessage.Resource{long}}, 600 * time.Second},
		{"the answer, beside an OPT record", dnsmessage.Message{Answers: []dnsmessage.Resource{mx}, Additionals: []dnsmessage.Resource{opt}}, 600 * time.Second},
	} {
		t.Run(c.what, func(t *testing.T) {
			up := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
				m := c.reply
				m.ID, m.Response, m.Questions = q.ID, true, q.Questions
				return m
			})
			clock := newClock()
			r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}, CacheSize: 100, CacheMax: time.Hour}, clock, Seams{})
			for _, step := range []struct {
				wait  time.Duration
				asked int32
			}{{0, 1}, {c.keeps - time.Second, 1}, {2 * time.Second, 2}} {
				clock.advance(step.wait)
				m := ask(t, r, query(t, "example.", dnsmessage.TypeMX, true, false))
				if n := up.asked.Load(); int32(n) != step.asked {
					t.Fatalf("after another %v the server was asked %d times, want %d", step.wait, n, step.asked)
				}
				if step.wait == c.keeps-time.Second {
					for _, rr := range slices.Concat(m.Answers, m.Authorities, m.Additionals) {
						if rr.Header.Type != dnsmessage.TypeOPT && rr.Header.TTL != 1 {
							t.Errorf("a second before the end, a %v record has TTL %d, want 1", rr.Header.Type, rr.Header.TTL)
						}
					}
				}
			}
		})
	}
}
