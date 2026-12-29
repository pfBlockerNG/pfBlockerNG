package dns

import (
	"bytes"
	"encoding/binary"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// Scenario (#6303): a client that pads its query on an encrypted transport gets a padded reply, and no other client does.
//
// Given each listener, when a client asks with and without the Padding option, then the reply to a padded query on DoT, DoH and DoQ is
// 468 bytes (RFC 8467), the answer and the padding, whoever made it: the decider, or the gateway that refuses the client. Any other
// reply is the answer as it was made.
func TestAPaddedQueryOnAnEncryptedTransportGetsAPaddedReply(t *testing.T) {
	m := newTLSMaterial(t)
	r := newRig(t, rigConfig{acl: aclMixed})
	r.autoAnswer(func(q decidedQuery) []byte {
		answer := bytes.Clone(q.wire[:len(q.wire)-6]) // without the query's option
		answer[2] |= 0x80
		binary.BigEndian.PutUint16(answer[len(answer)-2:], 0)
		return answer
	})
	dot, doh, doq := r.serveDoT(m), r.serveDoH(m), r.serveDoQ(m)
	ask := map[string]func(source string, wire []byte) []byte{
		"UDP": func(source string, wire []byte) []byte { return r.roundTrip(transports[0], source, wire) },
		"TCP": func(source string, wire []byte) []byte { return r.roundTrip(transports[1], source, wire) },
		"DoT": func(source string, wire []byte) []byte {
			c := dialDoT(t, dot, m, source)
			tcpSend(t, c, wire)
			return tcpReply(t, c)
		},
		"DoH": func(source string, wire []byte) []byte {
			c := newDoHClient(t, doh, m, dohOptions{source: source, h2: true})
			_, body := c.do(c.post("/dns-query", "application/dns-message", wire))
			return body
		},
		"DoQ": func(source string, wire []byte) []byte { return dialDoQ(t, doq, m, source).query(wire) },
	}
	for name, exchange := range ask {
		for _, code := range []uint16{ednsPadding, ednsCookie} {
			for _, source := range []string{clientAllowed, clientRefused} {
				wire := ednsQuery(t, "padded.example.", code)
				got := exchange(source, wire)
				reply := parseReply(t, got)
				if len(reply.Questions) != 1 || reply.ID != 0 || (reply.RCode == dnsmessage.RCodeRefused) != (source == clientRefused) {
					t.Fatalf("%s, option %d, client %s: reply %+v; want the answer, or REFUSED for %s", name, code, source, reply, clientRefused)
				}
				if name == "UDP" || name == "TCP" || code != ednsPadding {
					if want := len(wire) - 6; source == clientAllowed && len(got) != want || source == clientRefused && len(reply.Additionals) != 0 {
						t.Errorf("%s, option %d, client %s: the reply is %d bytes, %+v; want it unpadded", name, code, source, len(got), reply)
					}
					continue
				}
				if len(got) != 468 || len(reply.Additionals) != 1 {
					t.Fatalf("%s, client %s: the reply is %d bytes, %+v; want 468 with one OPT record", name, source, len(got), reply)
				}
				if opt := reply.Additionals[0].Body.(*dnsmessage.OPTResource); len(opt.Options) != 1 || opt.Options[0].Code != ednsPadding {
					t.Errorf("%s, client %s: the reply has the options %+v; want padding alone", name, source, opt.Options)
				}
			}
		}
	}
}
