package dns

import (
	"bytes"
	"encoding/binary"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// Scenario (#6303): on an encrypted transport a client that supports EDNS gets a padded reply, and no other client does.
//
// Given each listener, when a client asks with the Padding option, with another option, and without EDNS, then the reply on DoT, DoH and
// DoQ to the first two is 468 bytes (RFC 8467), the answer and the padding, whoever made it: the decider, or the gateway that refuses
// the client. Any other reply is the answer as it was made.
func TestAnEDNSQueryOnAnEncryptedTransportGetsAPaddedReply(t *testing.T) {
	m := newTLSMaterial(t)
	r := newRig(t, rigConfig{acl: aclMixed})
	noEDNS := buildQuery(t, 0, "padded.example.", true)
	r.autoAnswer(func(q decidedQuery) []byte {
		if len(q.wire) == len(noEDNS) {
			return echoAnswer(q)
		}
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
		for asked, wire := range map[string][]byte{"padding": ednsQuery(t, "padded.example.", ednsPadding), "cookie": ednsQuery(t, "padded.example.", ednsCookie), "no EDNS": noEDNS} {
			for _, source := range []string{clientAllowed, clientRefused} {
				got := exchange(source, bytes.Clone(wire))
				reply := parseReply(t, got)
				if len(reply.Questions) != 1 || reply.ID != 0 || (reply.RCode == dnsmessage.RCodeRefused) != (source == clientRefused) {
					t.Fatalf("%s, %s, client %s: reply %+v; want the answer, or REFUSED for %s", name, asked, source, reply, clientRefused)
				}
				if name == "UDP" || name == "TCP" || asked == "no EDNS" {
					want, records := len(wire), 0
					if asked != "no EDNS" {
						want, records = want-6, 1 // a query with an OPT record gets one back, without padding (RFC 6891, section 6.1.1)
					}
					if source == clientAllowed && len(got) != want || len(reply.Additionals) != records {
						t.Errorf("%s, %s, client %s: the reply is %d bytes, %+v; want it unpadded, with %d OPT records", name, asked, source, len(got), reply, records)
						continue
					}
					if records == 1 && len(reply.Additionals[0].Body.(*dnsmessage.OPTResource).Options) != 0 {
						t.Errorf("%s, %s, client %s: the reply has the options %+v; want none", name, asked, source, reply.Additionals[0].Body)
					}
					continue
				}
				if len(got) != 468 || len(reply.Additionals) != 1 {
					t.Errorf("%s, %s, client %s: the reply is %d bytes, %+v; want 468 with one OPT record", name, asked, source, len(got), reply)
					continue
				}
				if opt := reply.Additionals[0].Body.(*dnsmessage.OPTResource); len(opt.Options) != 1 || opt.Options[0].Code != ednsPadding {
					t.Errorf("%s, %s, client %s: the reply has the options %+v; want padding alone", name, asked, source, opt.Options)
				}
			}
		}
	}
}
