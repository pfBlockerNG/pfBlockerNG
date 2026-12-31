package dns

import (
	"maps"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

// issue #3848: pfB-DNS never fails to start. What the gateway can serve without, it serves without, and the applied status (GetDNSStatus)
// lists each part it serves without (docs/misc/dns-gateway-transports.md, "Applied status").

// degradedParts is the closed set of parts the status lists, in the order it lists them, each at most once.
var degradedParts = []string{"dnsbl", "dnsbl_settings", "dns_name", "ddr", "tls_certificate", "statistics"}

const degradedReasonMax = 300 // bytes

// degradedReasonNone is the reason of a part with nothing printable left in its reason: the status rejects an empty one.
const degradedReasonNone = "no reason given"

// statusDegraded is one part the gateway serves without, and why in one line.
type statusDegraded struct {
	Part   string `json:"part"`
	Reason string `json:"reason"`
	reason.Why
}

// nameAndDDR builds the DNS name's answerer and DDR from the flags. What they cannot make is served without, logged, and
// returned in lost by part: a name or an answer table that is no good leaves no name answers, and DDR with it (DDR names the
// name); a --ddr that cannot be built, or --ddr-doh-443 without --ddr, leaves DDR off.
func nameAndDDR(cfg config, secure *tlsListeners, logf func(format string, args ...any)) (names *nameAnswers, d *ddr, lost map[string]string) {
	lost = map[string]string{}
	lose := func(part, what, reason string) {
		logf("%s not served: %s", what, reason)
		lost[part] = reason
	}
	var err error
	switch {
	case cfg.dnsName != "":
		if names, err = newNameAnswers(cfg.dnsName, cfg.nameAnswers); err != nil {
			lose("dns_name", "DNS name", err.Error())
		}
	case len(cfg.nameAnswers) > 0:
		lose("dns_name", "DNS name", "--dns-name-answer needs --dns-name")
	}
	switch {
	case !cfg.ddr:
		if len(cfg.ddrDoH443) > 0 {
			lose("ddr", "DDR", "--ddr-doh-443 needs --ddr")
		}
	case cfg.dnsName == "":
		lose("ddr", "DDR", "--ddr needs --dns-name")
	case names == nil:
		lose("ddr", "DDR", "--ddr needs a --dns-name that can be served")
	default:
		if d, err = ddrOnListeners(cfg, secure); err != nil {
			lose("ddr", "DDR", err.Error())
		}
	}
	return names, d, lost
}

// degraded is what the gateway serves without now: its own start-time losses, the decider's and the certificate store's, each
// part once (the first to name it wins: the gateway's dnsbl is the first boot's error), in degradedParts' order.
func (c *statusView) degraded() []statusDegraded {
	lost := map[string]statusDegraded{}
	lose := func(part, why string, code reason.Why) {
		if _, listed := lost[part]; !listed {
			lost[part] = statusDegraded{part, degradedReason(why), degradedCode(code)}
		}
	}
	for part, why := range c.lost {
		lose(part, why, reason.Why{}) // a flag that does not go with another, which only a client's mistake can cause
	}
	for _, p := range c.frontend.Degraded() {
		lose(p.Part, p.Reason, p.Why)
	}
	if c.certs != nil && c.certs.cert.Load() == nil {
		lose("tls_certificate", c.certs.missing.Message, c.certs.missing.Why())
	}
	rows := []statusDegraded{}
	for _, part := range degradedParts {
		if row, listed := lost[part]; listed {
			rows = append(rows, row)
		}
	}
	return rows
}

// degradedReason is reason as the status carries it: one line, with every character of Unicode category C (control, format,
// private use, surrogate, unassigned) dropped, as PHP's `\p{C}` check of a status reason rejects them, and no bytes that are no
// UTF-8, which JSON would widen; cut to degradedReasonMax bytes where a character ends, and degradedReasonNone if nothing is left.
func degradedReason(reason string) string {
	reason = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.C, r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(reason, ""))
	if len(reason) > degradedReasonMax {
		cut := degradedReasonMax
		for !utf8.RuneStart(reason[cut]) {
			cut--
		}
		reason = reason[:cut]
	}
	if reason == "" {
		return degradedReasonNone
	}
	return reason
}

// degradedCode is why with each text among its values as degradedReason carries a reason: they are parts of it.
func degradedCode(why reason.Why) reason.Why {
	values := maps.Clone(why.ReasonParams) // the decider's own, which every status reads
	for name, value := range values {
		if text, ok := value.(string); ok {
			values[name] = degradedReason(text)
		}
	}
	why.ReasonParams = values
	return why
}
