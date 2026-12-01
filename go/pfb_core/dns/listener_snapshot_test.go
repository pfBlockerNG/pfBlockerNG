package dns

import (
	"encoding/base64"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// listenerValue is one `IP=BASE64` listener-interface value, as a flag takes it.
func listenerValue(ip, label string) string {
	return ip + "=" + base64.StdEncoding.EncodeToString([]byte(label))
}

// badListenerInterfaces are the entries that are skipped, whatever else is given.
var badListenerInterfaces = map[string]string{
	"base64 that is not base64":               "127.0.0.1=%%%",
	"base64 with its trailing bits set":       "127.0.0.1=TF==",
	"base64 with a carriage return in it":     "127.0.0.1=TE\rFO",
	"base64 of a label with a line feed":      "127.0.0.1=YmFkCg==",
	"no equals sign":                          "127.0.0.1",
	"no value at all":                         "",
	"an unspecified IPv4 address":             listenerValue("0.0.0.0", "bad"),
	"an unspecified IPv6 address":             listenerValue("::", "bad"),
	"an IPv6 address with a zone":             listenerValue("fe80::1%lo", "bad"),
	"an address in brackets":                  listenerValue("[::1]", "bad"),
	"an address with a port":                  listenerValue("127.0.0.1:53", "bad"),
	"an address with a prefix length":         listenerValue("127.0.0.1/8", "bad"),
	"an IPv4-mapped unspecified address":      listenerValue("::ffff:0.0.0.0", "bad"),
	"an IPv4-mapped IPv6 address with a zone": listenerValue("::ffff:127.0.0.1%lo", "bad"),
	"a label with a line feed":                listenerValue("127.0.0.1", "bad\nlabel"),
	"a label with a NUL":                      listenerValue("127.0.0.1", "bad\x00label"),
	"a label with a DEL":                      listenerValue("127.0.0.1", "bad\x7flabel"),
	"a label with a C1 control":               listenerValue("127.0.0.1", "bad\u0085label"),
	"a label that is not UTF-8":               listenerValue("127.0.0.1", string([]byte{0xff})),
	"a label with a zero-width joiner":        listenerValue("127.0.0.1", "bad\u200dlabel"),
	"a label with a left-to-right mark":       listenerValue("127.0.0.1", "bad\u200elabel"),
	"a label with a line separator":           listenerValue("127.0.0.1", "bad\u2028label"),
	"a label with a paragraph separator":      listenerValue("127.0.0.1", "bad\u2029label"),
}

// goodListenerLabels are text: the rule skips controls, format characters and line breaks, not what is not ASCII.
var goodListenerLabels = map[string]string{
	"ASCII":                  "LAN",
	"Latin letters":          "Län",
	"CJK":                    "日本",
	"a no-break space":       "a\u00a0b",
	"an empty label":         "",
	"quotes and a backslash": "LAN, \"quoted\" \\ café",
}

// interfaceTable is the table values make, by address text, and what was logged while it was made.
func interfaceTable(values ...string) (map[string]string, string) {
	var log []string
	got := map[string]string{}
	for ip, label := range listenerInterfaceTable(values, func(format string, args ...any) { log = append(log, fmt.Sprintf(format, args...)) }) {
		got[ip.String()] = label
	}
	return got, strings.Join(log, "\n")
}

// requireLogLine says the log has the line, whole.
func requireLogLine(t *testing.T, log, want string) {
	t.Helper()
	if !slices.Contains(strings.Split(log, "\n"), want) {
		t.Fatalf("the log has no line %q; log:\n%s", want, log)
	}
}

// requireSkipped says the log skips exactly these entries, each on a line of its own.
func requireSkipped(t *testing.T, log string, values ...string) {
	t.Helper()
	if n := strings.Count(log, "listener-interface "); n != len(values) {
		t.Fatalf("%d `listener-interface` lines in the log, want %d; log:\n%s", n, len(values), log)
	}
	for _, v := range values {
		if want := fmt.Sprintf("listener-interface %.64q skipped: ", v); !strings.Contains("\n"+log, "\n"+want) {
			t.Fatalf("the log has no line starting %q; log:\n%s", want, log)
		}
	}
}

// Labels that are text are applied, so that the skipped set above is not everything.
func TestListenerInterfaceLabelsThatAreTextAreApplied(t *testing.T) {
	for name, label := range goodListenerLabels {
		t.Run(name, func(t *testing.T) {
			got, log := interfaceTable(listenerValue("127.0.0.1", label))
			if want := map[string]string{"127.0.0.1": label}; !maps.Equal(got, want) {
				t.Fatalf("listener interfaces %q, want %q", got, want)
			}
			requireSkipped(t, log)
		})
	}
}

// An IP in any numeric spelling is keyed by its value: an IPv4-mapped address is the IPv4
// address and netip's text names the rest. Issue #3849.
func TestListenerInterfaceIPsAreKeyedByValue(t *testing.T) {
	for name, row := range map[string]struct{ spelling, key string }{
		"an IPv4-mapped IPv6 address":           {"::ffff:127.0.0.1", "127.0.0.1"},
		"an IPv6 address Go spells differently": {"::1.2.3.4", "::102:304"},
		"an IPv6 address in upper case":         {"2001:DB8::1", "2001:db8::1"},
	} {
		want := map[string]string{row.key: "LAN"}
		t.Run(name+" as a flag", func(t *testing.T) {
			cfg, logs := lifecycleConfig(t)
			cfg.listenerInterfaces = []string{listenerValue(row.spelling, "LAN")}
			srv, err := start(cfg, logs.logf)
			if err != nil {
				t.Fatalf("start with listener-interface %q: %v", row.spelling, err)
			}
			defer srv.shutdown()
			got := map[string]string{}
			if table := srv.g.listenerInterfaces.Load(); table != nil {
				for ip, label := range *table {
					got[ip.String()] = label
				}
			}
			if !maps.Equal(got, want) {
				t.Fatalf("listener interfaces %q, want %q", got, want)
			}
			requireSkipped(t, logs.text())
		})
	}
}

// Two spellings of one address are two rows for one address: the first is applied and the second is skipped as a duplicate.
func TestTheFirstOfTwoSpellingsOfOneListenerInterfaceAddressWins(t *testing.T) {
	for name, row := range map[string]struct{ first, second, key string }{
		"IPv4-mapped, then IPv4":      {"::ffff:127.0.0.1", "127.0.0.1", "127.0.0.1"},
		"IPv4, then IPv4-mapped":      {"127.0.0.1", "::ffff:127.0.0.1", "127.0.0.1"},
		"lower case, then upper case": {"2001:db8::1", "2001:DB8::1", "2001:db8::1"},
		"dotted, then netip":          {"::1.2.3.4", "::102:304", "::102:304"},
	} {
		t.Run(name, func(t *testing.T) {
			second := listenerValue(row.second, "second")
			got, log := interfaceTable(listenerValue("127.0.0.2", "kept"), listenerValue(row.first, "first"), second)
			if want := map[string]string{"127.0.0.2": "kept", row.key: "first"}; !maps.Equal(got, want) {
				t.Fatalf("listener interfaces %q, want %q", got, want)
			}
			requireSkipped(t, log, second)
			requireLogLine(t, log, fmt.Sprintf("listener-interface %.64q skipped: duplicate listener IP %s", second, row.key))
		})
	}
}

// An entry that is not valid is no reason to refuse the flags: the gateway starts and skips it. A good one needs no
// --dns-name either.
func TestBadListenerInterfaceFlagsAreNotRefusedByParse(t *testing.T) {
	values := maps.Clone(badListenerInterfaces)
	values["a good entry"] = listenerValue("127.0.0.1", "LAN")
	for name, value := range values {
		t.Run(name, func(t *testing.T) {
			cfg, err := parse(t, "--listener-interface", value)
			if err != nil || !slices.Equal(cfg.listenerInterfaces, []string{value}) {
				t.Fatalf("flag %q: listenerInterfaces %q, error %v, want the flag kept and no error", value, cfg.listenerInterfaces, err)
			}
		})
	}
}

// At start the good flags are applied, the first flag for an address wins, and each skipped flag is logged.
func TestStartSkipsBadListenerInterfaceFlagsAndAppliesTheGoodOnes(t *testing.T) {
	cfg, logs := lifecycleConfig(t)
	oversized := listenerValue("127.0.0.9", strings.Repeat("a", 65536))
	second := listenerValue("127.0.0.1", "second")
	cfg.listenerInterfaces = []string{listenerValue("127.0.0.1", "kept"), listenerValue("127.0.0.2", "Län"), listenerValue("127.0.0.3", "日本"), oversized}
	skipped := []string{oversized, second}
	for _, value := range badListenerInterfaces {
		cfg.listenerInterfaces = append(cfg.listenerInterfaces, value)
		skipped = append(skipped, value)
	}
	cfg.listenerInterfaces = append(cfg.listenerInterfaces, second)
	srv, err := start(cfg, logs.logf)
	if err != nil {
		t.Fatalf("a bad listener-interface flag must not stop the gateway: %v", err)
	}
	defer srv.shutdown()
	got := map[string]string{}
	for ip, label := range *srv.g.listenerInterfaces.Load() {
		got[ip.String()] = label
	}
	if want := map[string]string{"127.0.0.1": "kept", "127.0.0.2": "Län", "127.0.0.3": "日本"}; !maps.Equal(got, want) {
		t.Fatalf("listener interfaces %q, want %q", got, want)
	}
	requireSkipped(t, logs.text(), skipped...)
}
