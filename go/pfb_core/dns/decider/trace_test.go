package decider

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// tracesIn is the trace of a query by client, "" for none, for what policies say.
func tracesIn(t *testing.T, f *Frontend, client, name string, qtype uint16, fwd forward, policies func([]byte, netip.Addr) []string) Trace {
	t.Helper()
	return f.Trace(qtypeWire(t, name+".", qtype), client, fwd, policies, false)
}

// said is a trace in short: each layer, each alias judged, and what decided.
func said(tr Trace) string {
	var out []string
	name := func(n NameTrace) string {
		text := ""
		if n.Match != nil {
			text = fmt.Sprintf("[%s %s %s]", n.Match.Entry, n.Match.Feed, n.Match.Group)
		}
		if n.Blocked {
			text += "[blocked]"
		}
		if n.Permit != "" {
			text += "[permit " + n.Permit + "]"
		}
		if n.Temporary != "" {
			text += "[" + n.Temporary + "]"
		}
		return text
	}
	for _, l := range tr.Layers {
		text := l.Policy + ":" + l.Action + ":" + l.Rule + name(l.NameTrace)
		if l.Alert != nil {
			text += "[alert " + l.Alert.Feed + "]"
		}
		for _, o := range l.Off {
			text += "[" + o.Feature + " off by " + o.Policy + "]"
		}
		if l.Redirect != "" {
			text += "[to " + l.Redirect + "]"
		}
		out = append(out, text)
	}
	for _, a := range tr.Aliases {
		out = append(out, "alias "+a.Policy+":"+a.Name+name(a.NameTrace))
	}
	return strings.Join(append(out, "= "+tr.Decided.Policy+":"+tr.Decided.Action+":"+tr.Decided.Rule), ", ")
}

// everyMechanism is a Baseline and three clients' policies that end the evaluation, or go on, in each way there is.
func everyMechanism() *layered {
	b := baseline("ads.example", "spared.example", "tracker.example")
	b.dns["noAaaa"], b.dns["noAaaaList"], b.dns["cnameValidation"] = true, listOf("domain", "v4.example"), true
	b.permits(".spared.example")
	b.set.SafeSearch = search
	b.with(kid, layer("p.first", []string{"games.example"}, func(l *Layer) {
		l.Off = FeatureSafeSearch
		l.own("Patterns", "regex", "permit", `000001 ^cdn\.example$`)
	}))
	b.with(kid, layer("p.second", []string{"fine.example"}, func(l *Layer) {
		l.DNS["cnameValidation"], l.DNS["idnMode"], l.DNS["idnBlockMalicious"] = true, "confusable", false
		l.permits("fine.example")
	}))
	b.with(parent, layer("p.alias", nil, func(l *Layer) { l.DNS["cnameValidation"] = true; l.permits("tracker.example") }))
	b.with("192.0.2.13", layer("p.lead", nil, nil)).with("192.0.2.13", Layer{ID: "p.bypass", Bypass: true})
	return b
}

// Scenario (#4299): a trace says what each layer decides of a name and of its aliases, and by which rule, feed and group; its answer is,
// byte for byte, what the same client gets for the same question, by every mechanism.
func TestATraceSaysWhatEachLayerDecidesAndEndsInTheClientsAnswer(t *testing.T) {
	const bypassed, overruled = "192.0.2.13", "192.0.2.14"
	b := everyMechanism()
	b.with(overruled, layer("p.top", []string{"ads.example", "tracker.example"}, func(l *Layer) { l.DNS["cnameValidation"] = true }))
	b.with(overruled, layer("p.permits", nil, func(l *Layer) { l.DNS["cnameValidation"] = true; l.permits("ads.example") }))
	f := b.open(t)
	base := "[ads.example Base DNSBL_Base][blocked]"
	tracker := "[tracker.example Base DNSBL_Base]"
	off := "[safeSearch off by p.first]"
	for _, c := range []struct {
		client, name string
		qtype        uint16
		want         string
	}{
		{kid, "games.example", RR_TYPE_A, "p.first:block:games.example[games.example Kids DNSBL_Kids][blocked], p.second::, ::" + off + ", = p.first:block:games.example"},
		{overruled, "ads.example", RR_TYPE_A, "p.top::[ads.example Kids DNSBL_Kids][blocked], p.permits:permit:ads.example[permit ads.example], = p.permits:permit:ads.example"},
		{overruled, "shop.example", RR_TYPE_A, "p.top::, p.permits::, ::, alias p.top:tracker.example[tracker.example Kids DNSBL_Kids][blocked], alias p.permits:tracker.example, alias :tracker.example" + tracker + "[blocked], = p.top:block:tracker.example"},
		{kid, "cdn.example", RR_TYPE_A, "p.first:permit:Patterns#regex_1[permit Patterns#regex_1], = p.first:permit:Patterns#regex_1"},
		{kid, "fine.example", RR_TYPE_A, "p.first::, p.second:permit:fine.example[fine.example Kids DNSBL_Kids][permit fine.example], = p.second:permit:fine.example"},
		{kid, "ads.example", RR_TYPE_A, "p.first::, p.second::, :block:ads.example" + base + off + ", = :block:ads.example"},
		{kid, "a.spared.example", RR_TYPE_A, "p.first::, p.second::, :permit:.spared.example[permit .spared.example]" + off + ", = :permit:.spared.example"},
		{kid, "spared.example", RR_TYPE_A, "p.first::, p.second::, :permit:.spared.example[spared.example Base DNSBL_Base][permit .spared.example]" + off + ", = :permit:.spared.example"},
		{kid, "v4.example", RR_TYPE_AAAA, "p.first::, p.second::, :noaaaa:v4.example" + off + ", = :noaaaa:v4.example"},
		{kid, "search.example", RR_TYPE_A, "p.first::, p.second::, ::" + off + ", = ::"},
		{other, "search.example", RR_TYPE_A, ":safesearch:search.example[to " + safe + "], = :safesearch:search.example"},
		{"", "search.example", RR_TYPE_A, ":safesearch:search.example[to " + safe + "], = :safesearch:search.example"},
		{other, "search.example", RR_TYPE_AAAA, ":safesearch:search.example[to 2001:db8::80], = :safesearch:search.example"},
		{other, "redirect.example", RR_TYPE_A, ":safesearch:redirect.example[to strict.example], alias :strict.example, = :safesearch:redirect.example"},
		{other, "doh.example", RR_TYPE_A, ":safesearch:doh.example, = :safesearch:doh.example"},
		{kid, "xn--pple-43d.example", RR_TYPE_A, "p.first::, p.second::[alert " + IDN_FEED_MALICIOUS + "], ::" + off + ", = ::"},
		{kid, "shop.example", RR_TYPE_A, "p.first::, p.second::, ::" + off + ", alias p.second:tracker.example, alias :tracker.example" + tracker + "[blocked], = :block:tracker.example"},
		{parent, "shop.example", RR_TYPE_A, "p.alias::, ::, alias p.alias:tracker.example[permit tracker.example], = p.alias:permit:tracker.example"},
		{bypassed, "ads.example", RR_TYPE_A, "p.lead::, = p.bypass:bypass:"},
		{other, "ads.example", 15, ":block:ads.example" + base + ", = :block:ads.example"},
	} {
		got := tracesIn(t, f, c.client, c.name, c.qtype, upstream(t), func(_ []byte, a netip.Addr) []string { return b.of[a.String()] })
		if text := said(got); text != c.want {
			t.Errorf("%q asks %s type %d:\n got %s\nwant %s", c.client, c.name, c.qtype, text, c.want)
		}
		live := f.Resolve(qtypeWire(t, c.name+".", c.qtype), c.client, upstream(t), "TCP", "", "")
		if !slices.Equal(got.Reply, live) {
			t.Errorf("%q asks %s type %d: the trace ends in %x, the client gets %x", c.client, c.name, c.qtype, got.Reply, live)
		}
	}
}

// Scenario (#6162): a policy turns TOP1M off beside another feature; the trace of Baseline names both, and the policy that did it.
func TestATraceNamesTOP1MAmongTheFeaturesThatAreOff(t *testing.T) {
	b := baseline("popular.example")
	b.set.Feeds[0].Top1m, b.set.Top1mEnabled, b.set.Top1m, b.set.SafeSearch = true, true, []string{"popular.example"}, search
	b.with(kid, layer("p.kid", nil, func(l *Layer) { l.Off = FeatureTop1m | FeatureSafeSearch }))
	got := said(tracesIn(t, b.open(t), kid, "popular.example", RR_TYPE_A, upstream(t), func(_ []byte, a netip.Addr) []string { return b.of[a.String()] }))
	if want := "[safeSearch off by p.kid][top1m off by p.kid]"; !strings.Contains(got, want) {
		t.Errorf("the trace says %s, want it to hold %s", got, want)
	}
}

// Scenario (#4299): traces leave no row, counter, verdict, slow-regex warning or IDN alert behind, where queries leave each of them; and
// a verdict that is in the decision cache is not taken for the trace's.
func TestTracesLeaveNothingBehind(t *testing.T) {
	b := everyMechanism()
	f := b.open(t)
	m := f.module
	t.Chdir(t.TempDir()) // where a module without a log folder would write
	m.regexRuntime.timedSearch = func(re *regexp.Regexp, name string) (bool, float64) {
		return re.MatchString(name), 2 * REGEX_WARN_MS_DEFAULT
	}
	pyErrors := func() string {
		stderrRedirect.mu.Lock()
		defer stderrRedirect.mu.Unlock()
		return stderrRedirect.last
	}
	left := func() string {
		b.rowsMu.Lock()
		defer b.rowsMu.Unlock()
		return fmt.Sprint(len(m.decisionDB.items), len(b.rows), len(m.regexRuntime.warned), m.dnsblLast != nil, m.snapshot.Load().gen, f.silence.seen, pyErrors())
	}
	names := []string{"games.example", "cdn.example", "ads.example", "shop.example", "xn--pple-43d.example"}
	logs := captureLog(t)
	short := func(wire []byte) []byte { // an AAAA record that is no address
		return replyTo(t, wire, 0, dnswire.RR{Name: "short.example.", Rtype: RR_TYPE_AAAA, Rclass: dnswire.CLASS_IN, TTL: 60, Rdata: []byte{1}})
	}
	shortWire := qtypeWire(t, "short.example.", RR_TYPE_AAAA)
	policies := func(_ []byte, a netip.Addr) []string { return b.of[a.String()] }
	before := left()
	for _, name := range names {
		for _, fwd := range []forward{upstream(t), func([]byte) []byte { return nil }} {
			tracesIn(t, f, kid, name, RR_TYPE_A, fwd, policies)
		}
	}
	tracesIn(t, f, other, "short.example", RR_TYPE_AAAA, short, nil)
	if after := left(); after != before || logs.String() != "" {
		t.Errorf("the traces left %s, before them %s, and logged %q", after, before, logs)
	}
	f.Resolve(shortWire, other, short, "TCP", "", "")
	if f.Resolve(shortWire, other, func([]byte) []byte { return nil }, "TCP", "", ""); logs.String() == "" || !strings.Contains(pyErrors(), "compress IPv6") {
		t.Errorf("the queries logged %q and %q, so this test shows nothing of the logs", logs, pyErrors())
	}
	for _, name := range names {
		asks(t, f, kid, name, RR_TYPE_A)
	}
	for _, file := range []string{"dnsbl.log", "dns_reply.log"} {
		if _, err := os.Stat(file); err == nil {
			t.Errorf("a trace wrote %s", file)
		}
	}
	if len(m.decisionDB.items) == 0 || len(b.rows) < len(names)+1 || len(m.regexRuntime.warned) == 0 {
		t.Error("the queries left nothing behind, so this test shows nothing")
	}
	if got := tracesIn(t, f, kid, "xn--pple-43d.example", RR_TYPE_A, upstream(t), policies); len(got.Layers) < 2 || got.Layers[1].Alert == nil {
		t.Errorf("after a query of the same name, the trace is %s", said(got))
	}
}

// Scenario (#4299): the administrator unlocks a name for a time, or locks one that is allowed. The trace says so of the layers whose
// verdict that changed, and of no other.
func TestATraceNamesATemporaryUnlockOrLock(t *testing.T) {
	b := baseline("ads.example", "spared.example", "listed.example")
	b.permits("spared.example")
	b.with(kid, layer("p.kid", []string{"ads.example"}, func(l *Layer) { l.permits("listed.example") }))
	f := b.open(t)
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "ads.example"}, {Domain: "spared.example", Lock: true}, {Domain: "listed.example", Lock: true}, {Domain: "free.example", Lock: true}})
	entry := func(name, feed string) string { return "[" + name + " " + feed + " DNSBL_" + feed + "]" }
	for name, want := range map[string]string{
		"ads.example":    "p.kid::" + entry("ads.example", "Kids") + "[permit ads.example][unlock], ::" + entry("ads.example", "Base") + "[permit ads.example][unlock], = ::",
		"spared.example": "p.kid::, :block:spared.example" + entry("spared.example", "Base") + "[blocked][lock], = :block:spared.example",
		"listed.example": "p.kid::[lock], :block:listed.example" + entry("listed.example", "Base") + "[blocked], = :block:listed.example",
		"free.example":   "p.kid::, ::, = ::",
	} {
		if got := said(tracesIn(t, f, kid, name, RR_TYPE_A, upstream(t), func([]byte, netip.Addr) []string { return b.of[kid] })); got != want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, want)
		}
	}
}

// Scenario (#4299): DNSBL Control switched blocking off, or a bypass was given to one client, or the settings have one on their list.
func TestATraceSaysThatBlockingIsOffOrTheClientBypassed(t *testing.T) {
	b := baseline("ads.example")
	b.dns["groupPolicy"], b.dns["groupPolicyBypassList"] = true, listOf("cidr", other)
	b.dns["control"] = true
	f := b.open(t)
	control := func(command ...string) {
		t.Helper()
		if ok, text, err := f.Control(command...); !ok || err != nil {
			t.Fatal(command, text, err)
		}
	}
	trace := func(client string) string {
		tr := tracesIn(t, f, client, "ads.example", RR_TYPE_A, upstream(t), nil)
		return fmt.Sprint(tr.Bypass, " ", tr.BlockingOff, " ", len(tr.Layers), " ", tr.Decided.Action)
	}
	for _, c := range []struct{ client, want string }{{kid, " false 1 block"}, {other, "list false 0 bypass"}} {
		if got := trace(c.client); got != c.want {
			t.Errorf("%s: %q, want %q", c.client, got, c.want)
		}
	}
	control("addbypass", kid)
	if got := trace(kid); got != "control false 0 bypass" {
		t.Errorf("with a bypass for the client: %q", got)
	}
	control("removebypass", kid)
	control("disable")
	if got := trace(kid); got != " true 1 " {
		t.Errorf("with blocking off: %q", got)
	}
}

// Scenario (#4299): what cannot be known is not taken for "nothing blocks": no snapshot is loaded, or the decider has no module.
func TestATraceSaysThatNoSnapshotIsLoaded(t *testing.T) {
	b := baseline("ads.example")
	b.path = filepath.Join(t.TempDir(), "dnsbl.snapshot")
	f := openOK(t, Options{LogDir: testLogDir, StatsDir: t.TempDir(), Snapshot: b.path, DNS: b.dns, Policy: b.policy, RowsOnly: true})
	if tr := tracesIn(t, f, kid, "ads.example", RR_TYPE_A, upstream(t), nil); tr.Unbuilt == "" || tr.NoModule {
		t.Errorf("without a snapshot file: %+v", tr)
	}
	loaded := baseline("ads.example").open(t)
	if tr := tracesIn(t, loaded, kid, "ads.example", RR_TYPE_A, upstream(t), nil); tr.Unbuilt != "" || tr.Generation != loaded.module.snapshot.Load().gen {
		t.Errorf("with one: %+v", tr)
	}
	none := openOK(t, Options{LogDir: testLogDir, StatsDir: t.TempDir(), NoModule: true})
	if tr := tracesIn(t, none, kid, "ads.example", RR_TYPE_A, upstream(t), nil); !tr.NoModule || tr.Reply == nil || !reflect.DeepEqual(tr.Decided, Decided{}) {
		t.Errorf("without the module: %+v", tr)
	}
}

// Scenario (#4299): an Update ends while a trace waits for Unbound. The aliases are judged by the snapshot and the policies the name was.
func TestATraceKeepsItsSnapshotAndPolicies(t *testing.T) {
	b := baseline("tracker.example")
	b.dns["cnameValidation"] = true
	b.with(kid, layer("p.kid", nil, nil))
	f := b.open(t)
	asked := 0
	policies := func([]byte, netip.Addr) []string { asked++; return b.of[kid] }
	ask := upstream(t)
	tr := tracesIn(t, f, kid, "shop.example", RR_TYPE_A, func(wire []byte) []byte {
		b.set.Feeds, b.layers = nil, nil
		b.write(t)
		if err := f.Reload(nil); err != nil {
			t.Fatal(err)
		}
		return ask(wire)
	}, policies)
	if tr.Decided.Action != "block" || asked != 1 || tr.Generation == f.module.snapshot.Load().gen {
		t.Errorf("%s, by generation %d of %d, the policies asked %d times", said(tr), tr.Generation, f.module.snapshot.Load().gen, asked)
	}
	if got := asks(t, f, kid, "shop.example", RR_TYPE_A); got == "block" {
		t.Error("the Update changed nothing, so this test shows nothing")
	}
}

// Scenario (#4299): a feed's exception allows a name in Baseline, where the TOP1M list, which holds the name too, permits nothing. The trace
// names the exception.
func TestATraceNamesNoTOP1MInBaseline(t *testing.T) {
	b := baseline("cdn.example", "@@||cdn.example^")
	spared := feedOf("Spared", "||zone.example^")
	spared.Top1m = true
	b.set.Feeds = append(b.set.Feeds, spared)
	b.set.Top1mEnabled, b.set.Top1m = true, []string{"cdn.example"}
	f := b.open(t)
	if f.module.snapshot.Load().top1m == nil {
		t.Fatal("Baseline holds no TOP1M list, so this test shows nothing")
	}
	tr := tracesIn(t, f, other, "cdn.example", RR_TYPE_A, upstream(t), nil)
	if l := tr.Layers[0]; l.Permit == "" || l.Permit == "TOP1M" {
		t.Errorf("the trace says %s", said(tr))
	}
}
