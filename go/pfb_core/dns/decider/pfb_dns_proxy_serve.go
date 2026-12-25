// Ported from serve_decisions and parse_args' flag rule of src/usr/local/pkg/pfblockerng/dns_proxy/pfb_dns_proxy.py (removed in #3791),
// with the decision protocol and its socket left out: the gateway calls Resolve in its own process. Open is what
// serve_decisions did before it served (the module boot, the reply log), Close its `finally`. The upstream observer went in #4303.
package decider

import (
	"errors"
	"net/netip"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Options are what the decider is opened with: the flags of pfb_dns_proxy.py (removed in #3791) and, since #4303, what Core
// gives it.
type Options struct {
	StatsDir  string // the folder of the statistics databases the module counts into
	NoModule  bool   // boot no module: every query is forwarded (Python --no-module)
	ReplyLog  bool   // with NoModule: log each relayed reply to dns_reply.log (Python --reply-log)
	LogDir    string // where the module and the reply log write dnsbl.log and dns_reply.log; "" writes no file (#5010)
	MaxmindDB string // the GeoIP country database DNS Reply Logging reads; empty = none
	Snapshot  string // the DNSBL snapshot file the Update worker writes, loaded at Open and by Reload
	// DNS and Policy are Core's dns and policy/dnsbl projections; Unlocks the temporary unlocks and locks Core holds.
	DNS, Policy map[string]any
	Unlocks     []dnsbl.Unlock
	// PoliciesOf gives the IDs of the Group Policies that apply to a client now, in order, by the snapshot's Policies.Clients. It is
	// asked once for each query of a snapshot that has policies. nil: none applies to anyone.
	PoliciesOf func(clients []byte, client netip.Addr) []string
	// Published is told each time that queries are decided by something new, a control command and its end included, so that Bypass may
	// answer something else; it must not wait. nil: nobody is.
	Published func()
	// Logf is where the module says which snapshot it serves (Core's log); nil: nowhere.
	Logf func(format string, args ...any)
	// Rows also gets each row of dnsbl.log and dns_reply.log, its line and its columns, which it may keep; it must not wait, as a
	// query does. nil: nobody does.
	Rows func(line string, columns []string)
	// RowsOnly has Rows alone get them, without their line: neither log is written (#4980).
	RowsOnly bool
}

// Open boots the decider: the module (unless NoModule), then the reply log (ReplyLog). A flag combination argparse refuses
// (ReplyLog without NoModule) or a module that cannot initialise is the returned error, with nothing left running. A reply
// log that cannot be opened is logged once and the decider serves without it: DNS must not go down with it.
func Open(opts Options) (*Frontend, error) {
	if opts.ReplyLog && !opts.NoModule {
		return nil, errors.New("--reply-log needs --no-module: the module logs its own replies")
	}
	noLogDir.Store(opts.LogDir == "")
	var module *pfbUnbound
	if !opts.NoModule {
		var err error
		if module, err = initModule(opts); err != nil {
			return nil, err
		}
	}
	f := newFrontend(module)
	if opts.ReplyLog {
		f.replyLog = openReplyLog(opts)
	}
	return f, nil
}

// Close shuts down what Open started, in serve_decisions's `finally` order: the module deinits, the reply log closes. The waits
// for the reload, control and query watchers are each bounded by watcherStopWait, and the one for the
// database worker by dbStopWait: what does not stop in time is logged and left. The log writer's stop (it writes what is
// queued), the database close and the GeoIP reader's close (it waits for the lookups in flight) wait without a bound. Close is
// idempotent. A query still inside Resolve when Close runs (the gateway closes the decider after its drain bound, whatever a
// query is doing) is safe: it writes no log row, its counter write finds the database closed, and a GeoIP lookup of it
// finishes before the reader closes.
func (f *Frontend) Close() {
	f.closeOnce.Do(func() {
		if f.module != nil {
			f.module.deinit()
		}
		if f.replyLog != nil {
			f.replyLog.closeReplyLog()
		}
	})
}
