# DNS trace

Scope: what pfB-DNS would answer to one hypothetical query, and why (issue #4299). Load when: changing the trace, or the order in which
pfB-DNS decides a query. Core calls it for the domains of
`LookupListed`, and for `SimulateTraffic` (`docs/misc/core-api-protocol.md`, issue #4300).

## How it stays true

The trace runs the code that answers clients: it is not a second evaluator.

| Part | Code | What the trace uses |
| --- | --- | --- |
| The composition | `Gateway.Trace` (`go/pfb_core/dns/trace.go`) | `gateway.judge` (the Resolver ACL, DDR, the DNS name and the local records served now) and `gateway.decided` (the decider within the time of a query), through which every client's query goes (issue #6177) |
| The clients | `Generation.Explain` (`go/pfb_core/clientpolicy`), through `pfbDNS.tracer` | the function that `Resolve` uses, which also says why a policy does not apply |
| The decider | `Frontend.Trace` (`go/pfb_core/dns/decider/trace.go`) | `Frontend.Resolve` on a module of its own, with the snapshot, the settings and the unlocks served now |
| The forwarder | `Router.Tracer` (`go/pfb_core/dns/forward/trace.go`) | a router of its own, with copies of what the served one knows of its servers |

What allowed or blocked a name, how strong that is and whether it is temporary is the decision's own record (`dnsblDecision`): the trace
looks nothing up again.

A trace that its caller cancels, or that ends as pfB-DNS stops, is an error: it says nothing about the client's answer. So is one in
which the decider panics, where a client gets SERVFAIL; both write the same line to the log.

One snapshot serves the whole trace, also when an Update ends meanwhile.

A trace writes no log row, counter, IDN alert or slow-regex warning, opens no pinhole, and stores nothing in the decision cache, the reply
cache, the servers' health or the neighbour table's memory. A reply that is in the reply cache is used, as it is for a client whose query
has RD set and DO, AD and CD clear: the cache keeps the replies to other clients apart.

**The upstream queries are real.** Unbound and the DNS servers see them, Unbound with the client's address, and Unbound may cache the answers.
Unbound logs and rate-limits such a query as that client's. A trace has connections of its own, so on a slow link the handshake can cost it an
answer that a client gets. With `NoUpstream` nothing is sent, and the reply cache is not read.

Nothing limits how many traces run at once: the caller has to.

## The query

`TraceQuery`: the name (an IDN in its `xn--` form), the type (A by default), the client, the transport, the address asked (the listener) and
`NoUpstream`. With `IgnoreTemporary` it says what the answer would be without anything temporary: the unlocks, the locks, and what DNSBL
Control's commands changed (a bypass, or blocking switched off). `SimulateTraffic` asks that second question where a lock covers a blocked
name, to know whether the lock alone blocks it. When DNSBL hides the addresses of the name, `Trace.Withheld` has them, which takes one upstream query that a client's would not when the
name was not resolved; no step changes. `pfbDNS.tracer` takes the time, for all the queries of one call. The time applies to the Schedules of Group Policies alone: settings, temporary unlocks,
DNSBL Control and the servers are those of now. Without a client, Baseline alone applies and Unbound is asked as 127.0.0.1.

The answer is the whole one, which a UDP client may get only after it asked again over TCP. A trace has as long as a client's query: twice
the upstream timeout and one second.

## The segments

The segments are in this order. A step that ends the query is followed by `answer`, which is always last. Each has a `status` (`pass`,
`alert`, `blocked`, `skipped`, `unknown`, `error`), a `code`, its `params` and its `details`.

| Segment | Codes | Details |
| --- | --- | --- |
| `access` | `allowed`; `denied` and `refused` (blocked) end the trace; `no_client` (skipped); `listener_needed` (unknown): only the address asked decides whether the client is allowed; `not_serving` (unknown, `state`) ends it | |
| `own_answer` | `none`; `answered` (`by`: `ddr`, `dns_name`, `local_record`) ends the trace; `listener_needed` (unknown, `by`) ends it | |
| `clients` | `policies`; `bypassed` (`by`: `list`, `control`); `blocking_off`; `no_client`, `dnsbl_off` (skipped); `mac_unknown`, `no_snapshot` (unknown, or skipped where the client gets SERVFAIL for it) | `TracedClient`: the User, the User Groups, the policies in order, and each other policy with why it does not apply (`disabled`, `missing`, `not-in-group`, `outside-schedule`) |
| `layers` | `no_match`; `listed` (`policy`, `rule`): a list holds the name, but an allow rule, an unlock or DNSBL Control lets it through; `idn_alert` (alert); `block`, `noaaaa` (blocked), `permit`, `safesearch`, `bypass` (each with `policy`, and with `rule` where one decided); `bypassed`, `blocking_off`, `dnsbl_off` (skipped); `no_snapshot` (`reason`: unknown before the first Update, else an error: the client gets SERVFAIL); `control_command` (unknown): the deprecated DNS-TXT control command, which a trace does not run | a `decider.LayerTrace` for each layer asked; the one with an `action` decided. The entry that matched with its feed and group, what permits it, how strong the rule that decides is (`strength`: 1 a feed or TOP1M, 2 a setting, 3 the user, a temporary unlock included), `temporary` (`unlock`: a temporary unlock allows it, where no Permit of the policy does; `lock`: a temporary lock took away what would), the domain whose lock beats any allow of a blocked name, the setting (`feature`) of a SafeSearch redirect, the features that an earlier policy turned off |
| `resolution` | `answered` (`route`, `rcode`); `local` (the same: pfB-DNS does not forward the name, issue #4357); `not_needed`, `resolve_off` (skipped); `no_answer`, `timeout`, `rcode` (error) | `Resolution`: each query sent, its route and the servers asked, the records, the chain of CNAMEs |
| `cname` | as `layers`, for the CNAME targets, `dnsbl_off` and `no_snapshot` included; `not_resolved`, `no_cname`, `decided_before`, `validation_off`, `not_judged` (skipped); `loop`, `too_long` (alert) | a `decider.AliasTrace` for each target and layer |
| `answer` | `answered`, `nodata`, `nxdomain`, `redirected`; `blocked`, `refused`, `no_reply` (blocked); `rcode` (error); `unknown` (`because`: the segments) | `Answer`: the RCODE, the records, the addresses, the policy, action and rule that decided, the generation of the DNSBL snapshot |

`not_judged`: CNAME Validation is on, but the decider judges no target of this answer: a CNAME that is its only record, the answer of a PTR
query under `in-addr.arpa`, a DS or DNSKEY answer of a name that only an exact-match entry lists, or, where Baseline alone applies, any answer
while blocking is switched off. For such a name or type, `layers` says `no_match` also when a list holds the name. `too_long`: `chain` ends
after 16 CNAMEs, whatever the client gets. The details still have every target that the decider judged.

`unknown` means that Core cannot say what the step would do. The answer then is `unknown` too, and its details are what is known so far.
`mac_unknown`: a User is identified by a MAC address, and the client's is not in the neighbour table. The client may be that User.
