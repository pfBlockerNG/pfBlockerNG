// pfb-core, the pfBlockerNG Core daemon (map #3813): the platform-neutral business logic behind a versioned HTTP+JSON API
// that the co-located pfSense layer (PHP, native curl) calls over a Unix socket. docs/misc/core-api-protocol.md is the contract.
//
//	pfb-core --socket PATH [--socket-group GROUP] --state-dir DIR [--jobs-socket PATH] [--spoa-socket PATH [--spoa-socket-group GROUP]] [--settings-backend-cmd PATH | --settings-file PATH] [--update-cmd PATH --update-loop] [--main-log PATH] [--db-dir PATH] [--geoip-dir PATH] [--cc-dir PATH] [--log-dir PATH] [--asn-table PATH] [--maintenance-cmd PATH] [--metrics-cmd PATH] [--counters-cmd PATH] [--zoneinfo PATH] [--resource-dir PATH] [--rsync-bin PATH] [--user-agent STRING] [--hook-dir PATH] [--allow-uid UID]... [--dns-host [--dns-platform-file PATH] [--dns-tls-pem PATH] [--dns-maxmind-db PATH] [--firewall-events [--firewall-journal PATH]] [--dns-journal PATH] [--dns-only]] [--dns-stats-from PATH] [--db-from PATH] [--log-from PATH] [--geoip-from PATH] [--asn-table-seed PATH]
//	pfb-core --run-hooks pre|post --hook-dir PATH [--hook-user NAME] [--settings-backend-cmd PATH | --settings-file PATH] --state-dir DIR
//	pfb-core --check-regex [--regex-cap] [--syntax-only]
//	pfb-core --check-settings [--current-settings PATH] [--list-scripts PATH]
//	pfb-core --move-earlier --state-dir DIR [CORE-FLAGS...]
//
//	--socket PATH       the API's Unix socket: its directory is made 0700 and the socket 0600, the server's user's alone
//	                    (without --socket-group)
//	--state-dir DIR     Core's own storage: core.lock, dnsbl.snapshot (what pfB-DNS serves) and, without
//	                    --settings-backend-cmd or --settings-file, settings.json; --update-cmd adds
//	                    schedule_state.json, update.log, Update receipts and lists (a copy of each feed's last parsed lists,
//	                    put back when a reboot took those of --db-dir); --maintenance-cmd adds maintenance.log and its
//	                    private receipts. The directory is made 0700 and is the server user's alone.
//	--jobs-socket PATH  ask the Outpost for its jobs (a program setting outpost:<job>, the firewall's tables, IP unlocks) at the Unix
//	                    SOCK_SEQPACKET socket at the absolute PATH, where it listens (#4759), instead of on an end of the link that
//	                    Core inherits from it (--jobs-fd, as pfSense's Outpost starts Core). Core connects for each request, so the
//	                    Outpost may start later or restart; a request while it is away fails, except a temporary IP unlock, which is
//	                    queued until the Outpost can be reached. Core still binds its own DNS listeners.
//	                    Only Core's and the Outpost's users may reach PATH's folder: who listens there is given the jobs and
//	                    their data, and who can connect there can ask for them
//	--settings-backend-cmd PATH
//	                    keep the settings in the program at PATH instead of settings.json: Core runs it once per read or
//	                    write of the settings, a JSON request on its stdin and its JSON reply on stdout (settings.AdapterBackend)
//	--settings-file PATH
//	                    read the settings from the file at the absolute PATH, which the platform owns and writes (#4752), instead of
//	                    settings.json, whose document it holds at the revision the platform gives it. Core never writes it, so it may
//	                    be read-only for Core: InitializeSettings and SaveSettings are refused, and SettingsChanged reads it again.
//	                    Its pendingToken names a change that waits for an apply, until an apply succeeded with it (#5713). A
//	                    file that is missing or cannot be read stops the start; later, Core keeps the settings it read last. Not
//	                    with --settings-backend-cmd
//	--update-cmd PATH   run the quarter-hour scheduler and serve the singleton Update (StartUpdate, GetUpdate, GetSchedule): Core
//	                    launches an independent worker per Update; the worker runs PATH with request on stdin, stdout/stderr in
//	                    update.log and its result on fd 3. Without it those methods answer unavailable. Stopping Core ends
//	                    scheduling and observation, not an admitted worker; a restarted Core observes or reconciles its receipt.
//	                    Exit status 75 means the worker deferred the Update: its result is skipped and only the source checks are recorded.
//	                    Needs --update-loop (#3977): the Outpost serves no version 1 request
//	--update-loop       run each Update through the Core Updater loop (issue #4038), which runs the --update-cmd program
//	                    once as the Outpost apply (version 2). The
//	                    worker reads the settings itself and is given the path flags (--settings-backend-cmd, --settings-file, --resource-dir,
//	                    --rsync-bin, --main-log, --db-dir,
//	                    --geoip-dir, --cc-dir, --log-dir, --asn-table, --zoneinfo) and --user-agent in its request
//	                    (update.log.request), with Core's share: the share folder beside the bin folder Core runs from,
//	                    which holds the PSL and the SafeSearch lists Core ships (#4454), and the list-script folders in --state-dir:
//	                    builtin_scripts, which Core fills from the feeds bundle it uses (at its start the newer of feeds.bundle in the share and in
//	                    --state-dir, #5692), then the admin's list_scripts, which the list-script methods change (ListListScripts, ReadListScript, SaveListScript, DeleteListScript). Needs
//	                    --update-cmd; an Update fails
//	                    without --resource-dir, --db-dir and --geoip-dir, or when Core could not find its share (its log
//	                    says why)
//	--main-log PATH     the absolute path of Core's main log, which the loop appends its lines to beside update.log.
//	                    Needs --update-loop and --log-dir. With the switch on, every path the loop is given (--settings-backend-cmd too)
//	                    must be absolute, clean, valid UTF-8 and hold no control character
//	--db-dir, --geoip-dir, --cc-dir, --log-dir, --asn-table PATH
//	                    the loop's folders: the package's database folder, the GeoIP share, its country folder, the log
//	                    folder, and the ASN choices file. Without --log-dir Core's logs are lines of its stderr (#5010), but for
//	                    update.log in --state-dir and maxmind_ver, which is then in --geoip-dir. --db-dir also holds
//	                    the DNS statistics (#4449): the databases pfB-DNS counts into, which the DNS statistics methods
//	                    (GetDNSBLStats, GetResolverStats, ValidateClientEpochs, ClearDNSCounters, SaveDNSBLStats,
//	                    MetricsClientReconcile) serve; without it those methods are not served
//	--maintenance-cmd PATH
//	                    optional quarter-hour Outpost command, no arguments, in an independent maintenance worker; it uses
//	                    maintenance.log and separate receipts/lock. Core reads the maintenance settings before each run and
//	                    skips it unless the package is enabled and scheduled work is not switched off. Core shutdown ends
//	                    observation, not an admitted maintenance transaction.
//	--metrics-cmd PATH  optional program Core starts, with no arguments, at every Unix minute boundary while the package is
//	                    enabled and exports metrics (memory, no reload per minute)
//	--counters-cmd PATH optional program Core starts at the first minute boundary of each local calendar day (--zoneinfo's
//	                    zone), after reading the settings again, with the verbs due as arguments: clearip, then cleardnsbl
//	                    (each daily, or weekly on a Sunday), once Core, with --db-dir, tried to clear the DNS
//	                    statistics of those verbs itself (#4449; a failed clear is logged); nothing due starts nothing. Without it
//	                    Core, with --db-dir, clears its DNSBL statistics alone and logs an IP clear that is due (#5091).
//	                    The lanes are started and observed, never signalled: a run still alive skips the boundary, output is discarded, a failure is logged once
//	                    per outage, and a Core stop leaves a running program alone
//	--zoneinfo PATH     the host's time zone file (a TZif file): the scheduler reads the schedule in its zone, re-reading it at
//	                    every evaluation, so a change of the host's zone applies without a restart. Without it, or when the file
//	                    cannot be used (logged once), the process's local zone
//	--resource-dir PATH the resource store's absolute directory, which the Core Updater writes and GetResources reads: bodies of IP
//	                    sets, aggregates, the geo catalog and DNSBL scopes, never settings. Without it GetResources answers
//	                    unavailable. A directory that does not exist is not an error: every resource is then not_found
//	--rsync-bin PATH    the absolute path of the rsync program a rsync feed is transferred with
//	--user-agent STRING what feed hosts are told Core is: no control character
//	--hook-dir PATH     the absolute folder of the update hooks (hook_pre_*, hook_post_*). With --update-loop, of the Starlark ones
//	                    (.star) alone, which an Update runs itself, as Core's user, who has to be able to read them (#5107); without it
//	                    an Update runs none. The other hooks of an Update run on the Outpost, from a folder of its own (#4452)
//	--hook-user NAME    with --run-hooks: the account root's one-shot runs the Starlark hooks as; it runs none
//	                    of them as root, so without an unprivileged NAME it skips them. Not used when the one-shot is not root
//	--run-hooks pre|post
//	                    run the hooks of that fire point once and exit, with the context as one JSON object on stdin
//	                    (docs/misc/core-api-protocol.md "Hooks outside an Update"): no socket, no lock, nothing published
//	--check-regex       check the DNSBL regex list on stdin as the decider serves it (#4322) and exit: one
//	                    `line <n>: <excerpt>: <reason>` on stderr for each pattern it does not serve; no socket, no lock
//	--regex-cap         with --check-regex: the opt-in 200-character cap is on
//	--syntax-only       with --check-regex: report what RE2 refuses (and the cap), never a rule for the size of its program;
//	                    the package upgrade, which comments out what is reported, asks
//	--check-settings    check the candidate settings document on stdin, {projection: {field: value}} as a settings backend
//	                    holds it (#4548), as Core checks the settings it reads, and exit: nothing is read from or written to
//	                    a backend, no socket, no lock, nothing published or applied. Prints one JSON object on stdout,
//	                    {"fieldErrors": [{"field": "dns.decisionCacheMax", "message": ..., "code": ..., "params": {...}}...],
//	                    "faults": [...], "faultCodes": [{"code": ..., "params": {...}}...], "sets": [...]}:
//	                    every setting at fault ("<projection>.<field>", or a projection id Core does not know), which here includes
//	                    a feed whose credential set does not exist or lacks a value the feed asks for (#4549), then the
//	                    values a load would leave out, the code of each (#5120), then the firewall sets an Update of the settings publishes (#4839):
//	                    none when a setting is at fault
//	--current-settings PATH
//	                    with --check-settings: the settings in force, a file of the same document as stdin's (#4752). What the
//	                    candidate adds or changes is then held to a save's rules: those for an added item (IP
//	                    groups), and a value a load would clean or convert passes only where they hold it too. Each of
//	                    the sets then has "unchanged", and the report "crowdsecUnchanged" (#6821): whether the settings that
//	                    decide what the set, or CrowdSec's two tables, hold are the same in both
//	--list-scripts PATH
//	                    with --check-settings: the names of the administrator's list scripts, a JSON list of strings (#4549). A
//	                    feed that is on, in a group that is on, is then at fault when its pre-script or post-script
//	                    is neither one of them nor one of the feeds bundle in Core's share. Without it no script is checked
//	--move-earlier      make the moves of --db-from, --dns-stats-from, --log-from and --geoip-from once and exit (#4229): the
//	                    Outpost runs it as root before Core first runs as its own user, which cannot rename out of root's
//	                    folders. Every other flag is ignored; no socket, nothing served. It holds the state directory's lock,
//	                    so it moves nothing while a Core runs
//	--allow-uid UID     a privileged caller's uid (default 0, root), matched against the kernel's credential of each socket
//	                    connection or, on the Outpost's link, the uid the Outpost hands over with each connection; repeat
//	                    it to admit several, each with the same rights (#4785)
//	--socket-group GROUP
//	                    a group (name or number) whose members may connect to --socket, besides its owner: the socket is
//	                    then 0660 and its directory 0750, both the group's, and --allow-uid still decides who is served
//	                    (#4797). A number needs no group record; a name the host does not know is a usage error. Clients
//	                    need search permission on every directory above the socket's. The socket's directory is this
//	                    Core's alone (no other server's socket) and may not be --state-dir or inside it. Giving the files
//	                    to GROUP needs root, CAP_CHOWN or membership of GROUP
//	--spoa-socket PATH  the Unix socket, an absolute path, HAProxy asks Core's SPOA at (#5093), for a platform whose Outpost hands
//	                    Core no listener (without --jobs-fd, which it excludes). Core makes it while the settings have SPOA on, for
//	                    the lists (spoa.enabled) or for CrowdSec (crowdsec.enabled and crowdsec.spoa), and removes it once
//	                    they turn it off. Its folder is as --socket's, made 0700 with the socket 0600 and this Core's alone, and may not be in,
//	                    nor hold, --socket's folder or --state-dir. A socket Core cannot make does not stop it: the log and
//	                    GetSPOAStatus say why, as they do when SPOA is on without this flag, and the next SettingsChanged tries again
//	--spoa-socket-group GROUP
//	                    --socket-group for --spoa-socket: the group (name or number) whose members may connect, the socket then
//	                    0660 and its folder 0750. The group is all that decides who is answered
//	--dns-host          Core hosts pfB-DNS (#4448), serving what its settings and the platform document say (the Outpost's, or
//	                    --dns-platform-file's), ACL included, from <state-dir>/dnsbl.snapshot, on the sockets
//	                    and with the certificate the Outpost hands it; without --jobs-fd Core binds the
//	                    sockets itself (#4740), and leaves the platform's own resolver alone. Needs --log-dir or
//	                    --dns-journal, for its rows. Without it Core never serves DNS
//	--dns-platform-file PATH
//	                    the platform document, which the platform writes and Core only reads (#6527; default: dns_platform.json in
//	                    the state directory). With --jobs-fd and --settings-backend-cmd the Outpost answers the document, and it is ignored
//	--dns-tls-pem PATH
//	                    the certificate DoT, DoH and DoQ serve on the sockets Core binds itself: a PEM file, the chain, then
//	                    the key, read again whenever pfB-DNS asks for its listeners. With --jobs-fd it is ignored
//	--dns-maxmind-db PATH
//	                    the GeoIP database pfB-DNS's DNS Reply Logging reads (#4303)
//	--firewall-events   Core attributes the firewall events its privileged caller sends (FirewallEvents), and writes the block, permit, match and unified logs
//	                    in --log-dir (#4724). Needs --dns-host, whose reader of the platform
//	                    document gives it the names, --db-dir and --geoip-dir, and --log-dir or --firewall-journal; without it
//	                    FirewallEvents is unavailable
//	--firewall-journal PATH
//	                    the native socket of a systemd journal that takes the firewall events (#4980), in place of the block, permit and match
//	                    logs, their rows in the unified log, and the platform's log of security events. Needs --firewall-events. The
//	                    socket need not be there yet; what its journal does not take is lost, and Core logs how much
//	--dns-journal PATH
//	                    the same for pfB-DNS's blocks and replies, in place of dnsbl.log and dns_reply.log. Needs --dns-host, not
//	                    --firewall-events. Both flags may name one socket; with both, Core writes no unified log
//	--dns-only          run pfB-DNS alone (#4986), with the rest of the command line as it always is: no Update, maintenance, metrics
//	                    or counters run, no CrowdSec, SPOA, firewall event log or earlier install's data, and of the API only the
//	                    settings and resource reads, SettingsChanged, LookupListed, SimulateTraffic and pfB-DNS's own methods. The Outpost's crash-loop safe mode. Needs --dns-host
//	--dns-stats-from PATH
//	                    the folder an earlier install kept the DNS statistics in (an upgrade from 4.0, #4449): at start, each
//	                    database --db-dir does not have yet moves from there into --db-dir, with its counters. Only a regular
//	                    file moves: a link, or a move that fails (logged), stays where it is, and that database starts over
//	--db-from PATH
//	                    the folder 4.0 kept Core's database in (#4450): at start, its folders and Core's own files there move into
//	                    --db-dir, a subfolder of it, unless --db-dir has them already; the top-1m list moves with its whole
//	                    baseline or not at all. A link, the settings snapshots and what is not Core's stay: the folder is root's
//	--log-from PATH
//	                    the folder an earlier install kept Core's logs in (#4450): at start, each of them --log-dir does not have
//	                    yet moves from there into --log-dir. Only a regular file moves; the package's main, error and extras logs
//	                    stay the driver's
//	--geoip-from PATH
//	                    the shared folder 4.0 kept Core's GeoIP in (#4450): at start, Core's downloads (regular files) and its
//	                    country folder move from there into --geoip-dir, unless --geoip-dir has them already. A link, and
//	                    what is not Core's, stays
//	--asn-table-seed PATH
//	                    the ASN table the package ships (#4450): at start, Core without its --asn-table, or with an older
//	                    one, starts it from a copy of this one
//
// Every path Core uses arrives as a flag: Core names no pfSense path (boundary_test.go). Log lines go to stderr; the rc
// script points it at the package log. TERM or INT stops scheduling and observation without signaling admitted workers;
// in-flight API requests finish (up to 3 s) and the socket is removed.
//
// Exit status: 0 after a clean stop, 1 when it cannot serve (including settings it cannot read at start), 2 for a usage error.
// With --check-regex: 0 when every pattern is served, 1 when one is not, 2 for a usage error or a list it cannot read.
// With --check-settings: 0 when Core would load the document, it refuses none of its feeds' credentials (and, with --list-scripts, none of
// their list scripts) nor its CrowdSec LAPI URL and, with --current-settings, what it adds or changes passes a save's rules; 1 when not; 2 for a usage
// error, input that is not a settings document (nothing on stdout), --current-settings Core would not load, --list-scripts
// or a feeds bundle it cannot use, or a report it cannot write.
// With --move-earlier: 0 once the moves ran (one that fails is logged and stays), 1 when a Core holds the state directory, 2
// for a usage error.
// With --run-hooks: 0 once the hooks ran, whatever they did, or when the settings are not initialized; 1 when the hooks
// did not all run: the settings cannot be read (nothing runs), TERM, INT or HUP came while the context was read (nothing
// runs), or such a signal left an enabled hook unrun or cut one short; 2 for a usage error or a context it refuses
// (nothing runs). An INT or HUP inherited ignored stays ignored, and the hooks inherit the ignore. A signal during the
// settings read is acted on once that read ends (at most the adapter's 10 s read timeout). A hook that handles the
// signal itself and exits with a status from 1 to 128 counts as run: with nothing else unrun the status is 0. A group
// signal acted on more than 250 ms after the last hook's death is not seen as cutting that hook short: the status is 0.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"maps"
	"math"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/journalport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/syslogport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/unixsock"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/eventlog"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/scheduler"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedrun"
)

const shutdownGrace = 3 * time.Second // below the Outpost's 4 s before KILL (#4303)

// ownSignals is whether run owns the process's signals; main sets it. run installs them once the flags say which mode
// runs, the one-shot's before any Notify, so that a SIGINT or SIGHUP inherited ignored is never unignored for a moment.
var ownSignals bool

// programMode is whether an Update may run the --update-cmd program without the loop; only the test binary sets it, whose
// API, gate and restart tests drive Core through a fake program. The Outpost serves no version 1 request since #3977.
var programMode bool

func run(ctx context.Context, args []string, stderr io.Writer) int {
	fl := flag.NewFlagSet("pfb-core", flag.ContinueOnError)
	fl.SetOutput(stderr)
	socket := fl.String("socket", "", "the API's Unix socket (this or --link-fd)")
	linkFD := fl.Int("link-fd", -1, "serve the connections the Outpost hands over on this inherited fd (this or --socket)")
	jobsFD := fl.Int("jobs-fd", -1, "ask the Outpost for its jobs on this inherited fd")
	var jobsSocket string
	fl.Func("jobs-socket", "ask the Outpost for its jobs at this Unix socket (an absolute path)", absolutePath(&jobsSocket))
	stateDir := fl.String("state-dir", "", "Core's storage directory (required)")
	backendCmd := fl.String("settings-backend-cmd", "", "keep the settings in this program instead of the state directory's file")
	var settingsFile, currentSettings, scriptNames string
	fl.Func("settings-file", "read the settings from this file, which the platform writes (an absolute path)", absolutePath(&settingsFile))
	fl.Func("current-settings", "with --check-settings: the settings document in force (an absolute path)", absolutePath(&currentSettings))
	fl.Func("list-scripts", "with --check-settings: the names of the administrator's list scripts, a JSON list (an absolute path)", absolutePath(&scriptNames))
	var updateCmd, maintenanceCmd, metricsCmd, countersCmd string
	fl.Func("update-cmd", "run the scheduler and the Updates through this program", programFlag(&updateCmd))
	fl.Func("maintenance-cmd", "run independent quarter-hour maintenance through this program", programFlag(&maintenanceCmd))
	fl.Func("metrics-cmd", "start this program at every minute boundary", programFlag(&metricsCmd))
	fl.Func("counters-cmd", "start this program at the first minute boundary of each local day, with the cadences due", programFlag(&countersCmd))
	zoneinfo := fl.String("zoneinfo", "", "the host's time zone file the scheduler reads the schedule's zone from")
	updateLoop := fl.Bool("update-loop", false, "run each Update through the Core Updater loop, which runs the update program as the Outpost apply (needed with --update-cmd)")
	feed := addFeedFlags(fl)
	dnsHost := fl.Bool("dns-host", false, "host pfB-DNS, as the settings and the platform document say")
	dnsOnly := fl.Bool("dns-only", false, "run pfB-DNS alone (needs --dns-host)")
	var dnsPaths dns.Paths
	firewallLogs := fl.Bool("firewall-events", false, "attribute the firewall events FirewallEvents is given, and write their logs")
	var firewallJournal, dnsJournal string
	fl.Func("firewall-journal", "the native socket of the journal that takes the firewall events instead of their logs (an absolute path)", absolutePath(&firewallJournal))
	fl.Func("dns-journal", "the native socket of the journal that takes pfB-DNS's blocks and replies instead of their logs (an absolute path)", absolutePath(&dnsJournal))
	var platformFile, dnsPEM, statsFrom string
	fl.Func("dns-platform-file", "read the platform document from this file, which the platform writes (an absolute path; default: dns_platform.json in --state-dir)", absolutePath(&platformFile))
	fl.Func("dns-tls-pem", "the certificate of the DNS listeners Core binds itself (an absolute path)", absolutePath(&dnsPEM))
	fl.Func("dns-maxmind-db", "pfB-DNS's GeoIP database (an absolute path)", absolutePath(&dnsPaths.MaxmindDB))
	fl.Func("dns-stats-from", "the folder an earlier install kept the DNS statistics in (an absolute path)", absolutePath(&statsFrom))
	var logFrom string
	fl.Func("log-from", "the folder an earlier install kept Core's logs in (an absolute path)", absolutePath(&logFrom))
	var dbFrom string
	fl.Func("db-from", "the folder an earlier install kept Core's database in (an absolute path)", absolutePath(&dbFrom))
	var geoipFrom, asnSeed string
	fl.Func("geoip-from", "the shared folder an earlier install kept Core's GeoIP in (an absolute path)", absolutePath(&geoipFrom))
	fl.Func("asn-table-seed", "the ASN table the package ships, Core's first --asn-table (an absolute path)", absolutePath(&asnSeed))
	var resourceDir, hookDir, mainLog, runHooksWhen, dbDir, geoipDir, ccDir, logDir, asnTable string
	fl.Func("resource-dir", "the resource store's directory (an absolute path)", absolutePath(&resourceDir))
	fl.Func("hook-dir", "the folder of the update hooks (an absolute path)", absolutePath(&hookDir))
	hookUser := fl.String("hook-user", "", "with --run-hooks: the account root's one-shot runs the Starlark hooks as")
	fl.Func("main-log", "Core's main log the Update loop appends to (an absolute path)", absolutePath(&mainLog))
	fl.Func("db-dir", "the package's database folder the Update loop builds in (an absolute path)", absolutePath(&dbDir))
	fl.Func("geoip-dir", "the GeoIP share the Update loop converts into (an absolute path)", absolutePath(&geoipDir))
	fl.Func("cc-dir", "the GeoIP country folder (an absolute path; default: cc in --geoip-dir)", absolutePath(&ccDir))
	fl.Func("log-dir", "Core's log folder (an absolute path)", absolutePath(&logDir))
	fl.Func("asn-table", "the ASN choices file the Update loop writes (an absolute path)", absolutePath(&asnTable))
	fl.Func("run-hooks", "run the pre or post hooks once and exit", func(v string) error {
		if v != "pre" && v != "post" {
			return errors.New("must be pre or post")
		}
		runHooksWhen = v
		return nil
	})
	var allowUIDs []uint32
	fl.Func("allow-uid", "a privileged caller's uid, repeatable (default 0)", func(v string) error {
		uid, err := strconv.ParseUint(v, 10, 32)
		allowUIDs = append(allowUIDs, uint32(uid))
		return err
	})
	var socketGroup *string // resolved only when Core serves, so the one-shots never look it up
	fl.Func("socket-group", "a group whose members may connect to --socket (name or number)", func(v string) error {
		socketGroup = &v
		return nil
	})
	var spoaSocketPath string
	fl.Func("spoa-socket", "the Unix socket Core's SPOA listens on while the settings have it on (an absolute path)", absolutePath(&spoaSocketPath))
	var spoaGroup *string // as socketGroup
	fl.Func("spoa-socket-group", "a group whose members may connect to --spoa-socket (name or number)", func(v string) error {
		spoaGroup = &v
		return nil
	})
	checkRegex := fl.Bool("check-regex", false, "check the DNSBL regex list on stdin and exit")
	regexCap := fl.Bool("regex-cap", false, "with --check-regex: the 200-character cap is on")
	syntaxOnly := fl.Bool("syntax-only", false, "with --check-regex: report no rule for the size of its program")
	checkSettings := fl.Bool("check-settings", false, "check the candidate settings document on stdin and exit")
	moveEarlier := fl.Bool("move-earlier", false, "move what an earlier install kept (the --*-from flags) and exit")
	prepareDNSBL := fl.Bool("prepare-dnsbl-snapshot", false, "prepare a DNSBL upgrade snapshot without starting Core")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if *prepareDNSBL {
		if !filepath.IsAbs(*stateDir) || dbDir == "" || resourceDir == "" || settingsFile == "" || fl.NFlag() != 5 || fl.NArg() != 0 {
			fmt.Fprintln(stderr, "pfb-core: usage: pfb-core --prepare-dnsbl-snapshot --state-dir DIR --db-dir DIR --resource-dir DIR --settings-file PATH")
			return 2
		}
		if ownSignals {
			var stop context.CancelFunc
			ctx, stop = signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
			defer stop()
		}
		return prepareDNSBLSnapshot(ctx, *stateDir, dbDir, resourceDir, settingsFile, stderr)
	}
	if *moveEarlier {
		if *stateDir == "" || fl.NArg() != 0 {
			fmt.Fprintln(stderr, "pfb-core: usage: pfb-core --move-earlier --state-dir DIR [CORE-FLAGS...]")
			return 2
		}
		return moveEarlierData(*stateDir, dbFrom, dbDir, statsFrom, logFrom, logDir, geoipFrom, geoipDir, stderr)
	}
	if *checkSettings {
		flags := 1
		for _, path := range []string{currentSettings, scriptNames} {
			if path != "" {
				flags++
			}
		}
		if fl.NArg() != 0 || fl.NFlag() != flags {
			fmt.Fprintln(stderr, "pfb-core: usage: pfb-core --check-settings [--current-settings PATH] [--list-scripts PATH]")
			return 2
		}
		if ownSignals { // a stdout with no reader fails the report's write (exit 2) instead of ending the run
			signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
		}
		return checkSettingsDocument(os.Stdin, currentSettings, scriptNames, os.Stdout, stderr)
	}
	others := false // a flag of another mode, given with --check-regex or --regex-cap
	fl.Visit(func(f *flag.Flag) {
		others = others || f.Name != "check-regex" && f.Name != "regex-cap" && f.Name != "syntax-only"
	})
	if (*regexCap || *syntaxOnly) && !*checkRegex {
		fmt.Fprintln(stderr, "pfb-core: --regex-cap and --syntax-only need --check-regex")
		return 2
	}
	if *checkRegex {
		if fl.NArg() != 0 || others {
			fmt.Fprintln(stderr, "pfb-core: usage: pfb-core --check-regex [--regex-cap] [--syntax-only]")
			return 2
		}
		return checkRegexList(os.Stdin, *regexCap, *syntaxOnly, stderr)
	}
	if runHooksWhen != "" {
		if fl.NArg() != 0 || hookDir == "" || *stateDir == "" && settingsFile == "" && *backendCmd == "" || settingsFile != "" && *backendCmd != "" {
			fmt.Fprintln(stderr, "pfb-core: usage: pfb-core --run-hooks pre|post --hook-dir PATH [--hook-user NAME] "+
				"[--settings-backend-cmd PATH | --settings-file PATH] --state-dir DIR")
			return 2
		}
		process.KeepDescriptors() // no hook gets a file that root's PHP or pkg has open (#5107)
		if ownSignals {
			// SIGPIPE noticed, not ignored: a closed console fails its writes instead of ending the run, and hooks keep
			// the default action. TERM, and an interrupt or a hangup unless it came in ignored (nohup, a background job
			// of a shell without job control), cancel the run, so that no hook outlives its timeout. An ignored one is
			// never passed to Notify, which would replace the ignore; the hooks inherit it.
			signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
			cancels := []os.Signal{syscall.SIGTERM}
			for _, sig := range []os.Signal{os.Interrupt, syscall.SIGHUP} {
				if !signal.Ignored(sig) {
					cancels = append(cancels, sig)
				}
			}
			var stop context.CancelFunc
			ctx, stop = signal.NotifyContext(ctx, cancels...)
			defer stop()
		}
		// shortcut: a handler that runs later than the lag after the last hook's death (a starved box) leaves a group
		// signal during that hook unseen, and the exit status is 0; upgrade if a caller ever needs that exact.
		runner := hooks.Runner{Dir: hookDir, User: *hookUser, SignalLag: 250 * time.Millisecond}
		return runHooks(ctx, runHooksWhen, *stateDir, settingsFile, *backendCmd, runner, os.Stdin, os.Stdout, stderr)
	}
	var socketGID *int // nil: no --socket-group
	var groupErr error
	if socketGroup != nil {
		gid, err := groupID(*socketGroup)
		socketGID, groupErr = &gid, err
	}
	spoaGID := -1 // no --spoa-socket-group
	var spoaGroupErr error
	if spoaGroup != nil {
		spoaGID, spoaGroupErr = groupID(*spoaGroup)
	}
	var reason string
	switch {
	case hookDir != "" && !*updateLoop:
		reason = "--hook-dir needs --run-hooks or --update-loop"
	case *hookUser != "":
		reason = "--hook-user needs --run-hooks"
	case socketGroup != nil && *socket == "":
		reason = "--socket-group needs --socket"
	case groupErr != nil:
		reason = fmt.Sprintf("--socket-group %q: %v", *socketGroup, groupErr)
	case socketGroup != nil && *stateDir != "" && dirWithin(filepath.Dir(*socket), *stateDir):
		reason = "--socket-group needs a --socket outside --state-dir: the group would reach Core's state"
	case spoaGroup != nil && spoaSocketPath == "":
		reason = "--spoa-socket-group needs --spoa-socket"
	case spoaGroupErr != nil:
		reason = fmt.Sprintf("--spoa-socket-group %q: %v", *spoaGroup, spoaGroupErr)
	case spoaSocketPath != "" && *jobsFD >= 0:
		reason = "--spoa-socket and --jobs-fd exclude each other"
	case spoaSocketPath != "" && (*socket != "" && nested(filepath.Dir(spoaSocketPath), filepath.Dir(*socket)) ||
		*stateDir != "" && nested(filepath.Dir(spoaSocketPath), *stateDir)):
		reason = "--spoa-socket needs a folder of its own, apart from --socket's and --state-dir"
	case jobsSocket != "" && *jobsFD >= 0:
		reason = "--jobs-socket and --jobs-fd exclude each other"
	case settingsFile != "" && *backendCmd != "":
		reason = "--settings-file and --settings-backend-cmd exclude each other"
	case currentSettings != "":
		reason = "--current-settings needs --check-settings"
	case scriptNames != "":
		reason = "--list-scripts needs --check-settings"
	case updateCmd != "" && !*updateLoop && !programMode:
		reason = "--update-cmd needs --update-loop"
	case *updateLoop && updateCmd == "":
		reason = "--update-loop needs --update-cmd"
	case *firewallLogs && (!*dnsHost || logDir == "" && firewallJournal == "" || dbDir == "" || geoipDir == ""):
		reason = "--firewall-events needs --dns-host, --db-dir and --geoip-dir, and --log-dir or --firewall-journal"
	case firewallJournal != "" && !*firewallLogs:
		reason = "--firewall-journal needs --firewall-events"
	case dnsJournal != "" && !*dnsHost:
		reason = "--dns-journal needs --dns-host"
	case *dnsOnly && !*dnsHost:
		reason = "--dns-only needs --dns-host"
	case mainLog != "" && !*updateLoop:
		reason = "--main-log needs --update-loop"
	case mainLog != "" && logDir == "":
		reason = "--main-log needs --log-dir"
	case *dnsHost && logDir == "" && dnsJournal == "":
		reason = "--dns-host needs --log-dir or --dns-journal"
	case *updateLoop && *backendCmd != "" && update.CheckProgram(*backendCmd) != nil:
		reason = fmt.Sprintf("--settings-backend-cmd %q %v", *backendCmd, update.CheckProgram(*backendCmd))
	case *updateLoop:
		for _, f := range []struct {
			flag  string
			paths []string
		}{{"--settings-file", []string{settingsFile}}, {"--resource-dir", []string{resourceDir}}, {"--rsync-bin", []string{feed.RsyncBin}},
			{"--main-log", []string{mainLog}}, {"--db-dir", []string{dbDir}},
			{"--geoip-dir", []string{geoipDir}}, {"--cc-dir", []string{ccDir}}, {"--log-dir", []string{logDir}},
			{"--asn-table", []string{asnTable}}, {"--hook-dir", []string{hookDir}}, {"--zoneinfo", []string{*zoneinfo}}} {
			for _, p := range f.paths {
				if err := update.CheckPath(p); p != "" && err != nil && reason == "" {
					reason = fmt.Sprintf("%s %q %v", f.flag, p, err)
				}
			}
		}
	}
	if reason != "" {
		fmt.Fprintln(stderr, "pfb-core: "+reason)
	}
	if (*socket == "") == (*linkFD < 0) || *stateDir == "" || fl.NArg() != 0 || reason != "" {
		fmt.Fprintln(stderr, "pfb-core: usage: pfb-core {--socket PATH [--socket-group GROUP] | --link-fd N} --state-dir DIR [--jobs-fd N | --jobs-socket PATH] [--spoa-socket PATH [--spoa-socket-group GROUP]] [--settings-backend-cmd PATH | --settings-file PATH] [--update-cmd PATH --update-loop] [--main-log PATH] [--db-dir PATH] [--geoip-dir PATH] [--cc-dir PATH] [--log-dir PATH] [--asn-table PATH] [--maintenance-cmd PATH] [--metrics-cmd PATH] [--counters-cmd PATH] [--zoneinfo PATH] [--resource-dir PATH] [--rsync-bin PATH] [--user-agent STRING] [--hook-dir PATH] [--allow-uid UID]... [--dns-host [--dns-platform-file PATH] [--dns-tls-pem PATH] [--dns-maxmind-db PATH] [--firewall-events [--firewall-journal PATH]] [--dns-journal PATH] [--dns-only]] [--dns-stats-from PATH] [--db-from PATH] [--log-from PATH] [--geoip-from PATH] [--asn-table-seed PATH]")
		return 2
	}
	if *dnsOnly { // what the other flags ask for is left out, whatever it is
		updateCmd, maintenanceCmd, metricsCmd, countersCmd, firewallJournal, *updateLoop, *firewallLogs = "", "", "", "", "", false, false
		dbFrom, statsFrom, logFrom, geoipFrom, asnSeed = "", "", "", "", ""
	}
	if ownSignals {
		var stop context.CancelFunc
		ctx, stop = signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
		defer stop()
	}
	logger := log.New(stderr, "pfb_core: ", log.LstdFlags)
	logger.Printf("version %s", coreVersion())
	var linkLn net.Listener // #4303: Core is the Outpost's child; its end going away stops Core as TERM does
	if *linkFD >= 0 {
		var outpostGone context.CancelFunc
		ctx, outpostGone = context.WithCancel(ctx)
		defer outpostGone()
		ln, err := link.Listen(os.NewFile(uintptr(*linkFD), "link"), outpostGone)
		if err != nil {
			logger.Printf("cannot use the Outpost's link (fd %d): %v", *linkFD, err)
			return 1
		}
		linkLn = ln
	}
	if *jobsFD >= 0 { // the end Core and its workers ask for the Outpost's jobs on
		syscall.CloseOnExec(*jobsFD)
		jobs := os.NewFile(uintptr(*jobsFD), "jobs")
		process.SetLink(jobs)
		defer func() { process.SetLink(nil); _ = jobs.Close() }()
	}
	if jobsSocket != "" {
		process.SetSocket(jobsSocket)
		defer process.SetSocket("")
	}
	if err := unixsock.PrivateDir(*stateDir, 0o700); err != nil {
		logger.Printf("cannot use the state directory %s: %v", *stateDir, err)
		return 1
	}
	lock, err := lockStateDir(*stateDir)
	if err != nil {
		logger.Printf("%v", err)
		return 1
	}
	defer lock.Close()
	if dbFrom != "" && dbDir != "" {
		moveCoreDB(dbFrom, dbDir, logger.Printf) // before the resource store, the SPOA lists or an Update read it
	}
	drivers, kind := platformDrivers(*stateDir, settingsFile, *backendCmd, logger)
	store, err := settings.LoadOn(drivers, settings.Production())
	if err != nil {
		logger.Printf("cannot read the settings from the %s backend: %v", kind, err)
		return 1
	}
	snap, _ := store.Get(nil) // no ids to refuse: it cannot fail
	logger.Printf("settings: %s revision %d", kind, snap.Revision)
	logger.Printf("feed phase: rsync %q, user agent set %t", feed.RsyncBin, feed.UserAgent != "")
	var resourceStore *resources.Store // nil without --resource-dir
	if resourceDir != "" {
		resourceStore = resources.Open(resourceDir)
	}
	lanes := newLaneSettings(store, logger.Printf)
	share, err := coreShare() // without one, an Update refuses to start and the Logs page offers none of its files
	if err != nil {
		logger.Printf("cannot find Core's own install, so not its share: %v", err)
	}
	// the list scripts Core keeps in its state (#4454): the built-ins, searched first, then the admin's
	stateFolder, _ := filepath.Abs(*stateDir) // the worker refuses a relative folder
	scripts := listScripts{builtin: filepath.Join(stateFolder, "builtin_scripts"), admin: filepath.Join(stateFolder, "list_scripts")}
	feeds := &feedbundle.Kept{Share: share, Dir: *stateDir, Proxy: feedProxy(store), Logf: logger.Printf,
		OnUse: func(b *feedbundle.Bundle) error {
			if err := scripts.ship(b.Scripts); err != nil {
				return fmt.Errorf("cannot write the built-in list scripts: %w", err)
			}
			return nil
		}}
	if !*dnsOnly {
		defer startFeeds(ctx, feeds, lanes, store)() // run may return with ctx live
	}
	var loop *update.Loop // nil: the switch is off and an Update runs the program
	if *updateLoop {
		loop = &update.Loop{SettingsCmd: *backendCmd, SettingsFile: settingsFile, ResourceDir: resourceDir, ScriptDirs: scripts.dirs(), HookDir: hookDir,
			RsyncBin: feed.RsyncBin, MainLog: mainLog, DBDir: dbDir, GeoIPDir: geoipDir,
			CCDir: ccDir, LogDir: logDir, ShareDir: share, ASNTable: asnTable, Zoneinfo: *zoneinfo, UserAgent: feed.UserAgent}
	}
	// The CrowdSec bouncer: it runs whenever the settings ask for it (#4303 slice C), and the last one answers the SPOA listener
	var bouncerHost *crowdSecHost // it and spoaEng: nil in DNS-only mode
	var spoaEng *spoaEngine
	var holes *ipHoles // nil without --resource-dir, and in DNS-only mode
	if !*dnsOnly {
		bouncerLog := func(level slog.Leveler) slog.Handler { return syslogport.CrowdSec(level, stderr) }
		bouncerCtx, endBouncer := context.WithCancel(ctx)
		bouncerHost = newCrowdSecHost(bouncerCtx, store, dbDir, bouncerLog, logger.Printf)
		defer func() { endBouncer(); bouncerHost.stop() }() // run may return with ctx live (the API cannot listen, or its server failed)
		store.Watch(bouncerHost.tell)                       // the bouncer follows the settings Core holds, whoever read them; tell never blocks
		// One SPOA listener (#4303 slice D), for pfBlockerNG's IP lists (settings/spoa, #4454) and CrowdSec, on the socket the Outpost
		// binds, or without --jobs-fd on Core's own (#5093)
		spoaEng = newSPOAEngine(ctx, dbDir, store, logger.Printf)
		spoaEng.crowdSec = bouncerHost.checkSPOA
		if resourceStore != nil {
			holes = newIPHoles(resourceStore, filepath.Join(*stateDir, "ip-unlocks.pending"), logger.Printf)
			spoaEng.holes = holes
		}
		spoaEng.Reload()
		defer spoaEng.close()
		if *jobsFD < 0 {
			spoaEng.own = &spoaSocket{path: spoaSocketPath, gid: spoaGID}
			spoaEng.listenOwn()
		}
	}
	var outpost *outpostListeners // nil without --jobs-fd: Core is handed no listener
	if *jobsFD >= 0 {
		outpost = newOutpostListeners(ctx, spoaEng, logger.Printf)
		defer outpost.stop()        // before spoaEng.close()
		store.Watch(outpost.follow) // the listener follows the settings Core holds, whoever read them (#4454); follow never blocks
	}
	onUpdateDone := []func(){func() {
		if s := spoaEng.Reload(); s != nil && s.lists {
			logger.Printf("spoa reloaded after update: gen %d (%d v4, %d v6 prefixes)", s.generation, s.entriesV4, s.entriesV6)
		}
	}}
	if statsFrom != "" && dbDir != "" {
		moveDNSStats(statsFrom, dbDir, logger.Printf) // before the decider opens them
	}
	if logFrom != "" && logDir != "" {
		moveCoreLogs(logFrom, logDir, logger.Printf) // before anything of Core's appends to them
	}
	if geoipFrom != "" && geoipDir != "" {
		moveGeoIP(geoipFrom, geoipDir, logger.Printf) // before an Update or pfB-DNS reads them
	}
	if asnSeed != "" && asnTable != "" {
		seedASNTable(asnSeed, asnTable, logger.Printf)
	}
	zone := hostZone(*zoneinfo, logger.Printf)
	countriesDir := ccDir
	if geoipDir != "" {
		countriesDir = cmp.Or(ccDir, filepath.Join(geoipDir, "cc"))
		linkCountryDatabase(geoipDir, countriesDir, logger.Printf) // before anything looks a country up
	}
	store.UseData(entryData(countriesDir, asnTable, dbDir))
	var events *eventlog.Log // nil without --firewall-events
	if *firewallLogs {
		// not ctx: it ends with Stop, once nothing sends it events any more
		config := eventLogConfig(logDir, dbDir, geoipDir, countriesDir, zone, store, logger.Printf)
		if firewallJournal != "" {
			journal := journalport.Open(firewallJournal, logger.Printf)
			defer journal.Stop() // after events.Stop
			config.Journal = journal
		}
		events = eventlog.Start(context.WithoutCancel(ctx), config)
		defer events.Stop()
		lanes.events = events
		onUpdateDone = append(onUpdateDone, events.ListsChanged)
	}
	lanes.replaced = replacedLogs(firewallJournal != "", dnsJournal != "")
	// pfB-DNS: what it serves comes from the settings and the platform document (#4303, #4448), on the sockets the Outpost binds, or
	// without --jobs-fd on Core's own (#4740); Core without --dns-host never serves it
	var host *pfbDNS
	if *dnsHost {
		if err := update.RebuildDNSBLSnapshot(ctx, stateFolder, dbDir, share, filepath.Join(stateFolder, snapshotFile), resourceStore, snap); err != nil {
			logger.Printf("cannot rebuild the DNSBL snapshot on upgrade: %v", err)
		}
		var rows func(string, []string) // nil: pfB-DNS's rows stay in its logs
		if dnsJournal != "" {
			journal := journalport.Open(dnsJournal, logger.Printf)
			defer journal.Stop() // after host.stop
			rows = eventlog.DNSJournal(journal, time.Now)
		}
		dnsPaths.LogDir, dnsPaths.StatsDir = logDir, dbDir
		var dnsDriver dnsPlatform = fileDNS{document: cmp.Or(platformFile, filepath.Join(*stateDir, "dns_platform.json")), logger: logger}
		var binder dns.Binder = &ownListeners{pem: dnsPEM, logf: logger.Printf, held: map[string]*os.File{}}
		if outpost != nil { // a nil *outpostListeners in binder would be no nil Binder
			binder = outpost
			if *backendCmd != "" {
				dnsDriver = outpostDNS{&settings.AdapterDNS{Path: *backendCmd}}
			}
		}
		host = newPfbDNS(ctx, dnsPaths, *stateDir, dnsDriver, binder, store, resourceStore, events, rows, zone, log.New(stderr, "", 0))
		onUpdateDone = append(onUpdateDone, host.reload)
	}
	// an Update has the bouncer read its settings again
	onUpdateDone = append(onUpdateDone, bouncerHost.tell)
	var wake func()
	if host != nil {
		wake = host.platformChanged
	}
	if holes != nil {
		onUpdateDone = append(onUpdateDone, holes.updated) // a queued Set is tried once an Update ends, and the unlocks are checked
	}
	sched, gate := newUpdates(updateCmd, maintenanceCmd, *zoneinfo, *stateDir, loop, store, lanes, logger.Printf, wake, onUpdateDone...) // nil without --update-cmd
	if gate != nil && holes != nil {
		retryApply := gate.Released
		gate.Released = func() { // onUpdateDone runs before the Update gives the gate back
			retryApply()
			holes.wake()
		}
	}
	var temp *ledger // nil without --resource-dir
	if holes != nil {
		undo := dnsblUnlockUndo(resourceStore, host)
		temp = newLedger(resourceStore, gate, map[string]func(tempAction) error{dnsblUnlockKind: undo, dnsblLockKind: undo,
			ipUnlockKind: holes.undo}, logger.Printf)
		holes.temp = temp
		temp.start(ctx)
		defer temp.close()
		holes.start(ctx)
		defer holes.close()
	}
	methods := coreMethods(*stateDir, store, resourceStore, sched, gate, temp, spoaEng)
	methods["GetUpdateFailures"] = withCountryDataAge(methods["GetUpdateFailures"], store, sched, countriesDir, time.Now)
	if *dnsOnly {
		refuseChanges(methods) // before pfB-DNS adds its own
	} else {
		maps.Copy(methods, ipUnlockMethods(holes))
		spoaEng.wrap(methods)
		bouncerHost.wrap(methods)
		scripts.wrap(methods)
		maps.Copy(methods, feedCatalogMethods(feeds.InUse, feeds.Accept))
	}
	if loop != nil {
		maps.Copy(methods, feedCheckMethods(store, loop))
	}
	if host != nil {
		host.wrap(methods)
	}
	var clearStats func([]string) // the counters lane's own half
	var stats *dnsStats           // nil without --db-dir
	if dbDir != "" && !*dnsOnly {
		stats = newDNSStats(dbDir, zone)
		stats.setLog(logger.Printf)
		stats.wrap(methods)
		maps.Copy(methods, dataMethods(dbDir, filepath.Join(*stateDir, update.KeptListsDir), gate))
		clearStats = stats.counters(logger.Printf)
	}
	if dbDir != "" && !*dnsOnly {
		files := &logFiles{logDir: logDir, dbDir: dbDir, ccDir: countriesDir, asnTable: asnTable, geoipDir: geoipDir, shareDir: share, replaced: lanes.replaced}
		if events != nil {
			files.cleared = events.Cleared
		}
		files.wrap(methods)
	}
	if !*dnsOnly {
		(&coreMetrics{ctx: ctx, settings: store, stateDir: *stateDir, resources: resourceStore, stats: stats, sched: sched, dns: host,
			bouncer: bouncerHost, spoa: spoaEng, now: time.Now, logf: logger.Printf}).wrap(methods)
	}
	var consume func([]firewall.Event)
	if events != nil {
		consume = func(e []firewall.Event) {
			host.denied(e)
			events.Events(e)
		}
	}
	methods["FirewallEvents"] = firewallEvents(consume, logger.Printf)
	methods["CheckListed"] = checkListed(events)
	bans := bouncerHost
	if bans == nil { // DNS-only mode: no bouncer runs, and the tables keep what they hold
		bans = &crowdSecHost{}
	}
	(&lister{store: resourceStore, settings: store, stateDir: *stateDir, dbDir: dbDir, geoipDir: geoipDir, ccDir: countriesDir, events: events, dns: host, crowdSec: bans,
		now: time.Now, turn: make(chan struct{}, 1)}).wrap(methods)
	if outpost != nil {
		outpost.wrap(methods)
	}
	if allowUIDs == nil {
		allowUIDs = []uint32{0}
	}
	o := options{socket: *socket, socketGID: socketGID, ln: linkLn, allowUIDs: allowUIDs, methods: methods, logf: logger.Printf}
	where := *socket
	if linkLn != nil {
		where = "the Outpost's link"
	}
	if host != nil {
		defer host.stop() // also when the API cannot listen
	}
	srv, err := listen(o)
	if err != nil {
		logger.Printf("cannot listen on %s: %v", where, err)
		return 1
	}
	served := make(chan error, 1)
	go func() { served <- srv.serve() }()
	logger.Printf("serving API %s on %s for uids %v", apiVersion, where, allowUIDs)
	stopUpdates := runUpdates(ctx, sched, gate)
	defer stopUpdates()
	if metricsCmd != "" || countersCmd != "" || clearStats != nil {
		clock := make(chan struct{})
		clockCtx, stopClock := context.WithCancel(ctx)
		go func() {
			runClock(clockCtx, clockNow, clockAfter, zone, &lane{name: "metrics", path: metricsCmd, logf: logger.Printf},
				&lane{name: "counters", path: countersCmd, logf: logger.Printf, own: clearStats}, lanes)
			close(clock)
		}()
		defer func() { stopClock(); <-clock }() // run may return with ctx live (a failed server); running children are left alone
	}
	select {
	case err := <-served:
		logger.Printf("stopped serving: %v", err)
		return 1
	case <-ctx.Done():
	}
	if host != nil {
		host.stop() // first: its drain and the rc stop's KILL at 5 s leave no room for the API's grace before it
	}
	stopUpdates() // the Update running ends before the server does: a client that asks again then gets unavailable
	stop, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := srv.shutdown(stop); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		logger.Printf("shutdown: %v", err)
	}
	<-served
	if bouncerHost != nil {
		bouncerHost.stop() // ctx ended it: the bouncer stops, its tables stay enforced
	}
	logger.Printf("stopped")
	return 0
}

// coreShare is Core's share, the files it ships beside its binary (<core>/bin/pfb-core: <core>/share, #4454). Only a test sets it.
var coreShare = func() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(filepath.Dir(exe)), "share"), nil
}

// coreMethods is every method Core serves, over Core's state directory, its settings, its resource store (nil: none),
// its Updates (nil: none), its temporary-action ledger (nil: none), and its optional SPOA engine (nil: disabled).
func coreMethods(stateDir string, store *settings.Store, resourceStore *resources.Store, sched *scheduler.Scheduler,
	gate *update.Gate, temp *ledger, spoaEng ...*spoaEngine) map[string]method {
	var eng *spoaEngine
	if len(spoaEng) > 0 {
		eng = spoaEng[0]
	}
	methods := productionMethods()
	maps.Copy(methods, settingsMethods(store))
	maps.Copy(methods, resourceMethods(resourceStore))
	maps.Copy(methods, updateMethods(stateDir, sched, gate))
	methods["GetUpdate"] = withFilePending(methods["GetUpdate"], stateDir, store)
	methods["SettingsChanged"] = pendingNotice(methods["SettingsChanged"], sched)
	maps.Copy(methods, unlockMethods(resourceStore, temp))
	maps.Copy(methods, spoaMethods(eng))
	// the platform's notice of a filter reload: the Outpost acts on it on its way here, and pfB-DNS when it runs (#4332)
	methods["FilterReloaded"] = method{call: func(_ context.Context, params []byte) (any, error) {
		if err := decodeParams(params, &struct{}{}); err != nil {
			return nil, err
		}
		return struct{}{}, nil
	}}
	return methods
}

// refuseChanges makes every mutating method in methods unavailable: in DNS-only mode Core changes nothing but pfB-DNS's own state.
func refuseChanges(methods map[string]method) {
	for name, m := range methods {
		if m.mutating {
			m.call = func(context.Context, []byte) (any, error) {
				return nil, newError(codeUnavailable, "Core runs for DNS only (safe mode): nothing was changed")
			}
			methods[name] = m
		}
	}
}

// platformDrivers is the set of drivers the flags select, and its kind: the adapter program cmd is pfSense's (its settings adapter
// and its notices), else the platform's settings file, else the state directory's settings.json; the faults of both go to the log.
func platformDrivers(stateDir, file, cmd string, logger *log.Logger) (settings.Platform, string) {
	if cmd != "" {
		return settings.Platform{Settings: &settings.AdapterBackend{Path: cmd}, Notifier: &settings.AdapterNotifier{Path: cmd}}, "adapter"
	}
	if file != "" {
		return settings.Platform{Settings: &settings.PlatformFile{Path: file}, Notifier: logNotifier{logger}}, "platform file"
	}
	return settings.Platform{Settings: settings.NewFileBackend(stateDir), Notifier: logNotifier{logger}}, "file"
}

// logNotifier is the file platform's notification driver: each fault a line of the log.
type logNotifier struct{ logger *log.Logger }

func (n logNotifier) Notify(_ context.Context, faults []string) error {
	for _, fault := range faults {
		n.logger.Printf("settings: %s", fault)
	}
	return nil
}

// absolutePath is the flag.Func setter of an absolute path, which it cleans; a relative one is a usage error.
func absolutePath(dst *string) func(string) error {
	return func(v string) error {
		if !filepath.IsAbs(v) {
			return fmt.Errorf("%q is not an absolute path", v)
		}
		*dst = filepath.Clean(v)
		return nil
	}
}

// programFlag is the flag.Func setter of an optional program path (empty: off) that is valid UTF-8 and holds no control
// character: the Update request is JSON, which would write an invalid byte as U+FFFD.
func programFlag(dst *string) func(string) error {
	return func(v string) error {
		if i := strings.IndexFunc(v, unicode.IsControl); i >= 0 {
			return fmt.Errorf("holds a control character at byte %d", i)
		}
		if !utf8.ValidString(v) {
			return errors.New("is not valid UTF-8")
		}
		*dst = v
		return nil
	}
}

func prepareDNSBLSnapshot(ctx context.Context, stateDir, dbDir, resourceDir, settingsFile string, stderr io.Writer) int {
	if ownSignals {
		update.TuneWorkerMemory()
	}
	path := filepath.Join(stateDir, snapshotFile)
	if decider.LegacySnapshot(path) == "" {
		return 0
	}
	store, err := settings.Load(&settings.PlatformFile{Path: settingsFile}, settings.Production())
	if err == nil {
		saved, _ := store.Get(nil)
		share, _ := coreShare()
		err = update.PrepareDNSBLSnapshot(ctx, stateDir, dbDir, share, path, resources.Open(resourceDir), saved)
	}
	if err != nil {
		fmt.Fprintf(stderr, "pfb-core: cannot prepare the DNSBL snapshot: %v\n", err)
		if errors.Is(err, update.ErrRunning) {
			return 75
		}
		return 1
	}
	return 0
}

// lockStateDir takes core.lock in dir for the life of the process, whichever backend Core reads: two Cores on one state
// directory would each accept a save at the same revision. The flock goes when the returned file is closed or the process ends.
func lockStateDir(dir string) (*os.File, error) {
	lock, err := os.OpenFile(filepath.Join(dir, "core.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("the state directory %s is in use by another Core: %w", dir, err)
	}
	return lock, nil
}

// moveEarlierData is --move-earlier (#4229): the moves Core's start makes, each for the flags that name both its folders, made
// once by root before Core first runs as its own user, which cannot rename out of the folders root keeps. The state
// directory's lock keeps it from moving data a running Core uses.
func moveEarlierData(stateDir, dbFrom, dbDir, statsFrom, logFrom, logDir, geoipFrom, geoipDir string, stderr io.Writer) int {
	logger := log.New(stderr, "pfb_core: ", log.LstdFlags)
	lock, err := lockStateDir(stateDir)
	if err != nil {
		logger.Printf("%v", err)
		return 1
	}
	defer lock.Close()
	for _, m := range []struct {
		from, dir string
		move      func(string, string, func(string, ...any))
	}{{dbFrom, dbDir, moveCoreDB}, {statsFrom, dbDir, moveDNSStats}, {logFrom, logDir, moveCoreLogs}, {geoipFrom, geoipDir, moveGeoIP}} {
		if m.from != "" && m.dir != "" {
			m.move(m.from, m.dir, logger.Printf)
		}
	}
	return 0
}

// groupID is --socket-group's gid: a number as it is (chown takes any gid, recorded or not), else the gid of the named group.
func groupID(v string) (int, error) {
	if v != "" && strings.Trim(v, "0123456789") == "" {
		gid, err := strconv.ParseUint(v, 10, 32)
		switch {
		case err != nil:
			return -1, err
		case gid == math.MaxUint32:
			return -1, errors.New("4294967295 is chown's \"no change\", not a group")
		case gid > math.MaxInt:
			return -1, errors.New("out of range for this build")
		}
		return int(gid), nil
	}
	g, err := user.LookupGroup(v)
	if err != nil {
		return -1, err
	}
	return strconv.Atoi(g.Gid)
}

// dirWithin reports whether dir is base or inside it, both made absolute and clean.
func dirWithin(dir, base string) bool {
	dir, _ = filepath.Abs(dir)
	base, _ = filepath.Abs(base)
	rel, err := filepath.Rel(base, dir)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// nested reports whether one of two directories is the other or inside it.
func nested(a, b string) bool { return dirWithin(a, b) || dirWithin(b, a) }

func main() {
	ownSignals = true
	os.Exit(run(context.Background(), os.Args[1:], os.Stderr))
}

// checkRegexList is --check-regex: the DNSBL page's save-time check of its regex list (#4322).
func checkRegexList(list io.Reader, capped, syntaxOnly bool, stderr io.Writer) int {
	check := regexrules.Check
	if syntaxOnly {
		check = regexrules.CheckSyntax
	}
	ok, err := check(list, capped, stderr)
	switch {
	case err != nil:
		fmt.Fprintf(stderr, "pfb-core: the regex list cannot be read: %v\n", err)
		return 2
	case !ok:
		return 1
	}
	return 0
}

// checkSettingsDocument is --check-settings (#4548): a dry run of Core's read of doc, a candidate settings document, that
// changes nothing. The file currentPath ("": none) holds the settings in force, which make the check hold what doc adds to a
// save's rules (#4752). The file scriptsPath ("": the scripts are not checked) names the administrator's list scripts (#4549). It prints the JSON report (fieldErrors, faults with their codes, and the firewall sets doc needs, #4839, with the
// settings in force also whether each is unchanged, #6821) and answers 0
// when Core would take doc, 1 when not, and 2 when doc is no settings document, the settings in force or the list
// scripts cannot be used or the report cannot be written.
func checkSettingsDocument(doc io.Reader, currentPath, scriptsPath string, stdout, stderr io.Writer) int {
	var current map[string]map[string]json.RawMessage
	if currentPath != "" {
		file, err := os.Open(currentPath)
		if err == nil {
			defer file.Close()
			current, err = readSettingsDocument(file)
		}
		if err != nil {
			fmt.Fprintf(stderr, "pfb-core: the current settings cannot be read: %v\n", err)
			return 2
		}
		if errs, _, _ := settings.Check(settings.Production(), current, nil); errs != nil {
			fmt.Fprintf(stderr, "pfb-core: the current settings are not valid: %s: %s\n", errs[0].Field, errs[0].Message)
			return 2
		}
	}
	var hasScript func(name, kind, slot string) bool
	if scriptsPath != "" {
		var err error
		if hasScript, err = scriptLookup(scriptsPath); err != nil {
			fmt.Fprintf(stderr, "pfb-core: the list scripts cannot be checked: %v\n", err)
			return 2
		}
	}
	projections, err := readSettingsDocument(doc)
	if err != nil {
		fmt.Fprintf(stderr, "pfb-core: the settings document cannot be read: %v\n", err)
		return 2
	}
	share, _ := coreShare() // without its bundle the settings name nothing in the catalog
	catalog := feedbundle.InstalledCatalog(share, share)
	errs, faults, values := settings.CheckReferences(settings.Production(), projections, current, catalog, hasScript)
	report := struct {
		FieldErrors       []fieldError         `json:"fieldErrors"`
		Faults            []string             `json:"faults"`
		FaultCodes        []*reason.Reason     `json:"faultCodes"` // of Faults, in its order
		Sets              []update.FirewallSet `json:"sets"`
		CrowdSecUnchanged *bool                `json:"crowdsecUnchanged,omitempty"` // of CrowdSec's two tables, which Sets does not have
	}{FieldErrors: []fieldError{}, Faults: []string{}, FaultCodes: append([]*reason.Reason{}, faults...), Sets: []update.FirewallSet{}}
	switch {
	case errs != nil:
	case current == nil:
		report.Sets = update.Sets(values)
	default: // what the settings in force lack was accepted when they were: only their values, with the catalog, count here
		_, _, inForce := settings.CheckReferences(settings.Production(), current, nil, catalog, nil)
		report.Sets, report.CrowdSecUnchanged = update.SetsSince(inForce, values), new(crowdSecUnchanged(inForce, values))
	}
	for _, f := range errs {
		report.FieldErrors = append(report.FieldErrors, settingFault("", f))
	}
	for _, f := range faults {
		report.Faults = append(report.Faults, f.Message)
	}
	if err := json.NewEncoder(stdout).Encode(report); err != nil {
		fmt.Fprintf(stderr, "pfb-core: cannot write the report: %v\n", err)
		return 2
	}
	if errs != nil {
		return 1
	}
	return 0
}

// scriptLookup is whether an Update would find a list script by its name for a kind of group and a slot: one of the feeds bundle in
// Core's share, or one that the JSON list in the file at path names.
func scriptLookup(path string) (func(name, kind, slot string) bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	names, err := readDocument[[]string](file, "a list")
	if err != nil {
		return nil, err
	}
	share, err := coreShare()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(share, "feeds.bundle"))
	if err != nil {
		return nil, err
	}
	bundle, err := feedbundle.Open(raw)
	if err != nil {
		return nil, fmt.Errorf("the feeds bundle: %w", err)
	}
	return func(name, kind, slot string) bool {
		_, shipped := bundle.Scripts[name]
		return feedrun.ListScriptName(name, kind, slot) && (shipped || slices.Contains(names, name))
	}, nil
}

// readSettingsDocument reads doc to its end as one settings document, {projection: {field: value}}.
func readSettingsDocument(doc io.Reader) (map[string]map[string]json.RawMessage, error) {
	return readDocument[map[string]map[string]json.RawMessage](doc, "an object")
}

// readDocument reads doc to its end as one JSON value, the shape its error names. Nothing is read past a value it refuses.
func readDocument[T map[string]map[string]json.RawMessage | []string](doc io.Reader, shape string) (T, error) {
	var value T
	dec := json.NewDecoder(doc)
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	if value == nil {
		return nil, errors.New("null is not " + shape)
	}
	if _, err := dec.Token(); err == nil {
		return nil, errors.New("data after the document")
	} else if !errors.Is(err, io.EOF) {
		return nil, err
	}
	return value, nil
}
