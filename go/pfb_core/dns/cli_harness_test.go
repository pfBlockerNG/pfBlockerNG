package dns

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// The gateway as the standalone pfb-dns program ran it until Core hosted it (#4303): the tests drive a whole gateway through
// its command line, as before.

// Paths are the path flags' defaults of the tests' command lines; TestMain sets them to pfb-dns's.
var harnessPaths struct{ TLSPEM, CtlSocket, ModuleDir, UnboundConf, LogDir, MaxmindDB string }

// parseConfig reads a command line of the gateway's flags, --log-dir included. -h writes the flag defaults to usage and
// returns flag.ErrHelp.
func parseConfig(args []string, usage io.Writer) (config, error) {
	cfg := defaultConfig()
	cfg.tlsPEM, cfg.ctlSocket, cfg.moduleDir, cfg.unboundConf, cfg.logDir, cfg.maxmindDB = harnessPaths.TLSPEM, harnessPaths.CtlSocket, harnessPaths.ModuleDir,
		harnessPaths.UnboundConf, harnessPaths.LogDir, harnessPaths.MaxmindDB
	fs := flag.NewFlagSet("pfb_dns_gateway", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&cfg.logDir, "log-dir", cfg.logDir, "where the decider writes dnsbl.log and dns_reply.log")
	finish := bindFlags(fs, &cfg)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(usage)
			fs.PrintDefaults()
		}
		return config{}, err
	}
	if err := finish(); err != nil {
		return config{}, err
	}
	return cfg, nil
}

// mainForTest runs the gateway with args and returns its exit status.
func mainForTest(args []string, stderr io.Writer) int { return run(args, stderr, nil) }

// run is Main with the decider's boot given: nil is the real decider.
func run(args []string, stderr io.Writer, open func(decider.Options) (frontend, error)) int {
	logger := log.New(stderr, "", 0)
	cfg, err := parseConfig(args, stderr)
	cfg.open = open
	// What Core gives the decider: the default settings (PFB_TEST_DNS overrides dns fields, as JSON) and the snapshot file in
	// the module folder, which writeModuleDir writes
	cfg.source.DNS, cfg.source.Policy = coretest.Settings()
	if over := os.Getenv("PFB_TEST_DNS"); over != "" {
		if err := json.Unmarshal([]byte(over), &cfg.source.DNS); err != nil {
			logger.Printf("PFB_TEST_DNS: %v", err)
			return 2
		}
	}
	if cfg.moduleDir != "" {
		cfg.source.Snapshot = filepath.Join(cfg.moduleDir, "dnsbl.snapshot")
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		logger.Printf("pfb_dns_gateway: %v\nusage: pfb_dns_gateway [flags]   (-h lists the flags)", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP) // SIGHUP's default action would leave a stale ready file
	defer stop()
	cfg.interrupt = ctx.Done()
	srv, err := start(cfg, logger.Printf)
	if errors.Is(err, errInterrupted) {
		logger.Print("pfb_dns_gateway: stopped by signal before the decider was ready")
		return 0
	}
	if err != nil {
		logger.Printf("pfb_dns_gateway: %v", err)
		return 1
	}
	<-ctx.Done()
	srv.shutdown()
	return 0
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// bindFlags registers the gateway's former command line (the tests' harness)'s flags on fs, each setting its field of cfg, which holds the defaults; --log-dir is Core's own,
// which the gateway shares. The returned finish, called once fs is parsed, takes the repeated flags into cfg and validates it.
func bindFlags(fs *flag.FlagSet, cfg *config) (finish func() error) {
	fs.Var((*listFlag)(&cfg.listen), "listen", "plain DNS address (UDP and TCP), repeatable")
	fs.Var((*listFlag)(&cfg.listen53), "listen-53", "plain DNS address on port 53 (UDP and TCP), repeatable")
	fs.IntVar(&cfg.port, "port", cfg.port, "plain DNS port; 0 picks one per address")
	fs.StringVar(&cfg.upstream, "upstream", cfg.upstream, "Unbound's proxy-protocol HOST:PORT")
	fs.DurationVar(&cfg.timeout, "timeout", cfg.timeout, "wait for Unbound per exchange")
	fs.StringVar(&cfg.unboundConf, "unbound-conf", cfg.unboundConf, "Unbound's config: the access-control rows of it and of every file it includes are the ACL")
	fs.IntVar(&cfg.dotPort, "dot-port", cfg.dotPort, "DoT port; 0 picks one per address")
	fs.StringVar(&cfg.tlsPEM, "tls-pem", cfg.tlsPEM, "certificate chain and private key of DoT, DoH and DoQ, one PEM file, read once at start")
	fs.StringVar(&cfg.ctlSocket, "ctl-socket", cfg.ctlSocket, "Unix socket on which root pushes a renewed certificate and listener changes; made in a root-only directory")
	fs.Var((*listFlag)(&cfg.dotListen), "dot-listen", "DoT address, repeatable; no DoT addresses = DoT off")
	fs.Var((*listFlag)(&cfg.dotListen853), "dot-listen-853", "DoT address on port 853, repeatable")
	fs.Var((*listFlag)(&cfg.dohListen), "doh-listen", "DoH address (HTTPS GET and POST on /dns-query), repeatable; none = DoH off")
	fs.IntVar(&cfg.dohPort, "doh-port", cfg.dohPort, "DoH port; 0 picks one per address")
	fs.Var((*listFlag)(&cfg.dohTrusted), "doh-trusted", "front end trusted to send PROXYv2 and X-Forwarded-For to DoH (CIDR or address), repeatable")
	fs.Var((*listFlag)(&cfg.doqListen), "doq-listen", "DoQ (RFC 9250) address, repeatable; none = DoQ off")
	fs.Var((*listFlag)(&cfg.doqListen853), "doq-listen-853", "DoQ address on UDP port 853, repeatable")
	fs.IntVar(&cfg.doqPort, "doq-port", cfg.doqPort, "DoQ UDP port; 0 picks one per address")
	fs.IntVar(&cfg.dotPort6, "dot-port6", 0, "IPv6 DoT port; 0 inherits --dot-port")
	fs.IntVar(&cfg.dohPort6, "doh-port6", 0, "IPv6 DoH port; 0 inherits --doh-port")
	fs.IntVar(&cfg.doqPort6, "doq-port6", 0, "IPv6 DoQ port; 0 inherits --doq-port")
	fs.StringVar(&cfg.moduleDir, "module-dir", cfg.moduleDir, "the folder of the files the DNSBL decider shares with pfBlockerNG and Unbound (statistics, counts, status, control channel)")
	fs.StringVar(&cfg.maxmindDB, "maxmind-db", cfg.maxmindDB, "the GeoIP country database DNS Reply Logging reads; empty = none")
	fs.BoolVar(&cfg.noModule, "no-module", false, "pfB-DNS without DNSBL: boot no module and forward every query")
	fs.BoolVar(&cfg.replyLog, "reply-log", false, "log each relayed reply to dns_reply.log (needs --no-module)")
	fs.StringVar(&cfg.readyFile, "ready-file", "", "write the gateway's pid here, mode 0600, once it serves; removed at stop while it still names the gateway")
	fs.StringVar(&cfg.dnsName, "dns-name", "", "the firewall's DNS name: DDR's target, and the one name answered (A and AAAA) from the address the query reached; empty = none; one that is not valid is served without")
	fs.BoolVar(&cfg.ddr, "ddr", false, "answer resolver.arpa. itself and designate the encrypted transports (DDR, RFC 9462), naming --dns-name; needs --dns-name, else DDR is served without")
	fs.Var((*listFlag)(&cfg.nameAnswers), "dns-name-answer", "LOCAL=ADDR[,ADDR], repeatable: a query for --dns-name that reached LOCAL is answered with the ADDR of the family asked; needs --dns-name; an unusable value is served without")
	fs.Var((*listFlag)(&cfg.ddrDoH443), "ddr-doh-443", "ADDR, repeatable: DDR leaves the port out of the DoH record on ADDR, so clients use 443 (something on 443 in front of DoH); needs --ddr; an unusable value is served without")
	fs.Var((*listFlag)(&cfg.dohListen443), "doh-listen-443", "DoH address on port 443, repeatable")
	fs.Var((*listFlag)(&cfg.listenerInterfaces), "listener-interface", "IP=BASE64UTF8 interface description for a listener address, repeatable")
	return func() error {
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected argument %q", fs.Arg(0))
		}
		return cfg.validate()
	}
}
