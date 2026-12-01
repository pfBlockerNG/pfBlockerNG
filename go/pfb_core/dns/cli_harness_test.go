package dns

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// The gateway as the standalone pfb-dns program ran it until Core hosted it (#4303): the tests drive a whole gateway through
// its command line, as before.

// Paths are the path flags' defaults of the tests' command lines; TestMain sets them to pfb-dns's.
var Paths struct{ TLSPEM, CtlSocket, ModuleDir, UnboundConf, LogDir, MaxmindDB string }

// parseConfig reads a command line of the gateway's flags, --log-dir included. -h writes the flag defaults to usage and
// returns flag.ErrHelp.
func parseConfig(args []string, usage io.Writer) (config, error) {
	cfg := defaultConfig()
	cfg.tlsPEM, cfg.ctlSocket, cfg.moduleDir, cfg.unboundConf, cfg.logDir, cfg.maxmindDB = Paths.TLSPEM, Paths.CtlSocket, Paths.ModuleDir,
		Paths.UnboundConf, Paths.LogDir, Paths.MaxmindDB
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
