package update

import (
	"context"
	"os"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// operations are the calls of an Update that a test makes fail. Nil, as always outside the tests, is realOperations.
type operations struct {
	link, rename func(from, to string) error
	remove       func(name string) error
	lstat        func(name string) (os.FileInfo, error)
	write        func(f *os.File, b []byte) error
	// checkRAM is the RAM gate of the snapshot's build.
	checkRAM func(set dnsbl.Set, dns, policy map[string]any, policies ...decider.Policies) error
	// killContext bounds the wait for the Outpost, as the CrowdSec bouncer's tablesWait does: the Update lock is held meanwhile.
	killContext func() (context.Context, context.CancelFunc)
}

func realOperations() *operations {
	return &operations{link: os.Link, rename: os.Rename, remove: os.Remove, lstat: os.Lstat,
		write:    func(f *os.File, b []byte) error { _, err := f.Write(b); return err },
		checkRAM: decider.CheckRAM,
		killContext: func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 2*time.Minute)
		}}
}

func (o *operations) orReal() *operations {
	if o == nil {
		return realOperations()
	}
	return o
}
