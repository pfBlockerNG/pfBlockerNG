package eventlog

import (
	"net/netip"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
)

// maxAnswers bounds the addresses whose answers are kept: more than the events of a few calls.
const maxAnswers = 4096

// answers are what a database says of addresses. Those for recent ones are kept, as logged packets come from the same ones again and
// again. They are the writer's alone.
type answers struct {
	db   geoip.Database
	ask  func(db *geoip.Database, addr string) (string, error)
	kept map[netip.Addr]string
	err  error // why the database cannot be used, as of the last refresh
}

// refresh has the next answers come from the file that is there now.
func (a *answers) refresh() {
	var changed bool
	if changed, a.err = a.db.Refresh(); changed {
		clear(a.kept)
	}
}

// close frees the database and its answers; refresh opens it again.
func (a *answers) close() {
	a.db.Close()
	a.kept = nil
}

// of is the answer for addr. One that fails is not kept, and is what the lookup found before it failed.
func (a *answers) of(addr netip.Addr) (string, error) {
	if a.err != nil {
		return "", a.err
	}
	if answer, ok := a.kept[addr]; ok {
		return answer, nil
	}
	answer, err := a.ask(&a.db, addr.String())
	if err != nil {
		return answer, err
	}
	if a.kept == nil {
		a.kept = map[netip.Addr]string{}
	}
	if len(a.kept) >= maxAnswers {
		clear(a.kept)
	}
	a.kept[addr] = answer
	return answer, nil
}
