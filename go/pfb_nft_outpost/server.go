//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/turn"
)

const (
	lockWait = 10 * time.Minute       // how long an operation waits for the set lock before it fails
	lockPoll = 100 * time.Millisecond // how often it tries the lock again meanwhile
	chunk    = 10000                  // the elements of one add element statement
)

// server answers Core's tables requests, one at a time, in arrival order.
type server struct {
	dir     string // the set files' folder
	table   string // the nftables family and table, as "inet andaru"
	coreUID uint32 // the one user id admitted
	peerUID func(*net.UnixConn) (uint32, error)
	nft     func(stdin []byte, args ...string) ([]byte, error) // runs nft with args and stdin: its output
	logf    func(string, ...any)
	after   func(time.Duration) <-chan time.Time
	waiting func() // an operation found the set lock held and waits for it
	ops     turn.Queue
	// lastGood is the sha256 of each set's body as the last refill that ended well wrote it to its file and to nft, in this
	// run: a refill with the same body changes nothing, so it is answered at once.
	lastGood map[string][sha256.Size]byte
}

func newServer(dir, table string, coreUID uint32, nft func([]byte, ...string) ([]byte, error), logf func(string, ...any)) *server {
	return &server{dir: dir, table: table, coreUID: coreUID, nft: nft, logf: logf, after: time.After, waiting: func() {},
		lastGood: map[string][sha256.Size]byte{}}
}

// runNft is the nft runner: the program at path, never through a shell.
func runNft(path string) func([]byte, ...string) ([]byte, error) {
	return func(stdin []byte, args ...string) ([]byte, error) {
		cmd := exec.Command(path, args...)
		cmd.Stdin = bytes.NewReader(stdin)
		return cmd.CombinedOutput()
	}
}

// serve accepts Core's connections on ln until it fails, and closes any other.
func (s *server) serve(ln *net.UnixListener) error {
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			return err
		}
		uid, err := s.peerUID(c)
		if err != nil || uid != s.coreUID {
			s.logf("refused a connection: its user id is %d (%v), not Core's %d", uid, err, s.coreUID)
			_ = c.Close()
			continue
		}
		go s.read(c)
	}
}

// read answers each request on c until its last holder closes it.
func (s *server) read(c *net.UnixConn) {
	defer c.Close()
	for {
		j, ctrl, files, err := link.ReadJob(c)
		if err != nil {
			return
		}
		if j.Name != link.Tables {
			go refuse(j, ctrl, files)
			continue
		}
		after, done := s.ops.Next() // taken here, in arrival order
		go func() {
			defer close(done)
			defer ctrl.Close()
			defer closeAll(files)
			if after != nil {
				<-after
			}
			a := s.tables(j, files)
			if a.Err != "" {
				s.logf("tables %s: %s", strings.Join(j.Args, " "), a.Err)
			}
			_ = link.WriteTables(ctrl, a)
		}()
	}
}

// refuse answers a request this Outpost does not serve, in the form its kind is answered in. A hook is skipped: an Outpost
// holding only CAP_NET_ADMIN runs no administrator's script, and Core logs the skip.
func refuse(j link.Job, ctrl *net.UnixConn, files []*os.File) {
	defer ctrl.Close()
	closeAll(files)
	why := "refused: the " + j.Name + " job does not run on this platform"
	switch j.Name {
	case "hook":
		_ = json.NewEncoder(ctrl).Encode(link.Outcome{Exit: 126, Skipped: "hooks do not run on this platform"})
	case link.Listeners, link.ListenersUp, link.ListenersDown:
		_ = link.WriteBound(ctrl, link.Bound{Err: why}, nil)
	case link.Platform:
		_ = link.WritePlatform(ctrl, link.PlatformAnswer{Err: why})
	default:
		_ = json.NewEncoder(ctrl).Encode(link.Outcome{Exit: 126, Err: why})
	}
}

func closeAll(files []*os.File) {
	for _, f := range files {
		_ = f.Close()
	}
}

// tableOf maps the address families Core names to the CrowdSec bouncer's sets: the names the pfSense Outpost gives its pf
// tables, which the platform declares. A request for any other is refused.
var tableOf = map[string]string{"v4": "crowdsec_v4", "v6": "crowdsec_v6"}

// families is tableOf's keys, in answer order.
var families = []string{"v4", "v6"}

// operations are the tables operations served and their arguments, as the pfSense Outpost takes them: f a family, l the
// size of the list that is the request's fd 0. kill and counters are not served yet.
var operations = map[string]string{"counts": "", "ensure": "f", "flush": "f", "replace": "fl", "patch": "fl"}

// tables runs one tables request: Args are its operation, then a family where it takes one, then the size of its list (fd 0)
// where it takes one. Anything else is refused.
func (s *server) tables(j link.Job, files []*os.File) link.TablesAnswer {
	a, err := s.do(j, files)
	if err != nil {
		return link.TablesAnswer{Err: err.Error()}
	}
	return a
}

func (s *server) do(j link.Job, files []*os.File) (link.TablesAnswer, error) {
	var none link.TablesAnswer
	if len(j.Args) == 0 || len(j.Env) > 0 {
		return none, errors.New("refused: a tables request names its operation and carries no environment")
	}
	op, args := j.Args[0], j.Args[1:]
	shape, ok := operations[op]
	if !ok {
		return none, fmt.Errorf("refused: no tables operation is named %q on this platform", op)
	}
	lists := strings.Count(shape, "l")
	if len(args) != len(shape) || len(files) != lists {
		return none, fmt.Errorf("refused: the %s operation takes %d arguments and %d descriptors", op, len(shape), lists)
	}
	var set string
	v6 := false
	if strings.HasPrefix(shape, "f") {
		if set, ok = tableOf[args[0]]; !ok {
			return none, fmt.Errorf("refused: no family is named %q", args[0])
		}
		v6 = args[0] == "v6"
	}
	var list []byte
	if lists > 0 {
		var err error
		if list, err = link.ReadList(files[0], args[len(args)-1]); err != nil {
			return none, fmt.Errorf("refused: %w", err)
		}
	}
	switch op {
	case "counts":
		return s.counts()
	case "ensure":
		return none, s.ensure(set)
	case "flush":
		return none, s.refill(set, nil)
	case "replace":
		all, err := members(list, v6, false)
		if err != nil {
			return none, err
		}
		return none, s.refill(set, body(all[0]))
	}
	change, err := members(list, v6, true)
	if err != nil {
		return none, err
	}
	held, err := os.ReadFile(filepath.Join(s.dir, set)) // only this Outpost writes the file, one operation at a time
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return none, err
	}
	gone := map[string]bool{}
	for _, m := range change[1] {
		gone[m] = true
	}
	kept := slices.DeleteFunc(strings.Split(string(held), "\n"), func(m string) bool { return m == "" || gone[m] })
	return none, s.refill(set, body(append(kept, change[0]...)))
}

// counts answers each family's set: the entries of its file, and whether nft holds the set. A listing that fails for any
// other reason is an error, never a set missing.
func (s *server) counts() (link.TablesAnswer, error) {
	a := link.TablesAnswer{Counts: map[string]link.TableCount{}}
	table := strings.Fields(s.table)
	for _, f := range families {
		held, err := os.ReadFile(filepath.Join(s.dir, tableOf[f]))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return link.TablesAnswer{}, err
		}
		out, err := s.nft(nil, "-t", "list", "set", table[0], table[1], tableOf[f])
		if err != nil && !missing(out) {
			return link.TablesAnswer{}, fmt.Errorf("nft: %v: %s", err, bytes.TrimSpace(out))
		}
		a.Counts[f] = link.TableCount{N: bytes.Count(held, []byte("\n")), Exists: err == nil}
	}
	return a, nil
}

// ensure makes set's file, empty, when there is none; the platform declares the set and fills it from the file.
func (s *server) ensure(set string) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := os.Stat(filepath.Join(s.dir, set)); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeSet(s.dir, set, nil)
}

// refill replaces set whole with body: it writes the set's file, then refills the set in one nft transaction. A set or
// table nft does not hold is a refill that ended well: the platform fills the set from the file when it declares it.
func (s *server) refill(set string, body []byte) error {
	sum := sha256.Sum256(body)
	if last, ok := s.lastGood[set]; ok && last == sum {
		return nil
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	delete(s.lastGood, set) // from here the file or the kernel may differ from the last good body
	if err := writeSet(s.dir, set, body); err != nil {
		return err
	}
	if out, err := s.nft(script(s.table, set, body), "-f", "-"); err != nil && !missing(out) {
		return fmt.Errorf("nft: %v: %s", err, bytes.TrimSpace(out))
	}
	s.lastGood[set] = sum
	return nil
}

// members reads a list of the family's addresses and prefixes, one per line, each in the one spelling
// netip.Prefix.Masked() gives it (a bare address for a host), every line ending in a newline. With patch, each line starts
// with + (add: the first slice) or - (delete: the second). Anything else refuses the whole list.
func members(list []byte, v6, patch bool) ([2][]string, error) {
	var out [2][]string
	fam := "v4"
	if v6 {
		fam = "v6"
	}
	for line := range strings.Lines(string(list)) {
		value, ok := strings.CutSuffix(line, "\n")
		if !ok {
			return [2][]string{}, fmt.Errorf("refused: the line %s does not end in a newline", quote(value))
		}
		which := 0
		if patch {
			switch value[:min(len(value), 1)] {
			case "+":
			case "-":
				which = 1
			default:
				return [2][]string{}, fmt.Errorf("refused: a patch line %s is neither + nor -", quote(value))
			}
			value = value[1:]
		}
		if !canonical(value, v6) {
			return [2][]string{}, fmt.Errorf("refused: %s is no address or prefix of family %s in its canonical form", quote(value), fam)
		}
		out[which] = append(out[which], value)
	}
	return out, nil
}

// body is the set file of ms: sorted, unique, one per line.
func body(ms []string) []byte {
	slices.Sort(ms)
	ms = slices.Compact(ms)
	var b bytes.Buffer
	for _, m := range ms {
		b.WriteString(m)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// quote quotes the start of a refused value: an answer stays small however long the line.
func quote(v string) string {
	const most = 64
	if len(v) > most {
		return fmt.Sprintf("%q...", v[:most])
	}
	return fmt.Sprintf("%q", v)
}

func canonical(member string, v6 bool) bool {
	if a, err := netip.ParseAddr(member); err == nil {
		return a.Zone() == "" && !a.Is4In6() && a.Is6() == v6 && a.String() == member
	}
	p, err := netip.ParsePrefix(member)
	return err == nil && !p.Addr().Is4In6() && p.Addr().Is6() == v6 && p.Bits() < p.Addr().BitLen() && p.Masked().String() == member
}

// lock takes the set lock, <dir>/lock, which the platform also takes while it reads the files and loads the table. It
// waits lockWait at most; unlock releases it.
func (s *server) lock() (unlock func(), err error) {
	f, err := os.OpenFile(filepath.Join(s.dir, "lock"), os.O_RDONLY|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	expired := s.after(lockWait)
	for told := false; ; told = true {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("the set lock: %w", err)
		}
		if !told {
			s.waiting()
		}
		select {
		case <-expired:
			_ = f.Close()
			return nil, fmt.Errorf("the set lock %s is still held after %v", f.Name(), lockWait)
		case <-s.after(lockPoll):
		}
	}
}

// writeSet replaces set's file with body: a temporary file, synced, renamed over it, then the folder synced.
func writeSet(dir, set string, body []byte) error {
	tmp := filepath.Join(dir, "."+set+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(body)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, set))
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// script is the refill of set in table: flush it, then add body's members, chunk lines per statement.
func script(table, set string, body []byte) []byte {
	var b bytes.Buffer
	b.Grow(len(body) + len(body)/16 + 128)
	fmt.Fprintf(&b, "flush set %s %s\n", table, set)
	n := 0
	for line := range bytes.Lines(body) {
		if n%chunk == 0 {
			if n > 0 {
				b.WriteString(" }\n")
			}
			fmt.Fprintf(&b, "add element %s %s { ", table, set)
		} else {
			b.WriteString(", ")
		}
		b.Write(bytes.TrimSuffix(line, []byte("\n")))
		n++
	}
	if n > 0 {
		b.WriteString(" }\n")
	}
	return b.Bytes()
}

// missing reports whether nft's output out holds errors and each says that the set or its table does not exist: the set
// is not declared now, and the platform fills it from its file when it declares it.
func missing(out []byte) bool {
	n := 0
	for line := range strings.Lines(string(out)) {
		if strings.Contains(line, "Error:") {
			if !strings.Contains(line, "Error: No such file or directory") {
				return false
			}
			n++
		}
	}
	return n > 0
}
