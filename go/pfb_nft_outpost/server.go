//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/neighbours"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/turn"
)

const (
	// requestWait bounds a request from its turn on, lock wait included. When it kills nft, the wait for nft's output
	// (reapWait) can come on top, so the request answers within 100 s, and its write (answerWait) ends within 110 s: under
	// Core's own wait for it (tablesWait, 2 min), so a request Core gave up on ends soon after. Core's hang-up ends it
	// once noticed.
	requestWait = 90 * time.Second
	nftWait     = time.Minute            // bounds each refill and each nft run, as pfctl's on pfSense
	answerWait  = 10 * time.Second       // bounds writing the answer
	lockPoll    = 100 * time.Millisecond // how often a request tries the set lock again while another holds it
	// reapWait bounds waiting for nft's output after nft ends or is killed, when a child it left still holds the pipe:
	// long enough to read what nft wrote, short against requestWait.
	reapWait = 10 * time.Second
)

var readNeighbours = neighbours.Read // only a test replaces it

// server answers Core's requests, each kind (tables, apply, iphole) one at a time, in arrival order; the localfeed
// jobs run at once.
type server struct {
	dir     string // the set files' folder
	table   string // the nftables family and table, as "inet andaru"
	coreUID uint32 // the one user id admitted
	peerUID func(*net.UnixConn) (uint32, error)
	nft     func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) // runs nft with args and stdin: its output
	replace func(ctx context.Context, set string, body []byte) error                // replaces a set's members whole with body's, or changes nothing; an unix.ENOENT: there is no such set
	flows   func() (netfilter, error)                                               // opens a socket to the kernel's connection tracking table
	own     func() ([]net.Addr, error)                                              // the addresses of the platform's own interfaces, with their masks
	logf    func(string, ...any)
	waiting func()                                              // an operation found the set lock, or an apply the pass, held and waits for it
	watch   func(ctrl *net.UnixConn, cancel context.CancelFunc) // calls cancel once Core hangs up ctrl
	ops     turn.Queue
	core    string           // Core's API socket, which the apply job fetches the sets from; "": the apply job is refused
	feeds   []string         // the folders a local feed may sit directly in; none: the localfeed job is refused
	now     func() time.Time // the clock of the DNSBL statistics rows
	applies turn.Queue       // apply jobs, one at a time; beside ops, so the CrowdSec bouncer's requests never wait on one
	holes   turn.Queue       // iphole jobs, one at a time: a restore never runs before the punch it undoes
	pass    chan struct{}    // of capacity 1; held by an apply for its whole run and by an iphole job: an apply would undo a punch made under it
	mu      sync.Mutex       // guards unheld: tables requests and an apply refill sets at once
	// unheld is the sha256 of each set's body when the last refill of the set, in this run, found nft holding no such set:
	// the file holds the body, and the platform fills the set from it when it declares it, so a refill with the same body
	// is answered at once. Any other refill is carried out, since the kernel's set may have lost what the file holds.
	unheld map[string][sha256.Size]byte
}

func newServer(dir, table string, coreUID uint32, nft func(context.Context, []byte, ...string) ([]byte, error), logf func(string, ...any)) *server {
	return &server{dir: dir, table: table, coreUID: coreUID, nft: nft, logf: logf, waiting: func() {}, watch: watchHangUp, replace: replaceOverNetlink(table),
		flows: func() (netfilter, error) { return openNetfilter() }, own: net.InterfaceAddrs, now: time.Now, pass: make(chan struct{}, 1), unheld: map[string][sha256.Size]byte{}}
}

// runNft is the nft runner: the program at path, never through a shell, killed when ctx ends.
func runNft(path string) func(context.Context, []byte, ...string) ([]byte, error) {
	return func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Stdin = bytes.NewReader(stdin)
		cmd.WaitDelay = reapWait // a child left holding its output does not hold the request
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
		switch {
		case j.Name == applyJob && s.core != "":
			inTurn(&s.applies, func() { s.answerApply(j, ctrl, files) }, ctrl, files)
		case j.Name == ipHoleJob:
			inTurn(&s.holes, func() { s.answerIPHole(j, ctrl, files) }, ctrl, files)
		case j.Name == link.Tables:
			inTurn(&s.ops, func() { s.answer(j, ctrl, files) }, ctrl, files)
		case j.Name == localFeedJob && len(s.feeds) > 0:
			go s.answerLocalFeed(j, ctrl, files)
		case j.Name == link.Neighbours:
			go func() {
				defer ctrl.Close()
				if err := link.AnswerNeighbours(j, ctrl, files, readNeighbours); err != nil {
					s.logf("cannot answer neighbours: %v", err)
				}
			}()
		default:
			go refuse(j, ctrl, files)
		}
	}
}

// inTurn runs run once every job q took before it is done, its turn taken now, in arrival order.
func inTurn(q *turn.Queue, run func(), ctrl *net.UnixConn, files []*os.File) {
	after, done := q.Next()
	go func() {
		defer close(done)
		defer ctrl.Close()
		defer closeAll(files)
		if after != nil {
			<-after
		}
		run()
	}()
}

// answer runs one tables request and answers it on its control channel. Core sends nothing more on that channel, so a read
// that ends means Core hung up (it gave up, or the bouncer stopped): the request ends there, changing nothing it had not
// changed yet, instead of holding every later request behind it.
func (s *server) answer(j link.Job, ctrl *net.UnixConn, files []*os.File) {
	ctx, cancel := context.WithTimeout(context.Background(), requestWait)
	defer cancel()
	if hungUp(ctrl) { // Core gave up before this turn, and may have sent its next call since: run nothing
		s.logf("tables %s: Core hung up before its turn; it did not run", strings.Join(j.Args, " "))
		return
	}
	go s.watch(ctrl, cancel)
	a, err := s.do(ctx, j, files)
	if err != nil {
		s.logf("tables %s: %v", strings.Join(j.Args, " "), err)
		a = link.TablesAnswer{Err: err.Error(), Ended: a.Ended}
	}
	_ = ctrl.SetWriteDeadline(time.Now().Add(answerWait))
	if err := link.WriteTables(ctrl, a); err != nil {
		s.logf("cannot answer the tables request %q: %v", j.Args, err)
	}
}

// hungUp reports whether Core has closed its end of ctrl: a peek that does not wait then reads end of file. Core sends
// nothing on ctrl, so data cannot hide the close.
func hungUp(ctrl *net.UnixConn) bool {
	raw, err := ctrl.SyscallConn()
	if err != nil {
		return false
	}
	n, rerr := -1, error(nil)
	if err := raw.Read(func(fd uintptr) bool {
		n, _, rerr = syscall.Recvfrom(int(fd), make([]byte, 1), syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		return true
	}); err != nil {
		return false
	}
	return n == 0 && rerr == nil
}

// watchHangUp calls cancel once a read of ctrl ends: Core sends nothing on it, so the read ends when Core hangs up, and at
// the latest when the request's own Close does.
func watchHangUp(ctrl *net.UnixConn, cancel context.CancelFunc) {
	_, _ = ctrl.Read(make([]byte, 1))
	cancel()
}

// refuse answers a request this Outpost does not serve, in the form its kind is answered in. A hook is skipped, and Core
// logs why: an Outpost holding only CAP_NET_ADMIN runs no administrator's script, and a Starlark one runs in Core (#5107).
func refuse(j link.Job, ctrl *net.UnixConn, files []*os.File) {
	defer ctrl.Close()
	closeAll(files)
	why := "refused: the " + j.Name + " job does not run on this platform"
	switch j.Name {
	case applyJob:
		_ = json.NewEncoder(ctrl).Encode(link.Outcome{Exit: 126, Err: "refused: the apply job runs only when the Outpost is started with --core-socket"})
	case localFeedJob:
		_ = json.NewEncoder(ctrl).Encode(link.Outcome{Exit: 126, Err: "refused: the localfeed job runs only when the Outpost is started with --feed-local-dir"})
	case "hook":
		_ = json.NewEncoder(ctrl).Encode(link.Outcome{Exit: 126, Skipped: "is no Starlark (.star) hook, the only kind this platform runs"})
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
// size of the list that is the request's fd 0. set-counters and kill-listed are this Outpost's alone.
var operations = map[string]string{"counts": "", "counters": "", "set-counters": "", "ensure": "f", "flush": "f", "replace": "fl", "patch": "fl",
	"kill": "l", "kill-listed": "l"}

// do runs one tables request: Args are its operation, then a family where it takes one, then the size of its list (fd 0)
// where it takes one. Anything else is refused.
func (s *server) do(ctx context.Context, j link.Job, files []*os.File) (link.TablesAnswer, error) {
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
	var set, fam string
	if strings.HasPrefix(shape, "f") {
		if fam = args[0]; tableOf[fam] == "" {
			return none, fmt.Errorf("refused: no family is named %q", fam)
		}
		set = tableOf[fam]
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
		return s.counts(ctx)
	case "counters":
		all, err := s.counters(ctx)
		if err != nil {
			return none, err
		}
		a := link.TablesAnswer{Counters: map[string]link.RuleCounters{}}
		for _, f := range families { // a missing counter is zero, as a family without a rule is on pfSense
			a.Counters[f] = all[tableOf[f]]
		}
		return a, nil
	case "set-counters":
		all, err := s.counters(ctx)
		maps.DeleteFunc(all, func(name string, _ link.RuleCounters) bool { return !setName.MatchString(name) })
		return link.TablesAnswer{SetCounters: all}, err
	case "ensure":
		return none, s.ensure(ctx, set)
	case "flush":
		return none, s.refill(ctx, set, nil)
	case "replace":
		all, err := members(list, fam, false)
		if err != nil {
			return none, fmt.Errorf("refused: %w", err)
		}
		return none, s.refill(ctx, set, body(all[0]))
	case "kill":
		listed, err := addresses(list)
		if err != nil {
			return none, fmt.Errorf("refused: %w", err)
		}
		if len(listed) == 0 {
			return none, nil
		}
		_, err = endConnections(ctx, s.flows, listed)
		return none, err
	case "kill-listed":
		ended, err := s.killListed(ctx, list)
		return link.TablesAnswer{Ended: ended}, err
	}
	change, err := members(list, fam, true)
	if err != nil {
		return none, fmt.Errorf("refused: %w", err)
	}
	held, err := os.ReadFile(filepath.Join(s.dir, set)) // only this Outpost writes the file, one operation at a time
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return none, err
	}
	kept, err := members(held, fam, false)
	if err != nil {
		return none, fmt.Errorf("the file of %s does not read: %w", set, err)
	}
	gone := map[string]bool{}
	for _, m := range change[1] {
		gone[m] = true
	}
	return none, s.refill(ctx, set, body(append(slices.DeleteFunc(kept[0], func(m string) bool { return gone[m] }), change[0]...)))
}

// counts answers each family's set: the entries of its file, and whether nft holds the set. A listing that fails for any
// other reason is an error, never a set missing.
func (s *server) counts(ctx context.Context) (link.TablesAnswer, error) {
	a := link.TablesAnswer{Counts: map[string]link.TableCount{}}
	table := strings.Fields(s.table)
	for _, f := range families {
		held, err := os.ReadFile(filepath.Join(s.dir, tableOf[f]))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return link.TablesAnswer{}, err
		}
		out, err := s.runNft(ctx, nil, "-t", "list", "set", table[0], table[1], tableOf[f])
		if err != nil && !missing(out) {
			return link.TablesAnswer{}, fmt.Errorf("nft: %v: %s", err, bytes.TrimSpace(out))
		}
		a.Counts[f] = link.TableCount{N: bytes.Count(held, []byte("\n")), Exists: err == nil}
	}
	return a, nil
}

// setName matches the names that apply.Alias gives pfBlockerNG's sets.
var setName = regexp.MustCompile(`^pfB_[A-Za-z0-9_]{1,24}_v[46]$`)

// counters is every named counter of the table, by name: none when nft holds no such table. Output that does not read whole
// is an error, never a counter of zero.
func (s *server) counters(ctx context.Context) (map[string]link.RuleCounters, error) {
	out, err := s.runNft(ctx, nil, append([]string{"-j", "list", "counters", "table"}, strings.Fields(s.table)...)...)
	if err != nil {
		if missing(out) {
			return nil, nil
		}
		return nil, fmt.Errorf("nft: %v: %s", err, bytes.TrimSpace(out))
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string          `json:"name"`
				Packets json.RawMessage `json:"packets"`
				Bytes   json.RawMessage `json:"bytes"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("nft's list of the counters does not read: %w", err)
	}
	if len(doc.Nftables) == 0 { // a whole list has at least nft's own version
		return nil, errors.New("nft's list of the counters does not read: it is empty")
	}
	all := map[string]link.RuleCounters{}
	for _, o := range doc.Nftables {
		if o.Counter == nil {
			continue
		}
		packets, perr := counterValue(o.Counter.Packets)
		octets, berr := counterValue(o.Counter.Bytes)
		if perr != nil || berr != nil || o.Counter.Name == "" {
			return nil, fmt.Errorf("nft's counter %s does not read: packets %s, bytes %s", quote(o.Counter.Name),
				quote(string(o.Counter.Packets)), quote(string(o.Counter.Bytes)))
		}
		all[o.Counter.Name] = link.RuleCounters{Packets: packets, Bytes: octets}
	}
	return all, nil
}

// counterValue is a counter's number in nft's JSON, which prints the unsigned 64 bits as a signed number (nft 1.1.3).
func counterValue(raw json.RawMessage) (uint64, error) {
	if n, err := strconv.ParseInt(string(raw), 10, 64); err == nil {
		return uint64(n), nil
	}
	return strconv.ParseUint(string(raw), 10, 64)
}

// ensure makes set's file, empty, when there is none; the platform declares the set and fills it from the file.
func (s *server) ensure(ctx context.Context, set string) error {
	lock, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, err := os.Stat(filepath.Join(s.dir, set)); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeSet(s.dir, set, nil)
}

// refill replaces set whole with body under the set lock: it refills the set in one nft transaction, then writes the set's
// file. A refill nft fails leaves the file as it was, so counts answers the old entries and Core's reconcile repairs the set.
// A set or table nft does not hold is a refill that ended well: the file is written, and the platform fills the set from it
// when it declares it.
func (s *server) refill(ctx context.Context, set string, body []byte) error {
	sum := sha256.Sum256(body)
	s.mu.Lock()
	last, ok := s.unheld[set]
	s.mu.Unlock()
	if ok && last == sum && ctx.Err() == nil {
		return nil
	}
	return s.load(ctx, set, body, true)
}

// load refills set whole from body under the set lock, nft holding no such set being fine, and writes its file. With
// remember, a set nft does not hold is noted in unheld for refill.
func (s *server) load(ctx context.Context, set string, body []byte, remember bool) error {
	lock, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer lock.Close()
	return s.loadLocked(ctx, lock, set, body, remember)
}

// loadLocked is load for a caller that holds the set lock, in lock.
func (s *server) loadLocked(ctx context.Context, lock *os.File, set string, body []byte, remember bool) error {
	s.mu.Lock()
	delete(s.unheld, set)
	s.mu.Unlock()
	unheld, err := s.replaceLocked(ctx, lock, set, body)
	if err != nil {
		return err
	}
	if err := writeSet(s.dir, set, body); err != nil {
		return err
	}
	if unheld && remember {
		s.mu.Lock()
		s.unheld[set] = sha256.Sum256(body)
		s.mu.Unlock()
	}
	return nil
}

// replaceLocked replaces set's members in nftables for a caller that holds the set lock, in lock, bounded by nftWait. unheld:
// nftables holds no such set. The kernel cannot be stopped within a transaction, so when ctx ends first the request goes on
// without the result, and the set lock stays held until the kernel is done: no later refill or load comes before this one.
func (s *server) replaceLocked(ctx context.Context, lock *os.File, set string, body []byte) (unheld bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, nftWait)
	defer cancel()
	fd, err := unix.FcntlInt(lock.Fd(), unix.F_DUPFD_CLOEXEC, 0) // a lock is held until its last descriptor is closed
	if err != nil {
		return false, fmt.Errorf("the set lock: %w", err)
	}
	done := make(chan error, 1)
	go func() {
		err := s.replace(ctx, set, body)
		_ = unix.Close(fd)
		done <- err
	}()
	select {
	case err = <-done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	if errors.Is(err, unix.ENOENT) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("nftables: %w", err)
	}
	return false, nil
}

// runNft runs nft for a request, bounded by nftWait.
func (s *server) runNft(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, nftWait)
	defer cancel()
	return s.nft(ctx, stdin, args...)
}

// members reads a list of the family's addresses and prefixes, one per line, each in its one spelling (a host as
// netip.Addr.String() gives it, any other prefix as netip.Prefix.Masked().String() does), every line ending in a newline. With patch, each line starts
// with + (add: the first slice) or - (delete: the second). Anything else refuses the whole list.
func members(list []byte, fam string, patch bool) ([2][]string, error) {
	var out [2][]string
	for line := range strings.Lines(string(list)) {
		value, ok := strings.CutSuffix(line, "\n")
		if !ok {
			return [2][]string{}, fmt.Errorf("the line %s does not end in a newline", quote(value))
		}
		which := 0
		if patch {
			switch value[:min(len(value), 1)] {
			case "+":
			case "-":
				which = 1
			default:
				return [2][]string{}, fmt.Errorf("a patch line %s is neither + nor -", quote(value))
			}
			value = value[1:]
		}
		if !canonical(value, fam == "v6") {
			return [2][]string{}, fmt.Errorf("%s is no address or prefix of family %s in its canonical form", quote(value), fam)
		}
		out[which] = append(out[which], value)
	}
	return out, nil
}

// addresses reads a kill list, as the pfSense Outpost does: one address per line, in any spelling. Anything else refuses the whole list.
func addresses(list []byte) (map[netip.Addr]bool, error) {
	out := map[netip.Addr]bool{}
	for line := range strings.Lines(string(list)) {
		value := strings.TrimSuffix(line, "\n")
		a, err := netip.ParseAddr(value)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("%s is no address", quote(value))
		}
		out[a.Unmap()] = true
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
// waits until ctx ends at the latest, and a ctx that has ended takes no lock: the request then changes nothing. Closing the
// file releases it.
func (s *server) lock(ctx context.Context) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(s.dir, "lock"), os.O_RDONLY|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	for told := false; ; told = true {
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("the set lock: %w", err)
		}
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			if err := ctx.Err(); err != nil { // ended while the lock was taken
				_ = f.Close()
				return nil, fmt.Errorf("the set lock: %w", err)
			}
			return f, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("the set lock: %w", err)
		}
		if !told {
			s.waiting()
		}
		select {
		case <-ctx.Done():
		case <-time.After(lockPoll):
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
	return syncDir(dir)
}

// syncDir makes the entries of dir durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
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
