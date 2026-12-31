package process

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// JobPrefix marks a program setting that names one of the Outpost's jobs (#4303), as in --update-cmd outpost:apply: the
// Outpost runs the job's program, compiled into it, as root; Core sends the job's name and data only.
const JobPrefix = "outpost:"

// jobArg re-executes this binary as a job's stand-in: it hands its own descriptors below the link to the Outpost with the
// job request, passes TERM on, and ends as the job did. So a caller runs a job like any program, exec.Cmd and all.
const jobArg = "--outpost-job"

// linkEnv tells a pfb-core child which descriptor is its copy of the link (WithLink).
const linkEnv = "OUTPOST_LINK_FD"

// Link is a way to the Outpost. A nil one is this process's own, which the functions of the same names use; the zero one is none.
// Only a test makes another, so that it shares none with the tests that run beside it (#6669).
type Link struct {
	// outpost is an end of the Outpost link: Core's own (SetLink), or the copy a pfb-core child got from WithLink.
	outpost *os.File
	// socket, when set, is how Core reaches the Outpost instead (SetSocket): each request, and each pfb-core child, gets a
	// connection of its own to the Unix socket there, so an Outpost that restarts, or starts after Core, is found by the next one (#4759).
	socket string
}

// own is this process's own link.
var own Link

// NewLink is the link whose Core end is f.
func NewLink(f *os.File) *Link { return &Link{outpost: f} }

func (l *Link) orOwn() *Link {
	if l == nil {
		return &own
	}
	return l
}

func init() {
	if v, ok := os.LookupEnv(linkEnv); ok {
		_ = os.Unsetenv(linkEnv) // nothing this process starts inherits it unasked
		if fd, err := strconv.Atoi(v); err == nil && fd > 2 {
			syscall.CloseOnExec(fd)
			own.outpost = os.NewFile(uintptr(fd), "outpost")
		}
	}
	if len(os.Args) > 1 && os.Args[1] == jobArg {
		os.Exit(standIn(os.Args[2:]))
	}
}

// ErrUnreachable is a request, or a command's start, that failed because nothing took a connection at the socket: the Outpost
// was asked for nothing.
var ErrUnreachable = errors.New("cannot reach the Outpost")

// SetLink makes f this process's end of the Outpost link; nil is none, as Core without the Outpost.
func SetLink(f *os.File) { own.outpost = f }

// SetSocket has this process connect to the Outpost's SOCK_SEQPACKET socket at path for each request; "" is none.
func SetSocket(path string) { own.socket = path }

// Linked is whether this process has the Outpost link: an end of it, or the socket to connect to, whether or not the Outpost listens.
func Linked() bool { return own.Linked() }

// Linked is Linked for l.
func (l *Link) Linked() bool {
	l = l.orOwn()
	return l.outpost != nil || l.socket != ""
}

// Command is exec.Command for program, or for the stand-in of the Outpost job program names (JobPrefix). A caller sets the
// command up as usual and calls WithLink once its Env and the ExtraFiles meant for the job are final.
func Command(program string, args ...string) *exec.Cmd {
	name, argv, err := resolve(program, args)
	cmd := exec.Command(name, argv...)
	if err != nil {
		cmd.Err = err
	}
	return cmd
}

// CommandContext is Command with ctx, as exec.CommandContext.
func CommandContext(ctx context.Context, program string, args ...string) *exec.Cmd {
	name, argv, err := resolve(program, args)
	cmd := exec.CommandContext(ctx, name, argv...)
	if err != nil {
		cmd.Err = err
	}
	return cmd
}

// resolve is the program and arguments a command runs: program itself, or this binary as the stand-in of its job.
func resolve(program string, args []string) (string, []string, error) {
	name, ok := strings.CutPrefix(program, JobPrefix)
	if !ok {
		return program, args, nil
	}
	self, err := os.Executable()
	return self, append([]string{jobArg, name}, args...), err
}

// WithLink hands this process's link to cmd when cmd runs this binary (a job's stand-in, an Update worker, the apply's holder), as its
// last extra file. Any other program never gets it. A descriptor the caller appends after it stays with a stand-in: its job never
// gets one. With a socket the link is a connection made for cmd; one that cannot be made is cmd's error, which it returns instead of
// starting. The caller calls done once cmd started or will not: it closes this process's copy of that connection.
func WithLink(cmd *exec.Cmd) (done func()) { return own.WithLink(cmd) }

// WithLink is WithLink for l.
func (l *Link) WithLink(cmd *exec.Cmd) (done func()) {
	l = l.orOwn()
	done = func() {}
	self, err := os.Executable()
	if !l.Linked() || err != nil || cmd.Path != self {
		return done
	}
	end := l.outpost
	if l.socket != "" {
		c, err := l.conn()
		if err == nil {
			end, err = c.File()
			_ = c.Close()
		}
		if err != nil {
			cmd.Err = err
			return done
		}
		done = func() { _ = end.Close() }
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, end)
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	cmd.Env = append(cmd.Env, linkEnv+"="+strconv.Itoa(2+len(cmd.ExtraFiles)))
	return done
}

// standIn runs the job argv names on the Outpost with this process's descriptors below the link as the job's 0, 1, 2, 3...
// and its PFB_* environment entries, and returns the job's exit status, or dies by the job's signal. Why the Outpost skipped a hook
// goes to the descriptor after the link, where the hook runner (hooks.Runner) puts a pipe.
func standIn(argv []string) int {
	if len(argv) == 0 {
		return 2
	}
	fail := func(code int, format string, a ...any) int {
		fmt.Fprintf(os.Stderr, "pfb-core: the %s job: %s\n", argv[0], fmt.Sprintf(format, a...))
		return code
	}
	term := make(chan os.Signal, 1) // from the start: a TERM that comes while the request is sent still reaches the job
	signal.Notify(term, syscall.SIGTERM)
	if own.outpost == nil {
		return fail(127, "no Outpost link to run it on")
	}
	// os.Stdin, os.Stdout and os.Stderr themselves: a second *os.File on fd 2 would close it when collected
	files := []*os.File{os.Stdin, os.Stdout, os.Stderr}
	for fd := 3; fd < int(own.outpost.Fd()); fd++ {
		files = append(files, os.NewFile(uintptr(fd), "job"))
	}
	var env []string // only the hook job takes any
	if argv[0] == "hook" {
		env = slices.DeleteFunc(os.Environ(), func(e string) bool { return !strings.HasPrefix(e, "PFB_") })
	}
	skipped := own.outpost.Fd() + 1
	c, err := net.FileConn(own.outpost)
	_ = own.outpost.Close()
	if err != nil {
		return fail(126, "%v", err)
	}
	ctrl, err := link.Start(c.(*net.UnixConn), link.Job{Name: argv[0], Args: argv[1:], Env: env}, files)
	_ = c.Close()
	if err != nil {
		return fail(126, "cannot ask the Outpost: %v", err)
	}
	go func() {
		for range term {
			_, _ = ctrl.Write([]byte{link.Term})
		}
	}()
	var o link.Outcome
	if err := json.NewDecoder(ctrl).Decode(&o); err != nil {
		return fail(126, "the Outpost gave no outcome: %v", err)
	}
	if o.Err != "" {
		fmt.Fprintf(os.Stderr, "pfb-core: the %s job: %s\n", argv[0], o.Err)
	}
	if o.Skipped != "" {
		_, _ = os.NewFile(skipped, "skipped").WriteString(o.Skipped)
	}
	if o.Signal != 0 {
		// sh dies by it, as the job did: the Go runtime turns a SEGV or an ABRT sent to itself into exit 2 and a goroutine dump
		err := syscall.Exec("/bin/sh", []string{"sh", "-c", "ulimit -c 0; kill -" + strconv.Itoa(o.Signal) + " $$; exit " + strconv.Itoa(128+o.Signal)}, nil)
		return fail(128+o.Signal, "killed by signal %d, which this stand-in cannot pass on: %v", o.Signal, err)
	}
	return o.Exit
}

// JobReason is a job's own reason in what it wrote: its last line, since the stand-in's line or pfSense's PHP notices may come
// before it.
func JobReason(out string) string {
	out = strings.TrimSpace(out)
	return out[strings.LastIndexByte(out, '\n')+1:]
}

// Listeners asks the Outpost for the listener request name (link.Listeners, link.ListenersUp or link.ListenersDown, #4303)
// and returns its answer and the sockets it hands over, waiting until deadline at the latest (zero: no deadline).
func Listeners(ctx context.Context, name string) (link.Bound, []*os.File, error) {
	c, err := own.conn()
	if err != nil {
		return link.Bound{}, nil, err
	}
	defer c.Close()
	return link.Ask(ctx, c, name)
}

// Tables asks the Outpost for the tables request args (link.AskTables, #4303), with list as its fd 0 unless it is nil.
func Tables(ctx context.Context, args []string, list []byte) (link.TablesAnswer, error) {
	return own.Tables(ctx, args, list)
}

// Tables is Tables for l.
func (l *Link) Tables(ctx context.Context, args []string, list []byte) (link.TablesAnswer, error) {
	c, err := l.conn()
	if err != nil {
		return link.TablesAnswer{}, err
	}
	defer c.Close()
	return link.AskTables(ctx, c, args, list)
}

// Platform asks the Outpost for the platform document (link.AskPlatform, #4448).
func Platform(ctx context.Context) (json.RawMessage, error) {
	c, err := own.conn()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return link.AskPlatform(ctx, c)
}

// Neighbours asks the Outpost for the platform's neighbour table (link.AskNeighbours, #1621).
func Neighbours(ctx context.Context) (map[netip.Addr]link.Neighbour, error) {
	c, err := own.conn()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return link.AskNeighbours(ctx, c)
}

// Pinholes asks the Outpost for op on pfB-ZTA's pinholes (link.AskPinholes, #5744).
func Pinholes(ctx context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error) {
	l, err := own.conn()
	if err != nil {
		return nil, err
	}
	defer l.Close()
	return link.AskPinholes(ctx, l, op, c)
}

// OnHangup runs f once the Outpost's end of the link is gone: the Outpost stopped, or it hung up in safe mode (#4451). Without
// the link it never runs f. The Outpost writes nothing on the link, so the read that waits for the hangup takes nobody's message.
func OnHangup(f func()) {
	c, err := own.conn()
	if err != nil {
		return
	}
	go func() {
		defer c.Close()
		for {
			if _, _, _, err := link.ReadMsg(c, make([]byte, 1), nil); err != nil {
				f()
				return
			}
		}
	}()
}

// conn is a connection on l's end of the Outpost link, or a new one to its socket. That never waits: connect(2) on a
// non-blocking Unix socket fails at once when the Outpost does not listen or its backlog is full.
func (l *Link) conn() (*net.UnixConn, error) {
	l = l.orOwn()
	if l.socket != "" {
		c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: l.socket, Net: "unixpacket"})
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnreachable, err) // err names the socket
		}
		return c, nil
	}
	if l.outpost == nil {
		return nil, errors.New("no Outpost link")
	}
	c, err := net.FileConn(l.outpost)
	if err != nil {
		return nil, err
	}
	return c.(*net.UnixConn), nil
}
