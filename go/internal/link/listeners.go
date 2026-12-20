package link

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The listener requests (#4303) are jobs that carry no data and no descriptors; the Outpost answers them with Bound instead of
// an Outcome. Core sends ListenersUp once its gateway may serve (in Standalone, once its decider booted: the Outpost then
// stops Unbound before it binds port 53), ListenersDown when it no longer serves DNS, and Listeners for the set as it stands.
const (
	Listeners     = "listeners"
	ListenersUp   = "listeners-up"
	ListenersDown = "listeners-down"
)

// Socket is one listener the Outpost bound: its kind (udp and tcp, plain DNS; dot, doh, doq; spoa) and its address, HOST:PORT.
type Socket struct {
	Kind string `json:"kind"`
	Addr string `json:"addr"`
}

// Bound is the Outpost's answer to a listener request: every socket it holds, in the order of the descriptors that follow, and
// why each one it could not bind was refused, by "<kind> <addr>" (plain DNS as "udp+tcp"). Err is a reconcile that could not
// read the settings: the sockets are those of the last one that could. With a DoT, DoH or DoQ socket held or refused, Cert is the
// certificate file as the Outpost read it then (the chain, then the key: Core never reads the root-only key), or CertErr why not.
type Bound struct {
	Sockets []Socket          `json:"sockets"`
	Refused map[string]string `json:"refused,omitempty"`
	Err     string            `json:"err,omitempty"`
	Cert    []byte            `json:"cert,omitempty"`
	CertErr string            `json:"certErr,omitempty"`
}

// perMessage caps the descriptors one message carries (Linux passes at most 253): an answer with more sends several.
const perMessage = 200

// WriteBound answers a listener request on its control channel: b's JSON, length first, then the descriptors of b.Sockets in
// their order, files, perMessage at most to a one-byte message (always one message, even with none).
func WriteBound(ctrl *net.UnixConn, b Bound, files []*os.File) error {
	if len(files) != len(b.Sockets) {
		return fmt.Errorf("%d descriptors for %d sockets", len(files), len(b.Sockets))
	}
	if err := writeFrame(ctrl, b); err != nil {
		return err
	}
	for start := 0; start == 0 || start < len(files); start += perMessage {
		var rights []byte
		if chunk := files[start:min(start+perMessage, len(files))]; len(chunk) > 0 {
			fds := make([]int, len(chunk))
			for i, f := range chunk {
				fd, err := FD(f)
				if err != nil {
					return err
				}
				fds[i] = fd
			}
			rights = syscall.UnixRights(fds...)
		}
		if _, _, err := ctrl.WriteMsgUnix([]byte{'F'}, rights, nil); err != nil {
			return err
		}
	}
	return nil
}

// FD is f's descriptor, valid while f is open. Unlike f.Fd(), it leaves the descriptor's mode alone: Fd() puts it in blocking
// mode, and with it every copy of the socket, so a server that polls a copy would wait in the kernel past its deadlines and Close.
func FD(f *os.File) (int, error) {
	rc, err := f.SyscallConn()
	if err != nil {
		return -1, err
	}
	fd := -1
	if err := rc.Control(func(d uintptr) { fd = int(d) }); err != nil {
		return -1, err
	}
	return fd, nil
}

// Dup is a copy of f that is close-on-exec from creation, so no program started meanwhile inherits it.
func Dup(f *os.File) (*os.File, error) {
	fd, err := FD(f)
	if err == nil {
		fd, err = unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), f.Name()), nil
}

// ReadBound reads the Outpost's answer to a listener request from its control channel, with the descriptors of its sockets.
func ReadBound(ctrl *net.UnixConn) (Bound, []*os.File, error) {
	var b Bound
	if err := readFrame(ctrl, &b); err != nil {
		return Bound{}, nil, fmt.Errorf("the listener answer: %w", err)
	}
	var files []*os.File
	var err error
	for err == nil {
		var got []*os.File
		got, err = readRights(ctrl)
		files = append(files, got...)
		if len(got) == 0 || len(files) >= len(b.Sockets) {
			break
		}
	}
	if err == nil && len(files) != len(b.Sockets) {
		err = fmt.Errorf("the answer names %d sockets and carries %d descriptors", len(b.Sockets), len(files))
	}
	if err != nil {
		closeAll(files)
		return Bound{}, nil, err
	}
	return b, files, nil
}

// readRights reads one message of WriteBound's descriptors.
func readRights(ctrl *net.UnixConn) ([]*os.File, error) {
	var mark [1]byte
	_, fds, err := recvmsg(ctrl, mark[:], perMessage)
	var files []*os.File
	for _, fd := range fds {
		files = append(files, os.NewFile(uintptr(fd), "listener"))
	}
	return files, err
}

// Ask sends the listener request name (Listeners, ListenersUp or ListenersDown) on Core's job link l and returns the Outpost's
// answer, waiting until ctx ends at the latest.
func Ask(ctx context.Context, l *net.UnixConn, name string) (Bound, []*os.File, error) {
	ctrl, err := startWithin(ctx, l, Job{Name: name}, nil)
	if err != nil {
		return Bound{}, nil, err
	}
	defer ctrl.Close()
	var b Bound
	var files []*os.File
	err = await(ctx, ctrl, func() (err error) { b, files, err = ReadBound(ctrl); return err })
	return b, files, err
}

// startWithin is Start on l, until ctx ends at the latest: a full link takes no request.
func startWithin(ctx context.Context, l *net.UnixConn, j Job, files []*os.File) (ctrl *net.UnixConn, err error) {
	err = await(ctx, l, func() (err error) { ctrl, err = Start(l, j, files); return err })
	return ctrl, err
}

// await runs read, which reads or writes ctrl, until ctx ends at the latest: then its error is ctx's.
func await(ctx context.Context, ctrl *net.UnixConn, read func() error) error {
	deadline, _ := ctx.Deadline()
	_ = ctrl.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = ctrl.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	err := read()
	if errors.Is(err, os.ErrDeadlineExceeded) {
		<-ctx.Done() // ctx set every deadline ctrl has; its own timer may fire a moment after the socket's
	}
	if err != nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	return err
}

// writeFrame writes v's JSON on ctrl, length first.
func writeFrame(ctrl *net.UnixConn, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = ctrl.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
	return err
}

// readFrame reads writeFrame's JSON into v: its length, at most maxJob, then the JSON itself.
func readFrame(ctrl io.Reader, v any) error { return readFrameCap(ctrl, v, maxJob) }

// readFrameCap is readFrame with a length of at most limit.
func readFrameCap(ctrl io.Reader, v any, limit uint32) error {
	var size [4]byte
	if _, err := io.ReadFull(ctrl, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > limit {
		return errors.New("the answer is too large")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(ctrl, body); err != nil {
		return err
	}
	return json.Unmarshal(body, v)
}
