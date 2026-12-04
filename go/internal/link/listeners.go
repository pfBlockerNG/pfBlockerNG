package link

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"
)

// The listener requests (#4303) are jobs that carry no data and no descriptors; the Outpost answers them with Bound instead of
// an Outcome. Core sends ListenersUp once its gateway may serve (in Standalone, once its decider booted: the Outpost then
// stops Unbound before it binds port 53), ListenersDown when it no longer serves DNS, and Listeners for the set as it stands.
const (
	Listeners     = "listeners"
	ListenersUp   = "listeners-up"
	ListenersDown = "listeners-down"
)

// Socket is one listener the Outpost bound: its kind (udp and tcp, plain DNS; dot, doh, doq; spoa) and its address, HOST:PORT
// or unix:PATH.
type Socket struct {
	Kind string `json:"kind"`
	Addr string `json:"addr"`
}

// Bound is the Outpost's answer to a listener request: every socket it holds, in the order of the descriptors that follow, and
// why each one it could not bind was refused, by "<kind> <addr>" (plain DNS as "udp+tcp"). Err is a reconcile that could not
// read the settings: the sockets are those of the last one that could.
type Bound struct {
	Sockets []Socket          `json:"sockets"`
	Refused map[string]string `json:"refused,omitempty"`
	Err     string            `json:"err,omitempty"`
}

// maxSockets caps the descriptors of one answer (Linux passes at most 253 in a message).
const maxSockets = 200

// WriteBound answers a listener request on its control channel: b's JSON, length first, then one byte that carries files, the
// descriptors of b.Sockets in their order.
func WriteBound(ctrl *net.UnixConn, b Bound, files []*os.File) error {
	if len(files) != len(b.Sockets) || len(files) > maxSockets {
		return fmt.Errorf("%d descriptors for %d sockets (at most %d)", len(files), len(b.Sockets), maxSockets)
	}
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	if _, err := ctrl.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)); err != nil {
		return err
	}
	var rights []byte
	if len(files) > 0 {
		fds := make([]int, len(files))
		for i, f := range files {
			if fds[i], err = FD(f); err != nil {
				return err
			}
		}
		rights = syscall.UnixRights(fds...)
	}
	_, _, err = ctrl.WriteMsgUnix([]byte{'F'}, rights, nil)
	return err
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

// ReadBound reads the Outpost's answer to a listener request from its control channel, with the descriptors of its sockets.
func ReadBound(ctrl *net.UnixConn) (Bound, []*os.File, error) {
	var b Bound
	var size [4]byte
	if _, err := io.ReadFull(ctrl, size[:]); err != nil {
		return b, nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > maxJob {
		return b, nil, errors.New("the listener answer is too large")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(ctrl, body); err != nil {
		return b, nil, err
	}
	var mark [1]byte
	oob := make([]byte, syscall.CmsgSpace(4*maxSockets))
	_, oobn, _, _, err := ctrl.ReadMsgUnix(mark[:], oob)
	var files []*os.File
	if cmsgs, perr := syscall.ParseSocketControlMessage(oob[:oobn]); perr == nil {
		for _, m := range cmsgs {
			if rights, err := syscall.ParseUnixRights(&m); err == nil {
				for _, fd := range rights {
					syscall.CloseOnExec(fd)
					files = append(files, os.NewFile(uintptr(fd), "listener"))
				}
			}
		}
	}
	if err == nil {
		err = json.Unmarshal(body, &b)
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

// Ask sends the listener request name (Listeners, ListenersUp or ListenersDown) on Core's job link l and returns the Outpost's
// answer, waiting until deadline at the latest (zero: no deadline).
func Ask(l *net.UnixConn, name string, deadline time.Time) (Bound, []*os.File, error) {
	ctrl, err := Start(l, Job{Name: name}, nil)
	if err != nil {
		return Bound{}, nil, err
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(deadline)
	return ReadBound(ctrl)
}
