package link

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"time"
)

// Job is a request from Core (or a worker holding a copy of Core's end) for the Outpost to run one of its fixed jobs. It is
// data only: the Outpost maps Name to a program it compiled in and validates Args and Env, so a request never names a path
// or a program.
type Job struct {
	Name string   `json:"job"`
	Args []string `json:"args,omitempty"`
	Env  []string `json:"env,omitempty"` // PFB_* entries; only the hook job takes them
}

// Outcome is what the Outpost writes on a job's control channel once the job's own process has exited: the exit status or
// the signal, or Err with exit 127 (no such program) or 126 (refused or not startable).
type Outcome struct {
	Exit   int    `json:"exit"`
	Signal int    `json:"signal,omitempty"`
	Err    string `json:"err,omitempty"`
}

// Term, written on a job's control channel by Core, asks the Outpost to TERM the job's own process.
const Term = 'T'

const (
	maxJob   = 1 << 20 // a request's JSON, mostly a hook's environment, which exec(2) also caps (ARG_MAX)
	maxFiles = 16      // the control channel plus the job's fds 0, 1, 2, 3...
	// jobMark is the link message that carries a request's descriptors; its JSON follows on the control channel, length
	// first, since FreeBSD caps a SOCK_SEQPACKET message at 8 KiB (net.local.seqpacket.maxseqpacket)
	jobMark = "J"
)

// bodyWait bounds the wait for a request's JSON, which the sender writes as soon as the message is out.
var bodyWait = 10 * time.Second

// Start asks the Outpost over l to run j with files as its fds 0, 1, 2, 3... and returns the job's control channel: the
// Outpost writes the Outcome there, Term on it TERMs the job, and closing it is a hangup, which the job's policy answers.
func Start(l *net.UnixConn, j Job, files []*os.File) (*net.UnixConn, error) {
	body, err := json.Marshal(j)
	if err != nil {
		return nil, err
	}
	if len(body) > maxJob || len(files)+1 > maxFiles {
		return nil, errors.New("the job request is too large")
	}
	fds, err := socketpair(syscall.SOCK_STREAM)
	if err != nil {
		return nil, err
	}
	theirs := os.NewFile(uintptr(fds[1]), "job")
	mine := os.NewFile(uintptr(fds[0]), "job")
	defer mine.Close()
	rights := []int{int(theirs.Fd())}
	for _, f := range files {
		rights = append(rights, int(f.Fd()))
	}
	_, _, err = l.WriteMsgUnix([]byte(jobMark), syscall.UnixRights(rights...), nil)
	_ = theirs.Close() // the Outpost holds its own copy now: one that drops the request fails the writes below
	if err != nil {
		return nil, err
	}
	if _, err := mine.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)); err != nil {
		return nil, err
	}
	c, err := net.FileConn(mine)
	if err != nil {
		return nil, err
	}
	return c.(*net.UnixConn), nil
}

// ReadJob reads the next job request on the Outpost's end l, skipping any message that is not one. It returns io.EOF once
// every holder of Core's end has closed it.
func ReadJob(l *net.UnixConn) (Job, *net.UnixConn, []*os.File, error) {
	for {
		mark := make([]byte, len(jobMark)+1)
		oob := make([]byte, syscall.CmsgSpace(4*maxFiles))
		n, oobn, _, _, err := l.ReadMsgUnix(mark, oob)
		if err != nil {
			return Job{}, nil, nil, err
		}
		if n == 0 && oobn == 0 {
			return Job{}, nil, nil, io.EOF
		}
		var files []*os.File
		if cmsgs, err := syscall.ParseSocketControlMessage(oob[:oobn]); err == nil {
			for _, m := range cmsgs {
				if rights, err := syscall.ParseUnixRights(&m); err == nil {
					for _, fd := range rights {
						syscall.CloseOnExec(fd)
						files = append(files, os.NewFile(uintptr(fd), "job"))
					}
				}
			}
		}
		if string(mark[:n]) != jobMark || len(files) == 0 {
			closeAll(files)
			continue
		}
		c, err := net.FileConn(files[0])
		_ = files[0].Close()
		if err != nil {
			closeAll(files[1:])
			continue
		}
		ctrl, ok := c.(*net.UnixConn)
		var j Job
		if !ok || readBody(ctrl, &j) != nil {
			_ = c.Close()
			closeAll(files[1:])
			continue
		}
		return j, ctrl, files[1:], nil
	}
}

// readBody reads a request's JSON from its control channel: its length, then the JSON itself.
func readBody(ctrl *net.UnixConn, j *Job) error {
	_ = ctrl.SetReadDeadline(time.Now().Add(bodyWait))
	defer ctrl.SetReadDeadline(time.Time{})
	var size [4]byte
	if _, err := io.ReadFull(ctrl, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > maxJob {
		return errors.New("the job request is too large")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(ctrl, body); err != nil {
		return err
	}
	return json.Unmarshal(body, j)
}

func closeAll(files []*os.File) {
	for _, f := range files {
		_ = f.Close()
	}
}
