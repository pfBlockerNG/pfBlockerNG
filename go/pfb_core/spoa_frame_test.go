package main

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// The snippet gives HAProxy a 64 KiB buffer so a request body of up to 51,200 bytes reaches AppSec (#4767): Core takes frames
// that large, so the check with the body is answered instead of the connection dropped.
func TestCoreTakesTheRequestBodyFramesTheSnippetSends(t *testing.T) {
	eng := newSPOAEngine(context.Background(), t.TempDir(), nil, "", false, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f, _ := ln.(*net.TCPListener).File()
	_ = ln.Close()
	addr := ln.Addr().String()
	eng.use(addr, f, "")
	defer eng.close()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const haproxyMax = 65532 // HAProxy offers tune.bufsize 65536 less the frame's length
	hello, _ := spoa.EncodeKVList([]spoa.KV{
		{Key: "supported-versions", Value: spoa.StringValue("2.0")},
		{Key: "max-frame-size", Value: spoa.Uint32Value(haproxyMax)},
		{Key: "capabilities", Value: spoa.StringValue("pipelining")},
	})
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := spoa.WriteFrame(c, spoa.Frame{Type: spoa.FrameTypeHaproxyHello, Flags: spoa.FrameFlagFin, Payload: hello}); err != nil {
		t.Fatal(err)
	}
	if f, err := spoa.ReadFrame(c, haproxyMax); err != nil || f.Type != spoa.FrameTypeAgentHello {
		t.Fatalf("hello = %+v, %v; want the agent's hello", f, err)
	}

	check := spoa.EncodeString(nil, "pfb-check-body")
	check = append(check, 2)
	check = spoa.EncodeString(check, "src-ip")
	check, _ = spoa.EncodeValue(check, spoa.IPValue(netip.MustParseAddr("192.0.2.1")))
	check = spoa.EncodeString(check, "body")
	check, _ = spoa.EncodeValue(check, spoa.BinaryValue(bytes.Repeat([]byte("a"), 51200)))
	if err := spoa.WriteFrame(c, spoa.Frame{Type: spoa.FrameTypeNotify, Flags: spoa.FrameFlagFin, StreamID: 1, FrameID: 1, Payload: check}); err != nil {
		t.Fatal(err)
	}
	if f, err := spoa.ReadFrame(c, haproxyMax); err != nil || f.Type != spoa.FrameTypeAck || f.StreamID != 1 {
		t.Errorf("check with a 51,200-byte body = %+v, %v; want its ACK", f, err)
	}
}
