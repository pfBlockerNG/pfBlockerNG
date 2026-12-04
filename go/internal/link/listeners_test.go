package link

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"reflect"
	"testing"
	"time"
)

// The Outpost answers a listener request with every socket it holds: Core gets each one's kind and address, its descriptor (the
// socket itself: what Core accepts on is what the Outpost bound), and the refusals.
func TestAListenerAnswerHandsCoreTheSocketsTheOutpostBound(t *testing.T) {
	outpost, core := coreEnd(t)
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	lf, err := ln.File()
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	uf, err := udp.File()
	if err != nil {
		t.Fatal(err)
	}
	defer uf.Close()
	want := Bound{Sockets: []Socket{{"tcp", ln.Addr().String()}, {"udp", udp.LocalAddr().String()}},
		Refused: map[string]string{"udp+tcp 192.0.2.1:53": "can't assign requested address"}, Cert: []byte("chain and key\n")}

	answered := make(chan error, 1)
	go func() {
		j, ctrl, files, err := ReadJob(outpost)
		if err == nil && (j.Name != ListenersUp || len(j.Args)+len(j.Env)+len(files) != 0) {
			t.Errorf("request = %+v with %d files, want %s with no data and no files", j, len(files), ListenersUp)
		}
		if err == nil {
			err = WriteBound(ctrl, want, []*os.File{lf, uf})
			_ = ctrl.Close()
		}
		answered <- err
	}()
	got, files, err := Ask(tenSeconds(t), core, ListenersUp)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	defer closeAll(files)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("answer = %+v, want %+v", got, want)
	}
	if len(files) != 2 {
		t.Fatalf("got %d descriptors, want 2", len(files))
	}
	c, err := net.FileListener(files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Addr().String() != ln.Addr().String() {
		t.Errorf("the first descriptor listens on %s, want the Outpost's socket %s", c.Addr(), ln.Addr())
	}
	pc, err := net.FilePacketConn(files[1])
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if pc.LocalAddr().String() != udp.LocalAddr().String() {
		t.Errorf("the second descriptor is bound to %s, want the Outpost's socket %s", pc.LocalAddr(), udp.LocalAddr())
	}
}

// An answer whose descriptors do not match its sockets is refused whole, and leaves nothing open.
func TestAListenerAnswerWithoutItsDescriptorsIsRefused(t *testing.T) {
	outpost, core := coreEnd(t)
	go func() {
		_, ctrl, _, err := ReadJob(outpost)
		if err != nil {
			return
		}
		defer ctrl.Close()
		// a well-formed body that names one socket, and no descriptor with it
		body := []byte(`{"sockets":[{"kind":"tcp","addr":"127.0.0.1:53"}]}`)
		_, _ = ctrl.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
		_, _ = ctrl.Write([]byte{'F'})
	}()
	if b, files, err := Ask(tenSeconds(t), core, Listeners); err == nil || len(files) != 0 || len(b.Sockets) != 0 {
		t.Fatalf("an answer naming a socket it does not carry: %+v, %d files, %v; want it refused with nothing", b, len(files), err)
	}
	if err := WriteBound(nil, Bound{Sockets: []Socket{{"tcp", "127.0.0.1:1"}}}, nil); err == nil {
		t.Error("WriteBound accepted a socket with no descriptor")
	}
}

// tenSeconds is a context that ends in 10 s, cancelled with t.
func tenSeconds(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}
