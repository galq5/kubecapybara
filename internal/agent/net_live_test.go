package agent

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/galq5/kubecapybara/internal/cgroups"
	"github.com/galq5/kubecapybara/internal/model"
)

// TestListenerSurvivesAccept loads the TCP programs into the running kernel
// (root only). An accepted connection is a clone of its listener and its
// first state change is reported as LISTEN -> SYN_RECV, which must not be
// taken for the listener closing.
func TestListenerSurvivesAccept(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	root, err := cgroups.DetectRoot("")
	if err != nil {
		t.Skipf("no cgroup v2: %v", err)
	}
	_ = rlimit.RemoveMemlock()
	a := &Agent{
		cfg: Config{ProcRoot: "/proc"}, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		resolver: cgroups.NewResolver(root), rec: NewRecorder(), clock: newClock(),
		status: map[string]string{}, seen: map[string]time.Time{},
	}
	c := &netCollector{}
	a.net = c
	if err := c.Start(a); err != nil {
		t.Skipf("cannot load the TCP programs on this kernel: %v", err)
	}
	defer c.Close()

	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	listening := func() bool {
		for _, x := range a.rec.Listens() {
			if x.Port == port {
				return true
			}
		}
		return false
	}
	waitFor := func(want bool) bool {
		for i := 0; i < 100; i++ {
			if listening() == want {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return false
	}
	if !waitFor(true) {
		t.Skip("listen event not delivered (tracing unavailable in this environment)")
	}
	// the scan at the start finds it by its inode, and can be late
	var st unix.Stat_t
	if f, err := l.(*net.TCPListener).File(); err != nil || unix.Fstat(int(f.Fd()), &st) != nil {
		t.Fatal(err)
	} else {
		f.Close()
	}
	for _, x := range a.rec.Listens() {
		if x.Port == port {
			a.rec.Listen(x, st.Ino)
		}
	}
	for i := 0; i < 5; i++ {
		conn, err := net.Dial("tcp4", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		srv, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		srv.Close()
	}
	time.Sleep(300 * time.Millisecond) // let the ring buffer drain
	if !listening() {
		t.Fatal("the listener was forgotten after accepting connections")
	}
	l.Close()
	if !waitFor(false) {
		t.Fatal("the listener is still reported after it was closed")
	}
}

// TestLiveOldConnection: a connection pool is older than an agent that was
// just updated.
func TestLiveOldConnection(t *testing.T) {
	a := liveAgent(t)
	// which side is the server is not known either, and taken to be the one
	// with the lower port: one below those the kernel gives to clients
	var l net.Listener
	err := errors.New("no free port")
	for port := 20000; port < 20100 && err != nil; port++ {
		l, err = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	}
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	conn, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	c := &netCollector{}
	a.net = c
	if err := c.Start(a); err != nil {
		t.Skipf("cannot load the TCP programs on this kernel: %v", err)
	}
	defer c.Close()
	send := func(n int) {
		if _, err := conn.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(srv, make([]byte, n)); err != nil {
			t.Fatal(err)
		}
	}
	client := func() (p model.Pair) {
		w := NewWindow(time.Now(), time.Now())
		c.Collect(w)
		for _, x := range w.Pairs {
			if x.Port == uint16(l.Addr().(*net.TCPAddr).Port) && x.Side == "client" {
				p.OpenConns += x.OpenConns
				p.BytesTx += x.BytesTx
				p.Closes += x.Closes
			}
		}
		return p
	}
	send(10)
	time.Sleep(50 * time.Millisecond)
	if p := client(); p.OpenConns != 1 {
		t.Errorf("while open: %+v", p)
	}
	send(5000)
	conn.Close()
	srv.Close()
	time.Sleep(50 * time.Millisecond)
	// how long it lived is not known: it does not count as a closed one
	if p := client(); p.OpenConns != 0 || p.BytesTx < 5000 || p.Closes != 0 {
		t.Errorf("after it was closed: %+v", p)
	}
}
