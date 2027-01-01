package agent

import (
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/galq5/kubecapybara/internal/cgroups"
)

func liveAgent(t *testing.T) *Agent {
	t.Helper()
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
	a.net = &netCollector{}
	return a
}

// TestLiveInterimResponse: "100 Continue" is not the answer to a request,
// whether the final one follows on its own or in the same packet.
func TestLiveInterimResponse(t *testing.T) {
	a := liveAgent(t)
	c := &httpCollector{}
	if err := c.Start(a); err != nil {
		t.Skipf("cannot trace HTTP on this kernel: %v", err)
	}
	defer c.Close()

	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	const interim, final = "HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"
	call := func(path string, answers ...string) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			s, err := l.Accept()
			if err != nil {
				return
			}
			defer s.Close()
			buf := make([]byte, 4096)
			_, _ = s.Read(buf)
			for _, x := range answers {
				_, _ = s.Write([]byte(x))
				time.Sleep(50 * time.Millisecond)
			}
		}()
		conn, err := net.Dial("tcp4", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("POST " + path + " HTTP/1.1\r\nExpect: 100-continue\r\n\r\n"))
		buf := make([]byte, 4096)
		for range answers {
			_, _ = conn.Read(buf)
		}
		<-done
	}
	call("/separate", interim, final)
	call("/together", interim+final)

	got := map[string]uint64{}
	for i := 0; i < 100 && len(got) < 4; i++ {
		time.Sleep(20 * time.Millisecond)
		w := NewWindow(time.Now(), time.Now())
		c.Collect(w)
		for _, e := range w.Entities {
			for k, ep := range e.HTTP {
				if !strings.HasPrefix(ep.Path, "/separate") && !strings.HasPrefix(ep.Path, "/together") {
					continue
				}
				if ep.Status["1xx"] > 0 {
					t.Fatalf("%s: interim response taken for the answer", k)
				}
				got[k] += ep.Status["5xx"]
			}
		}
	}
	for _, k := range []string{"client POST /separate", "server POST /separate", "client POST /together", "server POST /together"} {
		if got[k] != 1 {
			t.Errorf("%s: %d failed requests, want 1", k, got[k])
		}
	}
}

// TestLiveWriteOnEveryCPU: a write is seen whichever CPU it runs on. Linux 7.0
// runs the program only on CPUs that have a perf event for it.
func TestLiveWriteOnEveryCPU(t *testing.T) {
	a := liveAgent(t)
	c := &httpCollector{}
	if err := c.Start(a); err != nil {
		t.Skipf("cannot trace HTTP on this kernel: %v", err)
	}
	defer c.Close()

	// The thread is not unlocked, so it ends with the test instead of going
	// back to the scheduler pinned to one CPU.
	runtime.LockOSThread()
	var allowed unix.CPUSet
	if err := unix.SchedGetaffinity(0, &allowed); err != nil {
		t.Fatal(err)
	}
	var want uint64
	for cpu := 0; cpu < len(allowed)*64; cpu++ {
		if !allowed.IsSet(cpu) {
			continue
		}
		var one unix.CPUSet
		one.Set(cpu)
		if err := unix.SchedSetaffinity(0, &one); err != nil {
			t.Fatal(err)
		}
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		_, _ = unix.Write(fds[0], []byte("GET /everycpu HTTP/1.1\r\n\r\n"))
		_, _ = unix.Read(fds[1], buf)
		_, _ = unix.Write(fds[1], []byte("HTTP/1.1 204 No Content\r\n\r\n"))
		_, _ = unix.Read(fds[0], buf)
		_ = unix.Close(fds[0])
		_ = unix.Close(fds[1])
		want++
	}

	got := map[string]uint64{}
	for i := 0; i < 100 && (got["client GET /everycpu"] < want || got["server GET /everycpu"] < want); i++ {
		time.Sleep(20 * time.Millisecond)
		w := NewWindow(time.Now(), time.Now())
		c.Collect(w)
		for _, e := range w.Entities {
			for k, ep := range e.HTTP {
				got[k] += ep.Count
			}
		}
	}
	for _, k := range []string{"client GET /everycpu", "server GET /everycpu"} {
		if got[k] != want {
			t.Errorf("%s: %d requests seen, want one on each of %d CPUs", k, got[k], want)
		}
	}
}

// TestLiveAbandonedConnect: an application that closes a socket before the
// first SYN could be lost did not run into a timeout; one that waits for
// longer than the kernel needs to repeat it did.
func TestLiveAbandonedConnect(t *testing.T) {
	a := liveAgent(t)
	if err := a.net.Start(a); err != nil {
		t.Skipf("cannot load the TCP programs on this kernel: %v", err)
	}
	defer a.net.Close()

	const port = 47
	try := func(last byte, wait time.Duration) {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		// TEST-NET-2: routed towards the internet, never answered
		err = syscall.Connect(fd, &syscall.SockaddrInet4{Port: port, Addr: [4]byte{198, 51, 100, last}})
		if err != syscall.EINPROGRESS {
			syscall.Close(fd)
			t.Skipf("no route for a connect that gets no answer: %v", err)
		}
		time.Sleep(wait)
		syscall.Close(fd)
	}
	try(1, 50*time.Millisecond)
	try(2, 1500*time.Millisecond)
	w := NewWindow(time.Now(), time.Now())
	a.net.Collect(w)
	got := map[string]uint64{}
	for _, p := range w.Pairs {
		if p.Port == port {
			if p.Refused > 0 {
				t.Skip("this network answers for TEST-NET addresses")
			}
			got[p.Server] += p.Timeouts
		}
	}
	if got["198.51.100.1"] != 0 || got["198.51.100.2"] != 1 {
		t.Fatalf("timeouts %v, want one, for the connect that waited", got)
	}
}
