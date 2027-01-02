package agent

import (
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/galq5/kubecapybara/internal/cgroups"
	"github.com/galq5/kubecapybara/internal/model"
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

// TestLivePipelinedRequests: redis-py writes several requests on connect
// before it reads anything. The first reply answers the first of them, not
// the last. A memcached "noreply" request is not answered at all.
func TestLivePipelinedRequests(t *testing.T) {
	a := liveAgent(t)
	c := &httpCollector{}
	if err := c.Start(a); err != nil {
		t.Skipf("cannot trace on this kernel: %v", err)
	}
	defer c.Close()
	talk := func(reply string, requests ...string) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range requests {
			_, _ = unix.Write(fds[0], []byte(r))
		}
		// not read by the "server": it is no part of this test
		_, _ = unix.Write(fds[1], []byte(reply))
		_, _ = unix.Read(fds[0], make([]byte, 4096))
		_ = unix.Close(fds[0])
		_ = unix.Close(fds[1])
	}
	talk("-ERR unknown subcommand\r\n", "*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n", "*2\r\n$3\r\nGET\r\n$1\r\na\r\n")
	talk("VALUE k 0 1\r\nx\r\nEND\r\n", "set k 0 0 1 noreply\r\nx\r\n", "get k\r\n")

	got := map[string]string{}
	for i := 0; i < 100 && len(got) < 2; i++ {
		time.Sleep(20 * time.Millisecond)
		w := NewWindow(time.Now(), time.Now())
		c.Collect(w)
		for _, e := range w.Entities {
			for _, q := range e.DB {
				if q.Proto == "redis" || q.Proto == "memcached" {
					got[q.Proto] += fmt.Sprintf("%s count=%d errors=%d;", q.Query, q.Count, q.Errors)
				}
			}
		}
	}
	for proto, want := range map[string]string{"redis": "HELLO count=1 errors=1;", "memcached": "get count=1 errors=0;"} {
		if got[proto] != want {
			t.Errorf("%s: %q, want %q", proto, got[proto], want)
		}
	}
}

// TestLiveReusedDescriptor: a client gives up, connects again and gets the
// same fd. The reply on the new connection is not one to the old request.
func TestLiveReusedDescriptor(t *testing.T) {
	a := liveAgent(t)
	c := &httpCollector{}
	if err := c.Start(a); err != nil {
		t.Skipf("cannot trace on this kernel: %v", err)
	}
	defer c.Close()
	const fd = 700
	connect := func() (server int) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Dup2(fds[0], fd); err != nil { // closes the previous one
			t.Fatal(err)
		}
		_ = unix.Close(fds[0])
		return fds[1]
	}
	server := connect()
	_, _ = unix.Write(fd, []byte("*2\r\n$6\r\nBITPOS\r\n$1\r\na\r\n"))
	_ = unix.Close(server)
	time.Sleep(300 * time.Millisecond)
	server = connect()
	_, _ = unix.Write(fd, []byte("*2\r\n$7\r\nGEOHASH\r\n$1\r\na\r\n"))
	_, _ = unix.Write(server, []byte("+OK\r\n"))
	_, _ = unix.Read(fd, make([]byte, 64))
	_ = unix.Close(server)
	_ = unix.Close(fd)

	got := map[string]model.Hist{}
	for i := 0; i < 50 && len(got) == 0; i++ {
		time.Sleep(20 * time.Millisecond)
		w := NewWindow(time.Now(), time.Now())
		c.Collect(w)
		for _, e := range w.Entities {
			for _, q := range e.DB {
				if q.Query == "BITPOS" || q.Query == "GEOHASH" {
					got[q.Query] = q.Lat
				}
			}
		}
	}
	if h, ok := got["GEOHASH"]; !ok || len(got) != 1 || h.P99() > 200e3 {
		t.Errorf("requests %+v, want GEOHASH alone with its own latency", got)
	}
}

// TestLiveMultiplexedClients: Java clients write a request as several buffers and
// read the size of a reply before the rest of it. Others read all at once.
func TestLiveMultiplexedClients(t *testing.T) {
	a := liveAgent(t)
	c := &httpCollector{}
	if err := c.Start(a); err != nil {
		t.Skipf("cannot trace on this kernel: %v", err)
	}
	defer c.Close()

	const fetch, metadata, produce = 1, 3, 0
	request := func(api byte, id uint32, client string, body int) []byte {
		b := []byte{0, 0, 0, 0, 0, api, 0, 9}
		b = binary.BigEndian.AppendUint32(b, id)
		b = append(append(b, 0, byte(len(client))), client...)
		b = append(b, make([]byte, body)...)
		binary.BigEndian.PutUint32(b, uint32(len(b)-4))
		return b
	}
	// bytes 12 to 15 of a reply can be those of a MongoDB reply
	reply := func(id uint32, body int) []byte {
		b := binary.BigEndian.AppendUint32(nil, uint32(4+body))
		b = binary.BigEndian.AppendUint32(b, id)
		rest := make([]byte, body)
		rest[4] = 1
		return append(b, rest...)
	}
	talk := func(f func(client, server int)) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		f(fds[0], fds[1])
		_ = unix.Close(fds[0])
		_ = unix.Close(fds[1])
	}
	writev := func(fd int, iovs ...[]byte) {
		if _, err := unix.Writev(fd, iovs); err != nil {
			t.Fatal(err)
		}
	}
	readSized := func(fd int, sizes ...int) {
		for _, n := range sizes {
			if _, err := unix.Read(fd, make([]byte, n)); err != nil {
				t.Fatal(err)
			}
		}
	}
	// two requests on their way, as when a consumer commits while it polls
	talk(func(client, server int) {
		writev(client, request(metadata, 7, "java", 30))
		writev(client, request(fetch, 8, "java", 30))
		_, _ = unix.Write(server, append(reply(7, 40), reply(8, 3000)...))
		readSized(client, 4, 44, 4, 3004)
	})
	talk(func(client, server int) { // before Kafka 2.7
		b := request(metadata, 0, "oldjava", 30)
		writev(client, b[:4], b[4:])
		_, _ = unix.Write(server, reply(0, 40))
		readSized(client, 4, 44)
	})
	talk(func(client, server int) { // the records are buffers of their own
		b := request(produce, 300, "producer", 5000)
		writev(client, b[:40], b[40:2000], b[2000:2010], b[2010:])
		_, _ = unix.Write(server, reply(300, 40))
		readSized(client, 4, 44)
	})
	talk(func(client, server int) {
		_, _ = unix.Write(client, request(metadata, 9, "python", 30))
		r := reply(9, 40)
		r[12] = 0
		_, _ = unix.Write(server, r)
		readSized(client, 4096)
	})

	// Go clients of MongoDB do the same, and the size is in another byte order
	mongo := func(id, to uint32, cmd string) []byte {
		b := binary.LittleEndian.AppendUint32(make([]byte, 4), id)
		b = binary.LittleEndian.AppendUint32(b, to)
		b = append(binary.LittleEndian.AppendUint32(b, 2013), 0, 0, 0, 0, 0, 40, 0, 0, 0, 2)
		b = append(append(b, cmd...), 0, 2, 0, 0, 0, 'c', 0)
		binary.LittleEndian.PutUint32(b, uint32(len(b)))
		return b
	}
	talk(func(client, server int) {
		_, _ = unix.Write(client, mongo(70, 0, "dropIndexes"))
		r := mongo(900, 70, "ok")
		_, _ = unix.Write(server, r)
		readSized(client, 4, len(r)-4)
	})

	want := map[string]uint64{"dropIndexes c": 1, "Metadata client=java": 1, "Fetch (long poll) client=java": 1, "Metadata client=oldjava": 1,
		"Produce client=producer": 1, "Metadata client=python": 1}
	got := map[string]uint64{}
	for i := 0; i < 50 && len(got) < len(want); i++ {
		time.Sleep(20 * time.Millisecond)
		w := NewWindow(time.Now(), time.Now())
		c.Collect(w)
		for _, e := range w.Entities {
			for _, q := range e.DB {
				if (q.Proto == "kafka" || q.Proto == "mongodb") && want[q.Query] > 0 { // others may use Kafka too
					got[q.Query] += q.Count
				}
			}
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestLiveRejectedConnect: a firewall that rejects a connect refuses it, like
// kube-proxy does for a Service without pods. The application waits for a
// second: the kernel does not act on the answer to the first SYN.
func TestLiveRejectedConnect(t *testing.T) {
	a := liveAgent(t)
	if err := a.net.Start(a); err != nil {
		t.Skipf("cannot load the TCP programs on this kernel: %v", err)
	}
	defer a.net.Close()

	// In a network namespace of its own. The thread is not unlocked, so it
	// ends with the test.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skipf("no network namespace: %v", err)
	}
	for _, cmd := range []string{"ip link set lo up", "iptables -A OUTPUT -p tcp --dport 48 -j REJECT --reject-with icmp-port-unreachable"} {
		f := strings.Fields(cmd)
		if out, err := exec.Command(f[0], f[1:]...).CombinedOutput(); err != nil {
			t.Skipf("%s: %v %s", cmd, err, out)
		}
	}
	connect := func(last byte, wait time.Duration) error {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if wait > 0 { // the application gives up
			_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &unix.Timeval{Usec: wait.Microseconds()})
		}
		return unix.Connect(fd, &unix.SockaddrInet4{Port: 48, Addr: [4]byte{127, 0, 0, last}})
	}
	if err := connect(5, 0); err != unix.ECONNREFUSED {
		t.Fatalf("connect: %v", err)
	}
	if err := connect(6, 100*time.Millisecond); err != unix.EINPROGRESS {
		t.Fatalf("connect with a timeout: %v", err)
	}
	w := NewWindow(time.Now(), time.Now())
	a.net.Collect(w)
	got := map[string]string{}
	for _, p := range w.Pairs {
		if p.Port == 48 {
			got[p.Server] += fmt.Sprintf("%d refused, %d timeouts", p.Refused, p.Timeouts)
		}
	}
	if want := "1 refused, 0 timeouts"; got["127.0.0.5"] != want || got["127.0.0.6"] != want {
		t.Errorf("got %v, want %s", got, want)
	}
}
