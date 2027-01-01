package agent

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// linker keeps track of attached links.
type linker struct {
	links []link.Link
	idle  []int // perf events without a program, see everyCPU
}

func (l *linker) add(lk link.Link, err error, what string) error {
	if err != nil {
		return fmt.Errorf("attach %s: %w", what, err)
	}
	l.links = append(l.links, lk)
	return nil
}

func (l *linker) tracing(p *ebpf.Program, what string) error {
	lk, err := link.AttachTracing(link.TracingOptions{Program: p})
	return l.add(lk, err, what)
}

func (l *linker) kprobe(sym string, p *ebpf.Program) error {
	lk, err := link.Kprobe(sym, p, nil)
	return l.add(lk, err, "kprobe/"+sym)
}

func (l *linker) kretprobe(sym string, p *ebpf.Program) error {
	lk, err := link.Kretprobe(sym, p, nil)
	return l.add(lk, err, "kretprobe/"+sym)
}

func (l *linker) tracepoint(group, name string, p *ebpf.Program) error {
	lk, err := link.Tracepoint(group, name, p, nil)
	if err := l.add(lk, err, "tracepoint/"+group+"/"+name); err != nil {
		return err
	}
	if group == "syscalls" && (name == "sys_enter_write" || name == "sys_enter_pwrite64") {
		return l.everyCPU(group, name)
	}
	return nil
}

// everyCPU makes a tracepoint program run on all CPUs on Linux 7.0. A program
// is attached through a perf event on CPU 0 and normally runs wherever the
// tracepoint fires, but 7.0 skips it for write() and pwrite64() on a CPU that
// has no event of its own (6.18 and 7.4 do not). An event without a program on
// the other CPUs is enough, and costs nothing: our programs return 0, which
// ends the processing before a sample is built.
func (l *linker) everyCPU(group, name string) error {
	id, err := tracepointID(group, name)
	if err != nil {
		return err
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return err
	}
	for cpu := 1; cpu < cpus; cpu++ {
		fd, err := unix.PerfEventOpen(&unix.PerfEventAttr{
			Type: unix.PERF_TYPE_TRACEPOINT, Config: id, Sample_type: unix.PERF_SAMPLE_RAW, Sample: 1, Wakeup: 1,
		}, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
		if errors.Is(err, unix.ENODEV) {
			continue // offline
		}
		if err != nil {
			return fmt.Errorf("perf event for %s on CPU %d: %w", name, cpu, err)
		}
		l.idle = append(l.idle, fd)
	}
	return nil
}

func tracepointID(group, name string) (uint64, error) {
	var b []byte
	var err error
	for _, root := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		if b, err = os.ReadFile(root + "/events/" + group + "/" + name + "/id"); err == nil {
			return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		}
	}
	return 0, err
}

func (l *linker) close() {
	for _, lk := range l.links {
		_ = lk.Close()
	}
	for _, fd := range l.idle {
		_ = unix.Close(fd)
	}
	l.links, l.idle = nil, nil
}

// drainMap reads and deletes every entry of a hash map.
func drainMap[K comparable, V any](m *ebpf.Map, fn func(K, *V)) {
	if m == nil {
		return
	}
	var (
		k    K
		v    V
		keys []K
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	for _, key := range keys {
		var val V
		if err := m.LookupAndDelete(&key, &val); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			if err := m.Lookup(&key, &val); err != nil {
				continue
			}
			_ = m.Delete(&key)
		}
		fn(key, &val)
	}
}

// castSample interprets a ring buffer sample as T without copying.
func castSample[T any](b []byte) (*T, bool) {
	var zero T
	if len(b) < int(unsafe.Sizeof(zero)) {
		return nil, false
	}
	return (*T)(unsafe.Pointer(&b[0])), true
}
