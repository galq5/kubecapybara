package bpf

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

func kernelBefore(t *testing.T, major, minor int) bool {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatal(err)
	}
	var a, i int
	if _, err := fmt.Sscanf(string(b), "%d.%d", &a, &i); err != nil {
		t.Fatalf("kernel release %q: %v", b, err)
	}
	return a < major || (a == major && i < minor)
}

// TestLoad loads every object into the running kernel to make sure the
// verifier accepts it. Requires root (or CAP_BPF+CAP_PERFMON).
func TestLoad(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	_ = rlimit.RemoveMemlock()
	loaders := map[string]func() (*ebpf.CollectionSpec, error){
		"net": LoadNet, "drop": LoadDrop, "dns": LoadDns, "sched": LoadSched,
		"io": LoadIo, "proc": LoadProc, "http": LoadHttp, "profile": LoadProfile, "files": LoadFiles, "voip": LoadVoip,
	}
	// block_bio_queue has two signatures: load the object for this kernel
	if kernelBefore(t, 5, 11) {
		delete(loaders, "io")
		loaders["iolegacy"] = LoadIoLegacy
	}
	if kernelBefore(t, 5, 17) {
		delete(loaders, "drop") // no drop reasons: the agent leaves it out
	}
	for name, load := range loaders {
		t.Run(name, func(t *testing.T) {
			spec, err := load()
			if err != nil {
				t.Fatal(err)
			}
			coll, err := ebpf.NewCollection(spec)
			if err != nil {
				var ve *ebpf.VerifierError
				if errors.As(err, &ve) {
					t.Fatalf("verifier: %+v", ve)
				}
				t.Fatal(err)
			}
			coll.Close()
		})
	}
}
